#!/usr/bin/env python3
"""Neon PostgreSQL persistence using only Python stdlib (PostgreSQL v3 wire protocol).

No psycopg, no libpq, no pg8000 — works on Render, Python 3.12+.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import struct
import threading
import time
from urllib.parse import parse_qs, urlparse

DATABASE_URL = os.environ.get("JARX_DATABASE_URL", "")


def _load_key_file() -> None:
    """Load DATABASE_URL from an untracked .env.key (never committed)."""
    if DATABASE_URL:
        return
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env.key")
    if os.path.isfile(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line.startswith("JARX_DATABASE_URL="):
                globals()["DATABASE_URL"] = line.split("=", 1)[1].strip().strip('"').strip("'")
                return


_load_key_file()

_lock = threading.Lock()
_init_done = False


class PgError(Exception):
    pass


class Connection:
    """Minimal PostgreSQL v3 frontend with TLS and simple/extended query support."""

    def __init__(self, url: str):
        u = urlparse(url)
        self.host = u.hostname or ""
        self.port = u.port or 5432
        self.user = u.username or ""
        self.password = u.password or ""
        self.database = u.path.lstrip("/") or "neondb"
        params = parse_qs(u.query)
        self.sslmode = (params.get("sslmode") or ["require"])[0]
        self.sock = socket.create_connection((self.host, self.port), timeout=15)
        if self.sslmode != "disable":
            ctx = ssl.create_default_context()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            self.sock = ctx.wrap_socket(self.sock, server_hostname=self.host)
        self.sock.settimeout(15)
        self._startup()
        self._msg_type = None
        self._msg_len = 0

    def _send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise PgError("connection closed")
            buf.extend(chunk)
        return bytes(buf)

    def _read_msg(self) -> tuple[bytes, bytes]:
        head = self._recv_exact(5)
        kind, length = head[0:1], struct.unpack("!I", head[1:5])[0]
        return kind, self._recv_exact(length - 4)

    def _startup(self) -> None:
        params = {
            "user": self.user,
            "database": self.database,
            "client_encoding": "UTF8",
            "application_name": "jarx-console",
        }
        body = b"".join(
            k.encode() + b"\x00" + v.encode() + b"\x00" for k, v in params.items()
        ) + b"\x00"
        self._send(struct.pack("!I", 8 + len(body)) + struct.pack("!I", 196608) + body)
        while True:
            kind, payload = self._read_msg()
            if kind == b"R":
                code = struct.unpack("!I", payload[:4])[0]
                if code == 3:
                    self._send(b"p" + struct.pack("!I", len(self.password.encode()) + 1)
                               + self.password.encode() + b"\x00")
                elif code == 0:
                    return
                elif code == 10:  # SASL
                    mechs = [m for m in payload[4:].split(b"\x00") if m]
                    mech = b"SCRAM-SHA-256" if b"SCRAM-SHA-256" in mechs else mechs[0]
                    if mech != b"SCRAM-SHA-256":
                        raise PgError(f"unsupported SASL mechanism {mech!r}")
                    self._scram_sha256(mech)
                    return
                elif code == 11:
                    continue
                else:
                    raise PgError(f"unsupported auth code {code}")
            elif kind == b"E":
                raise PgError(self._error_text(payload))
            elif kind == b"S":
                continue
            elif kind == b"K":
                continue
            elif kind == b"Z":
                return
            else:
                raise PgError(f"unexpected startup msg {kind!r}")

    def _scram_sha256(self, mech: bytes) -> None:
        import base64
        import hashlib
        import hmac

        def hi(password: str, salt: bytes, iterations: int) -> bytes:
            return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)

        def xor(a: bytes, b: bytes) -> bytes:
            return bytes(x ^ y for x, y in zip(a, b))

        client_nonce = base64.b64encode(os.urandom(18)).decode()
        gs2 = "n,,n=,r=" + client_nonce
        first_body = mech + b"\x00" + struct.pack("!I", len(gs2)) + gs2.encode()
        self._send(b"p" + struct.pack("!I", 4 + len(first_body)) + first_body)
        kind, payload = self._read_msg()
        if kind != b"R":
            raise PgError(self._error_text(payload) if kind == b"E" else "bad SCRAM")
        code = struct.unpack("!I", payload[:4])[0]
        if code != 11:
            raise PgError("bad SCRAM step")
        attrs = {}
        for part in payload[4:].split(b","):
            if b"=" in part:
                k, v = part.split(b"=", 1)
                attrs[k.decode()] = v.decode()
        salt = base64.b64decode(attrs["s"])
        iterations = int(attrs["i"])
        server_nonce = attrs["r"]
        if not server_nonce.startswith(client_nonce):
            raise PgError("SCRAM nonce mismatch")
        salted = hi(self.password, salt, iterations)
        client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        client_first_bare = f"n=,r={client_nonce}"
        server_first = payload[4:].decode()
        auth_msg = (f"{client_first_bare},{server_first},c=biws,r={server_nonce}").encode()
        client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
        proof = xor(client_key, client_sig)
        server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
        server_sig = hmac.new(server_key, auth_msg, hashlib.sha256).digest()
        final = "c=biws,r=" + server_nonce + ",p=" + base64.b64encode(proof).decode()
        self._send(b"p" + struct.pack("!I", 4 + len(final)) + final.encode())
        kind, payload = self._read_msg()
        if kind == b"E":
            raise PgError(self._error_text(payload))
        if kind != b"R" or struct.unpack("!I", payload[:4])[0] != 12:
            raise PgError("bad SCRAM final")
        attrs = dict(p.split(b"=", 1) for p in payload[4:].split(b",") if b"=" in p)
        if base64.b64decode(attrs[b"v"]) != server_sig:
            raise PgError("SCRAM server signature invalid")
        while True:
            kind, _ = self._read_msg()
            if kind == b"Z":
                return

    @staticmethod
    def _error_text(payload: bytes) -> str:
        fields = {}
        for part in payload.split(b"\x00"):
            if len(part) >= 2 and chr(part[0]).isalpha():
                fields[chr(part[0])] = part[1:].decode(errors="replace")
        return fields.get("M", "PostgreSQL error")

    def execute(self, sql: str, params: tuple | list = ()) -> list[dict]:
        if not params:
            body = sql.encode() + b"\x00"
            self._send(b"Q" + struct.pack("!I", 4 + len(body)) + body)
            return self._collect()
        # Extended query: Parse / Bind / Describe / Execute / Sync
        name = b""
        n = len(params)
        k = 0
        s = sql
        while "%s" in s and k < n:
            k += 1
            s = s.replace("%s", f"${k}", 1)
        pg_sql = s
        ptypes = b"".join(struct.pack("!I", 0) for _ in params)
        parse_body = name + b"\x00" + pg_sql.encode() + b"\x00" \
            + struct.pack("!H", n) + ptypes
        parse = b"P" + struct.pack("!I", 4 + len(parse_body)) + parse_body
        fmt = b"".join(struct.pack("!H", 0) for _ in params)
        vals = b""
        for p in params:
            if p is None:
                vals += b"\xff\xff\xff\xff"
                continue
            raw = (("true" if p else "false").encode() if isinstance(p, bool)
                   else str(p).encode() if isinstance(p, (int, float, str))
                   else json.dumps(p).encode())
            vals += struct.pack("!i", len(raw)) + raw
        bind_body = name + b"\x00" + b"\x00" + struct.pack("!H", n) + fmt \
            + struct.pack("!H", n) + vals + struct.pack("!H", 0)
        bind = b"B" + struct.pack("!I", 4 + len(bind_body)) + bind_body
        desc_body = b"S" + name + b"\x00"
        describe = b"D" + struct.pack("!I", 4 + len(desc_body)) + desc_body
        exec_body = name + b"\x00" + struct.pack("!I", 0)
        execute = b"E" + struct.pack("!I", 4 + len(exec_body)) + exec_body
        sync = b"S" + struct.pack("!I", 4)
        self._send(parse + describe + bind + execute + sync)
        return self._collect()

    def _collect(self) -> list[dict]:
        rows: list[dict] = []
        cols: list[str] = []
        col_types: list[int] = []
        error = None
        while True:
            kind, payload = self._read_msg()
            if kind == b"T":
                count = struct.unpack("!H", payload[:2])[0]
                pos = 2
                cols = []
                col_types = []
                for _ in range(count):
                    end = payload.index(b"\x00", pos)
                    cols.append(payload[pos:end].decode())
                    type_oid = struct.unpack("!I",
                        payload[end + 1 + 6:end + 1 + 10])[0]
                    col_types.append(type_oid)
                    pos = end + 1 + 18
            elif kind == b"D":
                count = struct.unpack("!H", payload[:2])[0]
                pos = 2
                row = {}
                for i in range(count):
                    ln = struct.unpack("!i", payload[pos:pos + 4])[0]
                    pos += 4
                    if ln == -1:
                        row[cols[i]] = None
                    else:
                        raw = payload[pos:pos + ln]
                        pos += ln
                        row[cols[i]] = self._decode(raw, cols[i],
                                                    col_types[i] if i < len(col_types) else 25)
                rows.append(row)
            elif kind == b"E":
                error = self._error_text(payload)
            elif kind in (b"C", b"I", b"N", b"t", b"n", b"3", b"K", b"S", b"2"):
                continue
            elif kind == b"Z":
                break
            elif kind == b"1":
                continue
            else:
                break
        if error:
            raise PgError(error)
        return rows

    @staticmethod
    def _decode(raw: bytes, col: str, type_oid: int = 25):
        # 114 = json, 3802 = jsonb, 16 = bool; TEXT (25) stays a plain string.
        if type_oid in (114, 3802):
            try:
                return json.loads(raw.decode())
            except Exception:
                return raw.decode(errors="replace")
        if type_oid == 16:
            return raw == b"t"
        return raw.decode(errors="replace")

    def close(self):
        try:
            self._send(b"X" + struct.pack("!I", 4))
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def connect() -> Connection:
    return Connection(DATABASE_URL)


def init_db() -> None:
    global _init_done
    with _lock:
        if _init_done:
            return
        with connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS jarx_allowed_users (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    nombre TEXT NOT NULL DEFAULT '',
                    apellido TEXT NOT NULL DEFAULT '',
                    grado TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    approved_by TEXT NOT NULL DEFAULT 'admin',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS jarx_access_requests (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT NOT NULL,
                    nombre TEXT NOT NULL,
                    apellido TEXT NOT NULL,
                    grado TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    decided_by TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    decided_at TIMESTAMPTZ
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS jarx_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            """)
            conn.execute("""
                INSERT INTO jarx_settings (key, value)
                VALUES ('allow_rangs_raids', 'true')
                ON CONFLICT (key) DO NOTHING
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS jarx_events (
                    id BIGSERIAL PRIMARY KEY,
                    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    event TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    level TEXT NOT NULL DEFAULT 'info',
                    admin BOOLEAN NOT NULL DEFAULT FALSE,
                    sid TEXT NOT NULL DEFAULT ''
                )
            """)
        _init_done = True


def get_setting(key: str, default=None):
    init_db()
    with connect() as conn:
        rows = conn.execute("SELECT value FROM jarx_settings WHERE key = %s", (key,))
    if not rows:
        return default
    v = rows[0]["value"]
    try:
        return json.loads(v)
    except Exception:
        return v


def set_setting(key: str, value) -> None:
    init_db()
    with connect() as conn:
        conn.execute(
            "INSERT INTO jarx_settings (key, value) VALUES (%s, %s) "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            (key, json.dumps(value)),
        )


def allow_rangs_raids() -> bool:
    v = get_setting("allow_rangs_raids", True)
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.lower() in ("true", "1", "yes")
    return bool(v)


RAID_FLAGS = {
    "raid_enum": "Enumeración masiva (idor_enum.py)",
    "raid_delete": "Borrado de avatares por lista / rango",
    "raid_upload": "Subida masiva de avatares",
    "raid_name": "Name RAID (JOIN TO JARX TEAM!)",
    "raid_debug": "Barrido múltiple de errores / debug",
    "raid_chains": "Cadenas automáticas (raid)",
}


def init_raid_flags() -> None:
    init_db()
    with connect() as conn:
        for key in RAID_FLAGS:
            conn.execute(
                "INSERT INTO jarx_settings (key, value) VALUES (%s, 'true') "
                "ON CONFLICT (key) DO NOTHING",
                (key,),
            )


def raid_flags() -> dict[str, bool]:
    init_raid_flags()
    out = {}
    with connect() as conn:
        for key in RAID_FLAGS:
            rows = conn.execute("SELECT value FROM jarx_settings WHERE key = %s", (key,))
            v = rows[0]["value"] if rows else "true"
            out[key] = v if isinstance(v, bool) else str(v).lower() in ("true", "1", "yes")
    return out


def raid_allowed(key: str) -> bool:
    return allow_rangs_raids() and bool(raid_flags().get(key, True))


def set_raid_flag(key: str, value: bool) -> None:
    if key not in RAID_FLAGS:
        raise ValueError("unknown raid flag")
    set_setting(key, bool(value))


def is_allowed(username: str) -> bool:
    init_db()
    with connect() as conn:
        rows = conn.execute(
            "SELECT 1 FROM jarx_allowed_users WHERE LOWER(username) = LOWER(%s)",
            (username.strip(),),
        )
    return bool(rows)


def list_allowed() -> list[dict]:
    init_db()
    with connect() as conn:
        return conn.execute(
            "SELECT id, username, nombre, apellido, grado, role, note, approved_by, created_at "
            "FROM jarx_allowed_users ORDER BY created_at DESC"
        )


def add_allowed(username: str, nombre: str = "", apellido: str = "",
                grado: str = "", note: str = "", approved_by: str = "admin") -> dict:
    init_db()
    with connect() as conn:
        return conn.execute(
            "INSERT INTO jarx_allowed_users (username, nombre, apellido, grado, note, approved_by) "
            "VALUES (%s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (username) DO UPDATE SET "
            "  nombre = EXCLUDED.nombre, apellido = EXCLUDED.apellido, "
            "  grado = EXCLUDED.grado, note = EXCLUDED.note, approved_by = EXCLUDED.approved_by "
            "RETURNING id, username, nombre, apellido, grado, note, approved_by, created_at",
            (username.strip(), nombre.strip(), apellido.strip(), grado.strip(),
             note.strip(), approved_by),
        )[0]


def remove_allowed(username: str) -> bool:
    init_db()
    with connect() as conn:
        conn.execute("DELETE FROM jarx_allowed_users WHERE LOWER(username) = LOWER(%s)",
                     (username.strip(),))
        return True


def create_access_request(username: str, nombre: str, apellido: str, grado: str) -> dict:
    return create_request(username, nombre, apellido, grado)


def create_request(username: str, nombre: str, apellido: str, grado: str) -> dict:
    init_db()
    username, nombre, apellido, grado = (str(x or "").strip() for x in
                                         (username, nombre, apellido, grado))
    if not all((username, nombre, apellido, grado)):
        raise ValueError("Todos los campos son obligatorios")
    with connect() as conn:
        return conn.execute(
            "INSERT INTO jarx_access_requests (username, nombre, apellido, grado) "
            "VALUES (%s, %s, %s, %s) "
            "RETURNING id, username, nombre, apellido, grado, status, created_at",
            (username, nombre, apellido, grado),
        )[0]


def list_requests(status: str | None = None) -> list[dict]:
    init_db()
    with connect() as conn:
        if status:
            return conn.execute(
                "SELECT id, username, nombre, apellido, grado, status, decided_by, "
                "created_at, decided_at FROM jarx_access_requests "
                "WHERE status = %s ORDER BY created_at DESC", (status,)
            )
        return conn.execute(
            "SELECT id, username, nombre, apellido, grado, status, decided_by, "
            "created_at, decided_at FROM jarx_access_requests ORDER BY created_at DESC"
        )


def decide_request(req_id: int, approve: bool, decided_by: str = "admin") -> dict | None:
    init_db()
    status = "approved" if approve else "denied"
    with connect() as conn:
        rows = conn.execute(
            "UPDATE jarx_access_requests SET status = %s, decided_by = %s, decided_at = NOW() "
            "WHERE id = %s RETURNING id, username, nombre, apellido, grado, status, decided_by, created_at, decided_at",
            (status, decided_by, int(req_id)),
        )
        if not rows:
            return None
        row = rows[0]
        if approve:
            conn.execute(
                "INSERT INTO jarx_allowed_users (username, nombre, apellido, grado, approved_by) "
                "VALUES (%s, %s, %s, %s, %s) "
                "ON CONFLICT (username) DO UPDATE SET "
                "  nombre = EXCLUDED.nombre, apellido = EXCLUDED.apellido, "
                "  grado = EXCLUDED.grado, approved_by = EXCLUDED.approved_by",
                (row["username"], row["nombre"], row["apellido"], row["grado"], decided_by),
            )
        return row


def log_event(event: str, detail: str = "", level: str = "info",
              admin: bool = False, sid: str = "") -> None:
    try:
        init_db()
        with connect() as conn:
            conn.execute(
                "INSERT INTO jarx_events (event, detail, level, admin, sid) "
                "VALUES (%s, %s, %s, %s, %s)",
                (event, str(detail)[:500], level, bool(admin), str(sid)[:20]),
            )
    except Exception:
        pass


# ---------------------------------------------------------------- compatibility aliases
def list_access_requests(status: str | None = None) -> list[dict]:
    return list_requests(status)


def decide_access_request(req_id: int, approve: bool, decided_by: str = "admin") -> dict | None:
    return decide_request(req_id, approve, decided_by)


def revoke_access(username: str) -> bool:
    return remove_allowed(username)


def set_allow_rangs_raids(value: bool) -> None:
    set_setting("allow_rangs_raids", bool(value))


def set_raid_allowed(key: str, value: bool) -> None:
    set_raid_flag(key, bool(value))


def recent_events(limit: int = 200) -> list[dict]:
    return list_events(limit)


def students_for(sid: str) -> list[int]:
    """Resolve linked student IDs for the current console session.

    Falls back to the target's /public/cargarestudiante when a session cookie exists.
    """
    import requests
    try:
        row = connect().execute(
            "SELECT value FROM jarx_settings WHERE key = %s", (f"students_{sid}",)
        )
        if row:
            import json as _json
            val = row[0]["value"]
            parsed = _json.loads(val) if isinstance(val, str) else val
            if isinstance(parsed, list):
                return [int(x) for x in parsed]
    except Exception:
        pass
    try:
        r = requests.get(
            "https://nuevoshorizontes.runacode.com/public/cargarestudiante",
            cookies={"runacode_session": sid},
            headers={"User-Agent": "Mozilla/5.0", "Accept-Encoding": "identity"},
            timeout=10, verify=False,
        )
        if r.status_code == 200:
            ids = re.findall(r"cambioestudiante/(\d+)", r.text)
            if not ids:
                ids = re.findall(r"<option[^>]*value=['\"](\d+)['\"]", r.text)
            return sorted({int(x) for x in ids})
    except Exception:
        pass
    return []


# ---------------------------------------------------------------- Users vault (§1 / /buscarusuario)
def init_users_vault() -> None:
    init_db()
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS jarx_users (
                id BIGINT PRIMARY KEY,
                data TEXT NOT NULL,
                scanned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                scan_count INT NOT NULL DEFAULT 1
            )
        """)


def save_user(uid: int, data: dict) -> dict:
    init_users_vault()
    payload = json.dumps(data, ensure_ascii=True, default=str)
    with connect() as conn:
        row = conn.execute("""
            INSERT INTO jarx_users (id, data) VALUES (%s, %s)
            ON CONFLICT (id) DO UPDATE SET
              data = EXCLUDED.data, scanned_at = NOW(),
              scan_count = jarx_users.scan_count + 1
            RETURNING id, scanned_at, scan_count
        """, (int(uid), payload))[0]
    return {"id": int(uid), "fields": len(data), "scanned_at": row["scanned_at"],
            "scan_count": row["scan_count"]}


def save_users_bulk(records: list[dict]) -> int:
    init_users_vault()
    n = 0
    for rec in records:
        try:
            uid = int(rec.get("id"))
        except (TypeError, ValueError):
            continue
        save_user(uid, rec)
        n += 1
    return n


def get_user(uid: int) -> dict | None:
    init_users_vault()
    with connect() as conn:
        rows = conn.execute("SELECT data, scanned_at, scan_count FROM jarx_users WHERE id = %s",
                            (int(uid),))
    if not rows:
        return None
    try:
        data = json.loads(rows[0]["data"])
    except Exception:
        data = {}
    return {"id": int(uid), "data": data, "scanned_at": rows[0]["scanned_at"],
            "scan_count": rows[0]["scan_count"]}


def list_users(search: str = "", limit: int = 500) -> list[dict]:
    init_users_vault()
    q = (search or "").strip()
    with connect() as conn:
        if q:
            rows = conn.execute(
                "SELECT id, data, scanned_at, scan_count FROM jarx_users "
                "WHERE CAST(id AS TEXT) = %s OR data ILIKE %s "
                "ORDER BY id LIMIT %s", (q, f"%{q}%", int(limit)))
        else:
            rows = conn.execute(
                "SELECT id, data, scanned_at, scan_count FROM jarx_users "
                "ORDER BY id LIMIT %s", (int(limit),))
    out = []
    for r in rows:
        try:
            d = json.loads(r["data"])
        except Exception:
            d = {}
        out.append({
            "id": r["id"], "login": d.get("login"),
            "nombre": d.get("nombresusu"), "apellido": d.get("apellidosusu"),
            "cedula": d.get("cedulausu"), "tipo": d.get("id_tipo_usuario"),
            "perfil": d.get("idperfil"), "email": d.get("emailusu"),
            "telefono": d.get("telefonousu"), "estado": d.get("estado"),
            "has_token": bool(d.get("token")), "fields": len(d),
            "scanned_at": r["scanned_at"], "scan_count": r["scan_count"],
        })
    return out


def users_count() -> int:
    init_users_vault()
    with connect() as conn:
        rows = conn.execute("SELECT COUNT(*) AS n FROM jarx_users")
    return int(rows[0]["n"]) if rows else 0


# ---------------------------------------------------------------- Registered UEs + per-UE students + activity
def init_ue_registry() -> None:
    init_db()
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS jarx_ues (
                base TEXT PRIMARY KEY,
                ue_name TEXT NOT NULL DEFAULT '',
                location TEXT NOT NULL DEFAULT '',
                first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                hits INT NOT NULL DEFAULT 1
            )
        """)
        # Upgrade existing installations without dropping or rewriting UE records.
        conn.execute("ALTER TABLE jarx_ues ADD COLUMN IF NOT EXISTS location TEXT NOT NULL DEFAULT ''")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS jarx_ue_students (
                ue_base TEXT NOT NULL,
                student_id BIGINT NOT NULL,
                data TEXT NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (ue_base, student_id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS jarx_user_activity (
                username TEXT PRIMARY KEY,
                last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                last_action TEXT NOT NULL DEFAULT '',
                ue_base TEXT NOT NULL DEFAULT '',
                hits INT NOT NULL DEFAULT 1
            )
        """)


def register_ue(base: str, ue_name: str = "", location: str = "") -> dict:
    """Insert or refresh a UE while preserving existing metadata when omitted."""
    init_ue_registry()
    with connect() as conn:
        row = conn.execute("""
            INSERT INTO jarx_ues (base, ue_name, location) VALUES (%s, %s, %s)
            ON CONFLICT (base) DO UPDATE SET
              ue_name = CASE WHEN EXCLUDED.ue_name <> '' THEN EXCLUDED.ue_name ELSE jarx_ues.ue_name END,
              location = CASE WHEN EXCLUDED.location <> '' THEN EXCLUDED.location ELSE jarx_ues.location END,
              last_seen = NOW(), hits = jarx_ues.hits + 1
            RETURNING base, ue_name, location, first_seen, last_seen, hits
        """, (base, ue_name, location))[0]
    return dict(row)


def list_ues() -> list[dict]:
    init_ue_registry()
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT base, ue_name, location, first_seen, last_seen, hits FROM jarx_ues ORDER BY last_seen DESC")]


def track_activity(username: str, action: str, ue_base: str = "") -> None:
    if not username:
        return
    try:
        init_ue_registry()
        with connect() as conn:
            conn.execute("""
                INSERT INTO jarx_user_activity (username, last_action, ue_base)
                VALUES (%s, %s, %s)
                ON CONFLICT (username) DO UPDATE SET
                  last_seen = NOW(), last_action = EXCLUDED.last_action,
                  ue_base = CASE WHEN EXCLUDED.ue_base <> '' THEN EXCLUDED.ue_base ELSE jarx_user_activity.ue_base END,
                  hits = jarx_user_activity.hits + 1
            """, (username, action[:200], ue_base))
    except Exception:
        pass


def list_activity() -> list[dict]:
    init_ue_registry()
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT username, last_seen, last_action, ue_base, hits "
            "FROM jarx_user_activity ORDER BY last_seen DESC LIMIT 500")]


def save_ue_student(ue_base: str, student_id: int, data: dict) -> dict:
    init_ue_registry()
    payload = json.dumps(data, ensure_ascii=True, default=str)
    with connect() as conn:
        row = conn.execute("""
            INSERT INTO jarx_ue_students (ue_base, student_id, data) VALUES (%s, %s, %s)
            ON CONFLICT (ue_base, student_id) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()
            RETURNING ue_base, student_id, updated_at
        """, (ue_base, int(student_id), payload))[0]
    return dict(row)


def list_ue_students(ue_base: str, q: str = "", limit: int = 1000) -> list[dict]:
    init_ue_registry()
    with connect() as conn:
        if q:
            rows = conn.execute(
                "SELECT student_id, data, updated_at FROM jarx_ue_students "
                "WHERE ue_base = %s AND (CAST(student_id AS TEXT) = %s OR data ILIKE %s) "
                "ORDER BY student_id LIMIT %s", (ue_base, q, f"%{q}%", int(limit)))
        else:
            rows = conn.execute(
                "SELECT student_id, data, updated_at FROM jarx_ue_students "
                "WHERE ue_base = %s ORDER BY student_id LIMIT %s", (ue_base, int(limit)))
    out = []
    for r in rows:
        try:
            d = json.loads(r["data"])
        except Exception:
            d = {}
        out.append({"id": r["student_id"], "login": d.get("login"),
                    "nombre": d.get("nombresusu"), "apellido": d.get("apellidosusu"),
                    "cedula": d.get("cedulausu"), "email": d.get("emailusu"),
                    "tipo": d.get("id_tipo_usuario"), "perfil": d.get("idperfil"),
                    "has_token": bool(d.get("token")), "fields": len(d),
                    "updated_at": r["updated_at"]})
    return out


def ue_students_count(ue_base: str) -> int:
    init_ue_registry()
    with connect() as conn:
        rows = conn.execute("SELECT COUNT(*) AS n FROM jarx_ue_students WHERE ue_base = %s",
                            (ue_base,))
    return int(rows[0]["n"]) if rows else 0


# ---------------------------------------------------------------- Roles: user / ranger / coadmin / admin
ROLES = ("user", "ranger", "coadmin", "admin")


def ensure_role_column() -> None:
    init_db()
    with connect() as conn:
        cols = conn.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'jarx_allowed_users' AND column_name = 'role'"
        )
        if not cols:
            conn.execute("ALTER TABLE jarx_allowed_users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")


def get_role(username: str, sid: str = "") -> str:
    if not username:
        return ""
    ensure_role_column()
    with connect() as conn:
        rows = conn.execute(
            "SELECT role FROM jarx_allowed_users WHERE LOWER(username) = LOWER(%s)",
            (username,))
        if not rows and sid:
            rows = conn.execute(
                "SELECT role FROM jarx_allowed_users WHERE LOWER(username) = LOWER(%s)",
                (sid,))
    return str(rows[0]["role"]) if rows else ""


def set_role(username: str, role: str) -> bool:
    if role not in ROLES:
        raise ValueError("invalid role")
    ensure_role_column()
    with connect() as conn:
        conn.execute("UPDATE jarx_allowed_users SET role = %s WHERE LOWER(username) = LOWER(%s)",
                     (role, username.strip()))
        return True


def list_allowed_with_roles() -> list[dict]:
    ensure_role_column()
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT id, username, nombre, apellido, grado, role, approved_by, created_at "
            "FROM jarx_allowed_users ORDER BY created_at DESC")]


def list_events(limit: int = 200) -> list[dict]:
    try:
        init_db()
        with connect() as conn:
            return conn.execute(
                "SELECT ts, event, detail, level, admin, sid FROM jarx_events "
                "ORDER BY id DESC LIMIT %s", (int(limit),)
            )
    except Exception:
        return []


if __name__ == "__main__":
    init_db()
    print("Neon OK (stdlib) · allow_rangs_raids =", allow_rangs_raids())
    print("allowed:", len(list_allowed()), "requests:", len(list_requests()))
