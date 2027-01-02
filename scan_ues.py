#!/usr/bin/env python3
"""Enumerate Runachay Unidades Educativas via /public/usuariocliente/{cedula}.

Exports UE.json with lines:
  NOMBRE NOMBRE NOMBRE ---- URL: XXXXXXXXXXXXXXXX UBICACION: XXXXXXXX

Usage:
  python scan_ues.py --start 1 --end 100000 --workers 12 --out UE.json
  python scan_ues.py --cedulas-file cedulas.txt --out UE.json
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
import ssl

ENTRY = "https://runachay.runacode.com/public/usuariocliente/"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"


def fetch(ced: str, ctx: ssl.SSLContext, timeout: float) -> dict | None:
    url = ENTRY + urllib.parse.quote(ced, safe="")
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "application/json",
        "X-Requested-With": "XMLHttpRequest",
        "Accept-Encoding": "identity",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            raw = r.read().decode("utf-8", "replace")
        data = json.loads(raw)
        if isinstance(data, list):
            for rec in data:
                if isinstance(rec, dict) and rec.get("ruta"):
                    return rec
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError,
            ValueError, json.JSONDecodeError, OSError):
        return None
    return None


def location_from_base(base: str) -> str:
    """Best-effort location derived from the UE slug; override via --locations JSON."""
    slug = urllib.parse.urlparse(base).hostname or ""
    name = slug.split(".")[0] if slug else ""
    return name.replace("-", " ").title() if name else ""


def render_line(name: str, url: str, loc: str) -> str:
    clean = re.sub(r"\s+", " ", str(name or "")).strip()
    return f"{clean} ---- URL: {url} UBICACION: {loc}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Enumerate Runachay UEs and export UE.json")
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--end", type=int, default=200000)
    ap.add_argument("--cedulas-file", help="file with one cédula per line (overrides range)")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--locations", help="optional JSON file {base: ubicacion}")
    ap.add_argument("--out", default="UE.json")
    ap.add_argument("--progress-every", type=int, default=500)
    args = ap.parse_args()

    if args.cedulas_file:
        with open(args.cedulas_file, encoding="utf-8") as f:
            cedulas = [re.sub(r"\D", "", l.strip()) for l in f]
            cedulas = [c for c in cedulas if c]
    else:
        cedulas = [str(i).zfill(10) for i in range(args.start, args.end + 1)]

    loc_map = {}
    if args.locations and os.path.isfile(args.locations):
        try:
            loc_map = json.load(open(args.locations, encoding="utf-8"))
        except Exception:
            pass

    ctx = ssl.create_default_context()
    ues: dict[str, dict] = {}
    lock = threading.Lock()
    done = 0
    t0 = time.time()

    def work(ced: str):
        nonlocal done
        rec = fetch(ced, ctx, args.timeout)
        with lock:
            done += 1
            if rec:
                ruta = str(rec.get("ruta") or "").replace("/runapimovil", "").rstrip("/")
                parts = urllib.parse.urlparse(ruta)
                base = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""
                if base and "runachay.runacode.com" not in base:
                    name = str(rec.get("nombresusu") or "").strip()
                    loc = loc_map.get(base) or location_from_base(base)
                    if base not in ues or (name and not ues[base]["name"]):
                        ues[base] = {"name": name or base, "url": base,
                                     "ubicacion": loc, "sample_cedula": ced}
            if args.progress_every and done % args.progress_every == 0:
                print(f"[{done}/{len(cedulas)}] UEs={len(ues)} t={time.time()-t0:.1f}s", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        list(pool.map(work, cedulas))

    rows = sorted(ues.values(), key=lambda x: x["name"].lower())
    lines = [render_line(u["name"], u["url"], u["ubicacion"]) for u in rows]
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"total": len(rows), "format": "NOMBRE ---- URL: X UBICACION: Y",
                   "lines": lines, "ues": rows}, f, ensure_ascii=False, indent=2)

    print(f"\n[+] {len(rows)} UEs -> {args.out} ({time.time()-t0:.1f}s)")
    for line in lines[:15]:
        print("   ", line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
