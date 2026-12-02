#!/usr/bin/env python3
"""Black-box check of a RUNNING app you own: are the doors the vibe-coding horror stories mention actually closed?

    python probe.py http://127.0.0.1:5000
    python probe.py https://my-staging.example.com --i-own-this

What it does (about 30 plain GET requests, no brute force, no exploitation):
  * tries well-known sensitive paths (/admin, /.env, /.git/config, /api/users, /docs, /debug...) and reports
    the ones that answer WITHOUT any login (single-page apps that answer 200 to everything are filtered out)
  * checks security headers, cookie flags and whether CORS reflects an arbitrary origin
Only localhost/private addresses are probed unless you pass --i-own-this, to make sure you never aim it at someone else.
Exit code: 0 = nothing found, 1 = warnings, 2 = exposed sensitive resource.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import secrets
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from common import add_fail_on, exit_code, level  # noqa: E402

SENSITIVE = [
    # path, severity, content marker (None = any 200), what it exposes
    ("/.env", "error", "=", "environment file with secrets"),
    ("/.git/config", "error", "[core]", "git metadata (source code can be downloaded)"),
    ("/.git/HEAD", "error", "ref:", "git metadata (source code can be downloaded)"),
    ("/config.json", "warning", "{", "configuration file"),
    ("/backup.zip", "error", None, "backup archive"),
    ("/db.sqlite3", "error", None, "database file"),
    ("/phpinfo.php", "error", "phpinfo", "server details"),
    ("/actuator/env", "error", "{", "Spring environment dump"),
    ("/server-status", "warning", "Apache", "server status page"),
    ("/admin", "warning", None, "admin area reachable without login"),
    ("/admin/", "warning", None, "admin area reachable without login"),
    ("/administrator", "warning", None, "admin area reachable without login"),
    ("/dashboard", "warning", None, "dashboard reachable without login"),
    ("/api/admin", "error", None, "admin API reachable without login"),
    ("/api/users", "error", None, "user list reachable without login"),
    ("/api/orders", "error", None, "orders reachable without login"),
    ("/api/v1/users", "error", None, "user list reachable without login"),
    ("/users", "warning", None, "user list reachable without login"),
    ("/debug", "error", None, "debug endpoint"),
    ("/console", "error", None, "interactive debug console"),
    ("/swagger.json", "warning", "{", "API documentation open to everyone"),
    ("/openapi.json", "warning", "{", "API documentation open to everyone"),
    ("/docs", "warning", "swagger", "API documentation open to everyone"),
    ("/graphql", "warning", None, "GraphQL endpoint reachable without login"),
    ("/metrics", "warning", "# HELP", "metrics open to everyone"),
]
HEADERS = [
    ("content-security-policy", "Content-Security-Policy missing (limits XSS damage)"),
    ("x-content-type-options", "X-Content-Type-Options missing (add: nosniff)"),
    ("referrer-policy", "Referrer-Policy missing"),
]


@dataclass
class Result:
    severity: str
    check: str
    where: str
    message: str


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(url: str, headers: dict | None = None, timeout: float = 8):
    req = urllib.request.Request(url, headers={"User-Agent": "last-filter-probe/1.0", **(headers or {})})
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read(200_000)
    except urllib.error.HTTPError as e:
        return e.code, dict((k.lower(), v) for k, v in e.headers.items()), e.read(200_000)
    except (urllib.error.URLError, OSError, ValueError):
        return None, {}, b""


def is_local(host: str) -> bool:
    try:
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if not (ip.is_loopback or ip.is_private):
                return False
        return True
    except (socket.gaierror, ValueError):
        return False


def probe(base: str) -> list[Result]:
    base = base.rstrip("/")
    out: list[Result] = []
    status, headers, body = fetch(base + "/")
    if status is None:
        return [Result("error", "reachability", base, "could not connect")]
    # An SPA/catch-all answers 200 to any path: remember what an unknown path looks like.
    s404, _, b404 = fetch(f"{base}/{secrets.token_hex(8)}-nope")
    fallback = hashlib.sha256(b404).hexdigest() if s404 == 200 else None
    for path, sev, marker, what in SENSITIVE:
        s, h, b = fetch(base + path)
        if s != 200:
            continue
        if fallback and hashlib.sha256(b).hexdigest() == fallback:
            continue  # same page as any unknown path: not a real resource
        if marker and marker.lower().encode() not in b.lower():
            continue
        if not b.strip():
            continue
        out.append(Result(sev, "exposed-path", path, f"answers 200 without authentication: {what}"))
    for header, msg in HEADERS:
        if header not in headers:
            out.append(Result("warning", "header", header, msg))
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
        out.append(Result("warning", "header", "x-frame-options", "page can be framed by other sites (clickjacking)"))
    if base.startswith("https") and "strict-transport-security" not in headers:
        out.append(Result("warning", "header", "strict-transport-security", "HSTS missing"))
    server = headers.get("server", "")
    if any(ch.isdigit() for ch in server):
        out.append(Result("warning", "header", "server", f"version leaked: {server}"))
    for cookie in [v for k, v in headers.items() if k == "set-cookie"]:
        low = cookie.lower()
        name = cookie.split("=")[0]
        for flag, msg in (("httponly", "HttpOnly"), ("samesite", "SameSite")):
            if flag not in low:
                out.append(Result("warning", "cookie", name, f"cookie without {msg}"))
        if base.startswith("https") and "secure" not in low:
            out.append(Result("warning", "cookie", name, "cookie without Secure"))
    evil = "https://evil.example"
    _, h, _ = fetch(base + "/", {"Origin": evil})
    acao, acac = h.get("access-control-allow-origin", ""), h.get("access-control-allow-credentials", "")
    if acao == evil and acac.lower() == "true":
        out.append(Result("error", "cors", "/", "reflects any Origin with credentials: other sites can act as the logged-in user"))
    elif acao == "*":
        out.append(Result("warning", "cors", "/", "Access-Control-Allow-Origin: * (any site can read public responses)"))
    elif acao == evil:
        out.append(Result("warning", "cors", "/", "reflects an arbitrary Origin"))
    order = {"error": 0, "warning": 1}
    return sorted(out, key=lambda r: (order[r.severity], r.check, r.where))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url")
    ap.add_argument("--i-own-this", action="store_true", help="allow probing a non-local address that you own or have permission to test")
    ap.add_argument("--json", action="store_true")
    add_fail_on(ap)
    args = ap.parse_args(argv)
    host = urllib.parse.urlparse(args.url).hostname or ""
    if not args.i_own_this and not is_local(host):
        print(f"Refusing to probe {host!r}: it is not a local/private address. Only test systems you own, with --i-own-this.", file=sys.stderr)
        return 2
    results = probe(args.url)
    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for r in results:
            print(f"{'X' if r.severity == 'error' else '!'} [{r.severity}] {r.check}  {r.where}: {r.message}")
        e = sum(r.severity == "error" for r in results)
        print(f"\n{e} exposed, {len(results) - e} warning(s)" if results else "Nothing exposed on the paths checked. (This is a quick check, not a full audit.)")
    return exit_code([r.severity for r in results], args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
