#!/usr/bin/env python3
# last-filter: ignore-file  (this file defines the detection rules, so its own patterns look like the problems it finds)
"""Static security review for the mistakes that fast, AI-assisted ("vibe coded") projects ship most often.

    python security_scan.py [PATH] [--json]

It reads source files (Python, JavaScript/TypeScript, SQL, config) and flags patterns such as:
  * /admin-style routes with no visible authentication
  * prices, totals, roles or "paid" flags taken from what the browser sends
  * payment approval from a browser-reachable URL, or a webhook that never verifies its signature
  * debug mode on, CORS open to everyone, weak/default secrets, disabled TLS/JWT verification
  * SQL built by string concatenation, mass assignment, secrets exposed to the frontend, open database rules

This is a heuristic linter, not a penetration test: it finds the obvious holes cheaply. Every finding says what to fix.
Exit code: 0 = nothing found, 1 = warnings, 2 = at least one error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from audit import tracked_files  # noqa: E402
from common import add_fail_on, exit_code, level, utf8_output  # noqa: E402
import logic_checks  # noqa: E402
from logic_checks import SecFinding  # noqa: E402

PY, JS, SQL, CFG, ANY = (".py",), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"), (".sql",), (".json", ".rules", ".toml", ".yml", ".yaml", ".env", ".ini", ".cfg"), ()

AUTH_HINT = re.compile(
    r"(?i)(login_required|jwt_required|auth|require|permission|protect|guard|is_?admin|admin_required|current_user|"
    r"verify_token|Depends\(|session\[|session\.get|authorize|can\w*\(|isAuthenticated|middleware)"
)
ADMIN_ROUTE_PY = re.compile(r"""@\w+\.(?:route|get|post|put|delete|patch)\(\s*["']([^"']*(?:admin|dashboard|manage|internal|debug|backoffice|painel|staff|impersonate|permission|roles?|delete-?user|superuser|moderator)[^"']*)["']""", re.I)
ADMIN_ROUTE_JS = re.compile(r"""\b(?:app|router)\.(?:get|post|put|delete|patch|use|all)\(\s*["'`]([^"'`]*(?:admin|dashboard|manage|internal|debug|backoffice|painel|staff|impersonate|permission|roles?|delete-?user|superuser|moderator)[^"'`]*)["'`]\s*,?(.*)""", re.I)
SENSITIVE_QUERY = r"(?:price|preco|amount|total|discount|desconto|is_?admin|role|paid|approved)"
SERVER_DECIDES = r"(?:price|preco|amount|total|discount|desconto|is_?admin|role|user_?id|approved|paid|status|balance|credits?)"


@dataclass
class Rule:
    id: str
    severity: str
    exts: tuple
    pattern: re.Pattern
    message: str
    fix: str


R = lambda *a, **k: re.compile(*a, **k)  # noqa: E731
RULES = [
    Rule("debug-on", "error", PY, R(r"\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True", re.M), "Debug mode is on: the interactive debugger allows remote code execution.", "Read it from an env var and default to False in production."),
    Rule("weak-secret-key", "error", ANY, R(r"""(?i)\b(?:SECRET_KEY|JWT_SECRET|APP_SECRET)\b["'\]\s]*[:=]\s*["'](?:dev|secret|changeme|change-me|password|123456|supersecret|test|key|admin)["']"""), "Weak or default secret key: sessions and tokens can be forged.", "Generate a long random value and load it from the environment."),
    Rule("default-credentials", "error", ANY, R(r"""(?i)\b(?:admin_?pass(?:word)?|root_?password|default_?password)\b\s*[:=]\s*["'](?:admin|root|password|123456|1234|senha|admin123)["']"""), "Default administrator credentials in code.", "Force a strong password at first run; never ship a default."),
    Rule("sql-injection", "error", PY, R(r"""\.execute\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\+|\.format)|\w+\s*\+)"""), "SQL built from strings: SQL injection.", "Use parameters: cursor.execute('... WHERE id = ?', (value,))."),
    Rule("sql-injection", "error", JS, R(r"""\.(?:query|execute|raw)\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)"""), "SQL built from strings: SQL injection.", "Use placeholders ($1, ?, :name) and pass values separately."),
    Rule("jwt-unverified", "error", ANY, R(r"""(?i)verify_signature["']?\s*[:=]\s*False|jwt\.decode\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[\s*["']none["']|ignoreExpiration\s*:\s*true"""), "JWT verification disabled: anyone can forge a login.", "Always verify signature, algorithm and expiry."),
    Rule("tls-off", "warning", PY + JS, R(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|_create_unverified_context|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"), "TLS certificate verification disabled.", "Remove it; fix the certificate instead."),
    Rule("cors-open", "warning", PY + JS, R(r"""(?i)CORS\(\s*\w+\s*\)|origins?\s*[:=]\s*["']\*["']|Access-Control-Allow-Origin["']?\s*[:,=]\s*["']\*|\bcors\(\s*\)|allow_origins\s*=\s*\[\s*["']\*["']"""), "CORS open to every website.", "Allow only your own frontend origin(s)."),
    Rule("cors-credentials", "error", PY + JS, R(r"""(?i)(?:origin\s*:\s*(?:true|\*)|reflect).*credentials\s*:\s*true|credentials\s*:\s*true.*origin\s*:\s*(?:true|["']\*["'])|supports_credentials\s*=\s*True.*origins?\s*=\s*["']\*"""), "CORS reflects any origin with credentials: other sites can act as the logged-in user.", "Use an explicit allow-list of origins."),
    Rule("client-trusted-value", "warning", PY, R(rf"""(?:request\.(?:json|form|values)|get_json\(\))\s*(?:\[|\.get\()\s*["']{SERVER_DECIDES}["']|request\.args(?:\[|\.get\()\s*["']{SENSITIVE_QUERY}["']""", re.I), "A value the server must decide (price, total, role, paid…) is read from the request.", "Look the price/role/status up on the server from your own database; never trust the browser."),
    Rule("client-trusted-value", "warning", JS, R(rf"""\b(?:req|request)\.(?:body|query|params)\.{SERVER_DECIDES}\b|\b(?:req|request)\.body\[\s*["']{SERVER_DECIDES}["']""", re.I), "A value the server must decide (price, total, role, paid…) is read from the request.", "Look the price/role/status up on the server from your own database; never trust the browser."),
    Rule("mass-assignment", "warning", PY + JS, R(r"""\*\*\s*request\.(?:json|form)|\*\*\s*(?:data|payload|body)\b.*(?:Model|User|Order)|\.(?:update|create|insert\w*)\(\s*(?:req|request)\.body\s*\)|Object\.assign\(\s*\w+\s*,\s*req\.body"""), "Mass assignment: the client can set any field (is_admin, price, owner…).", "Copy only an explicit allow-list of fields."),
    Rule("unsafe-exec", "error", PY, R(r"""\b(?:eval|exec)\(\s*(?:request|data|payload|body|user)|pickle\.loads?\(|yaml\.load\((?![^)]*Loader)|subprocess\.\w+\([^)]*shell\s*=\s*True"""), "Code execution risk (eval/exec/pickle/unsafe YAML/shell=True).", "Never execute data that comes from users; use safe loaders and argument lists."),
    Rule("weak-password-hash", "warning", PY + JS, R(r"""(?i)(?:md5|sha1)\(.*pass|pass.*(?:md5|sha1)\(|createHash\(["'](?:md5|sha1)["']\)\.update\([^)]*pass"""), "Passwords hashed with MD5/SHA-1.", "Use argon2id, bcrypt or scrypt."),
    Rule("plaintext-password", "warning", PY + JS, R(r"""(?i)\bpassword\b\s*(?:==|===)\s*(?:\w+\.)?\w*(?:password|senha)\b|\.password\s*(?:==|===)\s*"""), "Password compared in plain text (stored unhashed?).", "Store only a hash and verify with the library's check function."),
    Rule("csrf-off", "warning", PY, R(r"csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|CSRF_ENABLED\s*=\s*False"), "CSRF protection disabled.", "Keep CSRF tokens on every state-changing form/route using cookies."),
    Rule("insecure-cookie", "warning", PY + JS, R(r"""(?i)SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_HTTPONLY\s*=\s*False|httponly\s*[:=]\s*(?:False|false)|secure\s*:\s*false"""), "Session cookie without Secure/HttpOnly.", "Set HttpOnly, Secure and SameSite=Lax/Strict."),
    Rule("secret-in-frontend", "error", ANY, R(r"""(?:VITE_|NEXT_PUBLIC_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_)\w*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|API_?KEY|TOKEN)\w*\s*=\s*\S"""), "A secret exposed to the browser through a public env prefix.", "Public prefixes ship the value to every visitor. Keep secrets on the server and call it from there."),
    Rule("supabase-service-key", "error", JS, R(r"""(?i)service_?role"""), "Supabase service_role key referenced in frontend code (it bypasses all row-level security).", "Use only the anon key in the browser and protect tables with RLS policies."),
    Rule("firebase-open", "error", ANY, R(r"allow\s+(?:read|write|read\s*,\s*write|write\s*,\s*read)\s*:\s*if\s+true|\"\.(?:read|write)\"\s*:\s*true"), "Database rules open to everyone.", "Require request.auth and check ownership in the rules."),
    Rule("rls-missing", "warning", SQL, R(r"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?(\w+)(?!.*enable\s+row\s+level\s+security)"), "Table created without row level security (checked per file below).", "Add `alter table ... enable row level security;` and policies."),
]




def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


IGNORE_MARK = "last-filter: ignore"


def _suppressed(f: SecFinding, texts: dict[str, str]) -> bool:
    """A reviewed false positive can be silenced: `# last-filter: ignore` on the line (or the line above),
    or `last-filter: ignore-file` anywhere in the file. Use sparingly and say why in the same comment."""
    rel, _, line = f.where.rpartition(":")
    text = texts.get(rel)
    if text is None or not line.isdigit():
        return False
    if f"{IGNORE_MARK}-file" in text:
        return True
    lines = text.splitlines()
    n = int(line)
    return any(IGNORE_MARK in lines[i] for i in (n - 1, n - 2) if 0 <= i < len(lines))


def scan_text(rel: str, text: str) -> list[SecFinding]:
    ext = Path(rel).suffix.lower()
    out: list[SecFinding] = []
    for rule in RULES:
        if rule.exts and ext not in rule.exts:
            continue
        if rule.id == "rls-missing":
            if "enable row level security" not in text.lower() and rule.pattern.search(text) and ("supabase" in rel.lower() or "auth.uid" in text or "supabase" in text.lower()):
                m = rule.pattern.search(text)
                out.append(SecFinding(rule.severity, rule.id, f"{rel}:{_line_of(text, m.start())}", rule.message.split(" (")[0], rule.fix))
            continue
        for m in rule.pattern.finditer(text):
            if rule.id == "supabase-service-key" and not re.search(r"(?i)(client|src/|components|pages|app/|public)", rel):
                continue
            out.append(SecFinding(rule.severity, rule.id, f"{rel}:{_line_of(text, m.start())}", rule.message, rule.fix))
    out += _admin_routes(rel, text, ext)
    out += _payment_flow(rel, text, ext)
    return out


def _admin_routes(rel: str, text: str, ext: str) -> list[SecFinding]:
    out = []
    lines = text.splitlines()
    if ext in PY:
        for i, line in enumerate(lines):
            m = ADMIN_ROUTE_PY.search(line)
            if not m:
                continue
            around = "\n".join(lines[max(0, i - 4): i + 12])
            if not AUTH_HINT.search(around):
                out.append(SecFinding("error", "admin-no-auth", f"{rel}:{i + 1}", f"Route {m.group(1)!r} looks administrative but shows no authentication/authorisation check.", "Require login AND an admin role on the server side for every such route (hiding the link is not protection)."))
    elif ext in JS:
        for i, line in enumerate(lines):
            m = ADMIN_ROUTE_JS.search(line)
            if m and not AUTH_HINT.search(m.group(2)) and not AUTH_HINT.search("\n".join(lines[i + 1: i + 8])):
                out.append(SecFinding("error", "admin-no-auth", f"{rel}:{i + 1}", f"Route {m.group(1)!r} looks administrative but shows no authentication/authorisation check.", "Add auth + role middleware before the handler; verify the role on the server."))
    return out


def _payment_flow(rel: str, text: str, ext: str) -> list[SecFinding]:
    out = []
    low = text.lower()
    if ext not in PY + JS:
        return out
    if re.search(r"""(?i)["'/](?:[\w/-]*webhook[\w/-]*)["']""", text):
        if not re.search(r"(?i)construct_event|hmac|compare_digest|signature|verify_webhook|svix|timingSafeEqual|x-hub-signature", text):
            m = re.search(r"""(?i)["'/](?:[\w/-]*webhook[\w/-]*)["']""", text)
            out.append(SecFinding("error", "webhook-unsigned", f"{rel}:{_line_of(text, m.start())}", "Webhook endpoint that never verifies a signature: anyone can POST 'payment approved'.", "Verify the provider's signature (e.g. Stripe construct_event / HMAC) before trusting the body."))
    for m in re.finditer(r"""(?i)(?:route|get|post|put)\(\s*["']([^"']*(?:payment|pagamento|checkout|order|pedido|compra)[^"']*(?:success|sucesso|approve|aprovar|confirm|confirmar|paid|pago)[^"']*)["']""", text):
        window = text[m.end(): m.end() + 700]
        if re.search(r"""(?i)(?:status|paid|pago|aprovado|approved)["'\]\s]*(?:=|:)\s*(?:["']?(?:paid|pago|approved|aprovado|true|1)["']?)""", window) and not re.search(r"(?i)retrieve|verify|stripe\.|mercadopago|payment_intent|get_payment|sdk|webhook|signature", window):
            out.append(SecFinding("error", "payment-from-url", f"{rel}:{_line_of(text, m.start())}", f"Route {m.group(1)!r} marks an order as paid without asking the payment provider; anyone who opens this URL 'approves' the purchase.", "Mark orders paid only from a signed webhook or after re-fetching the payment from the provider's API server-to-server."))
    return out


def collect(root: Path) -> dict[str, str]:
    texts: dict[str, str] = {}
    for rel in tracked_files(root):
        p = root / rel
        if (not p.is_file()) or p.stat().st_size > 500_000 or re.search(r"(^|/)(tests?|__tests__|node_modules|dist|build|examples?)/|\.min\.|\.test\.|\.spec\.|test_", rel):
            continue
        if Path(rel).suffix.lower() not in PY + JS + SQL + CFG and Path(rel).name not in (".env", ".env.example", "firestore.rules", "database.rules.json"):
            continue
        try:
            texts[rel] = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
    return texts


def scan_with_features(root: Path, include_examples: bool = False):
    if include_examples:  # scanning a folder that is itself an example project
        texts = {}
        for rel in tracked_files(root):
            p = root / rel
            if p.is_file() and p.stat().st_size <= 500_000 and Path(rel).suffix.lower() in PY + JS + SQL + CFG:
                try:
                    texts[rel] = p.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    pass
    else:
        texts = collect(root)
    findings: list[SecFinding] = []
    for rel, text in texts.items():
        findings += scan_text(rel, text)
    more, feats = logic_checks.analyze(texts)
    findings += more
    findings = [f for f in findings if not _suppressed(f, texts)]
    seen, unique = set(), []
    for f in findings:
        k = (f.rule, f.where)
        if k not in seen:
            seen.add(k)
            unique.append(f)
    order = {"error": 0, "warning": 1, "info": 2}
    return sorted(unique, key=lambda f: (order[f.severity], f.rule, f.where)), feats


def scan(root: Path) -> list[SecFinding]:
    return scan_with_features(root)[0]


def main(argv: list[str] | None = None) -> int:
    utf8_output()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--brief", action="store_true", help="one line per finding (no explanation or fix)")
    ap.add_argument("--include-examples", action="store_true", help="also scan folders named examples/ (skipped by default)")
    add_fail_on(ap)
    args = ap.parse_args(argv)
    root = Path(args.path).resolve()
    findings, _ = scan_with_features(root, include_examples=args.include_examples or root.parent.name == "examples" or root.name == "examples")
    if args.json:
        print(json.dumps([{**asdict(f), "level": level(f.severity)} for f in findings], indent=2, ensure_ascii=False))
    else:
        for f in findings:
            head = f"{'X' if f.severity == 'error' else '!'} [{level(f.severity)}] {f.rule}  {f.where}"
            print(head if args.brief else f"{head}\n    {f.message}\n    fix: {f.fix}")
        n = {lv: sum(level(f.severity) == lv for f in findings) for lv in ("high", "medium", "low")}
        print(f"\n{n['high']} high, {n['medium']} medium, {n['low']} low" if findings else "No obvious security problems found (this is a heuristic check, not a guarantee).")
    return exit_code([f.severity for f in findings], args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
