"""Logic and access-control checks that need more context than a one-line regex.

They look at each route handler / function as a unit: ownership checks (IDOR), unvalidated amounts, race conditions,
rate limiting, uploads, path traversal, SSRF, JWT lifetime, cookie flags, and apps with no authentication at all.
Used by security_scan.py; heuristics only, every finding says what to verify.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class SecFinding:
    severity: str  # error | warning | info
    rule: str
    where: str
    message: str
    fix: str


@dataclass
class Route:
    path: str
    method: str
    rel: str
    line: int
    head: str  # decorators / arguments before the handler body
    body: str  # handler source (approximate)
    lang: str


@dataclass
class Features:
    id_routes: list = field(default_factory=list)
    upload: list = field(default_factory=list)
    payments: list = field(default_factory=list)
    login: bool = False
    admin_routes: list = field(default_factory=list)
    no_auth: bool = False
    external_requests: list = field(default_factory=list)
    database: bool = False
    mutating_routes: list = field(default_factory=list)


PY_EXT = (".py",)
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

PY_ROUTE = re.compile(r"""^\s*@\w+(?:\.\w+)*\.(route|get|post|put|delete|patch)\(\s*["']([^"']+)["']([^)]*)\)""")
JS_ROUTE = re.compile(r"""\b(?:app|router|server)\.(get|post|put|delete|patch|all)\(\s*["'`]([^"'`]+)["'`]""")
NEXT_ROUTE = re.compile(r"(?:^|/)app/(.+)/route\.(?:t|j)sx?$|(?:^|/)pages/api/(.+)\.(?:t|j)sx?$")

AUTH_HINT = re.compile(
    r"(?i)(login_required|flask_login|flask_jwt|jwt_required|jwt\.(?:decode|verify)|passport|express-session|next-?auth|clerk|auth0|"
    r"supabase\.auth|getServerSession|Depends\(\s*\w*(?:auth|user|token|current)|HTTPBearer|OAuth2|authenticate|requireAuth|isAuthenticated|"
    r"verify_token|check_password|session\[[\"']user|streamlit_authenticator|st\.login|st\.user|authenticator|firebase.*auth|admin_required|"
    r"@auth|requires_auth|bearer|req\.body\.password|CREATE_PASSWORD|DELETE_PASSWORD|password\s*(?:!==|===|!=)\s*\w+)"
)
OWNER_HINT = re.compile(
    r"(?i)(user_id|userId|owner|current_user|session\[|session\.get|g\.user|req\.user|request\.user|tenant|account_id|belongs|req\.session|\.user\.id|created_by|author_id)"
)
FETCH_BY_ID = re.compile(r"(?i)(\w+\[\s*\w*id\w*\s*\]|\.get\(\s*\w*id\b|get_or_404|first_or_404|findById|findOne|find_one|findByPk|filter_by\(\s*id\s*=|WHERE\s+\w*id\s*=|\.query\.get\(|select\(.*\)\.where\(.*\.id\s*==)")
AMOUNT_NAMES = r"(?:quantity|qty|quantidade|amount|valor|frete|shipping|discount|desconto|transfer|points|pontos)"
AMOUNT_READ = re.compile(rf"""(?:request\.(?:json|form|args|values)|get_json\(\)|req\.(?:body|query))[^\n]*?["'.]{AMOUNT_NAMES}["']?""", re.I)
AMOUNT_VALID = re.compile(r"(?i)(>\s*0|<=\s*0|<\s*1\b|>=\s*1\b|<\s*0|positive|\bmin\(|\bmax\(|\bgt=|\bge=|abs\(|Joi|zod|pydantic|validate|schema|isInt|min:|Field\()")
RACE_TOUCH = re.compile(r"(?i)\b(balance|saldo|stock|estoque|credits?|inventory|coupon|cupom|vouchers?)\b")
RACE_WRITE = re.compile(r"""(?i)(\b(?:balance|saldo|stock|estoque|credits?|inventory)\w*[\"'\]\s]*-=|(?:balance|saldo|stock|estoque|credits?|inventory)\w*[\"'\]\s]*=\s*[\w.\[\]\"']*(?:balance|saldo|stock|estoque|credits?|inventory)[\w.\[\]\"']*\s*-|\b(?:used|redeemed|usado|resgatado)\w*\s*=\s*(?:True|true|1))""")
LOCK_HINT = re.compile(r"(?i)(with_for_update|select_for_update|\block|transaction|atomic|BEGIN\s+IMMEDIATE|SET\s+\w+\s*=\s*\w+\s*-\s*|\bF\(|\$inc|\.decrement|Serializable|SKIP\s+LOCKED|UNIQUE|on_conflict|\$transaction)")
SENSITIVE_RATE = re.compile(r"(?i)(login|signin|sign-in|signup|sign-up|register|reset|forgot|recover|password|otp|2fa|mfa|verify|webhook|subscribe|contact)")
RATE_HINT = re.compile(r"(?i)(limit|throttle|rate|slow_down|captcha)")
SENSITIVE_NAMES = re.compile(r"(?i)(order|user|setting|patient|paciente|medic|customer|cliente|payment|pagamento|account|conta|invoice|fatura|profile|perfil|pedido|transaction|transfer|wallet|carteira|message|mensagem|document|file|upload|admin|member|employee)")
UPLOAD_VALID = re.compile(r"(?i)(secure_filename|allowed_file|ALLOWED_EXTENSIONS|splitext|mimetype|content_type|\bmagic\b|imghdr|MAX_CONTENT_LENGTH|fileFilter|limits\s*:)")
PATH_SAFE = re.compile(r"(?i)(secure_filename|safe_join|resolve\(\)|commonpath|startsWith|basename|normalize|path\.relative)")
ALLOWLIST = re.compile(r"(?i)(allowlist|whitelist|ALLOWED_(?:HOSTS|DOMAINS)|urlparse|hostname|ipaddress|is_private|new URL\()")
HTTP_CALL = r"(?:requests\.(?:get|post|put|request|head)|httpx\.(?:get|post|request)|urllib\.request\.urlopen|urlopen|fetch|axios(?:\.(?:get|post|request))?|got|http\.get|https\.get)"
USER_SRC = r"(?:request\.(?:args|form|json|values|get_json\(\))|req\.(?:query|body|params))"
PAYMENT_WORDS = re.compile(r"(?i)(stripe|mercadopago|mercado_pago|paypal|pagseguro|checkout|payment|pagamento|pix\b|webhook)")
SIGNATURE_HINT = re.compile(r"(?i)(construct_event|hmac|compare_digest|signature|svix|timingSafeEqual|x-hub-signature)")
DB_WORDS = re.compile(r"(?i)(sqlite3|sqlalchemy|psycopg|pymongo|mongoose|prisma|sequelize|knex|supabase|firebase|\.csv|open\(.*\"w)")
ADMIN_WORDS = re.compile(r"(?i)(admin|dashboard|manage|internal|backoffice|painel|staff|impersonate|permission|\broles?\b|delete-?user|superuser|moderator)")


def _lang(rel: str) -> str:
    ext = Path(rel).suffix.lower()
    return "py" if ext in PY_EXT else "js" if ext in JS_EXT else ""


def python_routes(rel: str, text: str) -> list[Route]:
    lines = text.splitlines()
    out = []
    i = 0
    while i < len(lines):
        m = PY_ROUTE.match(lines[i])
        if not m:
            i += 1
            continue
        verb, path, rest = m.group(1), m.group(2), m.group(3)
        head = [lines[i]]
        j = i + 1
        while j < len(lines) and not lines[j].lstrip().startswith("def ") and not lines[j].lstrip().startswith("async def "):
            head.append(lines[j])
            j += 1
        k = j + 1
        while k < len(lines) and not re.match(r"^(@|def |class |async def |if __name__)", lines[k]):
            k += 1
        methods = re.search(r"methods\s*=\s*\[([^\]]*)\]", rest + "".join(head))
        method = verb.upper() if verb != "route" else (methods.group(1).replace('"', "").replace("'", "").replace(" ", "").upper() if methods else "GET")
        out.append(Route(path, method, rel, i + 1, "\n".join(head), "\n".join(lines[j:k]), "py"))
        i = k
    return out


def js_routes(rel: str, text: str) -> list[Route]:
    lines = text.splitlines()
    starts = [(i, JS_ROUTE.search(l)) for i, l in enumerate(lines)]
    starts = [(i, m) for i, m in starts if m]
    out = []
    for n, (i, m) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else min(len(lines), i + 40)
        end = min(end, i + 60)
        block = lines[i:end]
        out.append(Route(m.group(2), m.group(1).upper(), rel, i + 1, lines[i], "\n".join(block), "js"))
    nm = NEXT_ROUTE.search(rel.replace("\\", "/"))
    if nm:  # Next.js route handler / API route: the whole file is the handler
        path = "/api/" + (nm.group(1) or nm.group(2) or "")
        verbs = re.findall(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)", text) or ["ANY"]
        for v in verbs:
            out.append(Route(path, v, rel, 1, "", text, "js"))
    return out


def has_id_param(path: str) -> bool:
    return bool(re.search(r"<[^>]*id[^>]*>|:\w*id\b|\{\w*id\}|\[\w*id\]", path, re.I))


def _body_has_id_source(body: str) -> bool:
    return bool(re.search(r"""request\.(?:args|view_args)(?:\.get\(|\[)\s*["']\w*id["']|req\.(?:params|query)\.\w*id\b""", body, re.I))


def route_checks(routes: list[Route], file_text: dict[str, str], project_limiter: bool = False) -> list[SecFinding]:
    out: list[SecFinding] = []
    for r in routes:
        where = f"{r.rel}:{r.line}"
        text = r.head + "\n" + r.body
        file_level = file_text.get(r.rel, "")
        # --- IDOR / missing ownership check
        if (has_id_param(r.path) or _body_has_id_source(r.body)) and FETCH_BY_ID.search(r.body) and not OWNER_HINT.search(r.body):
            out.append(SecFinding("warning", "idor-no-owner-check", where,
                                  f"{r.method} {r.path} loads a record by id but shows no check that it belongs to the logged-in user (IDOR).",
                                  "After loading the record, compare its owner/tenant with the session user and return 404/403 otherwise; or filter the query by the owner."))
        # --- amounts that can be zero/negative
        m = AMOUNT_READ.search(r.body)
        if m and not AMOUNT_VALID.search(r.body) and r.method not in ("GET",):
            out.append(SecFinding("warning", "amount-not-validated", where,
                                  f"{r.method} {r.path} reads a quantity/amount/discount from the request without checking it is positive.",
                                  "Validate `0 < value <= limit` (schema validation: pydantic/zod/Joi). Negative values can refund, steal balance or invert stock."))
        # --- rate limits on sensitive public routes
        if SENSITIVE_RATE.search(r.path) and r.method not in ("GET", "HEAD") or (SENSITIVE_RATE.search(r.path) and re.search(r"(?i)login|signin|reset|forgot|otp", r.path)):
            if not RATE_HINT.search(text) and not re.search(r"default_limits|app\.use\(\s*\w*[rR]ate[lL]imit|app\.use\(\s*limiter", file_level) and project_limiter:
                out.append(SecFinding("info", "no-rate-limit", where,
                                      f"{r.method} {r.path} is a sensitive public route; a rate limiter exists elsewhere in the project, confirm it covers this route.",
                                      "Check that the limiter (middleware / before_request) applies here, with a lockout after repeated failures."))
            elif not RATE_HINT.search(text) and not re.search(r"default_limits|app\.use\(\s*\w*[rR]ate[lL]imit|app\.use\(\s*limiter", file_level):
                out.append(SecFinding("warning", "no-rate-limit", where,
                                      f"{r.method} {r.path} is a sensitive public route with no rate limit: attempts can be repeated at full speed (brute force, OTP guessing, spam).",
                                      "Add a per-IP/per-account limit (flask-limiter, express-rate-limit, reverse proxy) and lock out repeated failures."))
        # --- webhooks: amount/currency must be compared with the order
        if "webhook" in r.path.lower() and SIGNATURE_HINT.search(file_level) and re.search(r"(?i)\b(paid|pago|approved|status)\b", r.body) and not re.search(r"(?i)(amount|currency|total|valor|moeda)", r.body):
            out.append(SecFinding("info", "webhook-no-amount-check", where,
                                  f"Webhook {r.path} marks orders paid but never compares amount/currency with the order stored in your database.",
                                  "Load the order, compare amount and currency with the event, and ignore events for already-paid orders (idempotency)."))
        # --- upload
        if r.lang == "py" and "request.files" in r.body and ".save(" in r.body:
            if re.search(r"\.save\([^)]*\.filename", r.body) and "secure_filename" not in r.body:
                out.append(SecFinding("error", "upload-path-traversal", where, "Uploaded file is saved with the client-supplied filename: `../../` paths can overwrite files.", "Use `werkzeug.utils.secure_filename` or generate your own random name."))
            if not UPLOAD_VALID.search(r.body + file_level):
                out.append(SecFinding("warning", "upload-unvalidated", where, "File upload with no extension/MIME check or size limit.", "Allow-list extensions and MIME types, set MAX_CONTENT_LENGTH, store outside the web root with a random name."))
    return out


def block_checks(rel: str, text: str) -> list[SecFinding]:
    """Checks that work per function / per line, on any file."""
    out: list[SecFinding] = []
    lang = _lang(rel)
    if not lang:
        return out
    lines = text.splitlines()
    # race conditions (Python def blocks, JS route/function windows)
    blocks = []
    if lang == "py":
        idx = [i for i, l in enumerate(lines) if re.match(r"\s*(?:async\s+)?def\s+\w+", l)]
        for n, i in enumerate(idx):
            indent = len(lines[i]) - len(lines[i].lstrip())
            k = i + 1
            while k < len(lines) and (not lines[k].strip() or len(lines[k]) - len(lines[k].lstrip()) > indent):
                k += 1
            blocks.append((i + 1, "\n".join(lines[i:k])))
    else:
        for i, l in enumerate(lines):
            if re.search(r"(?:function\s+\w+|=>\s*\{|\.(?:post|put|patch|delete)\()", l):
                blocks.append((i + 1, "\n".join(lines[i:i + 30])))
    for line_no, body in blocks:
        if RACE_TOUCH.search(body) and RACE_WRITE.search(body) and not LOCK_HINT.search(body):
            out.append(SecFinding("warning", "race-condition", f"{rel}:{line_no}",
                                  "Reads a balance/stock/coupon and then updates it with no lock or transaction: two simultaneous requests can both succeed (double spend, oversell, coupon used twice).",
                                  "Do it atomically: `UPDATE ... SET stock = stock - 1 WHERE stock >= 1`, `SELECT ... FOR UPDATE` inside a transaction, or a unique constraint for one-time coupons."))
    # JWT lifetime / hard-coded secret
    for i, l in enumerate(lines):
        if re.search(r"jwt\.(?:encode|sign)\(", l):
            window = "\n".join(lines[i:i + 4])
            if not re.search(r"(?i)\bexp\b|expiresIn|expires_delta|timedelta", window):
                out.append(SecFinding("warning", "jwt-no-expiry", f"{rel}:{i + 1}", "JWT issued without an expiry: a stolen token works forever.", "Add `exp` (minutes to hours) and refresh tokens if you need long sessions."))
            if re.search(r"""jwt\.(?:encode|sign)\([^,\n]+,\s*["'][^"']{3,}["']""", window):
                out.append(SecFinding("error", "jwt-hardcoded-secret", f"{rel}:{i + 1}", "JWT signed with a secret written in the code.", "Load the signing key from an environment variable/secret manager and rotate it."))
            for m in re.finditer(r"""expiresIn\s*:\s*["']?(\d+)\s*([dwy])|timedelta\(\s*days\s*=\s*(\d+)""", window):
                days = (int(m.group(1)) * {"d": 1, "w": 7, "y": 365}[m.group(2)]) if m.group(1) else int(m.group(3))
                if days >= 30:
                    out.append(SecFinding("warning", "jwt-long-expiry", f"{rel}:{i + 1}", f"JWT valid for {days} days.", "Use short-lived access tokens (≤ 1 hour) plus a revocable refresh token."))
    # cookies set by hand without flags
    for i, l in enumerate(lines):
        if lang == "py" and re.search(r"set_cookie\(", l) and not re.search(r"httponly\s*=\s*True", "\n".join(lines[i:i + 4]), re.I):
            out.append(SecFinding("warning", "cookie-flags-missing", f"{rel}:{i + 1}", "Cookie set without HttpOnly (and check Secure/SameSite).", "set_cookie(..., httponly=True, secure=True, samesite='Lax')."))
        if lang == "js" and re.search(r"res\.cookie\(", l) and not re.search(r"httpOnly\s*:\s*true", "\n".join(lines[i:i + 4])):
            out.append(SecFinding("warning", "cookie-flags-missing", f"{rel}:{i + 1}", "Cookie set without httpOnly (and check secure/sameSite).", "res.cookie(name, value, { httpOnly: true, secure: true, sameSite: 'lax' })."))
    # multer without limits
    for i, l in enumerate(lines):
        if lang == "js" and re.search(r"\bmulter\(", l) and not re.search(r"fileFilter|limits", "\n".join(lines[i:i + 6])):
            out.append(SecFinding("warning", "upload-unvalidated", f"{rel}:{i + 1}", "multer upload without fileFilter or size limits.", "Set `limits: { fileSize }` and a `fileFilter` that allow-lists MIME types/extensions."))
    # path traversal
    for i, l in enumerate(lines):
        py = lang == "py" and re.search(rf"(?:send_file|send_from_directory|open|os\.path\.join|Path)\([^)\n]*{USER_SRC}", l)
        js = lang == "js" and re.search(r"(?:sendFile|readFile|readFileSync|createReadStream|path\.join|path\.resolve|download)\([^)\n]*req\.(?:params|query|body)", l)
        if (py or js) and not PATH_SAFE.search("\n".join(lines[max(0, i - 4):i + 5])):
            out.append(SecFinding("error", "path-traversal", f"{rel}:{i + 1}", "A file path is built from user input: `../../etc/passwd` style requests can read or overwrite files.", "Resolve the final path and check it stays inside the allowed folder (`safe_join`, `commonpath`), or map ids to filenames server-side."))
    # SSRF
    allow = bool(ALLOWLIST.search(text))
    if lang in ("py", "js"):
        names = set(re.findall(rf"\b(\w+)\s*=\s*{USER_SRC}", text))
        for i, l in enumerate(lines):
            direct = re.search(rf"{HTTP_CALL}\(\s*(?:f?[\"'`][^\"'`\n]*(?:\{{|\$\{{)?[^)\n]*)?{USER_SRC}", l)
            var = None
            for n in names:
                if re.search(rf"{HTTP_CALL}\(\s*(?:f?[\"'`][^\"'`]*[{{$]\{{?{n}\b)?\s*{n}\b", l) or re.search(rf"{HTTP_CALL}\(\s*{n}\b", l):
                    var = n
            if direct and not allow:
                out.append(SecFinding("error", "ssrf", f"{rel}:{i + 1}", "The server fetches a URL taken straight from the request (SSRF): attackers can reach internal services, cloud metadata (169.254.169.254) or localhost.", "Allow-list destination hosts, resolve the IP and reject private/loopback ranges, disable redirects."))
            elif var and not allow:
                out.append(SecFinding("warning", "ssrf", f"{rel}:{i + 1}", f"The server fetches `{var}`, which comes from the request, with no host allow-list (SSRF).", "Allow-list destination hosts, reject private/loopback IPs, disable redirects."))
    return out


def project_checks(routes: list[Route], file_text: dict[str, str]) -> tuple[list[SecFinding], Features]:
    feats = Features()
    all_text = "\n".join(file_text.values())
    code_text = "\n".join(t for r, t in file_text.items() if _lang(r))
    feats.login = bool(re.search(r"""(?i)["'/]login["'/?]|def\s+login\b|function\s+login\b|\bsign_?in\b""", code_text))
    feats.database = bool(DB_WORDS.search(code_text))
    for r in routes:
        if has_id_param(r.path):
            feats.id_routes.append(f"{r.method} {r.path}")
        if r.method in ("POST", "PUT", "PATCH", "DELETE"):
            feats.mutating_routes.append(f"{r.method} {r.path}")
        if ADMIN_WORDS.search(r.path):
            feats.admin_routes.append(r.path)
        if "request.files" in r.body or re.search(r"\bmulter\b|multipart", r.body):
            feats.upload.append(r.path)
    if re.search(r"\bmulter\b|request\.files|multipart/form-data", code_text) and not feats.upload:
        feats.upload.append("(upload code found)")
    feats.payments = [r.path for r in routes if PAYMENT_WORDS.search(r.path)]
    if not feats.payments and re.search(r"(?i)(?:import|require\()\s*['\"]?(?:stripe|mercadopago|paypal\w*|pagseguro)", code_text):
        feats.payments = ["(payment SDK in use)"]
    feats.external_requests = sorted({m for m in re.findall(rf"({HTTP_CALL})\(", code_text)})
    out: list[SecFinding] = []
    sensitive = [r for r in routes if r.method in ("POST", "PUT", "PATCH", "DELETE") or SENSITIVE_NAMES.search(r.path)]
    uses_streamlit = bool(re.search(r"(?m)^\s*(?:import|from)\s+(?:streamlit|gradio|dash)\b", code_text))
    if not AUTH_HINT.search(all_text):
        if sensitive and any(r.method in ("POST", "PUT", "PATCH", "DELETE") or SENSITIVE_NAMES.search(r.path) for r in sensitive):
            feats.no_auth = True
            sample = ", ".join(f"{r.method} {r.path}" for r in sensitive[:4])
            out.append(SecFinding("warning", "no-auth-app", "project",
                                  f"{len(sensitive)} route(s) read or change data (e.g. {sample}) but no authentication of any kind was found in the project: anyone who can reach the server can use them.",
                                  "Add login and authorization before exposing this beyond your own machine (session/JWT, an auth provider, or at least a reverse proxy with basic auth)."))
        elif uses_streamlit and feats.database:
            feats.no_auth = True
            out.append(SecFinding("warning", "no-auth-app", "project", "This Streamlit/Gradio/Dash app reads and writes stored data and has no login: anyone who opens the URL sees and edits everything.", "Add authentication (streamlit-authenticator, st.login, a reverse proxy) before sharing the URL, and never load real personal data without it."))
    return out, feats


def strip_comments(text: str, lang: str) -> str:
    rx = r"\s#[^\n]*" if lang == "py" else r"(?<![:\"'])//[^\n]*"
    return re.sub(rx, "", text)


def analyze(file_text: dict[str, str]) -> tuple[list[SecFinding], Features]:
    file_text = {rel: strip_comments(text, _lang(rel)) if _lang(rel) else text for rel, text in file_text.items()}
    routes: list[Route] = []
    for rel, text in file_text.items():
        lang = _lang(rel)
        if lang == "py":
            routes += python_routes(rel, text)
        elif lang == "js":
            routes += js_routes(rel, text)
    project_limiter = bool(re.search(r"(?i)(Limiter\(|flask_limiter|express-rate-limit|rateLimit\(|slowapi|def\s+_?limit\w*|_limitar|rate_?limit)", "\n".join(file_text.values())))
    findings = route_checks(routes, file_text, project_limiter)
    for rel, text in file_text.items():
        findings += block_checks(rel, text)
    pf, feats = project_checks(routes, file_text)
    return findings + pf, feats
