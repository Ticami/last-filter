#!/usr/bin/env python3
"""Audit a repository before publishing it: leaked secrets, junk files, missing basics.

    python audit.py [PATH] [--history] [--json]

Checks (no network, standard library only):
  * secrets in tracked files (and, with --history, in every commit)
  * files that should not be versioned (IDE folders, caches, databases, .env, build output)
  * large files
  * missing README / LICENSE / .gitignore
Exit code: 0 = clean, 1 = warnings only, 2 = at least one error (e.g. a secret).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from common import add_fail_on, exit_code, level  # noqa: E402

SECRET_PATTERNS = {
    "Telegram bot token": re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{32,35}\b"),
    "AWS access key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    "GitHub fine-grained token": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Stripe live key": re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b"),
    "OpenAI-style key": re.compile(r"\bsk-[A-Za-z0-9_-]{32,}\b"),
    "Private key block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    "Hard-coded credential": re.compile(
        r"""(?ix)\b(?:password|passwd|secret|api[_-]?key|token)\b["']?\s*[:=]\s*["'][^"'\s${}]{8,}["']"""
    ),
}
# Values that are obviously placeholders, not secrets.
PLACEHOLDER = re.compile(r"(?i)(example|changeme|your[_-]|<.*>|xxx+|\*{3,}|placeholder|dummy|test|demo|removid)")

JUNK_PATTERNS = [
    (re.compile(r"(^|/)\.idea/"), "IDE folder (.idea)"),
    (re.compile(r"(^|/)\.vscode/"), "IDE folder (.vscode)"),
    (re.compile(r"\.iml$"), "IDE file (.iml)"),
    (re.compile(r"(^|/)__pycache__/|\.py[cod]$"), "Python cache"),
    (re.compile(r"(^|/)node_modules/"), "node_modules"),
    (re.compile(r"(^|/)(\.DS_Store|Thumbs\.db)$"), "OS junk file"),
    (re.compile(r"(^|/)\.env(\.[^/]*)?$"), ".env file"),
    (re.compile(r"\.(db|sqlite3?)$"), "local database"),
    (re.compile(r"(^|/)(dist|build)/"), "build output"),
    (re.compile(r"\.(log|tmp|bak)$"), "log/temp file"),
]
ENV_EXAMPLE = re.compile(r"\.env\.(example|sample|template)$")
TEXT_SKIP = re.compile(r"\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|mp3|mp4|woff2?|ttf|otf|lock|db|sqlite3?)$", re.I)
LARGE_BYTES = 5 * 1024 * 1024
# Test code is full of fake tokens ("token: 'abc123'"): the generic "hard-coded credential" guess skips it. Real key
# formats (Telegram, AWS, GitHub, private keys...) are still reported everywhere, tests included.
TESTY = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|mocks?|e2e)/|[._-](test|spec)\.\w+$|(^|/)test_[^/]+$|conftest\.py$", re.I)
IGNORE_MARK = "last-filter: ignore"


@dataclass
class Finding:
    severity: str  # error | warning | info
    kind: str
    where: str
    message: str


def _git(root: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout if r.returncode == 0 else ""


def tracked_files(root: Path) -> list[str]:
    out = _git(root, "ls-files")
    if out:
        return [l for l in out.splitlines() if l]
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv"}
    return [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and not skip & set(p.relative_to(root).parts)]


def _scan_text(text: str, where: str, path: str = "") -> list[Finding]:
    found = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000 or IGNORE_MARK in line:
            continue
        for name, rx in SECRET_PATTERNS.items():
            if name == "Hard-coded credential" and TESTY.search(path):
                continue
            m = rx.search(line)
            if m and not PLACEHOLDER.search(m.group(0)):
                found.append(Finding("error", "secret", f"{where}:{lineno}", f"{name} (starts with {m.group(0)[:6]}…)"))
                break
    return found


def scan_secrets(root: Path, files: list[str]) -> list[Finding]:
    found = []
    for rel in files:
        p = root / rel
        if TEXT_SKIP.search(rel) or not p.is_file() or p.stat().st_size > 1_000_000:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        found += _scan_text(text, rel, rel)
    return found


def scan_history(root: Path) -> list[Finding]:
    """Look for secrets in every commit (including ones deleted from the working tree)."""
    found, seen = [], set()
    log = _git(root, "log", "--all", "-p", "--no-color", "--format=commit %h")
    commit, path = "?", ""
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:]
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+"):
            for f in _scan_text(line[1:], f"history@{commit}", path):
                key = f.message
                if key not in seen:
                    seen.add(key)
                    f.message += " — still in git history; rotate it and rewrite history"
                    found.append(f)
    return found


def scan_junk(files: list[str], root: Path) -> list[Finding]:
    found = []
    for rel in files:
        if ENV_EXAMPLE.search(rel):
            continue
        for rx, label in JUNK_PATTERNS:
            if rx.search(rel):
                sev = "error" if label == ".env file" else "warning"
                found.append(Finding(sev, "junk", rel, f"{label} is versioned; add it to .gitignore and `git rm --cached`"))
                break
        p = root / rel
        if p.is_file() and p.stat().st_size > LARGE_BYTES:
            found.append(Finding("warning", "large-file", rel, f"{p.stat().st_size / 1e6:.1f} MB; consider Git LFS or a release asset"))
    return found


def scan_basics(root: Path, files: list[str]) -> list[Finding]:
    names = {Path(f).name.lower() for f in files if "/" not in f}
    found = []
    if not any(n.startswith("readme") for n in names):
        found.append(Finding("warning", "missing", "README", "no README at the repository root"))
    if not any(n.startswith(("license", "licence", "copying")) for n in names):
        found.append(Finding("warning", "missing", "LICENSE", "no license: others cannot legally reuse the code"))
    if ".gitignore" not in names:
        found.append(Finding("warning", "missing", ".gitignore", "no .gitignore"))
    readme = next((f for f in files if Path(f).name.lower().startswith("readme") and "/" not in f), None)
    if readme:
        text = (root / readme).read_text(encoding="utf-8", errors="replace")
        if len(text.strip()) < 200:
            found.append(Finding("warning", "readme", readme, "README is almost empty"))
        if not re.search(r"!\[[^\]]*\]\([^)]+\)|<img\s", text):
            found.append(Finding("info", "readme", readme, "README has no image or GIF; a visual demo helps a lot"))
    return found


def audit(root: Path, history: bool = False) -> list[Finding]:
    files = tracked_files(root)
    findings = scan_secrets(root, files) + scan_junk(files, root) + scan_basics(root, files)
    if history:
        findings += scan_history(root)
    order = {"error": 0, "warning": 1, "info": 2}
    return sorted(findings, key=lambda f: (order[f.severity], f.kind, f.where))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--history", action="store_true", help="also scan every commit for secrets")
    ap.add_argument("--json", action="store_true")
    add_fail_on(ap)
    args = ap.parse_args(argv)
    root = Path(args.path).resolve()
    findings = audit(root, args.history)
    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=False))
    else:
        icon = {"error": "X", "warning": "!", "info": "·"}
        for f in findings:
            print(f"{icon[f.severity]} [{f.severity}] {f.where}: {f.message}")
        n = {s: sum(f.severity == s for f in findings) for s in ("error", "warning", "info")}
        print(f"\n{n['error']} error(s), {n['warning']} warning(s), {n['info']} suggestion(s)" if findings else "Nothing to fix. Looks good.")
    return exit_code([f.severity for f in findings], args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
