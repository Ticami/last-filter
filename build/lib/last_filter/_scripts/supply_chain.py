#!/usr/bin/env python3
"""Supply-chain and CI/CD hygiene: dependencies, GitHub Actions workflows, Dockerfiles and docker-compose.

    python supply_chain.py [PATH] [--osv] [--json] [--fail-on high]

Offline checks (default):
  * dependency manifests without a lockfile, unpinned requirements
  * GitHub Actions: actions not pinned to a commit SHA, `permissions: write-all`, risky `pull_request_target`,
    untrusted `${{ github.event.* }}` text inside `run:`, `curl | sh`
  * Dockerfile: container runs as root, `:latest`/untagged base image, `ADD <url>`, secrets in ENV/ARG, `.env` copied in
  * docker-compose: privileged containers, Docker socket mounted, databases published on all interfaces
Online check (opt-in, `--osv`): sends the NAMES AND VERSIONS of your pinned dependencies (nothing else) to the public
OSV.dev API and lists known vulnerabilities. Without --osv nothing leaves your machine.
Exit codes follow audit.py (0 clean / 1 warnings / 2 errors) unless --fail-on is given.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from audit import tracked_files  # noqa: E402
from common import add_fail_on, exit_code, level, utf8_output  # noqa: E402

OSV_URL = "https://api.osv.dev/v1/querybatch"


@dataclass
class SCFinding:
    severity: str
    rule: str
    where: str
    message: str
    fix: str


def _read(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


# ----------------------------------------------------------------------------------------------- dependencies
def check_dependencies(root: Path, files: list[str]) -> list[SCFinding]:
    out: list[SCFinding] = []
    names = {f for f in files}
    base = lambda f: Path(f).name  # noqa: E731
    dirs = {str(Path(f).parent) for f in files}
    for d in sorted(dirs):
        prefix = "" if d == "." else d + "/"
        has = lambda n: (prefix + n) in names  # noqa: E731
        if has("package.json") and not any(has(l) for l in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")):
            out.append(SCFinding("warning", "no-lockfile", prefix + "package.json", "package.json without a lockfile: every install can pull different (possibly compromised) versions.", "Commit package-lock.json (or yarn.lock / pnpm-lock.yaml) and use `npm ci` in CI."))
        if has("go.mod") and not has("go.sum"):
            out.append(SCFinding("warning", "no-lockfile", prefix + "go.mod", "go.mod without go.sum.", "Commit go.sum."))
        if has("Cargo.toml") and not has("Cargo.lock"):
            out.append(SCFinding("info", "no-lockfile", prefix + "Cargo.toml", "Cargo.toml without Cargo.lock (fine for libraries, not for applications).", "Commit Cargo.lock for binaries."))
        if has("pyproject.toml") and not any(has(l) for l in ("poetry.lock", "uv.lock", "pdm.lock", "requirements.txt", "Pipfile.lock")):
            out.append(SCFinding("info", "no-lockfile", prefix + "pyproject.toml", "pyproject.toml without a lock/requirements file: installs are not reproducible.", "Commit uv.lock / poetry.lock or a pinned requirements.txt."))
    for f in files:
        if re.fullmatch(r"(?:.*/)?requirements[^/]*\.txt", f):
            lines = [l.strip() for l in _read(root, f).splitlines() if l.strip() and not l.startswith(("#", "-"))]
            loose = [l for l in lines if "==" not in l and "@" not in l]
            if loose:
                out.append(SCFinding("info", "unpinned-requirements", f, f"{len(loose)} dependency(ies) without an exact version (e.g. {loose[0].split(';')[0]}): builds are not reproducible.", "Pin with `==` (pip-compile / uv pip compile) and let Dependabot/Renovate propose updates."))
    if not any(re.search(r"(^|/)(dependabot\.ya?ml|renovate\.json5?)$", f) for f in files) and any(base(f) in ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml") for f in files):
        out.append(SCFinding("info", "no-dependency-updates", ".github/dependabot.yml", "No Dependabot/Renovate configuration: vulnerable dependencies will not be reported automatically.", "Add .github/dependabot.yml for your package ecosystems and GitHub Actions."))
    return out


def parse_pinned(root: Path, files: list[str]) -> list[tuple[str, str, str]]:
    """(ecosystem, name, version) for exact pins in requirements*.txt and package-lock.json."""
    deps: set[tuple[str, str, str]] = set()
    for f in files:
        if re.fullmatch(r"(?:.*/)?requirements[^/]*\.txt", f):
            for l in _read(root, f).splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.+!-]+)", l)
                if m:
                    deps.add(("PyPI", m.group(1), m.group(2)))
        elif Path(f).name == "package-lock.json":
            try:
                data = json.loads(_read(root, f))
            except ValueError:
                continue
            for path, info in (data.get("packages") or {}).items():
                name = path.split("node_modules/")[-1] if path else ""
                if name and info.get("version"):
                    deps.add(("npm", name, info["version"]))
    return sorted(deps)


def osv_query(deps: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[str]]:
    """Ask OSV.dev which of these exact versions have known vulnerabilities (names and versions only)."""
    result: dict[tuple[str, str, str], list[str]] = {}
    for i in range(0, len(deps), 500):
        chunk = deps[i:i + 500]
        payload = json.dumps({"queries": [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]}).encode()
        req = urllib.request.Request(OSV_URL, data=payload, headers={"Content-Type": "application/json", "User-Agent": "last-filter"})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read())
        for dep, res in zip(chunk, data.get("results", [])):
            ids = [v["id"] for v in res.get("vulns", [])]
            if ids:
                result[dep] = ids
    return result


def check_osv(root: Path, files: list[str], query=osv_query) -> list[SCFinding]:
    deps = parse_pinned(root, files)
    if not deps:
        return [SCFinding("info", "osv", "dependencies", "No exact dependency versions found to check (pin them in requirements.txt or commit a package-lock.json).", "Pin your dependencies.")]
    try:
        vulns = query(deps)
    except Exception as e:  # network down, API changed...
        return [SCFinding("info", "osv", "osv.dev", f"Could not query OSV.dev: {e}", "Retry later or run `pip-audit` / `npm audit` locally.")]
    out = []
    for (eco, name, ver), ids in sorted(vulns.items()):
        out.append(SCFinding("warning", "vulnerable-dependency", f"{name}=={ver}", f"{len(ids)} known vulnerabilit{'y' if len(ids) == 1 else 'ies'} ({eco}): {', '.join(ids[:4])}{'…' if len(ids) > 4 else ''}.", "Upgrade to a fixed release (see the advisory ids at https://osv.dev)."))
    if not out:
        out.append(SCFinding("info", "osv", "dependencies", f"OSV.dev reports no known vulnerabilities for the {len(deps)} pinned dependencies.", "Keep Dependabot enabled."))
    return out


# ----------------------------------------------------------------------------------------------- workflows
SHA = re.compile(r"^[0-9a-f]{40}$")
UNTRUSTED = re.compile(r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|head_commit|pages|discussion)[\w.\[\]*-]*(?:title|body|name|label|ref|message|email|login)|head_ref)\s*\}\}")


def check_workflows(root: Path, files: list[str]) -> list[SCFinding]:
    out: list[SCFinding] = []
    for f in files:
        if not re.match(r"\.github/workflows/[^/]+\.ya?ml$", f):
            continue
        text = _read(root, f)
        for m in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", text, re.M):
            ref = m.group(1)
            if ref.startswith(("./", "docker://")) or "@" not in ref:
                continue
            action, version = ref.rsplit("@", 1)
            if not SHA.match(version):
                first_party = action.startswith(("actions/", "github/"))
                out.append(SCFinding("info" if first_party else "warning", "action-not-pinned", f"{f}:{_line(text, m.start())}",
                                     f"`{ref}` is pinned to a movable tag/branch, not a commit SHA" + ("" if first_party else " (third-party action: a compromised tag runs in your pipeline with your secrets)") + ".",
                                     "Pin to the full commit SHA (`uses: owner/action@<40-hex-sha> # v1.2.3`); Dependabot can keep it updated."))
        if re.search(r"permissions:\s*write-all", text):
            out.append(SCFinding("error", "workflow-permissions", f, "`permissions: write-all` gives every step full write access to the repository.", "Declare the minimum, e.g. `permissions: { contents: read }`, and raise per job only when needed."))
        elif not re.search(r"^permissions:", text, re.M) and not re.search(r"^\s{2,}permissions:", text, re.M):
            out.append(SCFinding("info", "workflow-permissions", f, "No `permissions:` block: the token gets the repository's default (often write) permissions.", "Add `permissions: { contents: read }` at the top of the workflow."))
        if "pull_request_target" in text:
            risky = re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref", text)
            out.append(SCFinding("error" if risky else "warning", "pull-request-target", f,
                                 "`pull_request_target` runs with secrets and write access" + (" and checks out code from the pull request: a fork can steal secrets." if risky else "; never run code from the pull request in it."),
                                 "Use `pull_request` for tests; if you need `pull_request_target`, do not check out or execute the PR's code."))
        for m in UNTRUSTED.finditer(text):
            line = text.splitlines()[_line(text, m.start()) - 1]
            if re.match(r"\s*(?:-\s*)?(?:run|script):", line) or "run:" in text[max(0, m.start() - 400):m.start()]:
                out.append(SCFinding("error", "script-injection", f"{f}:{_line(text, m.start())}", f"`{m.group(0)}` is attacker-controlled text interpolated into a shell/script step: a crafted title can run commands.", "Pass it through an environment variable (`env: TITLE: ${{ ... }}`) and use \"$TITLE\" in the script."))
        for m in re.finditer(r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh", text):
            out.append(SCFinding("warning", "pipe-to-shell", f"{f}:{_line(text, m.start())}", "Downloads and runs a script in one step (`curl | sh`).", "Download, verify a checksum/signature, then run."))
        for m in re.finditer(r"(?i)\b(?:password|secret|token|api_?key)\s*:\s*['\"]?([A-Za-z0-9_\-/+=]{16,})['\"]?\s*$", text, re.M):
            if "${{" not in m.group(0):
                out.append(SCFinding("error", "workflow-secret", f"{f}:{_line(text, m.start())}", "A secret-looking value is written in the workflow file.", "Move it to a repository secret and reference `${{ secrets.NAME }}`."))
    return out


# ----------------------------------------------------------------------------------------------- docker
def check_docker(root: Path, files: list[str]) -> list[SCFinding]:
    out: list[SCFinding] = []
    for f in files:
        name = Path(f).name
        if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile"):
            text = _read(root, f)
            stages = re.findall(r"(?im)^\s*FROM\s+(\S+)(?:\s+AS\s+\S+)?", text)
            for img in stages:
                if img.lower() != "scratch" and (":" not in img.split("/")[-1] or img.endswith(":latest")) and "@sha256" not in img and "$" not in img:
                    out.append(SCFinding("warning", "docker-unpinned-base", f, f"Base image `{img}` has no fixed tag (or uses :latest): builds change under you.", "Pin a version tag (`python:3.12-slim`) or a digest."))
            if not re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", text):
                out.append(SCFinding("warning", "docker-runs-as-root", f, "No non-root `USER`: the app runs as root inside the container, so a bug becomes a much bigger problem.", "Create a user (`RUN useradd -m app`) and add `USER app` before CMD."))
            for m in re.finditer(r"(?im)^\s*ADD\s+https?://", text):
                out.append(SCFinding("warning", "docker-add-url", f"{f}:{_line(text, m.start())}", "`ADD <url>` downloads without verification.", "Use curl/wget with a checksum check, or COPY a verified file."))
            for m in re.finditer(r"(?im)^\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE)\w*\s*=?\s*\S+", text):
                out.append(SCFinding("error", "docker-secret", f"{f}:{_line(text, m.start())}", "A secret baked into the image through ENV/ARG (visible in `docker history`).", "Inject secrets at run time (env_file, Docker/Kubernetes secrets); use BuildKit secret mounts at build time."))
            for m in re.finditer(r"(?im)^\s*(?:COPY|ADD)\s+.*(?:\.env\b|\.git\b|id_rsa|\.pem\b)", text):
                out.append(SCFinding("error", "docker-copies-secret", f"{f}:{_line(text, m.start())}", "Copies .env / .git / private keys into the image.", "Add them to .dockerignore and pass configuration at run time."))
            for m in re.finditer(r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh", text):
                out.append(SCFinding("warning", "pipe-to-shell", f"{f}:{_line(text, m.start())}", "Downloads and runs a script in one step (`curl | sh`).", "Download, verify, then run."))
            if ".dockerignore" not in {Path(x).name for x in files if str(Path(x).parent) == str(Path(f).parent)}:
                out.append(SCFinding("info", "no-dockerignore", f, "No .dockerignore next to the Dockerfile: `.git`, `.env` and local files may end up in the image.", "Add .dockerignore (.git, .env, node_modules, venv, __pycache__)."))
        if re.fullmatch(r"(?:docker-)?compose[^/]*\.ya?ml", name):
            text = _read(root, f)
            for m in re.finditer(r"privileged:\s*true", text):
                out.append(SCFinding("warning", "compose-privileged", f"{f}:{_line(text, m.start())}", "Privileged container: it can control the host.", "Remove `privileged` and add only the capabilities you need."))
            for m in re.finditer(r"/var/run/docker\.sock", text):
                out.append(SCFinding("error", "compose-docker-socket", f"{f}:{_line(text, m.start())}", "The Docker socket is mounted into a container: whoever controls it controls the whole host.", "Avoid it, or use a restricted socket proxy."))
            for m in re.finditer(r"""["']?(?!127\.0\.0\.1:|localhost:)(?:0\.0\.0\.0:)?(5432|3306|6379|27017|9200|11211):\1["']?""", text):
                out.append(SCFinding("warning", "compose-db-public", f"{f}:{_line(text, m.start())}", f"Port {m.group(1)} (database/cache) is published on every network interface.", f"Bind to localhost (`127.0.0.1:{m.group(1)}:{m.group(1)}`) or do not publish it; let other containers reach it through the compose network."))
            for m in re.finditer(r"(?im)^\s*(?:-\s*)?\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY)\w*\s*[:=]\s*['\"]?(?!\$\{)([A-Za-z0-9_\-/+=]{8,})['\"]?\s*$", text):
                out.append(SCFinding("warning", "compose-secret", f"{f}:{_line(text, m.start())}", "A password/secret value written in the compose file.", "Use `${VAR}` with an untracked .env file or Docker secrets."))
    return out


def scan(root: Path, osv: bool = False, osv_query_fn=osv_query) -> list[SCFinding]:
    files = tracked_files(root)
    findings = check_dependencies(root, files) + check_workflows(root, files) + check_docker(root, files)
    if osv:
        findings += check_osv(root, files, osv_query_fn)
    order = {"error": 0, "warning": 1, "info": 2}
    return sorted(findings, key=lambda f: (order[f.severity], f.rule, f.where))


def main(argv: list[str] | None = None) -> int:
    utf8_output()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--osv", action="store_true", help="also check pinned dependencies against OSV.dev (sends package names and versions)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--brief", action="store_true")
    add_fail_on(ap)
    args = ap.parse_args(argv)
    if args.osv:
        print("Sending the names and versions of your pinned dependencies to api.osv.dev ...", file=sys.stderr)
    findings = scan(Path(args.path).resolve(), osv=args.osv)
    if args.json:
        print(json.dumps([{**asdict(f), "level": level(f.severity)} for f in findings], indent=2, ensure_ascii=False))
    else:
        for f in findings:
            head = f"{'X' if f.severity == 'error' else '!'} [{level(f.severity)}] {f.rule}  {f.where}"
            print(head if args.brief else f"{head}\n    {f.message}\n    fix: {f.fix}")
        n = {lv: sum(level(f.severity) == lv for f in findings) for lv in ("high", "medium", "low")}
        print(f"\n{n['high']} high, {n['medium']} medium, {n['low']} low" if findings else "No supply-chain issues found.")
    return exit_code([f.severity for f in findings], args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
