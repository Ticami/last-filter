#!/usr/bin/env python3
"""Check that a README works, not just that it looks nice: links, images, badges, code examples and structure.

    python readme_check.py [README.md] [--online] [--doctest] [--json] [--fail-on medium]

Offline (default): local links and images exist, images have alt text, Python/JSON code blocks parse, the README has a
title, a short intro, a run/install section, a demo image and a license mention.
--online   also requests every http(s) URL (badges included) and reports the ones that do not answer. Opt-in: it contacts
           the hosts your README links to (shields.io, GitHub, docs sites...).
--doctest  runs `>>>` examples with doctest. Opt-in because it EXECUTES the code in your README.
"""
from __future__ import annotations

import argparse
import ast
import doctest
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from common import add_fail_on, exit_code, level, utf8_output  # noqa: E402


@dataclass
class RFinding:
    severity: str  # error | warning | info
    rule: str
    where: str
    message: str


LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_IMG = re.compile(r"""<img\b[^>]*\bsrc=["']([^"']+)["'][^>]*>""", re.I)
FENCE = re.compile(r"^```\s*([\w+-]*)[^\n]*\n(.*?)^```", re.M | re.S)
RUN_SECTION = re.compile(r"(?im)^#{2,3}\s+.*(install|run|quick ?start|getting started|usage|como rodar|como executar|execut|instala|uso|começ)")


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def check_offline(readme: Path) -> list[RFinding]:
    text = readme.read_text(encoding="utf-8", errors="replace")
    root = readme.parent
    out: list[RFinding] = []
    name = readme.name
    # --- links and images
    targets = []
    for m in LINK.finditer(text):
        bang, alt, target = m.groups()
        targets.append((m.start(), target))
        if bang and not alt.strip():
            out.append(RFinding("info", "image-no-alt", f"{name}:{_line(text, m.start())}", f"Image `{target}` has no alt text (accessibility, and shown when the image fails to load)."))
    for m in HTML_IMG.finditer(text):
        targets.append((m.start(), m.group(1)))
        if not re.search(r"\balt=", m.group(0), re.I):
            out.append(RFinding("info", "image-no-alt", f"{name}:{_line(text, m.start())}", f"<img src=\"{m.group(1)}\"> has no alt attribute."))
    for pos, target in targets:
        if re.match(r"(?i)(https?:|mailto:|tel:|data:|#|\{\{)", target):
            continue
        path = target.split("#")[0].split("?")[0]
        if path and not (root / path).exists():
            out.append(RFinding("warning", "broken-local-link", f"{name}:{_line(text, pos)}", f"`{target}` does not exist in the repository (check the path and its capitalisation: GitHub is case-sensitive)."))
    # --- code blocks
    for m in FENCE.finditer(text):
        lang, code = m.group(1).lower(), m.group(2)
        where = f"{name}:{_line(text, m.start())}"
        if "{{" in code or "ignore" in m.group(0).split("\n")[0]:
            continue
        if lang in ("python", "py"):
            if code.lstrip().startswith(">>>"):
                continue
            try:
                ast.parse(code)
            except SyntaxError as e:
                out.append(RFinding("warning", "example-does-not-parse", where, f"Python example has a syntax error: {e.msg} (line {e.lineno}). Readers copy these."))
        elif lang == "json":
            try:
                json.loads(code)
            except ValueError as e:
                out.append(RFinding("warning", "example-does-not-parse", where, f"JSON example is invalid: {e}."))
    # --- structure (setext headings `Title` underlined with === or --- count like `# Title`)
    text = re.sub(r"(?m)^(\S[^\n]*)\n=+[ \t]*$", r"# \1", text)
    text = re.sub(r"(?m)^(\S[^\n]*)\n-{3,}[ \t]*$", r"## \1", text)
    if not re.search(r"(?m)^#\s+\S", text):
        out.append(RFinding("warning", "no-title", name, "No top-level `# Title`."))
    if len(re.findall(r"\w+", text)) < 120:
        out.append(RFinding("warning", "too-short", name, "Very short README: say what it does, for whom, and how to run it."))
    if not RUN_SECTION.search(text):
        out.append(RFinding("warning", "no-run-section", name, "No install / run / usage section."))
    if not re.search(r"!\[[^\]]*\]\(|<img\b", text):
        out.append(RFinding("info", "no-image", name, "No screenshot or GIF."))
    if not re.search(r"(?i)licen[sçc]", text):
        out.append(RFinding("info", "no-license-mention", name, "No license mention."))
    if len(text.splitlines()) > 250 and not re.search(r"(?i)table of contents|índice|sumário|\]\(#", text):
        out.append(RFinding("info", "no-toc", name, "Long README without a table of contents."))
    levels = [len(h) for h in re.findall(r"(?m)^(#{1,6})\s", FENCE.sub("", text))]
    for a, b in zip(levels, levels[1:]):
        if b - a > 1:
            out.append(RFinding("info", "heading-skip", name, "Heading levels skip (e.g. # followed by ###): screen readers and outlines get confused."))
            break
    return out


def check_online(readme: Path, fetch=None, limit: int = 60) -> list[RFinding]:
    text = readme.read_text(encoding="utf-8", errors="replace")
    urls = []
    for u in [m.group(3) for m in LINK.finditer(text)] + HTML_IMG.findall(text) + re.findall(r"<(https?://[^>\s]+)>", text):
        if re.match(r"(?i)https?://", u) and u not in urls and "{{" not in u:
            urls.append(u)

    def default_fetch(url: str) -> int:
        req = urllib.request.Request(url, headers={"User-Agent": "last-filter/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except (urllib.error.URLError, OSError, ValueError):
            return 0

    fetch = fetch or default_fetch
    out = []
    for u in urls[:limit]:
        status = fetch(u)
        if status == 0:
            out.append(RFinding("warning", "dead-link", readme.name, f"{u} did not answer."))
        elif status >= 400 and status not in (401, 403, 429):
            out.append(RFinding("warning", "dead-link", readme.name, f"{u} answered HTTP {status}."))
    if len(urls) > limit:
        out.append(RFinding("info", "link-limit", readme.name, f"Only the first {limit} of {len(urls)} URLs were checked."))
    return out


def check_doctest(readme: Path) -> list[RFinding]:
    text = readme.read_text(encoding="utf-8", errors="replace")
    if ">>>" not in text:
        return []
    res = doctest.testfile(str(readme), module_relative=False, optionflags=doctest.ELLIPSIS | doctest.NORMALIZE_WHITESPACE, verbose=False, report=False)
    if res.failed:
        return [RFinding("warning", "doctest-failed", readme.name, f"{res.failed} of {res.attempted} `>>>` example(s) do not produce the documented output.")]
    return []


def main(argv: list[str] | None = None) -> int:
    utf8_output()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("readme", nargs="?", default="README.md", type=Path)
    ap.add_argument("--online", action="store_true")
    ap.add_argument("--doctest", action="store_true")
    ap.add_argument("--json", action="store_true")
    add_fail_on(ap)
    args = ap.parse_args(argv)
    if not args.readme.is_file():
        print(f"{args.readme}: not found", file=sys.stderr)
        return 2
    findings = check_offline(args.readme)
    if args.online:
        findings += check_online(args.readme)
    if args.doctest:
        findings += check_doctest(args.readme)
    order = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (order[f.severity], f.rule, f.where))
    if args.json:
        print(json.dumps([{**asdict(f), "level": level(f.severity)} for f in findings], indent=2, ensure_ascii=False))
    else:
        for f in findings:
            print(f"{'X' if f.severity == 'error' else '!'} [{level(f.severity)}] {f.rule}  {f.where}: {f.message}")
        print(f"\n{len(findings)} finding(s)" if findings else "README looks good.")
    return exit_code([f.severity for f in findings], args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
