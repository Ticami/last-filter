"""`last-filter` command line: one entry point for every check and generator.

    last-filter check .                  # audit + security + supply chain + README, one summary
    last-filter audit . --history        # secrets in files and git history, junk files, missing basics
    last-filter scan .                   # static security review
    last-filter supply-chain . [--osv]   # lockfiles, GitHub Actions, Docker
    last-filter probe http://127.0.0.1:5000
    last-filter readme-check README.md [--online]
    last-filter manual-review . --lang en --insert README.md
    last-filter community . --write
    last-filter meta propose|labels|stale ...
    last-filter capture capture.json | gif transcript.txt | badges .

Every subcommand is the same tool as the matching script in skills/last-filter/scripts, so the Claude Code skill and
the CLI always behave identically.
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

from . import __version__

COMMANDS: dict[str, tuple[str, str]] = {
    "audit": ("audit", "secrets (files + git history), junk files, missing README/LICENSE/.gitignore"),
    "scan": ("security_scan", "static security review (auth, IDOR, payments, uploads, SSRF, JWT...)"),
    "supply-chain": ("supply_chain", "lockfiles, GitHub Actions, Dockerfile/compose; --osv for known CVEs"),
    "probe": ("probe", "black-box check of a running app you own (exposed paths, headers, CORS)"),
    "readme-check": ("readme_check", "broken links/images, examples that do not parse, missing sections"),
    "manual-review": ("manual_review", "project-specific 'what to review manually' README section"),
    "community": ("community", "create missing issue forms, PR template, CONTRIBUTING, SECURITY, CHANGELOG"),
    "meta": ("github_meta", "propose description/topics, labels plan, stale bot PRs and branches"),
    "capture": ("capture", "start an app, photograph its screens, build a GIF"),
    "gif": ("terminal_gif", "animate a recorded terminal session into a GIF"),
    "badges": ("badges", "detect the stack and print shields.io badges"),
}


def _load(module: str):
    """Import a script module. The scripts import each other by plain name, so their folder goes on sys.path."""
    try:
        import last_filter._scripts as scripts

        folder = str(Path(scripts.__file__).resolve().parent)
    except ImportError:  # running straight from a git checkout (src/ on the path, package not installed)
        folder = str(Path(__file__).resolve().parents[2] / "skills" / "last-filter" / "scripts")
    if folder not in sys.path:
        sys.path.insert(0, folder)
    return importlib.import_module(module)


def _usage() -> str:
    width = max(len(c) for c in COMMANDS)
    lines = [f"last-filter {__version__}: the last filter before you publish.", "", "usage: last-filter <command> [options]", "", "commands:",
             f"  {'check':<{width}}  run audit + scan + supply-chain + readme-check and print one summary"]
    lines += [f"  {name:<{width}}  {desc}" for name, (_, desc) in COMMANDS.items()]
    lines += ["", "Run `last-filter <command> --help` for the options of each command.",
              "Exit codes: 0 clean, 1 warnings, 2 high-severity findings (use --fail-on high|medium|low|never to choose)."]
    return "\n".join(lines)


def check(argv: list[str]) -> int:
    """Run the four read-only checks on a project and summarise them."""
    import argparse

    ap = argparse.ArgumentParser(prog="last-filter check", description=check.__doc__)
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--history", action="store_true", help="also scan every commit for secrets")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "never"])
    args = ap.parse_args(argv)
    root = Path(args.path).resolve()
    extra = ["--fail-on", args.fail_on] if args.fail_on else []
    steps = [
        ("audit", "audit", [str(root)] + (["--history"] if args.history else []) + extra),
        ("security scan", "security_scan", [str(root), "--brief"] + extra),
        ("supply chain", "supply_chain", [str(root), "--brief"] + extra),
    ]
    readme = next((p for p in sorted(root.glob("README*")) if p.is_file()), None)
    if readme:
        steps.append(("readme check", "readme_check", [str(readme)] + extra))
    results = []
    for title, module, argv_ in steps:
        print(f"\n== {title} " + "=" * (60 - len(title)))
        sys.stdout.flush()
        try:
            rc = _load(module).main(argv_)
        except SystemExit as e:
            rc = int(e.code or 0)
        results.append((title, rc))
    print("\n== summary " + "=" * 51)
    label = {0: "ok", 1: "warnings", 2: "HIGH"}
    for title, rc in results:
        print(f"  {title:<14} {label.get(rc, rc)}")
    return max(rc for _, rc in results)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print(_usage())
        return 0
    if args[0] in ("-V", "--version", "version"):
        print(f"last-filter {__version__}")
        return 0
    cmd, rest = args[0], args[1:]
    if cmd == "check":
        return check(rest)
    if cmd not in COMMANDS:
        print(f"last-filter: unknown command {cmd!r}\n\n{_usage()}", file=sys.stderr)
        return 2
    try:
        return int(_load(COMMANDS[cmd][0]).main(rest) or 0)
    except SystemExit as e:  # argparse --help / errors
        return int(e.code or 0) if not isinstance(e.code, str) else 2


if __name__ == "__main__":
    sys.exit(main())
