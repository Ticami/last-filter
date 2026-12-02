"""Shared helpers: severity levels and exit-code policy for every last-filter script."""
from __future__ import annotations

import argparse
import sys

# Internal severities keep their historical names; users see high / medium / low.
LEVEL_OF = {"error": "high", "warning": "medium", "info": "low"}
RANK = {"low": 1, "medium": 2, "high": 3}


def level(severity: str) -> str:
    return LEVEL_OF.get(severity, "medium")


def add_fail_on(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--fail-on",
        choices=["high", "medium", "low", "never"],
        help="exit with code 2 only when a finding of this level or above exists (default: 2 for high, 1 for medium/low). "
        "Use `--fail-on high` in CI so warnings never block, or `never` while you are only polishing the README.",
    )


def exit_code(severities: list[str], fail_on: str | None) -> int:
    levels = [level(s) for s in severities]
    if fail_on is None:  # legacy behaviour: 2 = any high, 1 = any other finding that is not just a suggestion
        if "high" in levels:
            return 2
        return 1 if "medium" in levels else 0
    if fail_on == "never":
        return 0
    threshold = RANK[fail_on]
    return 2 if any(RANK[l] >= threshold for l in levels) else 0


def utf8_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
