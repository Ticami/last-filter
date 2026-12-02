# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- `audit`: the generic "hard-coded credential" guess skips test files (real key formats are still reported everywhere); `# last-filter: ignore` silences a reviewed line.

## [0.3.0]

### Added
- `last-filter` command line (`pip install git+https://github.com/Ticami/last-filter.git`): one entry point for every script, plus `last-filter check` with a combined summary.
- Packaging (`pyproject.toml`), `python -m last_filter`, optional `[capture]` extra.

### Added
- `community.py`: creates missing issue forms, PR template, CONTRIBUTING, SECURITY, CHANGELOG and label guide (English and Portuguese).
- `github_meta.py`: proposes description/topics/homepage, plans a consistent label set, and lists stale bot PRs and branches (read-only).
- `readme_check.py`: broken links and images, examples that do not parse, missing sections; optional online link/badge check and doctest.
- `# last-filter: ignore` / `ignore-file` markers to silence reviewed false positives in `security_scan.py`.

## [0.2.0]

### Added
- Logic and access-control checks (`logic_checks.py`): apps without authentication, IDOR, unvalidated amounts, race conditions, rate limits, JWT, uploads, path traversal, SSRF.
- `supply_chain.py`: lockfiles, GitHub Actions, Dockerfile and compose hygiene, opt-in OSV.dev lookup.
- `manual_review.py`: project-specific "what to review manually" README section.
- Severity levels (high / medium / low) and `--fail-on` for CI.

## [0.1.0]

### Added
- `audit.py`, `security_scan.py`, `probe.py`, `capture.py`, `terminal_gif.py`, `badges.py`, README templates and the Claude Code skill.
