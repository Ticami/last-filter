# ✨ repo-polish — make a GitHub project look professional *and* be safe to publish

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tests](https://github.com/Ticami/repo-polish/actions/workflows/tests.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-green)
![Claude Code](https://img.shields.io/badge/Claude%20Code-skill-D97757)

**English** · [Português](README.pt-BR.md)

A [Claude Code](https://claude.com/claude-code) skill — plus plain Python scripts you can run without any AI — that takes a working project and gets it ready for a portfolio:

1. **Audit** the repo for leaked secrets (also in git history), junk files and missing basics.
2. **Security review**: code that skips login on `/admin`, trusts the *price* or the *"payment approved"* sent by the browser, leaves CORS open, ships weak keys…
3. **Probe the running app** for doors that should be closed: `/admin`, `/.env`, `/.git`, `/api/users`, debug consoles.
4. **Capture real screenshots and GIFs** of your app with headless Chrome.
5. **Write the README**: badges, demo, run instructions, honest limits.

Built after polishing eight real projects by hand: the first thing it would have found was a Telegram bot token hard-coded in a public repository.

## See it work

The repo ships a deliberately insecure demo shop ([`examples/vulnerable_shop`](examples/vulnerable_shop/app.py)) and a fixed version ([`examples/fixed_shop`](examples/fixed_shop/app.py)).

**Static review of the code** — four errors in the vulnerable shop, clean after the fix:

![security_scan](docs/scan.gif)

**Probe of the running app** — the same shop answers `/.env`, the Werkzeug debug console and `/admin` to anyone:

![probe](docs/probe.gif)

**Screenshots and GIF generated from a config file** (this one is the Sabor Express app):

![capture](docs/example-sabor-express/demo.gif)

> The GIFs above are produced with the tool's own `terminal_gif.py` and `capture.py` from real runs.

## What it catches

| Problem | How it shows up | Check |
|---|---|---|
| Typing `/admin` opens the panel | Admin-looking route with no login/role check | `admin-no-auth`, `probe` |
| Price, discount, role or `is_admin` come from the request body | `request.json["price"]`, `req.body.total`, `User(**request.json)` | `client-trusted-value`, `mass-assignment` |
| Purchase "approved" from behind the scenes | `/payment/success` marks the order paid; webhook without signature check | `payment-from-url`, `webhook-unsigned` |
| Leaked secrets | Tokens/keys in code **or old commits**, `.env` committed, `VITE_…SECRET` | `audit.py --history`, `secret-in-frontend` |
| Open database rules | Firebase `if true`, Supabase tables without RLS | `firebase-open`, `rls-missing` |
| Classic mistakes | `debug=True`, SQL by string concatenation, JWT verification off, CORS `*` with credentials, MD5 passwords, no login rate limit | see [the checklist](skills/repo-polish/references/security-checklist.md) |
| Exposed files on a live site | `/.env`, `/.git/config`, backups, `/docs`, `/metrics`, missing security headers | `probe.py` |

These are heuristics: they find the common holes cheaply, they do not prove an app is secure. [The checklist](skills/repo-polish/references/security-checklist.md) also lists what to test by hand (log in as a normal user and try every admin URL; change the id in `/orders/7`).

## Install

### As a Claude Code skill
```bash
git clone https://github.com/Ticami/repo-polish.git
cp -r repo-polish/skills/repo-polish ~/.claude/skills/        # all your projects
# or: cp -r repo-polish/skills/repo-polish YOUR_PROJECT/.claude/skills/   # one project
```
Then ask Claude: *"polish this repo for my portfolio"* or *"check my project's security"*.

### As plain scripts (no AI needed)
```bash
pip install selenium pillow          # only needed for capture.py
python skills/repo-polish/scripts/audit.py . --history
python skills/repo-polish/scripts/security_scan.py .
python skills/repo-polish/scripts/probe.py http://127.0.0.1:5000
python skills/repo-polish/scripts/capture.py capture.json
python skills/repo-polish/scripts/terminal_gif.py transcript.txt -o docs/demo.gif
python skills/repo-polish/scripts/badges.py .
```
Exit codes: `0` clean · `1` warnings · `2` errors, so they work in CI too.

## The scripts

| Script | What it does |
|---|---|
| `audit.py` | Secrets (working tree and, with `--history`, every commit), junk files, large files, missing README/LICENSE/.gitignore |
| `security_scan.py` | Static security review of Python/JS/SQL/config |
| `probe.py` | About 30 plain GET requests against a running app: sensitive paths, headers, cookies, CORS. **Only local/private addresses** unless you pass `--i-own-this` |
| `capture.py` | Starts your app, clicks through a flow, saves PNGs and a GIF ([config reference](skills/repo-polish/references/capture-config.md)) |
| `terminal_gif.py` | Animates a recorded terminal session for CLIs and games (never invents output) |
| `badges.py` | Detects the stack and prints shields.io badges |

Standard library only, except `capture.py`/`terminal_gif.py` (Pillow, Selenium). READMEs start from [`templates/`](skills/repo-polish/templates).

## Responsible use
`probe.py` sends ordinary read requests and refuses non-local addresses by default. Use it only on systems you own or have written permission to test.

## Tests
```bash
pip install -r requirements-dev.txt
python -m pytest -q tests
```
19 tests, including a real-browser end-to-end test of `capture.py` (skipped when Chrome is missing) and a local HTTP server for `probe.py`.

## Roadmap
- More languages in `security_scan` (Go, PHP, Java/Spring)
- GitHub Action that runs the audit on every pull request
- `--fix` mode for the safe cases (`.gitignore`, `git rm --cached`)

## License
MIT — see [LICENSE](LICENSE). Contributions welcome: open an issue with the vulnerable pattern you want caught.
