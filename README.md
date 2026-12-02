🇧🇷 **[Ler em português](README.pt-BR.md)** · 🇺🇸 English

# ✨ last-filter — make a GitHub project look professional *and* be safe to publish

> **The last filter before you publish.**

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tests](https://github.com/Ticami/last-filter/actions/workflows/tests.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-green)
![Claude Code](https://img.shields.io/badge/Claude%20Code-skill-D97757)

A [Claude Code](https://claude.com/claude-code) skill — plus plain Python scripts you can run without any AI — that takes a working project and gets it ready for a portfolio:

1. **Audit** the repo for leaked secrets (also in git history), junk files and missing basics.
2. **Security review**: code that skips login on `/admin`, trusts the *price* or the *"payment approved"* sent by the browser, leaves CORS open, ships weak keys…
3. **Supply chain and CI/CD**: lockfiles, unpinned GitHub Actions, risky workflows, Dockerfile/compose mistakes, optional known-vulnerability lookup (OSV.dev).
4. **Probe the running app** for doors that should be closed: `/admin`, `/.env`, `/.git`, `/api/users`, debug consoles.
5. **Capture real screenshots and GIFs** of your app with headless Chrome.
6. **Write the README**: badges, demo, run instructions and a *project-specific* "what to review manually" section.
7. **Maintain the repository**: issue forms, PR template, CONTRIBUTING/SECURITY/CHANGELOG, consistent labels, description/topics/homepage, and a read-only list of stale bot PRs and branches to clean up.

Built after polishing eight real projects by hand: the first thing it would have found was a Telegram bot token hard-coded in a public repository.

## See it work

The repo ships a deliberately insecure demo shop ([`examples/vulnerable_shop`](examples/vulnerable_shop/app.py)) and a fixed version ([`examples/fixed_shop`](examples/fixed_shop/app.py)).

**Static review of the code** — six high-severity findings (and nine medium) in the vulnerable shop, clean after the fix:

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
| App with no login at all | Routes that read/change data (or a Streamlit app on a database) and no authentication anywhere | `no-auth-app` |
| Someone else's data | `GET /orders/<id>` loads a record without checking it belongs to the caller (IDOR) | `idor-no-owner-check` |
| Money logic | Negative/zero amounts, read-then-write on balance/stock/coupons (races), webhook amount not compared | `amount-not-validated`, `race-condition`, `webhook-no-amount-check` |
| Abuse of public endpoints | No rate limit on login/reset/OTP/webhooks, unsafe uploads, path traversal, SSRF, JWT without expiry | `no-rate-limit`, `upload-*`, `path-traversal`, `ssrf`, `jwt-*` |
| CI/CD and containers | Actions not pinned to a SHA, `write-all`, `pull_request_target`, script injection, root containers, secrets in `ENV`, docker socket | `supply_chain.py` |
| Classic mistakes | `debug=True`, SQL by string concatenation, JWT verification off, CORS `*` with credentials, MD5 passwords, no login rate limit | see [the checklist](skills/last-filter/references/security-checklist.md) |
| Exposed files on a live site | `/.env`, `/.git/config`, backups, `/docs`, `/metrics`, missing security headers | `supply_chain.py` | Lockfiles, pinned requirements, GitHub Actions (SHA pinning, `permissions`, `pull_request_target`, script injection), Dockerfile and compose hygiene; `--osv` for known vulnerabilities |
| `manual_review.py` | Generates the project-specific "Limits and what to review manually" README section, updated in place between markers |
| `readme_check.py` | Checks the README itself: broken local links/images, missing alt text, Python/JSON examples that do not parse, missing run section; `--online` for dead links and badges, `--doctest` to run `>>>` examples |
| `community.py` | Creates missing issue forms, PR template, CONTRIBUTING, SECURITY, CHANGELOG and label guide (English or Portuguese), never overwriting |
| `github_meta.py` | `propose` description/topics/homepage, `labels` (creates only missing ones with `--apply`), `stale` bot PRs and branches. Prints commands; changes nothing on its own |
| `probe.py` |

These are heuristics: they find the common holes cheaply, they do not prove an app is secure. [The checklist](skills/last-filter/references/security-checklist.md) also lists what to test by hand (log in as a normal user and try every admin URL; change the id in `/orders/7`).

## Install

### As a Claude Code skill
```bash
git clone https://github.com/Ticami/last-filter.git
cp -r last-filter/skills/last-filter ~/.claude/skills/        # all your projects
# or: cp -r last-filter/skills/last-filter YOUR_PROJECT/.claude/skills/   # one project
```
Then ask Claude: *"polish this repo for my portfolio"* or *"check my project's security"*.

### As a command-line tool
```bash
pip install git+https://github.com/Ticami/last-filter.git
last-filter check .                 # audit + security + supply chain + README, one summary
last-filter audit . --history       # secrets in files and git history
last-filter scan . --fail-on high   # static security review; only high findings fail (CI)
last-filter probe http://127.0.0.1:5000
last-filter manual-review . --lang en --insert README.md
last-filter --help                  # every command
```
For screenshots and GIFs install the extras: `pip install "last-filter[capture] @ git+https://github.com/Ticami/last-filter.git"`.
Every `last-filter <command>` is exactly the script of the same function below, so the CLI and the skill behave identically.

### Or run the scripts directly (no install)
```bash
pip install selenium pillow          # only needed for capture.py
python skills/last-filter/scripts/audit.py . --history
python skills/last-filter/scripts/security_scan.py .
python skills/last-filter/scripts/supply_chain.py .            # add --osv to look up known CVEs (sends package names/versions)
python skills/last-filter/scripts/probe.py http://127.0.0.1:5000
python skills/last-filter/scripts/capture.py capture.json
python skills/last-filter/scripts/terminal_gif.py transcript.txt -o docs/demo.gif
python skills/last-filter/scripts/badges.py .
python skills/last-filter/scripts/manual_review.py . --lang en --insert README.md
python skills/last-filter/scripts/readme_check.py README.md        # --online checks every link and badge
python skills/last-filter/scripts/community.py . --write           # issue forms, PR template, CONTRIBUTING, SECURITY, CHANGELOG
python skills/last-filter/scripts/github_meta.py stale --repo OWNER/REPO
```
Findings are **high / medium / low**. Exit codes: `0` clean · `1` warnings · `2` high. In CI use `--fail-on high` so only high findings fail the build (`--fail-on never` while you are only polishing the README).

## The scripts

| Script | What it does |
|---|---|
| `audit.py` | Secrets (working tree and, with `--history`, every commit), junk files, large files, missing README/LICENSE/.gitignore |
| `security_scan.py` | Static security review of Python/JS/SQL/config |
| `probe.py` | About 30 plain GET requests against a running app: sensitive paths, headers, cookies, CORS. **Only local/private addresses** unless you pass `--i-own-this` |
| `capture.py` | Starts your app, clicks through a flow, saves PNGs and a GIF ([config reference](skills/last-filter/references/capture-config.md)) |
| `terminal_gif.py` | Animates a recorded terminal session for CLIs and games (never invents output) |
| `badges.py` | Detects the stack and prints shields.io badges |

Standard library only, except `capture.py`/`terminal_gif.py` (Pillow, Selenium). READMEs start from [`templates/`](skills/last-filter/templates).

## Responsible use
`probe.py` sends ordinary read requests and refuses non-local addresses by default. Use it only on systems you own or have written permission to test.

## Tests
```bash
pip install -r requirements-dev.txt
python -m pytest -q tests
```
70 tests, including a real-browser end-to-end test of `capture.py` (skipped when Chrome is missing) and a local HTTP server for `probe.py`.

## Roadmap
- More languages in `security_scan` (Go, PHP, Java/Spring)
- Reusable GitHub Action wrapping `audit` and `supply_chain`
- `--fix` mode for the safe cases (`.gitignore`, `git rm --cached`, `permissions:` block)

<!-- last-filter:manual-review:start -->
## Limits and what to review manually

Automated checks (`security_scan`, `supply_chain`, `audit`) are heuristics: they find common mistakes, they do not prove the app is safe. Before exposing this project, test these by hand:

- **Server-side requests.** In every field that makes the server fetch a URL, try `http://127.0.0.1:PORT/`, `http://localhost/` and `http://169.254.169.254/`. They must be refused.
- **Injection.** Put `'`, `"` and `;` in every text field and URL parameter; nothing should error or change behaviour.
- **Live site.** After deploying, run `python probe.py https://your-site --i-own-this` and confirm `/.env`, `/.git`, `/docs` and debug consoles are not reachable.
- **Dependencies.** Run `python supply_chain.py . --osv` (sends package names and versions to OSV.dev) or `pip-audit` / `npm audit` regularly.

Automated result: 0 high, 2 medium, 3 low finding(s) when this section was generated.

Not covered by these tools: your business rules, third-party service configuration (database dashboards, payment provider, cloud permissions), and anything that only appears at run time with real data.
<!-- last-filter:manual-review:end -->

## License
MIT — see [LICENSE](LICENSE). Contributions welcome: open an issue with the vulnerable pattern you want caught.
