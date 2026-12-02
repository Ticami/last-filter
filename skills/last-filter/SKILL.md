---
name: last-filter
description: Make a GitHub project presentable and safe to publish. Audits for leaked secrets and junk files, reviews security (unprotected /admin routes, prices or payment approval trusted from the browser, open CORS, weak keys), probes a running app for exposed paths, captures real screenshots and GIFs of the app, and writes a README with badges, a demo and clear run instructions. Use when asked to "polish", "prepare for portfolio", "improve the README", "add a demo GIF", "check my project's security" or "make this repo look professional".
---

# last-filter

Turn a working project into a repository a recruiter or a stranger can understand in 30 seconds **and** trust. Work in this order; each step has a script in `scripts/` (Python 3.9+, run from the project root).

If `last-filter` is installed (`pip install git+https://github.com/Ticami/last-filter.git`), prefer it: `last-filter check .` runs the audit, security scan, supply-chain check and README check with one summary, and every `last-filter <command>` equals the script of the same function (`audit`, `scan`, `supply-chain`, `probe`, `readme-check`, `manual-review`, `community`, `meta`, `capture`, `gif`, `badges`). Otherwise run the scripts below directly.

Never push, force-push, delete or rename anything on the user's GitHub unless they ask for it. Commits and pushes carry no tool attribution unless the user wants it.

## 1. Audit the repository (secrets, junk, basics)

```bash
python <skill>/scripts/audit.py . --history
```

- **A secret in the code or history is the top priority.** Tell the user to **revoke it at the provider first** (removing it from git does not make it safe). Then move it to an environment variable plus a `.env.example`, add `.env` to `.gitignore`, and offer to rewrite history (`git filter-branch`/`git filter-repo`) and force-push only with explicit permission.
- Untrack junk (`git rm -r --cached .idea __pycache__ ...`) and extend `.gitignore`.
- Add a `LICENSE` (ask which; MIT is the usual default for portfolios) and a `requirements.txt`/`package.json` if dependencies are not declared.

## 2. Security review

Static review of the code:

```bash
python <skill>/scripts/security_scan.py . 
```

Then, if the app can run locally, probe the **running** app (local/private addresses only; any other target needs `--i-own-this` and the owner's permission):

```bash
python <skill>/scripts/probe.py http://127.0.0.1:5000
```

Then the supply chain and CI/CD hygiene (lockfiles, GitHub Actions pinning and permissions, Dockerfile/compose). `--osv` additionally sends pinned package names and versions to the public OSV.dev API to list known vulnerabilities: **ask the user before using it**.

```bash
python <skill>/scripts/supply_chain.py .
```

Findings have levels **high / medium / low**. Fix every `high` before publishing and explain each `medium`. Use `--fail-on high` in CI (only high findings fail the build) or `--fail-on never` while only polishing the README. Read `references/security-checklist.md` for the reasoning behind each rule and how to fix it properly. The scanner covers, among others: unprotected admin routes, apps with no authentication at all, IDOR (loading by id without an ownership check), unvalidated amounts/quantities, race conditions on balance/stock/coupons, missing rate limits on login/reset/OTP/webhooks, JWT without expiry or with hard-coded secrets, unsafe uploads, path traversal and SSRF. Key points to check by hand because tools miss them:

- **Authorization on the server for every route.** Hiding the `/admin` link is not protection; the route must reject non-admins. Check *object-level* access too: can user A open `/orders/7` that belongs to user B?
- **The server decides money and permissions.** Price, discount, total, role and "paid" must come from the database, never from the request body. Mark an order paid only from a **signed webhook** (or by re-fetching the payment from the provider server-side), never from a "success" URL the browser can visit.
- **Secrets stay on the server.** Variables with `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_` prefixes are shipped to every visitor.
- Login has rate limiting and lockout; passwords use argon2id/bcrypt; cookies are `HttpOnly`, `Secure`, `SameSite`; CSRF protection is on; debug mode is off in production.

If the user is learning, say plainly which issues were real and which were false positives; do not hide findings to make the report look clean. A reviewed false positive can be silenced with `# last-filter: ignore (reason)` on the line (or the line above), or `# last-filter: ignore-file`; never use it to hide a real problem.

## 3. Capture real visuals

Everything shown in the README must come from the real app with **fictional demo data** (never real customers, patients or credentials).

1. Seed demo data if the app is empty (fake names, round numbers).
2. Write a small `capture.json` (see `references/capture-config.md` and `examples/`) and run:
   ```bash
   pip install selenium pillow
   python <skill>/scripts/capture.py capture.json
   ```
   This starts the app, fills forms, clicks through the main flow, saves PNGs to `docs/` and builds `docs/demo.gif`.
3. **Look at every image** before using it (crop problems, empty states, errors, personal data, a blank canvas). Fix the app or the config, not the picture.
4. For command-line tools and games, record a real run, paste the transcript into a text file and use `scripts/terminal_gif.py` (it animates your transcript; it never invents output).

Keep GIFs under about 1.5 MB (fewer frames, `--width 860`). Put images in `docs/`.

## 4. Write the README

Start from `templates/README.template.md` (English) or `templates/README.pt-BR.template.md`. Fill it with facts from the code, not guesses:

- Title with one emoji at most, a one-sentence value proposition, badges (`python scripts/badges.py .` detects the stack).
- The demo GIF immediately below the intro.
- A short feature list, a table of screenshots, **how to run in 3-4 commands**, configuration (env vars), project structure, tests (only if they exist), license.
- Honest limits: run `python <skill>/scripts/manual_review.py . --lang en --insert README.md` (use `--lang pt` for the Portuguese README). It writes a "Limits and what to review manually" section specific to this project (e.g. "swap ids on `/orders/<id>` between two accounts", "try uploading a `.html`), between markers so re-running updates it in place. Do not replace it with a generic disclaimer.

Do not claim features, versions or numbers you did not verify. Run the install/run commands yourself once to be sure they work.

## 5. Community files, settings and housekeeping

```bash
python <skill>/scripts/community.py .                 # what is missing: issue forms, PR template, CONTRIBUTING, SECURITY, CHANGELOG, label guide
python <skill>/scripts/community.py . --write --lang en   # create the missing ones (never overwrites; add --lang pt for Portuguese)
python <skill>/scripts/readme_check.py README.md      # broken links/images, examples that do not parse, missing sections (--online checks every URL and badge)
python <skill>/scripts/github_meta.py propose .       # description, topics and homepage to set, plus the `gh repo edit` command
python <skill>/scripts/github_meta.py labels . --repo OWNER/REPO            # dry run of a consistent label set
python <skill>/scripts/github_meta.py stale --repo OWNER/REPO --days 60     # stale bot PRs and branches, with the commands to clean them
```

Edit the generated files (security scope, test command) before committing. **`propose`, `stale` and `labels` change nothing**: they print what to do. Closing PRs, deleting branches, applying `gh repo edit` and `labels --apply` (which only creates missing labels) are the repository owner's decisions: show the plan and let the user approve each one. Pinning the repository on the profile has no API; the user does it by hand.

## Final report

Summarise in plain language: what was found and fixed, what the user must do themselves (revoke tokens, pin repos, choose a license), what you deliberately did not touch, and what was not verified.
