#!/usr/bin/env python3
"""Repository metadata, labels and housekeeping through the GitHub CLI (`gh`). Read-only unless you say otherwise.

    python github_meta.py propose [PATH]            # description, topics, homepage: what to set (and the command)
    python github_meta.py stale   [--repo O/R] [--days 60] [--json]   # stale bot PRs and branches, with the commands to clean up
    python github_meta.py labels  [PATH] [--repo O/R] [--apply]       # consistent label set (dry run unless --apply)

Nothing here closes a PR, deletes a branch or edits settings on its own: `propose` and `stale` print the commands for the
repository owner to review and run; `labels --apply` only CREATES missing labels (it never edits or deletes any).
Needs `gh auth login`. Requests go to api.github.com for the repository you name, nothing else.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import badges  # noqa: E402
import community  # noqa: E402
from common import utf8_output  # noqa: E402

BOT_PREFIXES = ("dependabot/", "renovate/")
KIND_LABELS = {
    "bug": ("d73a4a", "Something is broken"),
    "enhancement": ("a2eeef", "New capability or improvement"),
    "documentation": ("0075ca", "Documentation-only work"),
    "dependencies": ("0366d6", "Dependency updates, including bot PRs"),
    "question": ("d876e3", "Usage question (point to the docs first)"),
    "good first issue": ("7057ff", "Small, well-defined starter task"),
    "help wanted": ("008672", "Outside contributions welcome"),
    "breaking-change": ("b60205", "Breaks existing users"),
    "duplicate": ("cfd3d7", "Already reported (link the original)"),
    "invalid": ("e4e669", "Not a valid report (explain why)"),
    "wontfix": ("ffffff", "Will not be worked on (explain why)"),
}
TOPIC_OF = {"python": "python", "flask": "flask", "django": "django", "fastapi": "fastapi", "streamlit": "streamlit", "pytest": "pytest",
            "node": "nodejs", "express": "express", "react": "react", "vue": "vue", "vite": "vite", "typescript": "typescript",
            "javascript": "javascript", "java": "java", "go": "golang", "rust": "rust", "docker": "docker", "postgres": "postgresql",
            "sqlite": "sqlite", "selenium": "selenium"}


class GhError(RuntimeError):
    pass


def run_gh(*args: str) -> str:
    try:
        r = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    except FileNotFoundError:
        raise GhError("GitHub CLI (`gh`) not found. Install it from https://cli.github.com and run `gh auth login`.") from None
    if r.returncode != 0:
        raise GhError((r.stderr or r.stdout).strip() or f"gh {' '.join(args)} failed")
    return r.stdout


def api_list(gh, path: str) -> list:
    out = gh("api", "--paginate", path)
    out = out.strip()
    if not out:
        return []
    # --paginate prints one JSON array per page; join them
    parts = re.split(r"(?<=\])\s*(?=\[)", out)
    items: list = []
    for p in parts:
        items += json.loads(p)
    return items


# ------------------------------------------------------------------------------------------------ propose
def first_paragraph(readme: str) -> str:
    for block in re.split(r"\n\s*\n", readme):
        b = block.strip()
        if not b or b.startswith(("#", "![", "[![", "<", "|", "```", ">", "---", "- ", "* ")):
            continue
        text = re.sub(r"!\[[^\]]*\]\([^)]*\)|\[!\[.*?\]\(.*?\)\]\(.*?\)", "", b)
        text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
        text = re.sub(r"[*_`]+", "", text).replace("\n", " ").strip()
        if len(text) > 20:
            return text
    return ""


def shorten(text: str, limit: int = 160) -> str:
    if len(text) <= limit:
        return text
    cut = re.split(r"(?<=[.!?])\s", text)[0]
    if 20 < len(cut) <= limit:
        return cut
    return text[: limit - 1].rsplit(" ", 1)[0].rstrip(",;:") + "…"


def find_homepage(readme: str) -> str:
    for m in re.finditer(r"\[(Documentation|Docs|Website|Demo|Site|Documentação|Demonstração)\]\((https?://[^)\s]+)\)", readme, re.I):
        return m.group(2)
    return ""


def propose(root: Path) -> dict:
    readme_path = next((p for p in sorted(root.glob("README*")) if p.is_file()), None)
    readme = readme_path.read_text(encoding="utf-8", errors="replace") if readme_path else ""
    topics = []
    for k in badges.detect(root):
        t = TOPIC_OF.get(k)
        if t and t not in topics:
            topics.append(t)
    return {"description": shorten(first_paragraph(readme)), "topics": topics[:12], "homepage": find_homepage(readme)}


def propose_command(repo: str, p: dict) -> str:
    cmd = f'gh repo edit {repo}'
    if p["description"]:
        cmd += ' --description "' + p["description"].replace('"', '\\"') + '"'
    if p["homepage"]:
        cmd += f' --homepage {p["homepage"]}'
    if p["topics"]:
        cmd += " --add-topic " + ",".join(p["topics"])
    return cmd


# ------------------------------------------------------------------------------------------------ stale
def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def is_bot_pr(pr: dict) -> bool:
    user = pr.get("user") or {}
    return user.get("type") == "Bot" or str(user.get("login", "")).endswith("[bot]") or str((pr.get("head") or {}).get("ref", "")).startswith(BOT_PREFIXES)


def _norm_title(title: str) -> str:
    return re.sub(r"\d+(?:\.\d+)+\S*|[0-9a-f]{7,40}", "X", title.lower()).strip()


def stale_report(repo: str, days: int = 60, gh=None, now: datetime | None = None) -> dict:
    gh = gh or run_gh
    now = now or datetime.now(timezone.utc)
    limit = now - timedelta(days=days)
    info = json.loads(gh("api", f"repos/{repo}"))
    default = info["default_branch"]
    prs = api_list(gh, f"repos/{repo}/pulls?state=open&per_page=100")
    bot_prs = [p for p in prs if is_bot_pr(p)]
    groups: dict[str, list] = {}
    for p in sorted(bot_prs, key=lambda p: p["updated_at"], reverse=True):
        groups.setdefault(_norm_title(p["title"]), []).append(p)
    pr_rows = []
    for g in groups.values():
        newest = g[0]
        for p in g:
            old = _parse(p["updated_at"]) < limit
            superseded = p is not newest
            if old or superseded:
                pr_rows.append({"number": p["number"], "title": p["title"], "branch": p["head"]["ref"], "updated": p["updated_at"][:10],
                                "reason": f"superseded by #{newest['number']}" if superseded else f"no activity for {days}+ days"})
    open_branches = {p["head"]["ref"] for p in prs}
    branches = api_list(gh, f"repos/{repo}/branches?per_page=100")
    branch_rows = []
    for b in branches[:150]:
        name = b["name"]
        if name == default or b.get("protected") or name in open_branches:
            continue
        cmp_ = json.loads(gh("api", f"repos/{repo}/compare/{default}...{name}"))
        last = _parse(json.loads(gh("api", f"repos/{repo}/commits/{b['commit']['sha']}"))["commit"]["committer"]["date"])
        ahead = cmp_.get("ahead_by", 0)
        is_bot = name.startswith(BOT_PREFIXES)
        if ahead == 0:
            reason = "already merged into the default branch (nothing unique on it)"
        elif is_bot and last < limit:
            reason = f"bot branch, no commits for {days}+ days, no open PR"
        elif last < limit:
            reason = f"{ahead} unmerged commit(s), no activity for {days}+ days: review before deleting"
        else:
            continue
        branch_rows.append({"name": name, "ahead": ahead, "last_commit": last.date().isoformat(), "reason": reason, "needs_review": ahead > 0 and not is_bot})
    return {"repo": repo, "default_branch": default, "days": days, "prs": pr_rows, "branches": branch_rows}


def stale_markdown(rep: dict) -> str:
    r = rep["repo"]
    out = [f"# Stale pull requests and branches in `{r}`", "", f"Generated read-only (cutoff: {rep['days']} days). **Nothing was changed.** The commands below are for the maintainer to review and run.", ""]
    out.append("## Bot pull requests to close")
    if rep["prs"]:
        out += ["| PR | Title | Last update | Why |", "|---|---|---|---|"]
        out += [f"| [#{p['number']}](https://github.com/{r}/pull/{p['number']}) | {p['title']} | {p['updated']} | {p['reason']} |" for p in rep["prs"]]
        out += ["", "```bash"] + [f'gh pr close {p["number"]} --repo {r} --comment "Closing: {p["reason"]}."' for p in rep["prs"]] + ["```"]
    else:
        out.append("None.")
    out += ["", "## Branches to delete"]
    if rep["branches"]:
        out += ["| Branch | Unmerged commits | Last commit | Why |", "|---|---|---|---|"]
        out += [f"| `{b['name']}` | {b['ahead']} | {b['last_commit']} | {b['reason']} |" for b in rep["branches"]]
        safe = [b for b in rep["branches"] if not b["needs_review"]]
        review = [b for b in rep["branches"] if b["needs_review"]]
        if safe:
            out += ["", "Safe to delete (merged or bot-only):", "```bash"] + [f"git push origin --delete {b['name']}" for b in safe] + ["```"]
        if review:
            out += ["", "Review first (they hold commits that are not on the default branch):", "```bash"] + [f"# git push origin --delete {b['name']}" for b in review] + ["```"]
    else:
        out.append("None.")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------------------------------ labels
def desired_labels(root: Path) -> dict[str, tuple[str, str]]:
    labels = dict(KIND_LABELS)
    areas = ["docs", "testing", "ci"] + [a.split(":")[1].strip("`") for a in re.findall(r"`area:[^`]+`", community.detect_areas(root))]
    for a in areas:
        labels[f"area:{a}"] = ("c5def5", f"Related to {a}")
    return labels


def labels_plan(root: Path, repo: str, gh=None) -> tuple[list[str], dict]:
    gh = gh or run_gh
    want = desired_labels(root)
    existing = {l["name"].lower() for l in json.loads(gh("label", "list", "--repo", repo, "--limit", "200", "--json", "name"))}
    return [n for n in want if n.lower() not in existing], want


def main(argv: list[str] | None = None) -> int:
    utf8_output()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("propose")
    p1.add_argument("path", nargs="?", default=".")
    p1.add_argument("--repo")
    p2 = sub.add_parser("stale")
    p2.add_argument("--repo")
    p2.add_argument("--days", type=int, default=60)
    p2.add_argument("--json", action="store_true")
    p3 = sub.add_parser("labels")
    p3.add_argument("path", nargs="?", default=".")
    p3.add_argument("--repo")
    p3.add_argument("--apply", action="store_true", help="create the missing labels (never edits or deletes)")
    args = ap.parse_args(argv)
    root = Path(getattr(args, "path", ".")).resolve()
    repo = args.repo or community.detect_repo(root)
    try:
        if args.cmd == "propose":
            p = propose(root)
            print(f"Description: {p['description'] or '(none found: write one sentence about what it does)'}")
            print(f"Topics:      {', '.join(p['topics']) or '(none detected)'}")
            print(f"Homepage:    {p['homepage'] or '(none: add your docs/demo URL)'}")
            if repo != "OWNER/REPO":
                try:
                    cur = json.loads(run_gh("api", f"repos/{repo}"))
                    print(f"\nCurrently on GitHub: description={cur.get('description')!r} homepage={cur.get('homepage')!r} topics={cur.get('topics')}")
                except GhError as e:
                    print(f"\n(could not read current settings: {e})")
            print("\nFor the repository owner to run after reviewing:\n  " + propose_command(repo, p))
        elif args.cmd == "stale":
            if repo == "OWNER/REPO":
                print("Pass --repo OWNER/REPO (no GitHub remote found).", file=sys.stderr)
                return 2
            rep = stale_report(repo, args.days)
            print(json.dumps(rep, indent=2) if args.json else stale_markdown(rep))
        else:
            missing, want = labels_plan(root, repo)
            if not missing:
                print("All recommended labels already exist.")
            for n in missing:
                print(f"  {'creating' if args.apply else 'would create'} {n}")
                if args.apply:
                    color, desc = want[n]
                    run_gh("label", "create", n, "--repo", repo, "--color", color, "--description", desc)
            if missing and not args.apply:
                print("\nDry run. Re-run with --apply to create them (existing labels are never changed).")
    except GhError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
