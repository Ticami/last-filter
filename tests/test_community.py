import json
import subprocess
from datetime import datetime, timezone

import community
import github_meta as gm
import readme_check as rc


# ------------------------------------------------------------------ community
def test_write_missing_files_without_overwriting(tmp_path):
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "remote", "add", "origin", "https://github.com/acme/widget.git"], check=True)
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "SECURITY.md").write_text("mine")
    written = community.write_missing(tmp_path, "en")
    assert "SECURITY.md" not in written and "CONTRIBUTING.md" in written
    assert (tmp_path / "SECURITY.md").read_text() == "mine"
    assert "npm test" in (tmp_path / "CONTRIBUTING.md").read_text()
    assert "acme/widget" in (tmp_path / ".github/ISSUE_TEMPLATE/config.yml").read_text()
    assert "{{" not in (tmp_path / "CONTRIBUTING.md").read_text()
    assert community.write_missing(tmp_path, "en") == []  # idempotent


def test_portuguese_templates_and_force(tmp_path):
    community.write_missing(tmp_path, "pt")
    assert "Relato de bug" in (tmp_path / ".github/ISSUE_TEMPLATE/bug.yml").read_text(encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text("x")
    assert "CHANGELOG.md" in community.write_missing(tmp_path, "en", force=True)


def test_templates_are_valid_yaml_like_and_complete():
    for lang in ("en", "pt"):
        assert set(community.T[lang]) == set(community.FILES)
        for f in community.FILES:
            assert community.T[lang][f].strip()


# ------------------------------------------------------------------ github_meta
def test_propose_description_topics_homepage(tmp_path):
    (tmp_path / "README.md").write_text("# T\n\n![b](x.svg)\n\n**Great tool** that does `things` for [people](http://x). It also does more stuff here.\n\n[Documentation](https://docs.example.com) · more\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask\n")
    p = gm.propose(tmp_path)
    assert p["description"].startswith("Great tool that does things for people.")
    assert "flask" in p["topics"] and p["homepage"] == "https://docs.example.com"
    assert "gh repo edit acme/w" in gm.propose_command("acme/w", p)


def make_gh(prs, branches, compares, commits):
    def gh(*args):
        path = args[-1]
        if path.endswith("repos/o/r"):
            return json.dumps({"default_branch": "main"})
        if "/pulls" in path:
            return json.dumps(prs)
        if "/branches" in path:
            return json.dumps(branches)
        if "/compare/" in path:
            return json.dumps({"ahead_by": compares[path.split("...")[1]]})
        if "/commits/" in path:
            return json.dumps({"commit": {"committer": {"date": commits[path.split("/")[-1]]}}})
        raise AssertionError(path)
    return gh


def test_stale_report_finds_bot_prs_and_branches_but_changes_nothing():
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    pr = lambda n, title, ref, upd, bot=True: {"number": n, "title": title, "updated_at": upd, "head": {"ref": ref}, "user": {"login": "dependabot[bot]" if bot else "ana", "type": "Bot" if bot else "User"}}  # noqa: E731
    prs = [pr(1, "Bump flask from 2.0.0 to 2.1.0", "dependabot/pip/flask-2.1", "2026-08-01T00:00:00Z"),
           pr(2, "Bump flask from 2.1.0 to 3.0.0", "dependabot/pip/flask-3.0", "2026-11-28T00:00:00Z"),
           pr(3, "Fix typo", "fix-typo", "2026-01-01T00:00:00Z", bot=False)]
    branches = [{"name": "main", "commit": {"sha": "m"}, "protected": True},
                {"name": "dependabot/pip/old", "commit": {"sha": "b1"}, "protected": False},
                {"name": "merged-feature", "commit": {"sha": "b2"}, "protected": False},
                {"name": "wip-idea", "commit": {"sha": "b3"}, "protected": False},
                {"name": "fresh", "commit": {"sha": "b4"}, "protected": False},
                {"name": "fix-typo", "commit": {"sha": "b5"}, "protected": False}]
    compares = {"dependabot/pip/old": 2, "merged-feature": 0, "wip-idea": 5, "fresh": 1, "fix-typo": 1}
    commits = {"b1": "2026-06-01T00:00:00Z", "b2": "2026-10-01T00:00:00Z", "b3": "2026-05-01T00:00:00Z", "b4": "2026-11-30T00:00:00Z", "b5": "2026-01-01T00:00:00Z"}
    rep = gm.stale_report("o/r", 60, gh=make_gh(prs, branches, compares, commits), now=now)
    assert [p["number"] for p in rep["prs"]] == [1]  # #3 is not a bot PR, #2 is the newest
    assert "superseded by #2" in rep["prs"][0]["reason"]
    names = {b["name"]: b for b in rep["branches"]}
    assert set(names) == {"dependabot/pip/old", "merged-feature", "wip-idea"}  # main protected, fresh recent, fix-typo has an open PR
    assert names["wip-idea"]["needs_review"] and not names["merged-feature"]["needs_review"]
    md = gm.stale_markdown(rep)
    assert "Nothing was changed" in md and "gh pr close 1" in md
    assert "git push origin --delete merged-feature" in md and "# git push origin --delete wip-idea" in md


def test_labels_plan_only_creates_missing(tmp_path):
    gh = lambda *a: json.dumps([{"name": "bug"}, {"name": "Documentation"}])  # noqa: E731
    missing, want = gm.labels_plan(tmp_path, "o/r", gh=gh)
    assert "bug" not in missing and "documentation" not in missing and "enhancement" in missing and "area:ci" in missing


def test_gh_missing_is_reported_cleanly(monkeypatch, capsys):
    def boom(*a):
        raise gm.GhError("no gh")

    monkeypatch.setattr(gm, "run_gh", boom)
    assert gm.main(["stale", "--repo", "o/r"]) == 2
    assert "no gh" in capsys.readouterr().err


# ------------------------------------------------------------------ readme_check
def test_readme_checks(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/ok.png").write_bytes(b"x")
    md = ("# T\n\n" + "words " * 130 + "\n\n![ok](docs/ok.png)\n![](docs/ok.png)\n![gone](docs/missing.png)\n[guide](GUIDE.md)\n\n"
          "## Install\n\n```python\nprint('a'\n```\n\n```json\n{bad}\n```\n\n```python\nprint('fine')\n```\n\nMIT license\n")
    (tmp_path / "README.md").write_text(md)
    f = {(x.rule) for x in rc.check_offline(tmp_path / "README.md")}
    assert {"broken-local-link", "example-does-not-parse", "image-no-alt"} <= f
    assert "no-run-section" not in f and "no-image" not in f
    broken = [x for x in rc.check_offline(tmp_path / "README.md") if x.rule == "broken-local-link"]
    assert len(broken) == 2


def test_readme_online_and_doctest(tmp_path):
    (tmp_path / "README.md").write_text("# T\n\n[a](https://ok.example) [b](https://gone.example) [c](https://blocked.example) ![x](https://img.example/b.svg)\n\n>>> 1 + 1\n2\n>>> 2 + 2\n5\n")
    status = {"https://ok.example": 200, "https://gone.example": 404, "https://blocked.example": 403, "https://img.example/b.svg": 0}
    out = rc.check_online(tmp_path / "README.md", fetch=lambda u: status[u])
    assert sorted(f.message.split()[0] for f in out) == ["https://gone.example", "https://img.example/b.svg"]
    assert rc.check_doctest(tmp_path / "README.md")[0].rule == "doctest-failed"


def test_cli_exit_codes(tmp_path):
    (tmp_path / "README.md").write_text("# T\n")
    assert rc.main([str(tmp_path / "README.md")]) == 1
    assert rc.main([str(tmp_path / "README.md"), "--fail-on", "high"]) == 0
