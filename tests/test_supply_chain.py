import subprocess

import manual_review
import supply_chain as sc
from common import exit_code


def repo(tmp_path, files):
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    return tmp_path


def rules(tmp_path, files):
    return {f.rule for f in sc.scan(repo(tmp_path, files))}


def test_lockfile_and_unpinned_requirements(tmp_path):
    r = rules(tmp_path, {"package.json": "{}", "requirements.txt": "flask\nrequests==2.0\n"})
    assert {"no-lockfile", "unpinned-requirements", "no-dependency-updates"} <= r


def test_workflow_risks(tmp_path):
    wf = """name: x
on: pull_request_target
permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: someone/action@v1
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.issue.title }}"
      - run: curl https://x.sh | bash
"""
    r = rules(tmp_path, {".github/workflows/x.yml": wf})
    assert {"action-not-pinned", "workflow-permissions", "pull-request-target", "script-injection", "pipe-to-shell"} <= r
    findings = sc.scan(tmp_path)
    assert next(f for f in findings if f.rule == "pull-request-target").severity == "error"


def test_pinned_sha_is_accepted(tmp_path):
    wf = "name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: u\n    steps:\n      - uses: someone/action@" + "a" * 40 + "\n"
    assert "action-not-pinned" not in rules(tmp_path, {".github/workflows/x.yml": wf})


def test_dockerfile_and_compose(tmp_path):
    docker = "FROM python:latest\nENV API_TOKEN=abcdef123456\nADD https://x.example/a.tgz /a\nCOPY .env /app/.env\nCMD [\"python\", \"a.py\"]\n"
    compose = "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
    r = rules(tmp_path, {"Dockerfile": docker, "docker-compose.yml": compose})
    assert {"docker-unpinned-base", "docker-runs-as-root", "docker-secret", "docker-add-url", "docker-copies-secret",
            "compose-privileged", "compose-docker-socket", "compose-db-public", "no-dockerignore"} <= r


def test_good_dockerfile(tmp_path):
    docker = "FROM python:3.12-slim\nRUN useradd -m app\nUSER app\nCMD [\"python\", \"a.py\"]\n"
    r = rules(tmp_path, {"Dockerfile": docker, ".dockerignore": ".git\n"})
    assert not {"docker-runs-as-root", "docker-unpinned-base"} & r


def test_osv_is_opt_in_and_parses_pins(tmp_path):
    root = repo(tmp_path, {"requirements.txt": "flask==0.12\nrequests>=2\n"})
    assert not [f for f in sc.scan(root) if f.rule in ("vulnerable-dependency", "osv")]
    seen = {}

    def fake(deps):
        seen["deps"] = deps
        return {deps[0]: ["GHSA-1", "PYSEC-2"]}

    out = sc.scan(root, osv=True, osv_query_fn=fake)
    assert seen["deps"] == [("PyPI", "flask", "0.12")]
    assert any(f.rule == "vulnerable-dependency" and "GHSA-1" in f.message for f in out)


def test_osv_network_failure_is_not_fatal(tmp_path):
    root = repo(tmp_path, {"requirements.txt": "flask==0.12\n"})

    def boom(deps):
        raise OSError("offline")

    assert any(f.rule == "osv" for f in sc.scan(root, osv=True, osv_query_fn=boom))


def test_fail_on_policy():
    assert exit_code(["warning", "info"], None) == 1
    assert exit_code(["warning"], "high") == 0
    assert exit_code(["error"], "high") == 2
    assert exit_code(["info"], "low") == 2
    assert exit_code(["error"], "never") == 0
    assert exit_code([], None) == 0


def test_manual_review_is_project_specific_and_updates_in_place(tmp_path):
    root = repo(tmp_path, {"app.py": '@app.route("/orders/<int:order_id>")\ndef o(order_id):\n    return jsonify(ORDERS[order_id])\n\n@app.post("/upload")\ndef u():\n    f = request.files["f"]\n    return "ok"\n'})
    block = manual_review.build(root, "en")
    assert "/orders/<int:order_id>" in block and "Uploads" in block and "two different accounts" in block
    other = tmp_path / "other"
    other.mkdir()
    assert "Uploads" not in manual_review.build(repo(other, {"x.py": "print(1)\n"}), "en")
    readme = tmp_path / "README.md"
    readme.write_text("# T\n\nintro\n", encoding="utf-8")
    manual_review.insert(readme, block)
    manual_review.insert(readme, manual_review.build(root, "pt"))
    text = readme.read_text(encoding="utf-8")
    assert text.count(manual_review.START) == 1 and "Limites e o que revisar" in text and "intro" in text
