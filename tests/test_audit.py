import subprocess

import audit

# Synthetic values that only have the SHAPE of real credentials.
FAKE_TELEGRAM = "123456789:" + "AAHq9ZkLm2Pw7Rt4Vx8Ye1Bn6Cd3Fg5Js0U"
FAKE_GITHUB = "ghp_" + "Qw9ErTy7UiOp5AsDf3GhJk1LzXc8VbNm2Ab4"


def git(tmp, *a):
    subprocess.run(["git", "-C", str(tmp), *a], check=True, capture_output=True)


def repo(tmp_path, files):
    git(tmp_path, "init", "-q")
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    git(tmp_path, "add", "-A")
    git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x")
    return tmp_path


def test_detects_telegram_token_and_junk(tmp_path):
    root = repo(tmp_path, {"bot.py": f'TOKEN = "{FAKE_TELEGRAM}"\n', ".idea/misc.xml": "<x/>", "a/__pycache__/m.pyc": "x", "README.md": "# t"})
    kinds = {(f.kind, f.severity) for f in audit.audit(root)}
    assert ("secret", "error") in kinds
    assert ("junk", "warning") in kinds
    assert audit.main([str(root)]) == 2


def test_placeholders_are_not_secrets(tmp_path):
    root = repo(tmp_path, {"c.py": 'api_key = "your-api-key-here-example"\n', "README.md": "x" * 300 + "\n![a](a.png)", "LICENSE": "MIT", ".gitignore": "x"})
    assert [f for f in audit.audit(root) if f.kind == "secret"] == []


def test_history_finds_removed_secret(tmp_path):
    root = repo(tmp_path, {"k.txt": f"x={FAKE_GITHUB}\n", "README.md": "r"})
    (root / "k.txt").write_text("clean\n")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "remove")
    assert not [f for f in audit.audit(root) if f.kind == "secret"]
    assert [f for f in audit.audit(root, history=True) if f.kind == "secret"]


def test_missing_basics_and_env_example_ok(tmp_path):
    root = repo(tmp_path, {".env.example": "TOKEN=\n", "main.py": "print(1)\n"})
    missing = {f.where for f in audit.audit(root) if f.kind == "missing"}
    assert {"README", "LICENSE", ".gitignore"} <= missing
    assert not [f for f in audit.audit(root) if f.kind == "junk"]


def test_clean_repo_exit_zero(tmp_path):
    root = repo(tmp_path, {"README.md": "# Title\n" + "text " * 80 + "\n![demo](docs/demo.gif)", "LICENSE": "MIT", ".gitignore": "x", "a.py": "print(1)\n"})
    assert audit.main([str(root)]) == 0


def test_fake_tokens_in_test_files_are_not_reported_but_real_formats_are(tmp_path):
    root = repo(tmp_path, {
        "frontend/src/test/auth.test.jsx": 'mock({ token: "sch_l_SEGREDO_DE_TESTE_123" })\n',
        "tests/test_bot.py": f'TOKEN = "{FAKE_TELEGRAM}"\n',
        "src/app.py": 'password = "hunter2hunter2"\n',
        "src/ok.py": 'password = "hunter2hunter2"  # last-filter: ignore (documentation example)\n',
        "README.md": "# t",
    })
    found = {(f.where.split(":")[0], f.message.split(" (")[0]) for f in audit.audit(root, history=True) if f.kind == "secret"}
    assert ("src/app.py", "Hard-coded credential") in found
    assert ("tests/test_bot.py", "Telegram bot token") in found  # a real-looking key is reported even in tests
    assert not [w for w, _ in found if w in ("frontend/src/test/auth.test.jsx", "src/ok.py")]
