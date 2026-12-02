import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from last_filter import __version__, cli  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def test_help_lists_every_command(capsys):
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    for name in list(cli.COMMANDS) + ["check"]:
        assert name in out


def test_version(capsys):
    assert cli.main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_unknown_command_is_an_error(capsys):
    assert cli.main(["nope"]) == 2
    assert "unknown command" in capsys.readouterr().err


@pytest.mark.parametrize("command", [c for c in cli.COMMANDS if c not in ("badges",)])
def test_every_subcommand_has_help(command, capsys):
    assert cli.main([command, "--help"]) == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_subcommands_run_the_same_code_as_the_scripts(capsys):
    rc = cli.main(["scan", str(ROOT / "examples" / "vulnerable_shop"), "--brief"])
    out = capsys.readouterr().out
    assert rc == 2 and "admin-no-auth" in out and "high" in out
    assert cli.main(["scan", str(ROOT / "examples" / "fixed_shop"), "--fail-on", "high"]) == 0


def test_fail_on_never_always_exits_zero():
    assert cli.main(["scan", str(ROOT / "examples" / "vulnerable_shop"), "--brief", "--fail-on", "never"]) == 0


def test_check_summarises_every_step(tmp_path, capsys):
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    (tmp_path / "README.md").write_text("# T\n")
    (tmp_path / "app.py").write_text('app.run(debug=True)\n')
    rc = cli.main(["check", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 2
    for step in ("audit", "security scan", "supply chain", "readme check"):
        assert step in out
    assert "HIGH" in out and "== summary" in out


def test_check_without_readme_skips_that_step(tmp_path, capsys):
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    (tmp_path / "a.py").write_text("print(1)\n")
    cli.main(["check", str(tmp_path), "--fail-on", "never"])
    assert "readme check" not in capsys.readouterr().out


def test_module_entry_point():
    r = subprocess.run([sys.executable, "-m", "last_filter", "--version"], capture_output=True, text=True, env={**__import__("os").environ, "PYTHONPATH": str(ROOT / "src")})
    assert r.returncode == 0 and __version__ in r.stdout
