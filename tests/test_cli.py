from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from tool_policy_test import __version__
from tool_policy_test.cli import main

from .conftest import FIXTURES
from .test_diff import BASE, repo  # noqa: F401 - fixture


def test_run(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["run", str(FIXTURES / "roles.policytest.toml")]) == 0
    assert capsys.readouterr().out.startswith("ok ")
    assert main(["run", str(FIXTURES / "roles.policytest.toml"), str(FIXTURES / "failing.policytest.toml")]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "2 expectation(s) failed" in out and "wrong on purpose" in out


def test_run_invalid_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "x.policytest.toml"
    bad.write_text("policy = ")
    assert main(["run", str(bad)]) == 2
    assert "error: " in capsys.readouterr().err


def write(tmp_path: Path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_diff_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = write(tmp_path, "old.toml", BASE)
    same = write(tmp_path, "same.toml", BASE)
    assert main(["diff", old, same]) == 0
    assert "no permission changes" in capsys.readouterr().out

    wider = write(tmp_path, "wider.toml", BASE.replace('deny = ["delete_user"]', "deny = []"))
    assert main(["diff", old, wider]) == 1
    captured = capsys.readouterr()
    assert "+ admin may now call delete_user" in captured.out and "widened" in captured.err
    assert main(["diff", old, wider, "--allow-widen"]) == 0

    narrower = write(tmp_path, "narrow.toml", BASE.replace('allow = ["get_*", "export_csv"]', 'allow = ["get_*"]'))
    assert main(["diff", old, narrower]) == 0
    assert "- auditor can no longer call export_csv" in capsys.readouterr().out


def test_diff_incomplete_note(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    text = 'version = 1\n[roles.a]\nallow = ["get_*"]\n'
    a, b = write(tmp_path, "a.toml", text), write(tmp_path, "b.toml", text)
    assert main(["diff", a, b]) == 0
    assert "wildcard patterns may cover tools" in capsys.readouterr().out


def test_diff_git_base(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:  # noqa: F811
    target = repo / "tool-rbac.toml"
    target.write_text(BASE.replace('deny = ["delete_user"]', "deny = []"), encoding="utf-8")
    assert main(["diff", "--git-base", "HEAD", str(target)]) == 1
    assert "compared HEAD:" in capsys.readouterr().out


def test_diff_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, "p.toml", BASE)
    assert main(["diff", path]) == 2
    assert main(["diff", "--git-base", "HEAD", path, path]) == 2
    assert main(["diff", str(tmp_path / "missing.toml"), path]) == 2
    assert capsys.readouterr().err.count("error: ") == 3


def test_version_and_module_entry(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out
    result = subprocess.run(
        [sys.executable, "-m", "tool_policy_test", "run", str(FIXTURES / "roles.policytest.toml")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
