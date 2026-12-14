from __future__ import annotations

from pathlib import Path

import pytest

from tool_policy_test import Case, PolicyTestError, load_cases
from tool_policy_test.cases import MAX_FILE_BYTES, cases_from

from .conftest import FIXTURES


def test_load_fixture() -> None:
    case_file = load_cases(FIXTURES / "roles.policytest.toml")
    assert case_file.engine == "tool-rbac"
    assert case_file.policy == str((FIXTURES / "tool-rbac.toml").resolve())
    assert len(case_file.cases) == 4
    assert case_file.cases[3].roles == ("auditor",)
    assert case_file.cases[3].title == "roles=['auditor']"


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "x.policytest.toml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("policy = ", "invalid TOML"),
        ('policy = "p.toml"\nextra = 1\n[[case]]\nroles=["a"]\nallow=["x"]', "unknown key"),
        ('[[case]]\nroles=["a"]\nallow=["x"]', "'policy' must be"),
        ('policy = "p.toml"\nengine = "opa"\n[[case]]\nroles=["a"]\nallow=["x"]', "unknown engine"),
        ('policy = "p.toml"', "at least one"),
        ('policy = "p.toml"\ncase = [1]', "must be a table"),
        ('policy = "p.toml"\n[[case]]\nroles=["a"]\nalow=["x"]', "unknown key"),
        ('policy = "p.toml"\n[[case]]\nallow=["x"]', "missing 'roles'"),
        ('policy = "p.toml"\n[[case]]\nroles=["a"]\nname=1\nallow=["x"]', "'name' must be"),
        ('policy = "p.toml"\n[[case]]\nroles=[1]\nallow=["x"]', "list of strings"),
        ('policy = "p.toml"\n[[case]]\nroles=["a"]', "expects nothing"),
        ('policy = "p.toml"\n[[case]]\nroles=["a"]\nallow=["x"]\ndeny=["x"]', "both"),
    ],
)
def test_invalid_files(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(PolicyTestError, match=message):
        load_cases(write(tmp_path, text))


def test_file_errors(tmp_path: Path) -> None:
    with pytest.raises(PolicyTestError, match="cannot read"):
        load_cases(tmp_path / "missing.policytest.toml")
    big = tmp_path / "big.policytest.toml"
    big.write_bytes(b"#" * (MAX_FILE_BYTES + 1))
    with pytest.raises(PolicyTestError, match="larger than"):
        load_cases(big)
    bad = tmp_path / "bad.policytest.toml"
    bad.write_bytes(b"\xff")
    with pytest.raises(PolicyTestError, match="invalid TOML"):
        load_cases(bad)


def test_case_validation() -> None:
    assert Case(roles="a", allow=["x"]).roles == ("a",)  # type: ignore[arg-type]
    with pytest.raises(PolicyTestError):
        Case(roles=("a",), allow="x")  # type: ignore[arg-type]
    with pytest.raises(PolicyTestError):
        Case(roles=(1,), allow=("x",))  # type: ignore[arg-type]
    cases = cases_from([Case(roles=("a",), deny=("x",)), {"roles": ["b"], "allow": ["y"], "name": "n"}])
    assert [c.title for c in cases] == ["roles=['a']", "n"]
