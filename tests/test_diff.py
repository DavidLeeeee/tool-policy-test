from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tool_policy_test import PolicyTestError, diff_policies, git_show, load_rbac_policy

from .conftest import FIXTURES

BASE = (FIXTURES / "tool-rbac.toml").read_text(encoding="utf-8")


def policy(tmp_path: Path, text: str, name: str = "p.toml") -> object:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return load_rbac_policy(path)


def test_no_changes(tmp_path: Path) -> None:
    result = diff_policies(policy(tmp_path, BASE, "a.toml"), policy(tmp_path, BASE, "b.toml"))
    assert result.widened == () and result.narrowed == () and result.complete
    assert "delete_user" in result.tools and result.roles == ("admin", "auditor", "manager", "normal")


def test_widened_and_narrowed(tmp_path: Path) -> None:
    changed = BASE.replace('deny = ["delete_user"]', "deny = []").replace(
        'allow = ["get_*", "export_csv"]', 'allow = ["get_order"]'
    )
    result = diff_policies(policy(tmp_path, BASE, "a.toml"), policy(tmp_path, changed, "b.toml"))
    assert [(c.role, c.tool) for c in result.widened] == [("admin", "delete_user")]
    assert result.widened[0].before.startswith("denied_by_rule") and result.widened[0].after.startswith("allowed")
    assert [(c.role, c.tool) for c in result.narrowed] == [("auditor", "export_csv"), ("auditor", "get_user")]


def test_added_and_removed_roles(tmp_path: Path) -> None:
    old = 'version = 1\n[roles.a]\nallow = ["x"]\n'
    new = 'version = 1\n[roles.b]\nallow = ["x"]\n'
    result = diff_policies(policy(tmp_path, old, "a.toml"), policy(tmp_path, new, "b.toml"))
    assert [(c.role, c.tool) for c in result.widened] == [("b", "x")]
    assert [(c.role, c.tool) for c in result.narrowed] == [("a", "x")]


def test_wildcards_without_tools_list_are_incomplete(tmp_path: Path) -> None:
    old = 'version = 1\n[roles.a]\nallow = ["get_*"]\n'
    a, b = policy(tmp_path, old, "a.toml"), policy(tmp_path, old, "b.toml")
    assert not diff_policies(a, b).complete
    result = diff_policies(a, b, tools=["get_user"])
    assert result.complete and "get_user" in result.tools


def test_load_from_text_and_json(tmp_path: Path) -> None:
    toml = load_rbac_policy("p.toml", text='version = 1\n[roles.a]\nallow = ["x"]\n')
    json = load_rbac_policy("p.json", text='{"version": 1, "roles": {"a": {"allow": ["x"]}}}')
    assert toml.decide(["a"], "x").allowed and json.decide(["a"], "x").allowed  # type: ignore[attr-defined]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    run = lambda *args: subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)  # noqa: E731
    run("init", "-q")
    run("config", "user.email", "t@example.com")
    run("config", "user.name", "t")
    (tmp_path / "tool-rbac.toml").write_text(BASE, encoding="utf-8")
    run("add", ".")
    run("commit", "-q", "-m", "base")
    return tmp_path


def test_git_show(repo: Path) -> None:
    assert git_show("HEAD", repo / "tool-rbac.toml") == BASE
    with pytest.raises(PolicyTestError, match="git show"):
        git_show("no-such-ref", repo / "tool-rbac.toml")
    with pytest.raises(PolicyTestError, match="invalid git ref"):
        git_show("--output=x", repo / "tool-rbac.toml")


def test_a_new_wildcard_is_reported_even_without_matching_tools() -> None:
    import tool_rbac

    old = tool_rbac.Policy.from_dict({"version": 1, "roles": {"viewer": {"allow": ["get_user"]}}})
    new = tool_rbac.Policy.from_dict({"version": 1, "roles": {"viewer": {"allow": ["get_*"], "deny": ["get_s?cret"]}}})
    result = diff_policies(old, new)
    assert [(c.role, c.tool, c.pattern) for c in result.widened] == [("viewer", "get___probe__", "get_*")]
    assert result.widened[0].subject() == "tools matching 'get_*' (checked as 'get___probe__')"
    assert not result.complete
    back = diff_policies(new, old)
    assert [c.pattern for c in back.narrowed] == ["get_*"]
    assert diff_policies(new, new).widened == ()
