from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

import pytest

from tool_policy_test import (
    Case,
    Verdict,
    assert_cases,
    function_decider,
    jigi_decider,
    rbac_decider,
    run_cases,
    run_file,
)

from .conftest import FIXTURES

POLICY = FIXTURES / "tool-rbac.toml"


def test_fixture_file_passes_and_failing_file_fails() -> None:
    assert run_file(FIXTURES / "roles.policytest.toml") == []
    failures = run_file(FIXTURES / "failing.policytest.toml")
    assert [(f.tool, f.expected) for f in failures] == [("delete_user", "allow"), ("export_csv", "deny")]
    assert "denied_by_rule (admin.deny: delete_user)" in str(failures[0])
    assert str(failures[1]).startswith("wrong on purpose: expected deny 'export_csv', but it was allowed")


def test_rbac_decider_accepts_path_policy_and_guard() -> None:
    tool_rbac = pytest.importorskip("tool_rbac")
    policy = tool_rbac.load_policy(POLICY)
    guard = tool_rbac.ToolGuard(policy, resolve_roles=lambda r: r)
    for target in (str(POLICY), POLICY, policy, guard):
        decide = rbac_decider(target)
        assert decide(("normal",), "get_user").allowed
        assert not decide(("normal",), "delete_user").allowed
    assert rbac_decider(policy)(("normal",), "nope").detail == "no_rule (tools: not declared)"
    with pytest.raises(TypeError):
        rbac_decider(object())


def test_assert_cases_message() -> None:
    decide = rbac_decider(POLICY)
    assert_cases(decide, [{"roles": ["normal"], "allow": ["get_user"]}])
    with pytest.raises(AssertionError, match=r"2 policy expectation\(s\) failed") as info:
        assert_cases(decide, [Case(roles=("normal",), allow=("delete_user",), deny=("get_user",), name="n")])
    assert "n: expected allow 'delete_user'" in str(info.value)


def test_run_file_with_custom_decider() -> None:
    assert (
        run_file(FIXTURES / "failing.policytest.toml", decide=lambda roles, tool: Verdict(tool == "delete_user")) == []
    )


class FakeVerdict(Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass
class FakeDecision:
    verdict: FakeVerdict
    gate: str
    reason: str

    @property
    def allowed(self) -> bool:
        return self.verdict is FakeVerdict.ALLOW


class FakeJigi:
    """Duck-typed stand-in for tooljigi.Jigi."""

    def __init__(self) -> None:
        self.seen: list[Any] = []

    def check(self, tool: str, args: Any, *, principal: Any) -> FakeDecision:
        self.seen.append(principal)
        roles = principal["roles"] if isinstance(principal, dict) else principal
        ok = "admin" in roles
        return FakeDecision(FakeVerdict.ALLOW if ok else FakeVerdict.DENY, "rbac", "admin" if ok else "no_rule")


def test_jigi_decider() -> None:
    jigi = FakeJigi()
    decide = jigi_decider(jigi)
    assert decide(("admin",), "x") == Verdict(True, "allow by rbac: admin")
    assert decide(("viewer",), "x").detail == "deny by rbac: no_rule"
    assert jigi.seen[0] == {"roles": ["admin"]}
    custom = jigi_decider(jigi, principal=lambda roles: list(roles))
    assert custom(("admin",), "x").allowed and jigi.seen[-1] == ["admin"]
    with pytest.raises(TypeError):
        jigi_decider(object())


def test_jigi_decider_with_real_tooljigi() -> None:
    tooljigi = pytest.importorskip("tooljigi")
    jigi = tooljigi.Jigi(
        [tooljigi.FunctionGate("r", lambda ctx: {"verdict": "allow"} if "admin" in ctx.principal.roles else None)]
    )
    failures = run_cases(jigi_decider(jigi), [{"roles": ["admin"], "allow": ["t"]}, {"roles": ["x"], "deny": ["t"]}])
    assert failures == []


def test_function_decider() -> None:
    @dataclass
    class Result:
        allowed: bool
        reason: str = "why"

    assert function_decider(lambda roles, tool: True)(("a",), "t") == Verdict(True)
    assert function_decider(lambda roles, tool: Result(False))(("a",), "t") == Verdict(False, "why")
    with pytest.raises(TypeError):
        function_decider(lambda roles, tool: "yes")(("a",), "t")
