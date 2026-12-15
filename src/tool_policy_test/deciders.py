"""Deciders: ``decide(roles, tool) -> Verdict`` for whatever is under test.

tool-policy-test has no runtime dependencies. tool-rbac and tooljigi are used
only when you test them, and only through their public API.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = ["Decider", "Verdict", "function_decider", "jigi_decider", "rbac_decider"]


@dataclass(frozen=True, slots=True)
class Verdict:
    """What the system under test answered for one (roles, tool) pair."""

    allowed: bool
    detail: str = ""


Decider = Callable[[tuple[str, ...], str], Verdict]


def _rbac_detail(decision: Any) -> str:
    reason = getattr(getattr(decision, "reason", None), "value", getattr(decision, "reason", ""))
    matched = getattr(decision, "matched", None)
    return f"{reason} ({matched})" if matched else str(reason)


def rbac_decider(policy: object) -> Decider:
    """Test a tool-rbac policy: a file path, a ``Policy`` or a ``ToolGuard``."""
    if isinstance(policy, (str, os.PathLike)):
        try:
            import tool_rbac
        except ImportError:  # pragma: no cover - exercised only without tool-rbac
            raise ImportError("testing a tool-rbac policy needs tool-rbac: pip install tool-rbac") from None
        policy = tool_rbac.load_policy(policy)
    target = getattr(policy, "policy", policy)
    decide = getattr(target, "decide", None)
    if not callable(decide):
        raise TypeError("expected a tool-rbac Policy, ToolGuard or policy file path")

    def run(roles: tuple[str, ...], tool: str) -> Verdict:
        decision = decide(list(roles), tool)
        return Verdict(bool(decision.allowed), _rbac_detail(decision))

    return run


def jigi_decider(
    jigi: object,
    *,
    principal: Callable[[tuple[str, ...]], Any] | None = None,
    args: Mapping[str, Mapping[str, Any]] | Callable[[str], Mapping[str, Any]] | None = None,
) -> Decider:
    """Test a tooljigi ``Jigi`` (all its gates together).

    By default the caller is ``{"roles": [...]}``; pass ``principal=`` to build
    something else from the roles. Each call is checked with empty arguments unless
    ``args`` gives them: ``{"read_file": {"path": "docs/a.md"}}`` or a function of the
    tool name. Gates that judge arguments (tool-args) need realistic ones, or an
    ``allow`` expectation fails for the wrong reason.
    """
    check = getattr(jigi, "check", None)
    if not callable(check):
        raise TypeError("expected a tooljigi Jigi")
    build = principal or (lambda roles: {"roles": list(roles)})
    table = args if isinstance(args, Mapping) else None
    func = args if callable(args) else None

    def arguments(tool: str) -> Mapping[str, Any]:
        if func is not None:
            return func(tool)
        return table.get(tool, {}) if table is not None else {}

    def run(roles: tuple[str, ...], tool: str) -> Verdict:
        decision = check(tool, arguments(tool), principal=build(roles))
        verdict = getattr(decision.verdict, "value", decision.verdict)
        return Verdict(bool(decision.allowed), f"{verdict} by {decision.gate}: {decision.reason}")

    return run


def function_decider(func: Callable[[tuple[str, ...], str], object]) -> Decider:
    """Wrap ``func(roles, tool)`` returning a bool or an object with ``allowed``."""

    def run(roles: tuple[str, ...], tool: str) -> Verdict:
        result = func(roles, tool)
        if isinstance(result, bool):
            return Verdict(result)
        allowed: Any = getattr(result, "allowed", None)
        if not isinstance(allowed, bool):
            raise TypeError("a decider function must return a bool or an object with a boolean 'allowed'")
        return Verdict(allowed, str(getattr(result, "reason", "")))

    return run
