"""Compare two tool-rbac policies and report what each role gained or lost."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from tool_policy_test.cases import PolicyTestError

__all__ = ["Change", "PolicyDiff", "diff_policies", "git_show", "load_rbac_policy"]

_WILDCARDS = ("*", "?")


@dataclass(frozen=True, slots=True)
class Change:
    role: str
    tool: str
    before: str
    after: str


@dataclass(frozen=True, slots=True)
class PolicyDiff:
    widened: tuple[Change, ...]
    """A role can now call a tool it could not call before."""
    narrowed: tuple[Change, ...]
    """A role can no longer call a tool it could call before."""
    roles: tuple[str, ...]
    tools: tuple[str, ...]
    complete: bool
    """``False`` when wildcard patterns may cover tools that were not checked."""


def _tool_rbac() -> Any:
    try:
        import tool_rbac
    except ImportError:  # pragma: no cover - exercised only without tool-rbac
        raise ImportError("diffing tool-rbac policies needs tool-rbac: pip install tool-rbac") from None
    return tool_rbac


def load_rbac_policy(path: str | os.PathLike[str], *, text: str | None = None) -> Any:
    """Load a tool-rbac policy from a file, or from *text* (format chosen by the path's extension)."""
    tool_rbac = _tool_rbac()
    if text is None:
        return tool_rbac.load_policy(path)
    fmt = "json" if os.fspath(path).lower().endswith(".json") else "toml"
    return tool_rbac.parse_policy(text, fmt, source=os.fspath(path))


def git_show(ref: str, path: str | os.PathLike[str]) -> str:
    """The content of *path* at git revision *ref* (e.g. ``origin/main``)."""
    fspath = os.path.abspath(os.fspath(path))
    if ref.startswith("-"):
        raise PolicyTestError(f"invalid git ref {ref!r}")
    folder, name = os.path.split(fspath)
    result = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["git", "-C", folder, "show", f"{ref}:./{name}"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise PolicyTestError(f"git show {ref}:{name} failed: {result.stderr.strip() or result.returncode}")
    return result.stdout


def _detail(decision: Any) -> str:
    reason = getattr(decision.reason, "value", decision.reason)
    return f"{reason} ({decision.matched})" if decision.matched else str(reason)


def _literals(policy: Any) -> set[str]:
    names: set[str] = set()
    for role in policy.role_names:
        rules = policy.rules(role)
        for pattern in (*rules.allow_patterns, *rules.deny_patterns):
            if not any(w in pattern for w in _WILDCARDS):
                names.add(pattern)
    return names


def _has_wildcards(policy: Any) -> bool:
    return any(any(w in p for w in _WILDCARDS) for role in policy.role_names for p in policy.rules(role).allow_patterns)


def diff_policies(old: Any, new: Any, *, tools: Iterable[str] = ()) -> PolicyDiff:
    """Compare every role against every known tool, one role at a time.

    Tools come from both policies' ``tools`` lists, every literal name in their
    rules, and *tools*. If a policy has no ``tools`` list and uses wildcards,
    the result is marked incomplete.
    """
    roles = sorted(set(old.role_names) | set(new.role_names))
    names = set(old.tools or ()) | set(new.tools or ()) | _literals(old) | _literals(new) | set(tools)
    complete = all(p.tools is not None or not _has_wildcards(p) for p in (old, new)) or bool(set(tools))
    widened: list[Change] = []
    narrowed: list[Change] = []
    for role in roles:
        for tool in sorted(names):
            before, after = old.decide([role], tool), new.decide([role], tool)
            if before.allowed == after.allowed:
                continue
            change = Change(role, tool, _detail(before), _detail(after))
            (widened if after.allowed else narrowed).append(change)
    return PolicyDiff(tuple(widened), tuple(narrowed), tuple(roles), tuple(sorted(names)), complete)
