"""Compare two tool-rbac policies and report what each role gained or lost."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import combinations
from typing import Any

from tool_policy_test.cases import PolicyTestError

__all__ = ["Change", "PolicyDiff", "diff_policies", "git_show", "load_rbac_policy"]

_WILDCARDS = ("*", "?")
PROBE = "__probe__"
"""Stands in for ``*`` when a wildcard pattern is turned into a tool name to check."""


@dataclass(frozen=True, slots=True)
class Change:
    role: str
    """The role, or ``"a + b"`` for a change that only callers holding both roles see."""
    tool: str
    before: str
    after: str
    pattern: str | None = None
    """Set when ``tool`` is a made-up name standing for every tool matching this pattern."""
    roles: tuple[str, ...] = ()
    """The roles held together (empty for a single role)."""

    def subject(self) -> str:
        return f"tools matching {self.pattern!r} (checked as {self.tool!r})" if self.pattern else self.tool

    def who(self) -> str:
        return f"callers holding {' + '.join(self.roles)}" if self.roles else self.role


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


def _probes(policy: Any) -> dict[str, str]:
    """A made-up tool name for every wildcard pattern: ``get_*`` -> ``get___probe__``."""
    probes: dict[str, str] = {}
    for role in policy.role_names:
        rules = policy.rules(role)
        for pattern in (*rules.allow_patterns, *rules.deny_patterns):
            if any(w in pattern for w in _WILDCARDS):
                probes[pattern.replace("*", PROBE).replace("?", "x")] = pattern
    return probes


def _has_wildcards(policy: Any) -> bool:
    return any(any(w in p for w in _WILDCARDS) for role in policy.role_names for p in policy.rules(role).allow_patterns)


def diff_policies(old: Any, new: Any, *, tools: Iterable[str] = (), pairs: bool = True) -> PolicyDiff:
    """Compare every role, and every pair of roles, against every known tool.

    Tools come from both policies' ``tools`` lists, every literal name in their
    rules, and *tools*. Every wildcard pattern also adds one made-up name that
    only it matches in general (``get_*`` -> ``get___probe__``), so a role that
    gains a wildcard is reported even when no listed tool matches it yet.

    Pairs matter because a deny in one role removes what another role allows: dropping
    ``restricted``'s deny widens callers holding ``restricted`` and ``exporter``, while
    neither role alone changes. A change of a pair is reported only when neither role
    alone shows it (with allow and deny decided role by role, pairs then find every
    change of any larger set of roles). ``pairs=False`` checks single roles only.

    If a policy has no ``tools`` list and uses wildcards, the result is marked
    incomplete (also with *tools*: names you pass cannot cover every tool a pattern
    may match).
    """
    roles = sorted(set(old.role_names) | set(new.role_names))
    names = set(old.tools or ()) | set(new.tools or ()) | _literals(old) | _literals(new) | set(tools)
    probes = {name: pattern for name, pattern in {**_probes(old), **_probes(new)}.items() if name not in names}
    complete = all(p.tools is not None or not _has_wildcards(p) for p in (old, new))
    checked = sorted(names | set(probes))
    widened: list[Change] = []
    narrowed: list[Change] = []
    single: dict[tuple[str, str], bool] = {}
    for role in roles:
        for tool in checked:
            before, after = old.decide([role], tool), new.decide([role], tool)
            if before.allowed == after.allowed:
                continue
            single[(role, tool)] = after.allowed
            change = Change(role, tool, _detail(before), _detail(after), probes.get(tool))
            (widened if after.allowed else narrowed).append(change)
    if pairs:
        for first, second in combinations(roles, 2):
            for tool in checked:
                before, after = old.decide([first, second], tool), new.decide([first, second], tool)
                if before.allowed == after.allowed:
                    continue
                if after.allowed in (single.get((first, tool)), single.get((second, tool))):
                    continue  # one role alone already shows this change
                together = (first, second)
                change = Change(" + ".join(together), tool, _detail(before), _detail(after), probes.get(tool), together)
                (widened if after.allowed else narrowed).append(change)
    return PolicyDiff(tuple(widened), tuple(narrowed), tuple(roles), tuple(sorted(names)), complete)
