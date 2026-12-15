"""Running cases against a decider."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from tool_policy_test.cases import Case, CaseFile, cases_from, load_cases
from tool_policy_test.deciders import Decider, rbac_decider

__all__ = ["Failure", "assert_cases", "decider_for", "format_failures", "name_failures", "run_cases", "run_file"]


@dataclass(frozen=True, slots=True)
class Failure:
    """One expectation that did not hold."""

    case: Case
    tool: str
    expected: str
    """``"allow"`` or ``"deny"`` (``""`` for a problem with the case itself)."""
    detail: str
    problem: str | None = None
    """Set when the case names something the policy does not know (see ``strict_names``)."""

    def __str__(self) -> str:
        if self.problem is not None:
            return f"{self.case.title}: {self.problem}"
        actual = "denied" if self.expected == "allow" else "allowed"
        why = f" [{self.detail}]" if self.detail else ""
        return f"{self.case.title}: expected {self.expected} {self.tool!r}, but it was {actual}{why}"


def run_cases(decide: Decider, cases: Iterable[Case | dict[str, Any]]) -> list[Failure]:
    """Check every case; return the expectations that failed (empty list = all good)."""
    failures = []
    for case in cases_from(cases):
        for tool in case.allow:
            verdict = decide(case.roles, tool)
            if not verdict.allowed:
                failures.append(Failure(case, tool, "allow", verdict.detail))
        for tool in case.deny:
            verdict = decide(case.roles, tool)
            if verdict.allowed:
                failures.append(Failure(case, tool, "deny", verdict.detail))
    return failures


def format_failures(failures: Iterable[Failure]) -> str:
    return "\n".join(f"  - {failure}" for failure in failures)


def assert_cases(decide: Decider, cases: Iterable[Case | dict[str, Any]]) -> None:
    """``run_cases`` that raises :class:`AssertionError` listing every failure."""
    failures = run_cases(decide, cases)
    if failures:
        raise AssertionError(f"{len(failures)} policy expectation(s) failed:\n{format_failures(failures)}")


def decider_for(case_file: CaseFile) -> Decider:
    """The decider an expectation file asks for (its ``engine`` and ``policy``)."""
    return rbac_decider(case_file.policy)


_NAME_CHAR = r"[A-Za-z0-9_.:/\-]"


def _pattern(text: str) -> re.Pattern[str]:
    return re.compile("".join(f"{_NAME_CHAR}*" if c == "*" else _NAME_CHAR if c == "?" else re.escape(c) for c in text))


def name_failures(policy: Any, cases: Iterable[Case | dict[str, Any]]) -> list[Failure]:
    """Cases that name a role or a tool the tool-rbac *policy* does not know.

    ``deny = ["delete_usr"]`` passes for the wrong reason (an unknown tool is denied anyway), and
    ``roles = ["viewr"]`` tests a caller with no permissions at all. A tool is known when it is in
    the policy's ``tools`` list, or (without one) when some rule names it or matches it.
    """
    roles = set(policy.role_names)
    declared = set(policy.tools) if policy.tools is not None else None
    patterns = [
        _pattern(pattern)
        for role in sorted(roles)
        for pattern in (*policy.rules(role).allow_patterns, *policy.rules(role).deny_patterns)
    ]
    failures: list[Failure] = []
    for case in cases_from(cases):
        failures.extend(
            Failure(case, "", "", "", f"unknown role {role!r} (the policy has {sorted(roles)})")
            for role in case.roles
            if role not in roles
        )
        for expected, tools in (("allow", case.allow), ("deny", case.deny)):
            for tool in tools:
                known = tool in declared if declared is not None else any(p.fullmatch(tool) for p in patterns)
                if not known:
                    failures.append(
                        Failure(case, tool, expected, "", f"unknown tool {tool!r}: no rule or 'tools' entry names it")
                    )
    return failures


def _policy(case_file: CaseFile) -> Any:
    import tool_rbac

    return tool_rbac.load_policy(case_file.policy)


def run_file(path: str | os.PathLike[str], decide: Decider | None = None) -> list[Failure]:
    """Load an expectation file and run it (against its own policy unless *decide* is given).

    With ``strict_names`` (the default) a case naming a role or tool the policy does not know fails.
    """
    case_file = load_cases(path)
    failures = name_failures(_policy(case_file), case_file.cases) if case_file.strict_names else []
    return failures + run_cases(decide or decider_for(case_file), case_file.cases)
