"""Running cases against a decider."""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from tool_policy_test.cases import Case, CaseFile, cases_from, load_cases
from tool_policy_test.deciders import Decider, rbac_decider

__all__ = ["Failure", "assert_cases", "decider_for", "format_failures", "run_cases", "run_file"]


@dataclass(frozen=True, slots=True)
class Failure:
    """One expectation that did not hold."""

    case: Case
    tool: str
    expected: str
    """``"allow"`` or ``"deny"``."""
    detail: str

    def __str__(self) -> str:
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


def run_file(path: str | os.PathLike[str], decide: Decider | None = None) -> list[Failure]:
    """Load an expectation file and run it (against its own policy unless *decide* is given)."""
    case_file = load_cases(path)
    return run_cases(decide or decider_for(case_file), case_file.cases)
