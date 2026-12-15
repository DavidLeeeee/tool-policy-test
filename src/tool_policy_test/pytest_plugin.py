"""pytest plugin: every ``*.policytest.toml`` becomes tests, one per ``[[case]]``.

Registered through the ``pytest11`` entry point, so installing
tool-policy-test is enough. Disable with ``-p no:tool_policy_test``.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tool_policy_test.cases import Case, CaseFile, PolicyTestError, load_cases
from tool_policy_test.runner import Failure, _policy, decider_for, format_failures, name_failures, run_cases

SUFFIX = ".policytest.toml"


def pytest_collect_file(parent: pytest.Collector, file_path: Path) -> pytest.Collector | None:
    if file_path.name.endswith(SUFFIX):
        return PolicyTestFile.from_parent(parent, path=file_path)
    return None


class PolicyExpectationError(AssertionError):
    def __init__(self, failures: list[Failure]) -> None:
        self.failures = failures
        super().__init__(format_failures(failures))


class PolicyTestFile(pytest.File):
    def collect(self) -> Iterator[pytest.Item]:
        try:
            case_file = load_cases(self.path)
        except PolicyTestError as exc:
            raise self.CollectError(str(exc)) from None
        for index, case in enumerate(case_file.cases):
            name = case.name or f"case{index}[{','.join(case.roles) or 'no-roles'}]"
            yield PolicyCaseItem.from_parent(self, name=name, case=case, case_file=case_file)


class PolicyCaseItem(pytest.Item):
    def __init__(self, *, case: Case, case_file: CaseFile, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.case = case
        self.case_file = case_file

    def runtest(self) -> None:
        failures = name_failures(_policy(self.case_file), [self.case]) if self.case_file.strict_names else []
        failures += run_cases(decider_for(self.case_file), [self.case])
        if failures:
            raise PolicyExpectationError(failures)

    def repr_failure(self, excinfo: pytest.ExceptionInfo[BaseException], style: Any = None) -> str:
        if isinstance(excinfo.value, PolicyExpectationError):
            return f"policy {self.case_file.policy}\n{excinfo.value}"
        return str(super().repr_failure(excinfo))

    def reportinfo(self) -> tuple[Path, int, str]:
        return self.path, 0, f"policy case: {self.name}"
