"""The pytest plugin, exercised in a separate pytest run (pytester)."""

from __future__ import annotations

import shutil

import pytest

from .conftest import FIXTURES


@pytest.fixture
def project(pytester: pytest.Pytester) -> pytest.Pytester:
    shutil.copy(FIXTURES / "tool-rbac.toml", pytester.path / "tool-rbac.toml")
    return pytester


def test_passing_cases_become_tests(project: pytest.Pytester) -> None:
    shutil.copy(FIXTURES / "roles.policytest.toml", project.path / "roles.policytest.toml")
    result = project.runpytest("-v")
    result.assert_outcomes(passed=4)
    result.stdout.fnmatch_lines(["*normal users only search and read PASSED*", "*case3?auditor? PASSED*"])


def test_failing_case_reports_tools(project: pytest.Pytester) -> None:
    shutil.copy(FIXTURES / "failing.policytest.toml", project.path / "failing.policytest.toml")
    result = project.runpytest()
    result.assert_outcomes(failed=1)
    result.stdout.fnmatch_lines(
        [
            "*policy *tool-rbac.toml*",
            "*expected allow 'delete_user', but it was denied*",
            "*expected deny 'export_csv'*",
        ]
    )


def test_invalid_file_is_a_collection_error(project: pytest.Pytester) -> None:
    (project.path / "broken.policytest.toml").write_text('policy = "tool-rbac.toml"\n')
    result = project.runpytest()
    result.assert_outcomes(errors=1)
    result.stdout.fnmatch_lines(["*add at least one*"])


def test_other_toml_files_are_ignored(project: pytest.Pytester) -> None:
    (project.path / "settings.toml").write_text("x = 1\n")
    result = project.runpytest()
    assert result.ret == pytest.ExitCode.NO_TESTS_COLLECTED


def test_unexpected_errors_use_default_report(project: pytest.Pytester) -> None:
    (project.path / "p.policytest.toml").write_text('policy = "missing.toml"\n[[case]]\nroles = ["a"]\nallow = ["x"]\n')
    result = project.runpytest()
    result.assert_outcomes(failed=1)
    result.stdout.fnmatch_lines(["*ConfigError*cannot read file*"])
