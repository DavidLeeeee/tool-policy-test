"""tool-policy-test: regression tests for AI agent tool permissions.

Write what each role may and may not call; tool-policy-test checks it on every
run, and ``diff`` flags any change that gives a role more than before.

In a ``*.policytest.toml`` (collected by pytest automatically)::

    policy = "tool-rbac.toml"

    [[case]]
    roles = ["viewer"]
    allow = ["search_docs", "get_user"]
    deny = ["delete_user"]

Or in code, against anything with a decider::

    from tool_policy_test import assert_cases, rbac_decider

    assert_cases(rbac_decider("tool-rbac.toml"), [{"roles": ["viewer"], "deny": ["delete_user"]}])

Zero runtime dependencies. tool-rbac / tooljigi are used only when you test them.
"""

from tool_policy_test._version import __version__
from tool_policy_test.cases import Case, CaseFile, PolicyTestError, load_cases
from tool_policy_test.deciders import Decider, Verdict, function_decider, jigi_decider, rbac_decider
from tool_policy_test.diff import Change, PolicyDiff, diff_policies, git_show, load_rbac_policy
from tool_policy_test.runner import Failure, assert_cases, run_cases, run_file

__all__ = [
    "Case",
    "CaseFile",
    "Change",
    "Decider",
    "Failure",
    "PolicyDiff",
    "PolicyTestError",
    "Verdict",
    "__version__",
    "assert_cases",
    "diff_policies",
    "function_decider",
    "git_show",
    "jigi_decider",
    "load_cases",
    "load_rbac_policy",
    "rbac_decider",
    "run_cases",
    "run_file",
]
