# tool-policy-test

**Regression tests for AI agent tool permissions.** Write down what each role may and may not call; every test run checks it, and `diff` fails CI when a change quietly gives a role more than before. Zero runtime dependencies.

[![PyPI](https://img.shields.io/pypi/v/tool-policy-test)](https://pypi.org/project/tool-policy-test/)
[![Python](https://img.shields.io/pypi/pyversions/tool-policy-test)](https://pypi.org/project/tool-policy-test/)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

```bash
pip install "tool-policy-test[rbac]"   # with tool-rbac, to test tool-rbac policies
```

Part of the [tooljigi](https://github.com/DavidLeeeee/tooljigi) family; works on its own.

## Why

Permission files change: a new role, a wildcard, an `inherits` line. A one-word edit can let a role call `delete_user`, and nothing fails until it happens. tool-policy-test turns "viewers must never delete users" into a test.

## Table tests

Put a `*.policytest.toml` file anywhere pytest looks (for example next to your tests):

```toml
# roles.policytest.toml
policy = "../tool-rbac.toml"        # relative to this file

[[case]]
name = "normal users only search and read"
roles = ["normal"]
allow = ["search_docs", "get_user", "get_order"]
deny = ["update_order", "refund_order", "export_csv", "delete_user"]

[[case]]
name = "nobody deletes users, not even admins"
roles = ["admin"]
deny = ["delete_user"]
```

`pytest` collects every case as a test (the plugin is registered automatically). A failure names each tool and why:

```text
policy tool-rbac.toml
  - nobody deletes users, not even admins: expected deny 'delete_user', but it was allowed [allowed (admin.allow: *)]
```

Or run them without pytest: `tool-policy-test run roles.policytest.toml` (exit 1 on failure).

A case that names a role or tool the policy does not know fails (`unknown role 'viewr'`, `unknown tool 'delete_usr'`): a typo in a `deny` list would otherwise pass, because an unknown tool is denied anyway. A tool is known when it is in the policy's `tools` list, or (without one) when some rule names or matches it. Set `strict_names = false` at the top of the file to test names the policy does not mention on purpose.

## Permission diff (for CI)

```bash
tool-policy-test diff --git-base origin/main tool-rbac.toml
```

```text
compared origin/main:tool-rbac.toml -> tool-rbac.toml: 4 roles x 7 tools
  + admin may now call delete_user  (before: denied_by_rule (admin.deny: delete_user); now: allowed (admin.allow: *))
  - auditor can no longer call export_csv  (before: allowed (auditor.allow: export_csv); now: no_rule)
failed: 1 permission(s) widened (use --allow-widen if intended)
```

Every role is checked against every known tool: both policies' `tools` lists, every literal name in their rules, and any `--tool`. A role that gains a tool fails the command; losing one only reports it. Compare two files directly with `tool-policy-test diff old.toml new.toml`.

Every tool name in either policy is checked, and every wildcard pattern adds a probe name only it matches in general (`get_*` -> `get___probe__`), so a role that gains a wildcard is reported as `tools matching 'get_*'` even when no listed tool matches it yet. Declare `tools` in both policies for a complete check; without them the output ends with a note (`--tool` adds names but cannot make the check complete).

Pairs of roles are checked too, because a deny in one role takes away what another role allows: removing `restricted`'s deny of `export_data` widens callers holding `exporter` **and** `restricted`, while neither role alone changes. Such a change is reported as `callers holding exporter + restricted` (and fails the command like any widening). With deny-wins rules, checking pairs finds every change of any larger set of roles.

GitHub Actions step (fetch the base branch first):

```yaml
- run: git fetch origin main --depth=1
- run: uvx --with tool-rbac tool-policy-test diff --git-base origin/main tool-rbac.toml
```

## In code

```python
from tool_policy_test import assert_cases, jigi_decider, rbac_decider

def test_permissions():
    assert_cases(rbac_decider("tool-rbac.toml"), [
        {"roles": ["viewer"], "allow": ["get_user"], "deny": ["delete_user"]},
    ])

def test_whole_chain(jigi):            # every tooljigi gate together
    assert_cases(jigi_decider(jigi), [{"roles": ["viewer"], "deny": ["delete_user"]}])
```

`jigi_decider` checks each call with empty arguments; gates that judge arguments (tool-args) need real ones: `jigi_decider(jigi, args={"read_file": {"path": "docs/a.md"}})` (or a function of the tool name). `function_decider(fn)` wraps any `fn(roles, tool) -> bool`.

## Stability

From 1.0.0 this package follows [Semantic Versioning](https://semver.org/). The public API is everything exported in `__all__`, plus the `*.policytest.toml` format, the pytest plugin and the `tool-policy-test` CLI. Breaking changes come only in a new major version; something to be removed first warns (`DeprecationWarning`) for at least one minor release. Security fixes go to the latest minor release, and for six months to the one before it (see [SECURITY.md](SECURITY.md)).

## License

[Apache-2.0](LICENSE)
