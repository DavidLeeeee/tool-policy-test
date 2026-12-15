# Security policy

tool-policy-test guards permission files: a bug that reports a permission change as safe when it is not, or a failing expectation as passing, is a security issue.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Include, if you can: the tool-policy-test version and Python version, the gates and configuration involved, code
that reproduces the problem, and what you expected.

You will get a first answer within 7 days. Fixes are released as a patch version of the latest minor
release, with a GitHub Security Advisory (and a CVE when appropriate). Reporters are credited unless they
ask not to be.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest 1.x minor release | Yes |
| Previous 1.x minor release | Yes, for 6 months after the next minor release |
| Older releases (all 0.x: they have known gaps, listed in the CHANGELOG) | No: upgrade |

- **Python:** every CPython version from 3.11 that has not reached its end of life. Support for a
  Python version ends with the first minor release after its end of life.
- **Deprecation:** before anything in the public API is removed, it raises `DeprecationWarning` for at
  least one minor release and at least three months; it is removed only in a new major version.

## Scope

In scope: a `run` or pytest case that passes although the policy breaks it, a `diff` that misses a widened
permission among the tools it reports as checked, or a crash on a malformed expectation file.

Out of scope: tools that a `diff` reports it did not check (wildcards without a `tools` list), and bugs in
the policy engine under test (report those to tool-rbac or tooljigi).
