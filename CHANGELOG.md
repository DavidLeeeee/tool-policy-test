# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [1.0.0rc1] - 2026-12-15

Release candidate for 1.0.0 (install with `pip install --pre`).

### Fixed

- `diff` missed a role that gained a wildcard (`get_user` -> `get_*`) when no listed tool matched the
  new pattern. Every wildcard pattern now adds a probe name (`get___probe__`), reported as
  `tools matching 'get_*'`.

### Stability

From 1.0.0 this package follows Semantic Versioning; see "Stability" in the README.

## [0.1.0] - 2026-12-14

### Added

- `*.policytest.toml` expectation files (`policy`, `[[case]]` with `roles`, `allow`, `deny`), collected by a
  pytest plugin (one test per case) and runnable with `tool-policy-test run`.
- `tool-policy-test diff OLD NEW` and `diff --git-base REF NEW`: per-role permission changes between two
  tool-rbac policies; exits 1 when a role gains a tool unless `--allow-widen`.
- Python API: `assert_cases`, `run_cases`, `run_file`, and deciders for tool-rbac (`rbac_decider`),
  tooljigi (`jigi_decider`) and plain functions (`function_decider`).

[Unreleased]: https://github.com/DavidLeeeee/tool-policy-test/compare/v1.0.0rc1...HEAD
[1.0.0rc1]: https://github.com/DavidLeeeee/tool-policy-test/compare/v0.1.0...v1.0.0rc1
[0.1.0]: https://github.com/DavidLeeeee/tool-policy-test/releases/tag/v0.1.0
