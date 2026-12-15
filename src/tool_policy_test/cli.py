"""``tool-policy-test run`` and ``tool-policy-test diff``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from tool_policy_test._version import __version__
from tool_policy_test.cases import PolicyTestError
from tool_policy_test.diff import diff_policies, git_show, load_rbac_policy
from tool_policy_test.runner import format_failures, run_file

__all__ = ["main"]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tool-policy-test", description="Test and diff tool permission policies.")
    parser.add_argument("--version", action="version", version=f"tool-policy-test {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="check *.policytest.toml expectation files (exit 1 on failure)")
    run.add_argument("files", nargs="+", help="expectation files")

    diff = sub.add_parser("diff", help="show what each role gained or lost between two tool-rbac policies")
    diff.add_argument("old", nargs="?", help="old policy file (omit with --git-base)")
    diff.add_argument("new", help="new policy file")
    diff.add_argument("--git-base", metavar="REF", help="compare NEW against itself at this git revision")
    diff.add_argument("--tool", action="append", default=[], help="also check this tool name (repeatable)")
    diff.add_argument("--allow-widen", action="store_true", help="exit 0 even if a role gained a tool")
    return parser


def _run(files: list[str]) -> int:
    total = 0
    for path in files:
        failures = run_file(path)
        total += len(failures)
        if failures:
            print(f"FAIL {path}: {len(failures)} expectation(s) failed")
            print(format_failures(failures))
        else:
            print(f"ok   {path}")
    return 1 if total else 0


def _diff(args: argparse.Namespace) -> int:
    if args.git_base:
        if args.old:
            raise PolicyTestError("pass either OLD NEW or --git-base REF NEW, not both")
        old = load_rbac_policy(args.new, text=git_show(args.git_base, args.new))
        label = f"{args.git_base}:{args.new}"
    else:
        if not args.old:
            raise PolicyTestError("pass OLD and NEW policy files, or --git-base REF NEW")
        old = load_rbac_policy(args.old)
        label = args.old
    new = load_rbac_policy(args.new)
    result = diff_policies(old, new, tools=args.tool)

    print(f"compared {label} -> {args.new}: {len(result.roles)} roles x {len(result.tools)} tools")
    for change in result.widened:
        print(f"  + {change.who()} may now call {change.subject()}  (before: {change.before}; now: {change.after})")
    for change in result.narrowed:
        print(
            f"  - {change.who()} can no longer call {change.subject()}  (before: {change.before}; now: {change.after})"
        )
    if not result.widened and not result.narrowed:
        print("  no permission changes")
    if not result.complete:
        print("  note: wildcard patterns may cover tools not checked; declare 'tools' in both policies")
    if result.widened and not args.allow_widen:
        print(f"failed: {len(result.widened)} permission(s) widened (use --allow-widen if intended)", file=sys.stderr)
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "run":
            return _run(args.files)
        return _diff(args)
    except (PolicyTestError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
