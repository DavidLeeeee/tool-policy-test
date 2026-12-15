"""Expectation files (``*.policytest.toml``) and in-code cases."""

from __future__ import annotations

import os
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

__all__ = ["ENGINES", "Case", "CaseFile", "PolicyTestError", "load_cases"]

ENGINES = ("tool-rbac",)
MAX_FILE_BYTES = 1_048_576
_TOP_KEYS = frozenset({"policy", "engine", "strict_names", "case"})
_CASE_KEYS = frozenset({"name", "roles", "allow", "deny"})


class PolicyTestError(ValueError):
    """An expectation file (or a case) is malformed."""


@dataclass(frozen=True, slots=True)
class Case:
    """One expectation: callers holding ``roles`` may call ``allow`` and may not call ``deny``."""

    roles: tuple[str, ...]
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    name: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.roles, str):
            object.__setattr__(self, "roles", (self.roles,))
        for field_name in ("roles", "allow", "deny"):
            value = getattr(self, field_name)
            if isinstance(value, str) or not all(isinstance(v, str) for v in value):
                raise PolicyTestError(f"case {field_name} must be a list of strings")
            object.__setattr__(self, field_name, tuple(value))
        if not self.allow and not self.deny:
            raise PolicyTestError(f"case {self.title!r} expects nothing: add 'allow' or 'deny'")
        both = sorted(set(self.allow) & set(self.deny))
        if both:
            raise PolicyTestError(f"case {self.title!r} lists {both} under both 'allow' and 'deny'")

    @property
    def title(self) -> str:
        return self.name or f"roles={list(self.roles)}"


@dataclass(frozen=True, slots=True)
class CaseFile:
    """A parsed ``*.policytest.toml``."""

    path: str
    policy: str
    """Absolute path of the policy under test."""
    engine: str
    cases: tuple[Case, ...]
    strict_names: bool = True
    """Fail a case that names a role or tool the policy does not know (a typo passes silently otherwise)."""


def _strings(value: object, *, where: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyTestError(f"{where}: must be a string or a list of strings")
    return value


def load_cases(path: str | os.PathLike[str]) -> CaseFile:
    """Read an expectation file. ``policy`` is resolved relative to the file."""
    fspath = os.fspath(path)
    try:
        with open(fspath, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise PolicyTestError(f"{fspath}: cannot read file: {exc.strerror or exc}") from None
    if len(raw) > MAX_FILE_BYTES:
        raise PolicyTestError(f"{fspath}: file is larger than {MAX_FILE_BYTES} bytes")
    try:
        data: dict[str, Any] = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyTestError(f"{fspath}: invalid TOML: {exc}") from None

    unknown = sorted(set(data) - _TOP_KEYS)
    if unknown:
        raise PolicyTestError(f"{fspath}: unknown key(s) {unknown}; allowed: {sorted(_TOP_KEYS)}")
    policy = data.get("policy")
    if not isinstance(policy, str) or not policy:
        raise PolicyTestError(f"{fspath}: 'policy' must be the path of the policy file under test")
    engine = data.get("engine", "tool-rbac")
    if engine not in ENGINES:
        raise PolicyTestError(f"{fspath}: unknown engine {engine!r}; supported: {list(ENGINES)}")
    strict = data.get("strict_names", True)
    if not isinstance(strict, bool):
        raise PolicyTestError(f"{fspath}: 'strict_names' must be true or false")
    entries = data.get("case")
    if not isinstance(entries, list) or not entries:
        raise PolicyTestError(f"{fspath}: add at least one [[case]]")

    cases = []
    for index, entry in enumerate(entries):
        where = f"{fspath}: case[{index}]"
        if not isinstance(entry, dict):
            raise PolicyTestError(f"{where}: must be a table")
        bad = sorted(set(entry) - _CASE_KEYS)
        if bad:
            raise PolicyTestError(f"{where}: unknown key(s) {bad}; allowed: {sorted(_CASE_KEYS)}")
        if "roles" not in entry:
            raise PolicyTestError(f"{where}: missing 'roles'")
        name = entry.get("name")
        if name is not None and not isinstance(name, str):
            raise PolicyTestError(f"{where}: 'name' must be a string")
        try:
            cases.append(
                Case(
                    roles=tuple(_strings(entry["roles"], where=f"{where}.roles")),
                    allow=tuple(_strings(entry.get("allow", []), where=f"{where}.allow")),
                    deny=tuple(_strings(entry.get("deny", []), where=f"{where}.deny")),
                    name=name,
                )
            )
        except PolicyTestError as exc:
            raise PolicyTestError(f"{where}: {exc}") from None
    base = os.path.dirname(os.path.abspath(fspath))
    return CaseFile(fspath, os.path.normpath(os.path.join(base, policy)), engine, tuple(cases), strict)


def cases_from(items: Iterable[Case | dict[str, Any]]) -> tuple[Case, ...]:
    """Accept Case objects or plain dicts (``{"roles": [...], "allow": [...]}``)."""
    out = []
    for item in items:
        out.append(item if isinstance(item, Case) else Case(**item))
    return tuple(out)
