# Contributing

```bash
uv sync
uv run coverage run -m pytest && uv run coverage report --fail-under=100
uv run ruff check src tests && uv run ruff format src tests
uv run mypy
```

- **No runtime dependencies.** tool-rbac and tooljigi are used only through their public API, imported
  lazily, and only when a user tests them.
- **A wrong "pass" is the worst bug.** When unsure, report a failure.
- New engines (policy formats): open an issue first.

Security issues: see [SECURITY.md](SECURITY.md).
