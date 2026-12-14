from __future__ import annotations

from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"

# The fixture expectation files include one that fails on purpose; they are run explicitly.
collect_ignore_glob = ["fixtures/*"]
