"""Shared test setup.

Typer draws help and usage errors with Rich, and turns colour on when it sees
GITHUB_ACTIONS, FORCE_COLOR or PY_COLORS. CLI output in CI then differs from a
local run (colour codes split option names), so tests that pass locally fail
in CI. Typer reads these settings when it is first imported, so they are set
here, before any test module imports the CLI.

`sync-feeds` downloads OSV for every ecosystem by default (owner,
2026-12-21). The fake fetchers most CLI tests use serve no OSV files, so
OSV is off here; tests of the default remove `PATCHTRAIN_OSV`.
"""

import os

os.environ["_TYPER_FORCE_DISABLE_TERMINAL"] = "1"
os.environ["NO_COLOR"] = "1"
os.environ.pop("FORCE_COLOR", None)
os.environ.pop("PY_COLORS", None)
os.environ["PATCHTRAIN_OSV"] = "none"
