# 0004. Google style, DRY, and layered modules

Status: accepted
Date: 2026-11-24

## Context
A single owner favors DRY and modular design and wants the Google style guides.

## Decision
Python follows the Google guide: Pyink at 80 columns, Google's `pylintrc` unmodified, module-only imports, Google docstrings. `mypy` strict on `src/`. Layers (`domain`, `policy`/`ingest`/`feeds`/`store`, `services`, `cli`) are enforced by `import-linter`. Tests are `*_test.py`. Coverage gate 80% on `policy/` and `domain/`. `nox` runs everything. Details: `docs/engineering_standards.md`.

## Consequences
Enums and rule tables are the single source of truth, checked by parity tests. New input formats and feeds are new modules, not edits to existing ones.
