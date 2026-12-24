# 0001. Embedded DuckDB, no server infrastructure

Status: accepted
Date: 2026-11-24

## Context
Target users are security teams that want value from a file drop, without approvals for databases or queues. Competing tools need Postgres, Redis, and workers.

## Decision
One embedded DuckDB file. Distribution through `uv`/`pipx` or one container.

## Consequences
DuckDB allows one writer process, so CLI and UI take short-lived connections (design section 6). Updates to indexed or foreign-key columns are delete plus insert, so merges use pointers and views (0003).
