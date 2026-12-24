# 0003. Pointer-based asset and finding merges

Status: accepted, amended by 0012 (finding merges use a side table)
Date: 2026-11-24

## Context
Merging an IP-only asset into an FQDN asset by rewriting keys would restart SLA clocks, collide on `UNIQUE (run_id, finding_id)`, and hit DuckDB's delete-plus-insert behavior on indexed columns.

## Decision
Set `merged_into_*` pointers and resolve with recursive views (`asset_root`, `finding_root`). Never rewrite keys. The legacy finding stays canonical when no canonical finding exists.

## Consequences
Queries must use the views. A later spike checked the behaviour with foreign keys and real data volumes (decision 0012).
