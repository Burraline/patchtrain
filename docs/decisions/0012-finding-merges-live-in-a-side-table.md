# 0012. Finding merges live in a side table

Status: accepted
Date: 2026-11-24

## Context
Decision 0003 recorded a finding merge by setting `findings.merged_into_finding_id`. A spike showed that DuckDB fails that update for any finding other tables reference, because the column is a foreign key and DuckDB updates it as delete plus insert. The column cannot be dropped either.

## Decision
Record each finding merge as an inserted row in `finding_merges` (no foreign keys) and resolve roots with the recursive view `finding_root`. `findings.merged_into_finding_id` stayed, deprecated and unused, because DuckDB could not drop it. Asset merges keep the `assets.merged_into_asset_id` column, which has no foreign key and updates correctly.

**Amended 2026-12-24:** the column is gone. The one-file schema of MV-D2 builds `findings` without it, so nothing had to be dropped. Nothing read or wrote it. This was a build choice on 2026-12-23, not put to the owner. The DuckDB limit that led to this decision is still tested, on a scratch table (`tests/db_test.py`).

## Consequences
A merge never touches the merged row. Roots must be resolved with one set-based join, not per-row queries (17 ms each at 500,000 findings). Amends decision 0003; the rest of 0003 stands.
