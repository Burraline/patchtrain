# 0013. Manual closes extend the finding history key

Status: accepted
Date: 2026-11-25

## Context
`finding_history` was keyed by (`finding_id`, `scan_id`). A manual close (`patchtrain close`, design 4.2) belongs to no new scan. A row under a scan that already has a row for the finding would break the key. Updating that row would erase the recorded status. A placeholder scan row would become the newest scan of the asset and break the "latest scan per asset" rule that evaluation uses.

## Decision
Key the table by (`finding_id`, `scan_id`, `observed_at`). A manual close inserts a `fixed` row with `actor` and `reason` under the scan that last recorded the finding, observed at the time of the close. Readers take the newest row per finding and scan.

## Consequences
History is append-only. A scan still writes at most one row per finding. Two writes for one finding in the same instant are rejected by the key. The table was rebuilt to change the key, because DuckDB cannot alter a primary key. The one-file schema (MV-D2) creates it with this key.
