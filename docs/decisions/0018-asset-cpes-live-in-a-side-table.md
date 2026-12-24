# 0018. Asset CPEs live in a side table

Status: accepted
Date: 2026-11-25

## Context
Ingest fills the CPE names of an asset so `match_cpe` ownership rules can match appliances. The design stored them in `assets.cpe_list VARCHAR[]` (the first schema). DuckDB 2.0.1 cannot update that column once any other table references the asset (findings, aliases, coverage). Every re-ingest of a known asset hits this.

Reproduce with DuckDB 2.0.1:

```python
import duckdb
c = duckdb.connect()
c.execute("create table assets(asset_id varchar primary key, cpe_list varchar[])")
c.execute("create table findings(asset_id varchar references assets(asset_id))")
c.execute("insert into assets values ('x', NULL)")
c.execute("insert into findings values ('x')")
c.execute("update assets set cpe_list = NULL")
```

The last statement fails with:

```
Constraint Error: Violates foreign key constraint because key "asset_id: x" is still referenced by a foreign key in a different table. If this is an unexpected constraint violation, please refer to our foreign key limitations in the documentation
```

`SET cpe_list = ['a']` fails the same way. `ALTER TABLE assets DROP COLUMN cpe_list` and `ALTER COLUMN cpe_list TYPE ...` fail with `Dependency Error: Cannot alter entry "assets" because there are entries that depend on it.` Updating other columns, such as a VARCHAR, works. DuckDB updates a list column as delete plus insert.

## Decision
Store CPEs as rows in `asset_cpes (asset_id, cpe)` with a foreign key to `assets` and primary key `(asset_id, cpe)`. Ingest deletes and inserts an asset's rows inside the ingest transaction when the scan has CPEs for it; a scan with none leaves earlier rows. `asset_facts` reads the side table. `assets.cpe_list` stayed, deprecated and unused, because DuckDB could not drop it. Same pattern as decision 0012.

**Amended 2026-12-24:** the column is gone. The one-file schema of MV-D2 builds `assets` without it, so nothing had to be dropped. Nothing read or wrote it: the parsers carry CPEs in the in-memory `Asset.cpe_list` field to `asset_cpes`. This was a build choice on 2026-12-23, not put to the owner. The DuckDB limit that led to this decision is still tested, on a scratch table (`tests/db_test.py`).

## Consequences
Re-ingest is deterministic and never updates a referenced `assets` row's list. The next schema change that needs a mutable list on a referenced table should use a side table too.

A merged asset's facts, its CPEs included, are read from its root through `asset_root`.
