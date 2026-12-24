# 0024. Repository IDs never hold a secret

Status: the re-key step this record decided is removed. On 2026-12-08 the owner accepted its four calls ("Yes to all": copy and swap; fold into a clean asset; fix the stale key only where re-keyed; the guide tells the user to delete old backups). The step went with the migration chain (MV-D2, decision 0029), so none of them applies now. The ingest rules below were built before this record and were not decided by it.
Date: 2026-12-08

## Context
A Trivy repository report named by a URL once kept the whole URL in the asset ID: `repo:https://user:token@host/team/app.git?token=abc#x`. A token in an asset ID spreads to every table keyed by it, and to every report and export. A finding ID is a UUIDv5 of the asset ID (design 4.2), so it cannot be fixed by editing one column.

Ingest was changed to strip the user part, the query and the fragment. Databases that already held such IDs got a one-time step that copied the database with the IDs re-keyed. That step is gone: databases from before the move to this repository are not carried over (MV-D2), so no stored ID was written by the old code.

## What still holds
- `identity.repository_identity` drops a user name and password, a query and a fragment from a repository URL, so a token never becomes part of an asset ID.
- SSH remotes such as `git@host:team/app.git` keep their user name.
- A URL that cannot be split safely is refused at ingest, not stored. For example, a password holding an unencoded `/` (`https://user:p/ss@host/x`) would make the host part read `user:p`.

## Consequences
- DuckDB facts found while building the re-key step, still true on DuckDB 2.0.1 (the tests on a scratch table in `tests/db_test.py` cover the first):
  - a key that another table references cannot be updated (decisions 0003 and 0012);
  - deleting a child row and its parent row in one transaction fails, so each level of a foreign key chain needs its own committed transaction;
  - copying every table into a new file (live DDL from `duckdb_tables()`, parents first, then the rows, then the views) is the way to rewrite keys if it is ever needed again.
