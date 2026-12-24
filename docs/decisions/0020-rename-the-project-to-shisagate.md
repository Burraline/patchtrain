# 0020. The project is named ShisaGate

Status: accepted
Date: 2026-11-27

## Context
The project started under the working title VulnRouter. On 2026-11-27 the owner decided to rename it **ShisaGate**. *Shisa kanko* is the Japanese railway practice of pointing at each signal and calling it out loud. A gate is where each finding is checked before it passes.

## Decision
- The Python package is `shisagate` (`src/shisagate`), and the command is `shisagate`. There is no alias for the old name.
- Environment variables use the `SHISAGATE_` prefix. The default database is `shisagate.duckdb`, and its snapshots are in `shisagate.duckdb.snapshots`. Feed requests send `User-Agent: shisagate/<version>`, and `THIRD_PARTY_FEEDS.md` says so.
- **The old names are not read.** For a time, `VULNROUTER_*` variables and a `vulnrouter.duckdb` default database were read as a fallback, and later refused. That code was removed before the move to this repository (MV-D3, owner, 2026-12-23).
- The repository is `shisagate` (decision 0029). The owner had first planned to rename the old repository. Instead, the code moved to a new repository with one clean commit.

## Consequences
The old name appears only in this record and decision 0029.
