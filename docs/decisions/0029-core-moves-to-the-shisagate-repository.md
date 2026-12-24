# 0029. Core moves to the `shisagate` repository with one clean commit

Status: accepted. The decisions and answers under "Decision" are the owner's, of 2026-12-23; the sections after it describe the move plan.
Date: 2026-12-24

## Context
The project was built in an earlier private repository, under its working title (decision 0020). That repository's history holds review chatter, chat quotes, ticket numbers from two trackers, personal email addresses in commit metadata, and documents for every release plan. The project will go public. The UI and server already have a repository of their own planned (decision 0026).

## Decision
The owner decided on 2026-12-23:

- **A new repository, `shisagate`, holds core.** It starts from one clean commit with clean documentation. It is not a fork or a rename. The old commit history stays in the earlier private repository, which is then archived, private and read-only.
- **The server and UI get a repository of their own, `shisagate-server`** (decision 0026).
- **No core release before 1.0**, and the first release is made from `shisagate` (`docs/releasing.md`).

The owner also answered four questions for the move:

| Row | Answer |
| :--- | :--- |
| MV-D1 | The benchmark fixtures keep the real EPSS scores, with credit. Plan defaults, not asked separately: the Debian extract is kept with credit and cut to version facts, and a licence notice covers every feed fixture (`tests/fixtures/benchmark/feeds/LICENSES.md`). |
| MV-D2 | One initial schema (`store/migrations/0001_initial_schema.sql`) replaces the chain of about 50 migrations. Databases from before the move are not carried over: scans are ingested again, and SLA clocks, exceptions and manual closes start again. As built from the plan, and accepted with the built details on 2026-12-24, opening an old database stops with a message saying it was made by an older ShisaGate. |
| MV-D3 | The code that read, and then refused, the old `VULNROUTER_*` settings and `vulnrouter.duckdb` is removed. |
| MV-D4 | Spec row IDs (such as `V4-D31`) stay in code and tests. `docs/spec-rows.md` lists each row that still applies, with its rule and where the design covers it. |

## How the move is done
These are the move plan's approach, not owner decisions:

- The cleanup is done before the copy, as reviewed pull requests in the earlier private repository with the tests running. Nothing is changed during the copy.
- The first commit's tree is exactly the cleaned-up tree of the earlier private repository, checked by comparing git tree hashes.
- The UI and server documents go to `shisagate-server` with decision records 0005 and 0007.

## What stayed behind
Under the move plan, these files are not in `shisagate`. They are in the earlier private repository, and the tag `pre-move` there keeps them as they were:

- the release specs (`docs/specs/`), replaced by `docs/design.md` and `docs/spec-rows.md`;
- the build history (`docs/status.md` and `docs/status.d/`);
- decision records 0006 (its uv and lockfile rule is now in 0016), 0008 (the old name; its trademark check is now a step in `docs/releasing.md`), 0009 (its documents rule is now in 0027) and 0010 (choices for the first release plan).

The remaining records keep their numbers, with gaps, because code cites them. References to issues, pull requests and tickets of the old repository and tracker were removed from the documents, because those numbers mean something else here.

## Consequences
- The history starts on the day of the move. Reasons behind older code are in these records, the design and `spec-rows.md`. For anything else, the archived earlier private repository is the reference, which only the owner can read.
- Every user starts a new database once.
- Open issues are recreated in `shisagate` or `shisagate-server`, not transferred, so private discussion does not move with them.
- Once the code is in `shisagate`, `0001_initial_schema.sql` is never edited in place, and every schema change is a new numbered migration (`docs/engineering_standards.md`).
