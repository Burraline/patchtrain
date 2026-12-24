# 0030. Core's JSON output follows one standard, patchtrain-output/1

Status: accepted, OS-D13 on a reading of the owner's answer (see the OS rows)
Date: 2026-12-24

The outline of the standard was accepted by the owner on 2026-12-24 as SV-D9 of the design of `patchtrain-server`, which is not public yet, (`docs/design.md` in that repository, section "Core's output standard"). This record turns the outline into core's rules: spec rows OS-D1 to OS-D13 and design section 5.8. The owner answered the open questions on 2026-12-24. The owner answered the `plan` question on 2026-12-24 with "yes bring plan in line as well", so `plan` joins as `upgrade-plan/3`. That the same answer accepts the rest of OS-D13 and its table is a reading of that answer, not a separate question; the owner was told of it and has not objected. The status of each row is recorded with the OS rows.

## Context
- The server reads core's JSON rather than importing core (decision 0026). Only `plan` has a published schema today (`upgrade-plan/2`).
- `report`, `actions`, `exception list`, `context-coverage`, `coverage-review`, `teams` and `priority-vs-source` print JSON with no schema. `ingest`, `evaluate` and `run` print text only.
- Every failure prints `error: <message>` to standard error and exits 1, with no code a program can read. A command line the parser refuses exits 2.
- Nothing is built on these shapes yet, so they can be fixed before 1.0. The owner chose to tidy them now rather than keep every field, and to bring `plan` in line as `upgrade-plan/3` ("yes bring plan in line as well", OS-D13).

## Decision
- One standard, `patchtrain-output/1`, sets what every JSON document of core has in common: the common start, the shared words, the asset object, errors, warnings, times, versioning and which stream gets what (OS-D1 to OS-D9).
- One shared schema file, `patchtrain-output-1.schema.json`, defines these once. Every document's schema refers to it, and both ship inside the package with sample files (OS-D10).
- `ingest/1` and `evaluation/1` are the first documents built on it (OS-D11, OS-D12). `evaluation/1` lists what changed since the run before, so the comparison stays in core.

## Consequences
- The server checks every document against core's published schemas and keeps no copy.
- Error codes are part of the contract. A new code is an addition; a code never changes meaning and is never reused.
- The other documents of SV-D9 (`report/1`, `actions/1`, `assets/1`, `exceptions/1`, `change/1`, `feeds/1` and the rest) follow in their own issues, each built on this standard.
- Revisit when a reader needs a document core cannot give in one call.
