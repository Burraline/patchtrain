# 0031. The project is named Patchtrain, by Burraline

Status: accepted, with spec rows RN-D1 and RN-D2
Date: 2026-12-24

This record replaces the naming in decision 0020. The owner chose the name on 2026-12-24 ("patchtrain it is") and the organisation the same day ("done. Burraline it is patchtrain repo named same with the server"). The owner then accepted the rename plan for core with "go ahead" (2026-12-24), in answer to a post that described the clean switch, the new standard name, the schema addresses and the User-Agent.

## Context
- The project was ShisaGate (decision 0020), in the `Shisa-Works` organisation.
- No one outside the project uses core yet, so no old name needs to keep working.
- Core goes public as a fresh repository made from one clean commit (decision 0029's plan, with the owner's choice of 2026-12-24).

## Decision
- The package, the import name and the command are `patchtrain`. There is no `shisagate` alias.
- Environment variables use the `PATCHTRAIN_` prefix, and the default database is `patchtrain.duckdb`. The files kept beside the database follow its name, as before.
- The output standard is `patchtrain-output/1`. A reader also accepts `shisagate-output/1` for files written before the rename (RN-D2). Document names such as `report/1` do not change.
- Every shipped schema's `$id` is `https://github.com/Burraline/patchtrain/schemas/<file>`, held in one constant (`services/output.SCHEMA_ID_BASE`) that a test checks every schema against (RN-D1).
- Feed and registry requests send `patchtrain/<version> (+https://github.com/Burraline/patchtrain)`. It names the tool and links the public repository, which crates.io and Sonatype ask tool makers for, and it carries no e-mail address.
- The OpenRewrite recipe names are `patchtrain.UpgradePlan` and `patchtrain.UpgradePlan<N>`.
- The server repository is `patchtrain-server`, which is not public yet.

## Consequences
- An existing setup moves by renaming its database files and variables and reinstalling (the "Moving from ShisaGate" section of the getting-started guide). The database schema carries no product name, so it does not change.
- Each command warns on standard error about a `SHISAGATE_` variable still set (its name and the new one, never its value) and about a `shisagate.duckdb` at the default path when `patchtrain.duckdb` is missing. The old names are still not read.
- Reasons stored by runs before the rename keep the old name in their text. They are not rewritten.
- Decisions 0020 and 0029 keep the old names, as history.
- No repository is ever created at a `Shisa-Works` address, so GitHub's redirects from the old addresses keep working.
