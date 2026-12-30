# Patchtrain documentation index

## Using Patchtrain

| File | Read it to |
| :--- | :--- |
| `guide/getting-started.md` | Install, run the demo, and run your own scan |
| `guide/how-it-works.md` | Understand tiers, lifecycle, queues, SLA, domains, owners and exceptions |
| `guide/scan-files.md` | Choose between the Nessus and generic adapters and write a column mapping |
| `guide/configuration.md` | Write `fleet_rules.yaml` and `teams.yaml`; set environment variables |
| `guide/commands.md` | Look up a command and its options |
| `guide/output.md` | Read the JSON output standard, error codes and exit codes |
| `../CHANGELOG.md` | See what each release added and changed |

The rest of this index is for people who change the code or the design.

## Building Patchtrain

Each document governs one area. When two disagree, the earlier one in the precedence list wins, and the later one is fixed.

## Precedence

1. `engineering_standards.md`: how code is written, tested, and shipped.
2. `design.md`: what the system does and how it behaves, with `spec-rows.md` explaining the spec row IDs it cites.
3. `decisions/`: why choices were made. A recorded decision stays settled until a newer record supersedes it.

## Documents

| File | Governs | Load it when |
| :--- | :--- | :--- |
| `../CONTRIBUTING.md` | How a change goes in: setup, branches, pull requests, change notes, specs, CI | Your first change, or before opening a pull request |
| `engineering_standards.md` | Style (Google), DRY, layers, tests, security, dependencies, git, CI | Writing or reviewing any code |
| `design.md` | The current specification: schema, rules, policy tables, scope | Changing behavior, schema, or rules. Large (about 110 KB). Read the relevant section only |
| `spec-rows.md` | What each spec row ID (`V4-D31`) means, and the design section that states it | Reading a row ID in code, a test or the design |
| `releasing.md` | Versions, the changelog and the release workflow | Preparing a release |
| `test-targets.md` | The public test targets and the scan-only end-to-end trial (`tools/trials/scan-targets.sh`) | Trying a change on real public images and apps |
| `decisions/` | Decision records (template: `0000-template.md`) | Before reopening a settled choice |
| `../THIRD_PARTY_FEEDS.md` | Feed terms and bundled software | Adding a feed or dependency |

## Rules that apply everywhere

- **DRY:** each fact (name, value, rule, column list) lives in one place. Parity tests in `tests/schema_parity_test.py` enforce this for enums, the schema, and the design document.
- **Modular:** dependencies point downward (`cli` to `services` to `policy`/`ingest`/`feeds`/`store` to `domain`). `import-linter` enforces it.
- **Done means `nox` passes** (format, lint, types, layers, tests).
- **No real scan data** in the repository, ever (`engineering_standards.md` section 9).
- **Record decisions** in `decisions/` when a standard, the stack, or the architecture changes.
- **Issues are in GitHub Issues** (decision 0027). Reference them as `#123` in branches, pull request titles, commit footers, and `TODO(#123)` comments. These documents stay in the repository; issues link to them and do not copy them.
