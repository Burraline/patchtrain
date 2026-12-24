# Patchtrain Engineering Standards

Status: **agreed**. Enforced by `nox` (section 6). Section 8 records the decisions.

Baseline: the [Google Style Guides](https://google.github.io/styleguide/), plus two project principles: **DRY** and **modular design**. Where this document says nothing, the Google guide for that language applies. Where this document differs from Google, the difference is listed in section 7 with a reason.

---

## 1. Which Google guides apply

| Area | Guide | Notes |
| :--- | :--- | :--- |
| Python (all of `src/`, `tests/`) | Python Style Guide | Primary standard. Details in section 3. |
| Shell (glue scripts only) | Shell Style Guide | Logic belongs in Python. Keep scripts short. |
| JSON (fixtures, config) | JSON Style Guide | |
| Markdown (README, docs) | Markdown Style Guide | The design doc is exempt for its wide tables. |
| Commit messages | "How to Write a Git Commit Message" (linked from the Google guides page) | |
| SQL | None published by Google | Project rules in section 4. |

---

## 2. Principles

### 2.1 DRY: one source of truth per fact

A fact is a name, a threshold, a rule, a column list, or an enum value. Each fact lives in one place. Everything else derives from it or is checked against it by a test.

Rules:
1. **Domain vocabulary is defined once.** Priority tiers, lifecycle states, queues, exposure and environment values live in one module (`patchtrain/domain/enums.py`) as `enum.Enum` types. Other code imports them. No string literals like `"ACT_NOW"` outside that module and the SQL/doc parity test.
2. **Policy is data.** The priority rules, the action matrix, and SLA hours are tables in code, not `if` chains. A test iterates the table, so adding a rule changes one place.
3. **Thresholds and margins are named constants** in one module (or `fleet_rules.yaml` when users may override them). No magic numbers in functions.
4. **Schema and code are checked, not copied.** The numbered migrations in `store/migrations/` are the schema's source of truth. A test verifies that enum values in code match the live `CHECK` values and the design document's column comments, and that the design document's table columns match `schema.sql` (the check I ran by hand during the merge becomes a test).
5. **SQL fragments reused across queries** (for example the root-resolution views) are views or named query modules, not pasted text.
6. **Rule of three.** Duplicate once if the abstraction is unclear. Extract on the third use. Do not merge code that only looks alike but changes for different reasons.
7. **Tests may repeat themselves** when it makes a case easier to read. Shared setup goes in fixtures.

### 2.2 Modular: layers with one-way dependencies

```
cli                  (entry point: parse input, call a service, print)
   |
services             (orchestration: ingest run, sync feeds, evaluate)
   |
+--+-----------+-----------+
policy        ingest      feeds        store
(pure rules)  (parsers)   (fetchers)   (DuckDB, migrations)
   \             |           |           /
                 domain  (types, enums; no I/O)
```

Dependency rules (enforced by `import-linter`):
1. `domain` imports nothing from the project.
2. `policy` imports only `domain`. It does no I/O, reads no clock, and uses no randomness. Time (`run.started_at`) and feed data are passed in. This keeps the rules testable with plain values.
3. `ingest`, `feeds`, and `store` import only `domain`. They never import each other.
4. `services` may import all of the above. `cli` imports only `services` and `domain`.
5. No circular imports. No module reaches into another package's private names (a leading underscore means private).

Extension points:
- **New input format** (Qualys, CycloneDX): add one module in `ingest/` that implements the parser interface and register it. No edits elsewhere.
- **New feed:** one module in `feeds/` that implements the fetcher interface, plus a snapshot entry.
- **New rule or tier:** edit the policy table and the enum.

I/O stays at the edges. Parsers are functions from a stream to normalized records. Policy functions are functions from values to values. Only `store`, `feeds`, and `cli`/`web` touch files, the network, or the database.

---

## 3. Python rules (Google Python Style Guide)

Adopted as written. The points below are the ones we will check most often.

**Formatting**
- 4-space indent, 80-column limit, no semicolons, trailing commas in multi-line literals.
- Formatter: **Pyink** (Google's Black fork) with `line-length = 80`. The formatter decides layout; do not argue style in reviews.

**Imports**
- Import **modules and packages, not individual classes or functions** (`from patchtrain.policy import priority`, then `priority.classify(...)`). Exemptions: `typing`, `collections.abc`, `typing_extensions`.
- Absolute imports only. No relative imports.
- One import per line (exemptions as above). Groups: `__future__`, standard library, third party, project. Sorted within groups.
- No `from x import *`.

**Naming**
- `module_name`, `package_name`, `ClassName`, `function_name`, `method_name`, `CONSTANT_NAME`, `local_var`, `_private`.
- No single-character names except loop indices, `e` in `except`, `f` in `with`.

**Docstrings and comments**
- Google-style docstrings (`Args:`, `Returns:`, `Raises:`) for every public module, class, function, and method. A module docstring is required.
- `TODO` comments use the current Google format with an issue reference: `# TODO(#123): explanation`. They reference an issue, not a person.

**Language use**
- Type annotations on all public functions and methods in `src/` and `tools/` (tests are the exception, section 7).
- No mutable default arguments. No mutable module-level state.
- `with` for files and any resource. Catch specific exceptions. No bare `except:`. Do not use `assert` for runtime validation.
- Prefer comprehensions for simple cases only. No complex generator pipelines or clever one-liners.
- Logging: pass arguments to the logger (`logger.info("loaded %d findings", n)`), not f-strings.
- Keep functions small and focused: one job, at one level of detail, that you can describe in a sentence without "and". Google's marker is about 40 lines: review a longer function for splitting. **A function in `src/` may not be longer than 100 lines** (owner, 2026-12-17), counted from its `def` line to its last line. `tests/function_length_test.py` enforces it, with a list of the functions that were already over it, each capped at its length then. The list only shrinks: splitting a function removes its entry, and a new long function or a growing listed one fails the test. Between 40 and 100 lines is a review question, not a rule.
- Use `if __name__ == "__main__":` in scripts. Entry points go through `main()`.

**Tooling**
- Linter: `pylint` with Google's published `pylintrc`, kept unmodified at the repo root.
- Types: `mypy` in strict mode on `src/`.
- Tests: `pytest`. Test modules are named `<name>_test.py`, matching Google's convention.

---

## 4. SQL and DuckDB rules (project-specific)

- **Always parameterized.** Never build SQL with f-strings or concatenation. Identifiers that must vary come from an allow-list in code.
- Keywords uppercase, identifiers `snake_case`, one clause per line for multi-line queries, 2-space indent for continuation.
- Schema changes are numbered migration files. Each migration is applied in a transaction after a backup. Applied migrations are never edited.
- `0001_initial_schema.sql` is the schema as it stood at the move to the `patchtrain` repository (MV-D2). Once the code is in that repository, `0001` is never edited in place, and every schema change is a new numbered file after it (a build rule, 2026-12-23, not put to the owner).
- Queries live next to the code that uses them (in `store/`), not scattered across services.
- Only `store/` talks to DuckDB. Services receive plain domain objects.
- Tests use an in-memory or temporary database, not mocks of the database.

---

## 5. Web UI rules

This repository has no web UI. The UI and server are the `patchtrain-server` project (not public yet), which reads the CLI's versioned JSON and keeps its own UI standards (decision 0026).

---

## 6. Quality gates and workflow

**Definition of done for a change**
1. Formatter and linter pass with no new warnings.
2. Type checker passes.
3. Tests pass, including a test for each new rule, branch, or bug fix.
4. Public code has docstrings.
5. No fact is defined in two places (section 2.1).
6. Commit message follows the git guide: short imperative subject (about 50 characters), blank line, explanation of what and why.

**Review checklist** (for self-review and any reviewer)
- Does each new module sit in the right layer, with allowed imports only?
- Is any value, rule, or list now defined twice?
- Is I/O isolated at an edge?
- Could a new input format or rule be added without editing unrelated modules?

**Automation:** `nox` runs format check, lint, types, layer contracts, the bandit security lint, and tests (in parallel, one worker per CPU) with the coverage gate. `nox -s fix` applies the formatter. The same command runs in CI.

**Testing standards**
- `pytest`, with table-driven tests for rule engines (as in `test_priority.py`).
- Golden fixture files for parsers, anonymized, committed.
- Policy tests use plain values and need no database.
- Coverage target: 80% on `policy/` and `domain/`; no hard target elsewhere, but new code needs tests.

---

## 7. Deliberate deviations and clarifications

| Item | Google guide | Project choice | Reason |
| :--- | :--- | :--- | :--- |
| Python version | Not specified | 3.14+ | Matches the design. `requires-python`, mypy `python_version`, and Pyink `target-version` change together. |
| Formatter | Pyink (Google's own tool) | Pyink at 80 columns | Same as the Google guide. Listed here to fix the setting. |
| Test file names | `*_test.py` in Google code | `*_test.py` | pytest's default is `test_*.py`; `python_files` in `pyproject.toml` sets the pattern. |
| Markdown | Google Markdown guide | Design doc exempt from 80-column wrapping and table width | Wide tables are unreadable when wrapped. |
| SQL | No published guide | Section 4 | Fills a gap, does not contradict Google. |
| Function length | "No hard limit", consider splitting past about 40 lines | A firm limit of 100 lines in `src/`, with a shrinking list of existing exceptions (two left: the `sync_feeds` functions, whose length is their parameters) | A limit a test can enforce, set where the list of exceptions is short enough to clear. Google's 40 stays the review marker. |
| Type annotations in tests | Annotate code that is public or likely to change | Test functions are not annotated; `mypy` (strict) runs on `src/` and `tools/` | A test function takes fixtures and returns nothing, and is not an API; about 3,000 annotations would add noise and no safety. The things a test calls are annotated and checked. Owner, 2026-12-17. |

---

## 8. Decisions (agreed)

| # | Decision | Choice |
| :--- | :--- | :--- |
| 1 | Line length | 80 columns |
| 2 | Imports | Modules only; exempt `typing`, `collections.abc`, `typing_extensions` |
| 3 | Type checker | `mypy`, strict, on `src/` |
| 4 | Layer enforcement | `import-linter` contracts in `pyproject.toml` |
| 5 | Test file naming | `*_test.py` |
| 6 | Coverage gate | 80% on `policy/` and `domain/` |
| 7 | Task runner | `nox` |

### Scaffold alignment (done)
- Absolute module imports throughout; no relative imports.
- Enums live in `domain/enums.py` and are used by the policy, services, and CLI (the CLI's choice lists come from the enums).
- Layout follows section 2.2: `domain/`, `policy/`, `ingest/`, `feeds/`, `store/`, `services/` and `cli`.
- The schema is one file, `store/migrations/0001_initial_schema.sql` (MV-D2), loaded by `store/db.py`; a later change adds a numbered migration after it.
- Parity tests (`tests/schema_parity_test.py`) check enums against the design doc and live `CHECK` constraints, and the design doc's tables and columns against the live schema.
- `nox` runs format, lint, types, layers, and tests on Python 3.14 with `uv` and the locked dependencies. All pass. `nox -s audit` (network) checks the lock for known vulnerabilities.

### Known gaps
- None open.

---

## 9. Test data and sensitive data

Scan exports contain hostnames, IP addresses, installed software, and the vulnerabilities of named hosts. That is sensitive even for a small environment.

1. **Real scan data never enters the repository**, including in test fixtures, issues, logs pasted into docs, and commit history.
2. Fixtures live in `tests/fixtures/` and are synthetic or anonymized: hostnames like `host-001.example.test`, IPs only from the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), no usernames, credentials, internal domains, or file paths in plugin output.
3. `.gitignore` blocks `*.nessus`, `*.nessus.xml`, and scan CSVs everywhere except `tests/fixtures/`. A fixture exception is added deliberately, after review.
4. Do not log scanner-derived values (hostnames, IPs, package lists) at INFO or above. Log counts and IDs. Never log secrets or credentials.
5. The local database and its backups are never committed (`*.duckdb`, `*.duckdb.bak.*` are ignored) and are created with mode `0600`.
6. `uv run python tools/anonymize_scan.py IN OUT` turns an export into a candidate fixture. It needs Python 3.10 or later, which `uv run` provides; a bare `python3` may be older and fail at import. It replaces host names, addresses, MACs, user names, e-mail addresses, credentials, file paths and internal names, the same stand-in for the same value, and reports counts and line-numbered warnings, never the values. A name that shares a label with a host's domain (a company name under a public suffix) is warned about, not replaced. It is a helper, not a guarantee: a person reviews every line of a fixture before it is committed. Run it on your own machine only, and never commit or attach the input.

---

## 10. Dependencies and supply chain

1. `uv.lock` is committed. `nox` installs exactly the locked versions (`uv sync --frozen`).
2. `nox -s audit` runs `pip-audit` against the lock. CI runs it on every pull request and weekly. It needs network access, so it is not in the default local run.
3. Before adding a dependency, check: it is needed (do not add a package for a few lines of code); its license is permissive and compatible with Apache 2.0 (MIT, BSD, Apache; flag GPL, AGPL, LGPL for discussion); it is maintained. Record the reason in the commit message.
4. Vendored third-party files keep their licence file beside them and are listed in `THIRD_PARTY_FEEDS.md` under bundled software.
5. External data feeds are documented in `THIRD_PARTY_FEEDS.md` with their terms verified before the release that first uses them.

---

## 11. Version control, CI, and decisions

1. **Git, trunk-based.** `main` always passes `nox`. Work happens on short-lived branches and merges in small changes through pull requests. Remote: `https://github.com/Burraline/patchtrain`.
2. **Issues live in GitHub Issues** on this repository (decision 0027). Every change that is not a trivial fix has an issue. Link by ID, `#123`:
   - Branch: `<type>/<number>-short-topic` (`feature`, `fix`, `docs`), for example `fix/270-ingest-count`.
   - Pull request title: starts with the ID, for example `#270 Count unmapped findings`. A `Fixes #123` line in the body closes the issue when the pull request merges.
   - Commit footer: `Refs: #123`, or `Fixes: #123` when the change closes it.
3. **Commit messages** follow the Google-linked guide: imperative subject of about 50 characters, blank line, body wrapped near 72 columns explaining what and why, then the issue footer.
4. **TODO comments** reference an issue, `#123` (section 3). A `TODO` without an issue ID is not allowed. Open work belongs in the tracker, not in comments.
5. **Documents: the repository is the source of truth.** Design, standards, and decision records stay in `docs/` so they are versioned with the code and checked by the parity tests. Issues link to them (descriptions, comments), never copy them. Copies would break the DRY rule and drift.
6. **CI** (`.github/workflows/ci.yml`) runs `nox` on every push to `main` and every pull request, and `nox -s audit` (pip-audit) and a gitleaks scan of the whole history weekly and on pull requests. A newer push to a pull request cancels its older run. The workflow's token is read-only, actions are pinned to full commit SHAs (Dependabot updates them weekly, with `uv.lock`), and the gitleaks image is pinned by digest. Tests run with colour off (`tests/conftest.py`), so CLI output in CI matches a local run.
7. **Decision log.** A change to a standard, the technology stack, or the architecture is recorded as a short file in `docs/decisions/` (context, decision, consequences). Reviewers and agents treat recorded decisions as settled unless a new record supersedes them.
8. **Spec and design before build.** Every project or release has a written spec and the matching `docs/design.md` changes, and the owner accepts both before build work starts. Each accepted decision gets a row in `docs/spec-rows.md`, which keeps its ID, and the design states the rule as it stands (a plan default of the move, decision 0015; the row IDs themselves are kept by MV-D4). The spec records the acceptance. Spec, design and spec-row changes land in the same pull request. See `docs/decisions/0015-spec-and-design-accepted-before-build.md`.
9. **Change notes.** A pull request that changes what a user sees adds its note as `changes.d/<topic>.md` rather than editing `CHANGELOG.md`, so parallel pull requests do not conflict. `nox -s changes` folds the notes in, at a release or when several have built up, in a pull request of its own.
