# Contributing to Patchtrain

This page says how we work. The rules themselves live in
[docs/engineering_standards.md](docs/engineering_standards.md); this page links
to them instead of repeating them, so there is one place to change a rule.

## Start here

1. Read the [README](README.md), then [docs/README.md](docs/README.md). The
   index there says which document governs what and which wins when two
   disagree: standards, then design, then recorded decisions.
2. Do not reopen a choice in [docs/decisions/](docs/decisions/) unless you are
   writing a newer record that supersedes it.
3. Find or open an issue before you change anything that is not a trivial fix.

## Set up

You need Python 3.14 or later and [uv](https://docs.astral.sh/uv/).

```
uv sync --all-extras
uv run nox
```

`nox` is the same command CI runs. It installs exactly what `uv.lock` pins.

| Command | What it does |
| :--- | :--- |
| `uv run nox` | Format check, lint, types, layers, security lint, tests with the coverage gate |
| `uv run nox -s fix` | Applies the formatter |
| `uv run nox -s tests` | One session on its own (also `format`, `lint`, `types`, `layers`, `security`) |
| `uv run nox -s audit` | `pip-audit` against the lock. Needs the network, so it is not in the default run |
| `uv run nox -s changes` | Folds `changes.d/` into `CHANGELOG.md` (see below) |

## Code style

The standard is the
[Google Python Style Guide](https://google.github.io/styleguide/pyguide.html),
set out in section 3 of the engineering standards. A tool checks what a tool
can, so you do not argue style in review:

- **Pyink** formats, at 80 columns. Run `nox -s fix`.
- **pylint** runs with Google's own `pylintrc`, kept unmodified at the repo
  root.
- **mypy** runs in strict mode on `src/`. Public functions are annotated.
- **import-linter** enforces the layers (section 2.2): `domain` imports
  nothing of ours, `policy` does no I/O, and `ingest`, `feeds` and `store` never
  import each other.

What no tool checks, and review does: import modules, not classes; Google-style
docstrings with `Args:`, `Returns:` and `Raises:` on every public function;
`TODO(#123)` comments that name an issue; no value, rule or list defined in two
places (DRY, section 2.1); I/O only at the edges.

Test files are named `<name>_test.py`. Policy tests use plain values and need
no database. Parser tests use committed, synthetic fixtures.

## How a change goes in

1. **Issue.** Work is tracked in this repository's GitHub Issues (decision
   0027).
2. **Branch** from `main`: `<type>/<number>-short-topic`, with `feature`, `fix`
   or `docs` as the type, for example `fix/270-ingest-count`.
3. **Tests.** Every new rule, branch and bug fix has a test. We usually write
   the failing test first, then the code.
4. **Small pull requests.** One change each. A larger one goes in slices that
   each pass on their own.
5. **Pull request title** starts with the issue: `#270 Count unmapped
   findings`. Put `Fixes #270` in the body when the pull request finishes the
   issue, and `Part of #270` when it does not.
6. **Commits:** an imperative subject of about 50 characters, a blank line, then
   what and why, wrapped near 72 columns, with the issue in the footer.
7. **Change note.** If the change alters what a user sees, add
   `changes.d/<topic>.md` (see its README) instead of editing
   `CHANGELOG.md`, so parallel pull requests do not conflict.
8. **Merge** with a squash, and delete the branch. The squash keeps the
   pull request number in the subject (`(#271)`), which the "Next release"
   issue links to. That issue lists every merge since the latest release and
   updates itself. `main` is ahead of the latest release and carries a
   development version; releasing is in `docs/releasing.md`.

## Specs, design and decisions

Behaviour is written down before it is built. A release or project has a spec
and matching changes in `docs/design.md`, and the owner accepts both before
build work starts (decision 0015). Open questions are rows in the spec's
table, each with options and a recommendation; build starts from the accepted
row, which then goes into `docs/spec-rows.md` with its ID. The design states
each rule as it stands now, so it is the one current specification. A change to a standard, the stack or the architecture gets a
short record in `docs/decisions/` (template: `0000-template.md`).

## Data and secrets

- **Real scan data never enters the repository**: not in fixtures, issues, logs
  or commit history. Fixtures are synthetic or anonymized (section 9), and
  `tools/anonymize_scan.py` helps but does not replace reading every line.
- Never commit secrets. A gitleaks scan runs on every pull request.
- A vulnerability in Patchtrain itself is reported privately, never in an issue
  or pull request: see [SECURITY.md](SECURITY.md).
- Benchmark fixtures hold only trimmed output of public sources.
- Logs carry counts and IDs, not hostnames, addresses or package lists.

## Dependencies and feeds

- Add a dependency only when it is needed, permissively licensed and
  maintained, and say why in the commit message (section 10). `uv.lock` is
  committed.
- A new external data feed is documented in
  [THIRD_PARTY_FEEDS.md](THIRD_PARTY_FEEDS.md), with its terms checked, before
  the release that first uses it. A feed that sends anything about the user's
  fleet is off by default and says so before it sends.

## CI

CI runs `nox` on every push to `main` and every pull request, plus `pip-audit`
and a gitleaks scan, on GitHub-hosted runners. When GitHub's checks cannot
run, run `nox` and `nox -s audit` yourself and post the result on the pull
request. Merging without GitHub's checks is the owner's decision, and the pull
request should say that the checks did not run.
