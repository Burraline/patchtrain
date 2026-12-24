# 0025. CI runs tests in parallel, scans for security issues, and status notes are one file per pull request

Status: accepted
Date: 2026-12-11

The owner picked these from a review of CI on 2026-12-11.

## Context
- The test suite grew from 18 seconds (2026-11-25) to 13 of the 14 minutes of a CI run (2026-12-11, 5,735 tests), all in one process.
- Two CI failures in three weeks (the `--ca-bundle` help test, and a `--long-sla-days` test) failed only in CI: Typer turns colour on when it sees `GITHUB_ACTIONS`, so colour codes split option names in CLI output.
- 35 of the 50 commits before 2026-12-11 edited `docs/status.md`, each at the top of the same section, so parallel pull requests conflicted.
- The workflow used the default token permissions and actions pinned by tag; Dependabot alerts were off. The repository is private on GitHub Free, so GitHub's own code and secret scanning are not available.

## Decision
- **Parallel tests:** `nox -s tests` runs pytest with `pytest-xdist` (`--numprocesses=auto`; `-- -n 0` runs one process). Tests must collect the same IDs in every worker, so a parametrized value cannot be random. Dev dependencies added: `pytest-xdist` and its `execnet` (MIT both).
- **No colour in tests:** `tests/conftest.py` turns Typer's terminal and colour off before the CLI is imported.
- **bandit** (Apache-2.0, dev dependency) runs on `src/` and `tools/` as `nox -s security`, in the default sessions. B101 (assert) is skipped: asserts only narrow types. A finding judged safe gets `# nosec <ID>` on the reported line and a comment saying why.
- **gitleaks** scans the whole git history in CI on pull requests and weekly, from its official image pinned by digest. It needs Docker, so it is not a `nox` session.
- **Workflow hardening:** a read-only token, actions pinned to full commit SHAs, checkout without stored credentials, a 30-minute job timeout, and a newer push to a pull request cancels the older run.
- **Dependabot** opens weekly pull requests for the GitHub Actions pins and `uv.lock`; Dependabot alerts are on.
- **Status notes:** a pull request adds its "What works on `main`" note as `docs/status.d/<topic>.md`. `nox -s status` (`tools/fold_status.py`) folds them into `docs/status.md`, newest first, in a pull request of its own.

- **Amendment (2026-12-24):** under the move plan (decision 0029), the notes go to `changes.d/<topic>.md` and `nox -s changes` (`tools/fold_changes.py`) folds them into the newest `CHANGELOG.md` entry. `docs/status.md` stays in the old repository.

- **Amendment (2026-12-24):** the self-hosted runner path and the `CI_RUNNER` variable are removed before the repository goes public, so every job, Dependabot's included, runs on `ubuntu-latest`. This replaces the 2026-12-15 amendment.

- **Amendment (2026-12-15):** Dependabot's pull requests run on the self-hosted runner when `CI_RUNNER` is `self-hosted`, the same as other pull requests. They were on `ubuntu-latest` to keep unreviewed dependency code off the owner's machine; the owner accepted that risk when the hosted Actions budget ran out. Unsetting `CI_RUNNER` returns every run to `ubuntu-latest`.

## Consequences
- A CI run is expected to take about half as long, and to use about half the Actions minutes.
- A test that depends on order or shared state between tests now fails; fix the test.
- The timing tests (for example the hostile-input "is fast" checks) run beside other workers; their limits have wide margins, but watch them.
- `status.md` lags `main` until the notes are folded.
- New bandit findings block the build until fixed or marked with a reviewed `# nosec`.
