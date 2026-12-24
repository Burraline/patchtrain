# 0027. Issues are in GitHub Issues, and documents are in the repository

Status: accepted
Date: 2026-12-17

Includes the documents rule of an earlier record of 2026-11-24, which stayed behind at the move to this repository (decision 0029).

## Context
Work needs an issue tracker: the `TODO` standard requires an issue reference. The design, standards and decision records are checked by tests against the schema and the code, so they must be versioned with it. Before 2026-12-11, issues were kept in a separate tracker. The owner's rule dates from that day ("new tickets go to GitHub Issues").

## Decision
- **Issues are tracked in GitHub Issues** on this repository. A reference to an issue is `#123`.
- **Documents stay in `docs/`** (the design, `spec-rows.md`, the standards and the decision records). Issues link to them and do not copy their text.
- **Where an issue ID goes:**
  - branch: `<type>/<number>-short-topic` (`fix/270-ingest-count`);
  - pull request title: starts with the issue (`#270 Count unmapped findings...`);
  - commit footer: `Refs: #123` or `Fixes: #123` (a `Fixes #123` line in the pull request body closes the issue on merge);
  - `TODO` comments: `# TODO(#123): explanation`.

## Consequences
Issues, pull requests and CI share one place, and an issue closes itself when its pull request merges. Each document has one copy, versioned with the code and covered by parity tests. If a document is ever moved out of the repository, the parity tests must change in the same decision.
