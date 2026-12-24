# 0015. Spec and design are accepted before build

Status: accepted
Date: 2026-11-25

## Context
The first release plan had an accepted spec before any build work. The second started without one, and several of its tickets were merged before a spec existed. The review of its spec also found that deferring the `design.md` edits to the build pull requests leaves the design out of step with the plan.

## Decision
Every project or release has a written spec and the matching `docs/design.md` changes. The owner accepts both before build work or worker dispatch starts. "The owner" is the project owner who accepts specs. The spec header records who accepted it and when, and the decisions table records each answer. Spec and design changes go in the same pull request, so they are accepted together. Spikes that only gather facts for the spec may run first.

## Consequences
Build tickets wait for acceptance. A spec change after acceptance is a new pull request that updates the spec and the design together. Reviewers check that the design matches the spec before merging a docs pull request. Recorded in `docs/engineering_standards.md` section 11.

**Amended 2026-12-24:** the specs written before the move to the `patchtrain` repository stay behind (decision 0029). Their row IDs stay in the code, with `docs/spec-rows.md` as the lookup (MV-D4, owner, 2026-12-23). Plan defaults of the move, not asked separately: `docs/design.md` is the one current spec, and a new spec row is added to `docs/spec-rows.md` and the design together. The owner's acceptance before build is unchanged.
