# 0002. Table-driven Python policy engine, not OPA

Status: accepted
Date: 2026-11-24

## Context
The design first proposed OPA via `regopy`. That library is young and its Rego coverage is incomplete. The rules are small and tabular.

## Decision
Rules are ordered tables in Python (`policy/`), pure and tested row by row. OPA is deferred.

## Consequences
Rules are testable with plain values and have no runtime dependency. Revisit if users need to write their own policy in a policy language.
