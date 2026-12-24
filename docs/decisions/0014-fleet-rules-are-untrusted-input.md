# 0014. Fleet rules are untrusted input

Status: accepted
Date: 2026-11-25

## Context
`fleet_rules.yaml` (design 5.4) is edited by people and may be copied from elsewhere. It holds regexes that run against every hostname, and YAML can build objects or expand aliases into very large structures. A bad file must give a clear error, never a traceback or code execution.

## Decision
- Parse with PyYAML's `SafeLoader`, refusing aliases and duplicate keys, with a 1 MiB limit. No new dependency: `pyyaml` and `pydantic` are already used.
- Validate with a strict pydantic schema (unknown keys, wrong types, and duplicate rules are errors). Error messages name the location and never echo values or keys the file chose (an unknown key is shown as "(unknown key)").
- Check each regex before use (`domain/fleet.py`): at most 200 characters, 10 groups, 2 unbounded repeats (on a 253-character hostname that does not match, 3 repeats took about 0.9 s per match and 2 take about 14 ms), repeat counts up to 100; no backreferences or lookaround; no repeat on a group that holds an unbounded repeat or an alternation. Hostnames over 253 characters never match.
- Add an optional `ecosystem_owners` map, because design 5.4 names a `package_ecosystem` owner fallback without saying where it is configured.

## Consequences
Some safe regexes are refused. The scan is conservative, not a proof of linear time. If users need richer patterns, move to a linear-time engine such as RE2, which would be a new dependency and a new record.
