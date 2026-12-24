# 0022. Remediation domains are configurable

Status: accepted
Date: 2026-11-28

Amends ADR 0019 (the remediation domain is classified, not inferred) by making the list of domains and the rules that place findings data, not code. Owner decision 2026-11-28: "domains and teams are something that should be configurable", with "1. rules table 2. add and reorder" (spec row V2B-D10).

## Context
ADR 0019 made the domain a table-driven classifier in `policy/domain.py` with a fixed enum of five domains. Teams were already configurable (`teams.yaml`, V2-D10), so a team could not be given a kind of work the code did not know. v0.2b adds a sixth domain, `CONTAINER_IMAGE`, and the owner asked that domains be configurable in the same way.

## Decision
- A **domain is its name**, a string: `enums.RemediationDomain` keeps its name and its six shipped constants (`OS_PACKAGE`, `APPLIANCE`, `INSTALLED_SOFTWARE`, `APPLICATION_DEPENDENCY`, `CONTAINER_IMAGE`, `UNKNOWN`) but is no longer a closed enum. Stored decisions keep the name as text, so a database written before this change reads as it did, and a decision made with a domain from a file still reads after the file is gone.
- The **table** (`domain/domains.py`) lists the domains and the rules, first match wins. A rule has cases; a case has conditions over the inputs the classifier reads (asset type, package ecosystem, source format, scanner result class, whether an ownership rule matches by CPE) and an evidence template. The shipped table is the v0.2a classifier plus the sixth domain, with the same rule numbers and evidence text, so a run with no file behaves as before.
- An optional **`domains.yaml`** (`--domains`, `PATCHTRAIN_DOMAINS`) adds domains and rules **after** the shipped rules, in the file's order. It cannot change, remove or reorder a shipped rule, so a finding the shipped rules place never moves. `UNKNOWN` is reserved: it is the fallback and never a rule's target.
- A rule can only test the named inputs. An evidence template can only use plain `{name}` placeholders for the conditions its case sets, filled from values the classifier read, never a host name. The file is untrusted input (decision 0014): size cap, no YAML tags, no aliases, no repeated keys, errors that name the location and never echo the text.
- `teams.yaml` `accepts`, `fleet_rules.yaml` `domain_owners` and the `domains:` filter of an ownership rule must name a domain of the table in use. Every command that reads those files takes the same `--domains`.

## Consequences
- A site can route a kind of finding to a team with no code change, and a new built-in domain (such as `CONTAINER_IMAGE`) is a shipped row, not a migration.
- The same `domains.yaml` must be given to every command that reads the rules or teams, or they refuse a file that names an added domain. This is deliberate: a name that means nothing is an error, not a guess.
- The file's SHA-256 is stored on each evaluation run as `domains_hash` (`none` for a run without the file), as the rules and teams hashes are. **Changed 2026-12-06:** the first version of this decision did not store it; the owner answered the review's audit question on 2026-11-28 ("store the hash"). Each decision also carries its domain and the rule that chose it as evidence.
- A user rule that overlaps a shipped one is unreachable for the inputs the shipped rule takes; that is the price of "shipped rules are not edited in place".
