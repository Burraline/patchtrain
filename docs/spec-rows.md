# Spec rows

Code, tests and docs cite spec decision rows by ID, such as `V4-D31`. The specs that held them stay behind in the old repository, so this page lists each row that still applies: its ID, its rule in one or two sentences, and the design section that covers it. Owner decision MV-D4 (2026-12-23) chose this page over removing the IDs.

- **IDs:** the prefix names the spec. v0.1a and v0.1b both numbered their rows `D1`, `D2`, so they are now `V1A-D1` and `V1B-D1`.
- **Rules:** each rule is the row as it stands now, with its later amendments and the rows that changed it folded in. A rule built but not yet accepted by the owner says so.
- **Built details, 2026-12-24:** the owner accepted in one answer ("Yes to all", 2026-12-24) every detail then marked as built but not accepted, or as built, in these rows and the design: the two V2B-D22 amendments, the V2-D25 details, the other V2B-D16 details (decision 0023), MV-D2's refusal of an old database, and the details built for DI-D5 and DI-D6. The question summarised them and recommended accepting them all. They were not chosen one by one. Plan defaults of the move (MV-D1, decision 0015) are not part of it.
- **Rows left out:** a row that only planned work (which tickets, in what order, which release) or that a later row replaced is not listed. Each section names its rows left out and why.
- **Design:** a number such as 5.3 is a section of [design.md](design.md).
- **Source:** the 15 specs in `docs/specs/` of the earlier private repository, at its `pre-move` tag, compiled 2026-12-23.

## MV: the move to the new repository

| ID | Rule | Design |
|---|---|---|
| MV-D1 | The benchmark fixture keeps the real EPSS scores, with FIRST's credit. Plan defaults with it, not asked separately: the Debian fixture keeps only status, fixed version and urgency, and a licence notice covers the feed fixtures. | 8 |
| MV-D2 | One initial schema file replaces the migration chain, and databases from before the move are not carried over. As built from the plan, and accepted with the built details on 2026-12-24, a database made by the old chain is refused unchanged, with a message to start a new one. | 4.3 |
| MV-D3 | There is no code for the old VulnRouter names (settings and database file); it replaces V2-D21. | 6 |
| MV-D4 | Spec row IDs stay in code and docs, and this page says what each one means. | |

## V1A: the walking skeleton (v0.1a)

| ID | Rule | Design |
|---|---|---|
| V1A-D1 | A finding stores a title, so a report does not show bare plugin IDs. | 4.3 |
| V1A-D2 | Each scan writes `finding_history` rows for the findings it saw, so evaluation knows what the latest scan reported. | 4.2 |
| V1A-D3 | A Nessus plugin of severity 0 with no CVE is skipped, and the skipped count is reported. | 5.1 |
| V1A-D4 | The CVSS score is the v3 score, else the v2 score. | 5.5 |
| V1A-D5 | Ingesting a file already ingested changes nothing. | 5.1 |
| V1A-D6 | `finding_id` is a UUIDv5 of the finding's natural key. | 4.2 |
| V1A-D7 | `evaluate` stops when a feed snapshot it needs is missing, rather than evaluating without it. | 5.5 |
| V1A-D9 | HTTP uses the standard library's `urllib`; feed files are validated with Pydantic. | 6 |
| V1A-D11 | The database is `./patchtrain.duckdb`, with snapshots beside it in `patchtrain.duckdb.snapshots/`; `--db` or `PATCHTRAIN_DB` overrides it. | 6 |

Left out: V1A-D8 (placeholder decisions, replaced by the policy engine) and V1A-D10 (report order, replaced by V2-D19).

## V1B: the first policy engine (v0.1b)

| ID | Rule | Design |
|---|---|---|
| V1B-D5 | By default no request goes to Red Hat: `sync-feeds` writes an empty `redhat_csaf` snapshot, so `evaluate` still runs. The opt-in path seeds once from the bulk archive and then mirrors each file `changes.csv` lists, so no request names a fleet CVE. | 5.3, 8 |
| V1B-D6 | A feed snapshot is a manifest of file hashes with content-addressed files (`<feed>/files/<sha256>.gz`), and one `feed_snapshots` row per feed and sync. | 4.3 |
| V1B-D7 | Red Hat lifecycle comes from VEX only. `no_fix_planned` is will-not-fix and goes to the target-major check; a status the code does not know gives `UNKNOWN`, never a guess. When a product lists several remediations, the strongest wins, in the order of `RemediationCategory`. | 5.3 |
| V1B-D8 | A dist tag with no minor (plain `el8`) uses the highest `MAIN` stream, for fix-version checks only. `VENDOR_NOT_AFFECTED` needs a known minor. | 5.3 |
| V1B-D9 | An asset with no OS major branch gets lifecycle `UNKNOWN`, the scanner's fixed version is not used, and the reason is in the rationale and the report. | 5.3 |
| V1B-D10 | A package that the Nessus plugin output yields is ecosystem `rpm`, unless V1B-D35 refuses it; otherwise the ecosystem is empty. | 5.1 |
| V1B-D11 | Nessus CPE text is stored in `asset_cpes`, so `match_cpe` ownership rules work for appliances. | 5.4 |
| V1B-D12 | Exceptions are scoped to a finding, to an advisory and owner, or (since V2-D11) to an advisory and cluster. | 5.5 |
| V1B-D13 | Exceptions are managed with `exception add`, `exception revoke` and `exception list`. | 5.5 |
| V1B-D14 | `policy.epss_hysteresis` in `fleet_rules.yaml` sets the EPSS hysteresis margin: default 0.02, from 0 to 0.05, strictly validated. | 5.4, 5.5 |
| V1B-D15 | Ingest merges `ip:x` into `fqdn:h` only when a scan reports that FQDN and IP together for one host, and no other FQDN holds a still-valid alias on the IP (V1B-D28's dated rule). Anything else is skipped and counted. | 4.1 |
| V1B-D16 | The context coverage report suggests IPv4 /24 blocks and host name prefixes, ranked by the findings they would classify, each covering at least 2 assets. | 5.4 |
| V1B-D17 | `export --queue Q --output PATH [--force]` writes one queue as CSV, mode 0600. "Sanitized" means formula-safe, not redacted. | 5.5 |
| V1B-D18 | `evaluate` stops with a message to run `sync-feeds` when a Red Hat or endoflife snapshot is missing. With the Red Hat lookup off, RPM findings are `UNKNOWN`. | 5.3 |
| V1B-D19 | Each stored run records the `rule_version` it was evaluated with. | 5.5 |
| V1B-D20 | Performance figures are goals to measure, not gates. | 7 |
| V1B-D21 | Checking parsers against real exports is not a gate, as real exports never enter the repository; text read wrongly fails safe (no running-kernel flag, no auto-close). | 7 |
| V1B-D22 | `VENDOR_NOT_AFFECTED` needs a known minor and a chosen stream at or above it; a stream below the installed minor gives `UNKNOWN`. `known_affected` with `no_fix_planned` goes to the target-major check. | 5.3 |
| V1B-D23 | `remediation_key` is `owner:package:fix`, lower case, with any character outside letters, digits and `.+_:~-` written as `-`. | 5.5 |
| V1B-D24 | A scan with no OS text keeps the OS text, branch and derivative flag an earlier scan gave; a scan with OS text replaces all three, even when the text is not recognised. | 5.1 |
| V1B-D25 | An exception applies to a run when it was added by the run's start, is not revoked, and expires after the start; at the exact expiry instant it has expired. | 5.5 |
| V1B-D26 | `context-coverage` is read-only, and `evaluate` prints the same table. For exposure, environment and owner it counts the assets and findings that are unknown. | 5.4 |
| V1B-D27 | An EPSS hysteresis hold needs a prior decision made by an EPSS rule; a KEV rule, the CVSS fallback, a KEV finding today or a missing score is never held, and a margin of 0 turns holds off. A held decision keeps the prior tier and rule. | 5.5 |
| V1B-D28 | The merge runs in the ingest transaction, only for pairs the scan reports together and only when the `ip:x` asset exists. Only an alias seen within the staleness window blocks it. | 4.1 |
| V1B-D29 | The CSV export reads the latest run. Cells that could be formulas get a leading quote, control and invisible characters are replaced, the file is mode 0600, an existing file needs `--force`, and a symbolic link is refused. | 5.5, 6 |
| V1B-D30 | A binary RPM with no entry of its own in the host's major release is matched to its source component. An assumed epoch shows in the reason, and "no record" is told apart from "not fetched". | 5.3 |
| V1B-D32 | `report` shows a held finding as `<TIER> HELD`, and its JSON carries `hysteresis_held`; the CSV export is unchanged. | 5.5 |
| V1B-D33 | `unmerge LEGACY_ID --reason TEXT [--actor NAME]` undoes one merge made by ingest. No command merges. | 4.1 |
| V1B-D34 | When one file of a Red Hat mirror sync fails, the good files fetched before it are kept, so the next sync continues there. | 5.3 |
| V1B-D35 | Plugin output whose version or release carries a Debian or Ubuntu marker is not parsed as an RPM package. | 5.1 |
| V1B-D36 | `assets.os_observed_at` is the time of the latest scan that gave the asset OS text; a scan without OS text leaves it. | 4.3, 5.1 |
| V1B-D37 | Feed requests trust the operating system's certificate store; `--ca-bundle` or `PATCHTRAIN_CA_BUNDLE` names another bundle. | 6 |
| V1B-D39 | When every stored finding is fixed, `evaluate` says so; an empty database says to ingest a scan first. | 5.5 |
| V1B-D40 | A held finding's report shows both the prior rule and the rule today's EPSS gives. | 5.5 |
| V1B-D41 | Kernel packages that dnf installs side by side get a `package_slot`, so each installed kernel is its own finding. | 4.2 |
| V1B-D42 | A scan's time comes from the file when it has one, else its ingest time; history and closure order scans by it, and a file time too far ahead is refused. | 5.1 |
| V1B-D43 | `asset_cpes.last_seen` is the time of the scan that last wrote the row. | 4.3 |
| V1B-D44 | An empty or blank `--ca-bundle` stops before any work with a message. | 6 |
| V1B-D45 | Report, export and exception text replace invisible characters with `?`, including Hangul fillers, the braille blank, Khmer inherent vowels and Mongolian variation selectors. | 6 |
| V1B-D46 | The snapshot root may be a symbolic link the user chose; the folders below it may not, and delete steps never follow a swapped link. | 6 |
| V1B-D47 | The EPSS file is fetched at most once a UTC day, as FIRST asks. | 5.5, 8 |

Left out: V1B-D1 to D4 (release planning and done work), V1B-D31 and D38 (repairs of stored rows, removed by MV-D2).

## V2: generic ingest, domains and teams (v0.2a)

| ID | Rule | Design |
|---|---|---|
| V2-D1 | A report that is not from a known scanner is read by the generic CSV adapter, through a YAML column mapping (`--mapping FILE`). | 5.1 |
| V2-D2 | A component's identity never comes from the advisory: a row with no component fields and no source finding ID is refused and counted. A language package's slot is its version only when the report lists more than one version of it, and the SLA clock does not reset when a slot changes. | 4.2, 5.1 |
| V2-D3 | The four-level asset identity is never weakened. A mapping may declare `domain_suffix`, which turns a short host name into an FQDN. | 4.1 |
| V2-D4 | The source's severity, SLA days and breach flag go in `finding_source_facts`, every row of a scan kept (V2-D18). `priority-vs-source` compares them with Patchtrain's tiers, read-only and as counts only; `--long-sla-days` (default 60) sets the long-SLA line. | 4.3, 5.5 |
| V2-D5 | A table-driven classifier gives each finding a remediation domain in Stage 1, first match wins, and the domain and its evidence are frozen on the decision. Six domains ship, and `domains.yaml` can add more (V2B-D4, V2B-D10). | 5.7 |
| V2-D6 | Ownership precedence is `asset_overrides`, then `asset_ownership_rules` (which may claim only some domains, V2-D15, or match an application), then `domain_owners`, then `ecosystem_owners`, then unknown. | 5.4 |
| V2-D7 | `actions` counts, for each queue and domain, the distinct remediation keys, the findings they resolve and how many are `ACT_NOW`. A finding with an unknown domain and no fix is its own action. | 5.7 |
| V2-D8 | A finding of ecosystem `product` (vendor, product, version, no package manager) has no lifecycle source, and Stage 1 gives `UNKNOWN` with a reason that says so, unless a scanner's own fixed version decides it (V2B-D29). | 5.3 |
| V2-D10 | Teams are registered in `teams.yaml`, strictly validated, each with the domains it accepts. Its hash is frozen on each run. A finding whose owner does not accept its domain goes to `unassigned`, with a warning; an owner set in `asset_overrides` stays with its team. | 5.4, 5.7 |
| V2-D11 | The `advisory_cluster` exception scope is enabled, now that the generic adapter fills `assets.cluster`. | 5.5 |
| V2-D12 | An appliance finding with no product takes its component from the asset's operating-system CPE. | 5.7 |
| V2-D13 | The context coverage report counts owners per finding, with the same resolver as `evaluate`. | 5.4 |
| V2-D14 | Owner matching is exact and case-sensitive; `unknown` and `unassigned` are reserved. `export --owner TEAM` writes that team's findings. | 5.4, 5.5 |
| V2-D15 | An ownership rule may apply to one layer of a server (by domain), so the OS and the application packages can have different owners. | 5.4 |
| V2-D16 | `ingest --scanner` (`auto`, `nessus`, `trivy`, `grype`, `osv-scanner`, `sarif` or `generic`; default `auto`) picks the adapter. `auto` detects the format from the content, never the extension, and falls back to generic, saying why. The OS always comes from the scan. | 5.1 |
| V2-D17 | A decision stores the cluster that an `advisory_cluster` exception matched (`evaluated_cluster`). | 5.5 |
| V2-D18 | When one scan has several rows for one finding, every row's source facts are kept, not just the first. | 4.3 |
| V2-D19 | The second priority tier is `ACT_SOON`; the ladder is `ACT_NOW`, `ACT_SOON`, `TRACK`, `DEFER`, `UNSCORED`. | 5.5 |
| V2-D20 | `run FILE` ingests a file and then evaluates. `ingest` and `evaluate` stay, as `evaluate` also runs without a new scan. | 3 |
| V2-D22 | A team name is 1 to 64 letters, digits, `.`, `_` or `-`; it starts with a letter or digit, holds no `..`, and does not end with `.`. Two names that differ only by case are refused. | 5.4 |
| V2-D23 | `context-coverage` does not suggest a host name prefix a cloud provider generated, such as `i-`. | 5.4 |
| V2-D24 | One action is one change: per source package and fix for OS packages, one rebuild per image, and one bump per repository and package. | 5.7 |
| V2-D25 | One installed version stored twice, once with an empty slot and once with its version as slot, is linked by a finding pointer, and only the root is counted; no key changes. The details in design 4.2 were accepted on 2026-12-24 in a blanket acceptance of built details (see the note at the top of `docs/spec-rows.md`). | 4.2 |

Left out: V2-D9 (release split) and V2-D21 (old names, replaced by MV-D3).

## V2B: Trivy, lifecycle sources and the upgrade ceiling (v0.2b)

| ID | Rule | Design |
|---|---|---|
| V2B-D2 | A container image is identified by its name, and its tag separates releases. | 4.1 |
| V2B-D3 | Trivy's fields map to finding fields: `VulnerabilityID` is the advisory, `PkgName` the package, `InstalledVersion` and `FixedVersion` the versions. For an OS package result, the source name and version come from `Packages` (V2B-D18). A repository or filesystem `ArtifactName` that is a relative path is refused (V4-D16). | 5.1 |
| V2B-D4 | A finding in an image's OS packages is in domain `CONTAINER_IMAGE`, fixed by rebuilding the image; a repository's packages are `APPLICATION_DEPENDENCY`. | 5.7 |
| V2B-D5 | Each operating system and language ecosystem has a lifecycle source, held as a bulk snapshot that `--offline` reuses; no request names a package or CVE of the user's. | 5.3 |
| V2B-D6 | Registry look-ups for the upgrade ceiling are on by default, with an exclude list, since the owner's change of 2026-11-29 (decision 0023). They tell the registry which package names are used, so `--no-registry` turns them off. | 5.6, 6 |
| V2B-D7 | A ceiling first checks the installed version is in an affected range, then takes the lowest fixed version on the same branch above it, else on a later branch. | 5.6 |
| V2B-D9 | `ingest` reads Trivy JSON, chosen with `--scanner trivy` or detected by `auto` from Trivy's top-level keys. Nessus and generic ingest are unchanged by it. | 5.1 |
| V2B-D10 | Remediation domains are configurable in `domains.yaml`; a packaged default holds the six built-in domains, and the file's hash is stored on each run (decision 0022). | 5.7 |
| V2B-D11 | Trivy's `Status` is stored, and a package result with no vulnerabilities is not counted as refused. A finding absent from a later scan of the same image closes as fixed, unless the report looks filtered: when a whole class (a severity band, no source severity, or no fixed version) has vanished, its absent findings go to `needs_review`, and `ingest --complete` says the report is unfiltered. | 5.1 |
| V2B-D12 | Amazon Linux advisories are read by default, Amazon Linux 2 included. | 5.3 |
| V2B-D13 | A scanner's vulnerability status is stored per finding and scan, and counted, never used to change lifecycle or priority. | 4.3, 5.3 |
| V2B-D14 | An Amazon Linux package with no advisory stays `UNKNOWN`. | 5.3 |
| V2B-D15 | OSV data is fetched as one public zip per ecosystem. All six ecosystems are downloaded by default since the owner's change of 2026-12-21 (built); `--osv LIST` picks some, and `--no-osv` or `--osv none` picks none. | 5.3 |
| V2B-D16 | Registry look-ups run by default (`--no-registry` or `PATCHTRAIN_REGISTRY=0` turns them off), never with `--offline`. They send only package names, skip the names on the exclude list, and are limited in number and size (decision 0023). | 6 |
| V2B-D17 | Debian and Alpine data come from the Debian Security Tracker and Alpine SecDB, on by default. Every newly supported OS is on by default. | 5.3 |
| V2B-D18 | A Debian or Alpine finding is matched by its source package when the scanner gives one. A Grype `deb` or `apk` source with a name and no version takes the package's own version (V4-D73). | 5.3 |
| V2B-D19 | Stage 1 reads OSV for PyPI, npm, Maven, Go and Cargo: the installed version must be in an affected range, and below 1.0 the branch is the minor. | 5.2, 5.3 |
| V2B-D20 | Debian and Alpine files are checked for shape and size before use, and a bad file is refused whole. | 5.3, 6 |
| V2B-D21 | `report` credits each feed whose snapshot the run used, once, with its licence. | 8 |
| V2B-D22 | The upgrade ceiling starts from the OSV fix and is built from published versions only. A fix on the installed branch past every published release on it is `MAJOR_UPGRADE_REQUIRED`, still vulnerable at the ceiling, until a sync sees the release. Two later amendments, built first, were accepted by the owner on 2026-12-24 in a blanket acceptance of built details (see the note at the top of `docs/spec-rows.md`): with no registry data, a fix on the installed branch is `SAME_BRANCH` from version numbers alone; and when every release on the installed branch is withdrawn, the reason says so, names the first usable later release, and the class is `SAME_BRANCH`. | 5.6 |
| V2B-D23 | A ceiling is never a withdrawn, pre-release or unpublished version. | 5.6 |
| V2B-D24 | Ubuntu is read from Canonical's per-release CVE OVAL file. A fix only in Ubuntu Pro stays `PATCH_AVAILABLE` with its own reason. A Nessus host whose OS text names Ubuntu `YY.04` or `YY.10` gets that branch; derivatives such as Mint are refused. | 5.3 |
| V2B-D25 | Each feed keeps its newest 3 snapshots, plus every snapshot a stored run names. | 4.3 |
| V2B-D26 | `priority-vs-source` counts findings Patchtrain rates less urgent than the source, and as urgent. In `DEFER`, a finding past its source SLA counts as less urgent only, so the two counts never exceed the findings. | 5.5 |
| V2B-D27 | `--operating-system` picks the OS families read; a host whose family is not picked stays in the report as `UNKNOWN`, with a reason. | 5.3 |
| V2B-D28 | Exposure and environment rules and asset overrides can name an image or a repository. | 5.4 |
| V2B-D29 | A scanner's own fixed versions are stored as evidence, and Stage 1 uses them only when no vendor or OSV data decides the finding, with the scanner named in the reason. A `product` finding's versions are read with a strict dotted-number comparator (one to eight numbers); anything else is unreadable and counted. | 5.2, 5.3 |
| V2B-D30 | The same-branch upgrade class is `SAME_BRANCH`, so nobody reads it as safe. | 5.6 |

Left out: V2B-D1 and D8 (release scope and order).

## DI: more CSV sources (v0.2c)

The owner narrowed this spec on 2026-12-12: no Defender-specific adapter is built. These rows apply to the generic CSV adapter.

| ID | Rule | Design |
|---|---|---|
| DI-D2 | Other CSV sources use optional generic mapping columns (`agent_id`, `os`, `os_release`, `ecosystem`, `fixed_version`) rather than adapters of their own. All five are built (`fixed_version` as `fixed_versions`). | 5.1 |
| DI-D4 | A source's own device ID is namespaced by source, `agent:<source>:<id>`, so it cannot collide with another scanner's. A short host name never becomes a made-up FQDN. | 4.1 |
| DI-D5 | A known OS family gets its branch; Windows and macOS get the family but no branch, so lifecycle is `UNKNOWN` with a reason. A source's exposure flag is not used: fleet rules set exposure. As built, and accepted with the built details on 2026-12-24, a host whose rows give two different OS texts keeps none and is counted, and a product finding on any host keeps the reason "no lifecycle source for product-version findings". | 5.1, 5.4 |
| DI-D6 | A finding gets a package ecosystem only on evidence: a column, or an RPM dist tag on a host of the matching OS family. A product name alone is not evidence. As built, and accepted with the built details on 2026-12-24, the column wins over a dist tag; a dist tag counts only when its release matches the host's branch (`.el9` on a Red Hat, Rocky or Alma 9 host, `.amzn2023` or `.amzn2` on that Amazon Linux release); and the finding key stays the component, so adding the column later updates the same findings. | 5.1 |
| DI-D7 | A fixed version from the source fills the scanner's fixed version, used only when no vendor source covers the package (V2B-D29). | 5.2 |
| DI-D8 | A CSV export cannot close findings: a finding missing from a later export goes to review. | 4.2 |

Left out: DI-D1 and DI-D3 (release and format order), DI-D9 (the Defender header sample, not built).

## ID: asset identities (v0.2d)

| ID | Rule | Design |
|---|---|---|
| ID-D2 | A cloud instance is `cloud:aws:<account>:<region>:<id>`, each part checked against its pattern and stored lower case. | 4.1 |
| ID-D3 | `asset_identities` holds every identity a scan reports for an asset; `asset_aliases` keeps its IP role and 30-day staleness rule. | 4.1, 4.3 |
| ID-D4 | Instance ID, scanner asset ID and FQDN are strong identities; short host name and IP are weak, and so is an FQDN that repeats across networks (`*.compute.internal`, `*.ec2.internal`, `localhost`, `*.localdomain`). A row matches a stored asset by any strong identity, and two assets its strong identities point to are merged by pointer. A rebuilt instance is a new asset. | 4.1 |
| ID-D5 | A short host name is accepted without a suffix when the row has a strong identity; it is the display name and never an asset ID or FQDN. | 4.1 |
| ID-D6 | An asset's display name is its FQDN, else short host name, else instance ID, else scanner asset ID, else IP. `report` prints it, and JSON adds `asset_name`. Since `report/1` (OS-D13), the JSON gives it as the `name` of the asset object. | 5.5 |
| ID-D7 | The generic mapping carries `cloud_instance_id`, `cloud_account_id` and `cloud_region`, or one account and region for the whole file, and `agent_id` with a required `agent_source`. | 5.1 |
| ID-D8 | An instance ID with no account and region is ingested as `cloud:aws:<id>`, unscoped. It merges into a stored scoped asset only when exactly one has that instance ID; ingest counts unscoped and ambiguous rows. | 4.1 |

Left out: ID-D1 (release order).

## HI: images, hosts and parent components (v0.2e)

| ID | Rule | Design |
|---|---|---|
| HI-D2 | A row naming a host and an image puts the finding on the image asset, with a `runs` link from the host to the image; the host is still recorded. | 4.1 |
| HI-D3 | Hosts running one image share one finding on the image. | 4.2 |
| HI-D4 | An image finding with no named owner stays `unknown`; it does not inherit the host's owner. | 5.4 |
| HI-D5 | A library inside a parent component keeps its CVE, takes its domain from the parent, and its remediation key names the parent and the parent's fixed version. | 5.7 |
| HI-D6 | An application inside an image is not its own asset; its name stays the asset's cluster. | 4.1 |
| HI-D7 | `report` shows the image as the asset, and JSON adds `runs_on_hosts`, a count; no report lists the hosts. | 5.5 |
| HI-D8 | The CSV columns `container_image`, `parent_vendor`, `parent_product` and `parent_fixed_version` are checked by pattern; a refused value stops the file with its row number and no echo. | 5.1 |
| HI-D9 | A link is never deleted; it records first and last seen, and one not seen for 30 days is not counted. | 4.1 |

Left out: HI-D1 (release and input).

## GO: Grype and OSV-Scanner

| ID | Rule | Design |
|---|---|---|
| GO-D1 | A finding's advisory is the CVE alias when there is exactly one, otherwise the tool's own ID, which is kept on the finding. | 5.1 |
| GO-D2 | OSV-Scanner's group of records for one vulnerability is one finding. | 5.1 |
| GO-D3 | Grype's `fixed` versions are the scanner's fix; `wont-fix` is counted, never used for lifecycle or priority; `not-fixed` and `unknown` give no fix. | 5.1 |
| GO-D4 | An OSV-Scanner finding's fix comes from its embedded record's ranges, kept as the scanner's fix; Patchtrain's own OSV snapshot decides when present. | 5.1, 5.2 |
| GO-D5 | Grype's `binary` matches have no ecosystem, and are skipped and counted. | 5.1 |
| GO-D7 | Committed fixtures hold no local path, user name or host name: a scanned folder's path is replaced with the target's public repository URL, and a test fails on local machine paths, the user name or the machine name. | 7 |

Left out: GO-D6 (which targets the benchmark scanned).

## RP: the release process

| ID | Rule | Design |
|---|---|---|
| RP-D1 | A release is a GitHub release only, with nothing uploaded to PyPI or any other package index (owner, 2026-12-31: "leave it off pypi"); the release workflow is proved on a release candidate tag, and the final tag waits until the owner has seen the candidate's result. Accepted by the owner 2026-12-31. | 9 |
| RP-D2 | The version follows SemVer, written by hand in `pyproject.toml` as the one source; a release tag must match it. | 9 |
| RP-D3 | `CHANGELOG.md` follows the "Keep a Changelog" layout, one entry per release, written from the change notes. | 9 |
| RP-D4 | The workflow has no job that uploads to a package index and stores no publishing token (accepted by the owner 2026-12-31). Built details, not yet accepted: it attaches the built files, a `SHA256SUMS` file and a provenance attestation for each file to the GitHub release, and a test fails if an upload is added. | 9 |
| RP-D5 | A pushed tag alone builds and checks but cannot release: the release job waits for the approval of the owner, the only reviewer of the `github-release` environment. The project's agents may create the version tags. Accepted by the owner 2026-12-31. Built detail, not yet accepted: the job makes only a draft, which the owner publishes by hand. | 9 |
| RP-D6 | Provenance attestations are off while the repository is private and on once it is public (on since 2026-12-31). | 9 |
| RP-D7 | Releases support Python 3.14 only, as a pure-Python wheel. | 9 |

## SB: the scanner benchmark

| ID | Rule | Design |
|---|---|---|
| SB-D1 | Grype and OSV-Scanner are read by their own parsers, so the benchmark compares three scanners. | 5.1, 7 |
| SB-D2 | The output of public targets pinned by digest may be committed, trimmed to the sampled findings, so the benchmark runs offline. This is the one exception to "no real scan data in the repository". | 7 |
| SB-D3 | The benchmark's owners come from synthetic fleet rules in the fixture. | 7 |
| SB-D4 | Each benchmark row is labelled with a source link, using the rubric; the owner spot-checks 20 rows chosen with a fixed seed, and one wrong row means every row is checked again. | 7 |
| SB-D5 | About 250 distinct findings are sampled at random with a fixed seed, at least 20 per ecosystem, each keeping every scanner's version of the finding. | 7 |
| SB-D6 | The benchmark has no pass bar; its test pins the exact counts, so any change shows in review. | 7 |

## UE: upgrade evidence

| ID | Rule | Design |
|---|---|---|
| UE-D1 | A fix whose PyPI `requires-python` or npm `engines.node` floor is higher than the installed version's gets a warning that it may break on an older runtime. | 5.6 |
| UE-D2 | A shipped list names packages whose minor releases may break (`typescript`, `numpy`), each with its project's policy as source. A team can add entries in the fleet rules but not remove shipped ones. | 5.6 |
| UE-D3 | Patchtrain does not read changelogs. | 5.6 |
| UE-D4 | Upgrade evidence shows as `upgrade_warnings` beside the class, never as a new class. | 5.6 |
| UE-D5 | Replaced for Java by V4-D26: Maven fixes warn about the Java level. Maven still has no other runtime-floor source. | 5.6 |
| UE-D6 | The accuracy test scores "`SAME_BRANCH` with no warning", and no upgrade that did not break may be flagged. | 7 |

## UP: the upgrade-path benchmark

| ID | Rule | Design |
|---|---|---|
| UP-D1 | The benchmark includes an older WebGoat release on Spring Boot 2, pinned by digest and trimmed as SB-D2 says, so a Maven package is two or more majors behind. | 7 |
| UP-D2 | Release lines are scored by number, using the project's own line where it publishes one (Django's feature releases). | 7 |
| UP-D3 | Breaking changes are labelled by hand from the project's own notes, one row per crossed line, each with a link and a category. | 7 |
| UP-D4 | The score is recall per category, with no pass mark. | 7 |
| UP-D5 | The upgrade paths live in the scanner benchmark, as `tests/fixtures/benchmark/upgrade_paths.csv` and a second scoring test. | 7 |

## OS: the output standard, patchtrain-output/1

Status, 2026-12-24. The rows turn the outline the owner accepted as SV-D9 of the server design into core's rules (decision 0030). The owner answered two of the three open questions on 2026-12-24: "Standardise on json" (question 3, OS-D7) and "For number 2 tidy it up now" (question 2, OS-D10 and OS-D13). Question 1 was not answered. The owner was told that the other rows, with the recommended option for question 1 (OS-D3), would be taken as accepted. The owner answered the `plan` question on 2026-12-24 with "yes bring plan in line as well", so `plan` joins as `upgrade-plan/3`. That the same answer accepts the rest of OS-D13 and its table is a reading of that answer, not a separate question; the owner was told of it and has not objected.

| ID | Rule | Design |
|---|---|---|
| OS-D1 | Every JSON document starts with `schema` (name and number, such as `report/1`), `standard` (`patchtrain-output/1`), `core_version`, `generated_at`, `status` (`ok` or `error`), `warnings`, `error` and `run`. `run` holds at least `run_id`, `rule_version` and `started_at` (a document may add more, as `report` and `plan` do), and is `null` in a document that has no run. The rest of the document follows. | 5.8 |
| OS-D2 | Adding a field keeps a document's number. Removing a field, renaming one or changing its meaning raises it. Readers ignore fields they do not know and refuse a number they do not know. | 5.8 |
| OS-D3 | Tier, queue, lifecycle, asset type, exposure and environment are defined once, in the shared schema, from the enums in the code, and a test keeps the two the same. Exposure and environment keep the value `unknown`, which means no rule gave one (question 1: the recommended option; the owner did not answer it). | 5.8 |
| OS-D4 | An asset is the same object in every document: `asset_id`, `name`, `type`, `exposure`, `environment` and `owner`. The asset and finding IDs, and the stage keys of OS-D14, stay the same between runs. Built detail (2026-12-24, a build detail, not put to the owner): `exposure` and `environment` are what the run decided for the asset, and `owner` is the asset's own owner: its `asset_overrides` owner, else the first `asset_ownership_rules` entry with no `domains`, else `unknown`. Each run stores the three per asset (table `run_assets`), and a document with no run of its own, such as `ingest/1`, gives each asset the values of the latest stored run that held it, else `unknown`. A finding's owner can differ from its asset's, and the finding's is the one to route by. The alternative not built: the owner every finding of the asset shares, else `null`. | 5.8 |
| OS-D5 | A failure with `--format json` prints the common start to standard output, with `status` `error` and `error` holding `code`, `message` and `hint`, and exits 1. An unexpected failure has code `INTERNAL_ERROR`; its traceback goes to standard error only. Messages never repeat text from an untrusted file. | 5.8 |
| OS-D6 | Error and warning codes are upper-case words joined by `_`, listed with their meaning in the guide and the shared schema. A code never changes meaning and is never reused. The wording of a message can change. | 5.8 |
| OS-D7 | Exit codes: 0 worked, 1 failed, 2 the command line was wrong. A wrong command line, including a value a command checks itself (such as `--keep 0`), exits 2. When the command line asks for JSON, standard output holds the error document of OS-D5 with code `USAGE_ERROR` and `run` `null`, and the usage text goes to standard error; otherwise the text goes to standard error only (question 3, the owner: "Standardise on json"). The command line asks for JSON when its last `--format` option, before any `--`, has the value `json` (`--format json` or `--format=json`). This holds on a command that has no `--format` too: a script that asks for JSON gets it. A `--format` taken as another option's value, or after `--`, does not count, and a `--format` value other than `table` or `json` gives text. Such checks exit 1 today and move to exit 2. | 5.8 |
| OS-D8 | With `--format json`, standard output holds the document and nothing else. Progress and warnings in text go to standard error. Each warning is also in `warnings` as a `code` and a `message`. | 5.8 |
| OS-D9 | Times are RFC 3339 in UTC. Every document writes `Z`. Built detail (2026-12-24, from the review of the `report/1` change; a build detail, not put to the owner): times are written in whole seconds, as `generated_at` already was. Readers also accept `+00:00`, the form `upgrade-plan/1` and `upgrade-plan/2` wrote. A value that is unknown is `null`, never an empty string or a guess. | 5.8 |
| OS-D10 | The shared schema, each document's schema and a sample file of each ship inside the package. Tests check core's real output and the samples against the schemas. JSON that has no schema yet is tidied when it gets one, as OS-D13 lists (question 2, the owner: "For number 2 tidy it up now"). `plan` joins the tidy as `upgrade-plan/3` (OS-D13). | 5.8 |
| OS-D11 | `ingest --format json` gives `ingest/1`: the scan ID, the source format, whether the file was read before, the assets named (OS-D4), and counts of findings kept, new, closed, held for review and refused, plus the counts the text output gives today. Built detail (2026-12-24, a build detail, not put to the owner): a VEX file given to `ingest` gives the same document with `scan_id` `null`, `source_format` `openvex` or `csaf_vex`, no assets, `counts` `null`, and a `vex` object holding the document's ID and author, the outcome (`added`, `replaced`, `unchanged` or `older`) and the counts of statements kept, refused and unmatched. | 5.8 |
| OS-D12 | `evaluate --format json` gives `evaluation/1`: the run, the run before it (`previous_run_id`, `null` for the first run), counts by tier and by queue, and `changes`: each finding that is new, closed, or has a new tier, queue, owner or exposure since the run before. Each entry carries `finding_id`, `asset` (OS-D4), `advisory`, `package`, `kind` (`new`, `closed` or `changed`) and the values `before` and `after`. The first run lists no changes. `--dry-run` gives the same document against the latest stored run, with `dry_run` true and a `run` object whose `run_id` is `null`. `run --format json` gives `evaluation/1` with the scan's `ingest/1` body under `ingest`. | 5.8 |
| OS-D13 | The seven documents that print JSON with no schema today take the names `report/1`, `actions/1`, `teams/1`, `priority-vs-source/1`, `exceptions/1`, `coverage-review/1` and `context-coverage/1`, and `plan` moves from `upgrade-plan/2` to `upgrade-plan/3` (the owner: "yes bring plan in line as well"). All eight are tidied to the standard: the common start, `run_id` inside `run`, the asset object of OS-D4 for each field that names one asset, Patchtrain's own record IDs (scan, run, finding, exception, asset, feed snapshot) ending in `_id` or `_ids`, times that end in `_at` and write `Z`, a list inside the document rather than a bare array, and fixed prose moved from `note` fields to the guide. An advisory ID such as a CVE stays `advisory`, and a count stays as it is named, such as `skipped_provider_ids`. Each renamed, moved or removed field is in the table of design 5.8. The tests and guide pages that read the old forms change in the same pull request as each document. | 5.8 |
| OS-D14 | Each stage of the plan keeps the same name between runs while it is about the same kind of work, in place of a number that changes when another stage comes or goes. The owner: "yes to both" (2026-12-24). Built detail (2026-12-24, a build detail, not put to the owner): the stage's `id` is its key, `runtime`, `family-latest-line`, `family-interim`, `family-target`, `independent`, `replacement` or `person`; an asset has at most one stage with each key, and the text output still numbers the stages in order. | 5.6 |
| OS-D15 | Each finding and package of the plan shows its fixed version. The owner: "yes to both" (2026-12-24). Built detail (2026-12-24, a build detail, not put to the owner): each finding has `fixed_version`, the fix `evaluate` stores as `min_safe_version`. Each package has `own_target`, the first version that fixes all of its findings before a release train or the Spring Boot pairing moves `target`. It is always filled when that version is known, so it equals `target` when nothing moved it, and it is `null` only when no such version is known. `evaluate` keeps it with the target's evidence. A run stored before it has `null`. | 5.6 |
| OS-D16 | Each `report/1` finding has `first_seen_at`: the earliest time a stored scan reported it open, the first time ever, so a finding that was closed and came back keeps its first date; the reopening is in its history. It is written `Z` in whole seconds, and is `null` when no stored scan reported it open. Status (2026-12-24): see the note under OS-D18. | 5.8 |
| OS-D17 | Each `report/1` finding has `compensating_control_required`, true when the queue matrix or an exception asks for a compensating control until the fix lands: the `ACT_NOW` and `ACT_SOON` cells of the `MODERNIZATION` and `COMPENSATING_CONTROL` columns, and a `compensating_control` exception. It is the flag `evaluate` already stores; no rule changes. Status: see the note under OS-D18. | 5.8 |
| OS-D18 | Each `report/1` finding has `steps`, the steps behind its decision in the order `evaluate` takes them: `lifecycle`, `domain`, `owner`, `priority` (with any hysteresis hold) and `queue` (the queue the tier and lifecycle give), then `exception` only when an exception changed the outcome. Each step has `step`, `result` (the value a program reads) and `reason` (plain text, `null` when the run stored none). The owner step also has `source`, the layer that chose the owner: `asset_override`, `ownership_rule`, `domain_owner`, `ecosystem_owner`, `team_registry` or `none`. `evaluate` stores the source on each decision; a run stored before it reads `null`. `rule`, `rule_today` and `lifecycle_reason` stay, so the document stays `report/1` (OS-D2) and the text output does not change. Exposure and environment are not steps: the fleet rules decide them per asset, and `asset` gives them (OS-D4). Status (2026-12-24): the owner answered "Happy to go with those options for the followups", to a post that set out OS-D16 to OS-D18 with a recommended option for each: the first time ever for OS-D16, OS-D17 as drafted, and for OS-D18 the owner's source stored by `evaluate`. That "those options" means the recommended ones is a reading of that answer, not a separate question. | 5.8 |
| OS-D19 | `context-coverage --assets --format json` prints `assets/1`, one entry per stored asset: the asset object (OS-D4), `open_findings` (the latest run's open findings by tier, every tier listed), `last_scan` (`scan_id` and `scanned_at`, the scan time from the file or else the ingest time; `null` when no stored scan named the asset) and `context` (OS-D20). Without `--format json`, `--assets` prints the same as a table (question 3). Status (2026-12-25): see the note under OS-D22. | 5.8 |
| OS-D20 | `context` gives, for each of `exposure`, `environment` and `owner`, what set it: `asset_override`, `rule` (with the list it is in and its place, counted from 1, and an ownership rule's name), `default` or `none`. The values come from the fleet rules given to the command, as the rest of `context-coverage` does, and the owner is the asset's own (OS-D4). When the file given is not the one the latest run used, the document warns `RULES_DIFFER_FROM_RUN` (question 1). | 5.8 |
| OS-D21 | Every stored asset is listed, also one with no open findings, as an asset without context still needs one (question 2). A merged asset is listed once, as its root, with the findings and scans of the assets merged into it. Built detail (2026-12-25, a build detail, not put to the owner): with no run, `run` is `null` and every count is 0. | 5.8 |
| OS-D22 | `assets/1` names hosts, images and repositories, so the guide marks it sensitive, unlike the counts `context-coverage` prints without `--assets`. Its schema and a sample made from invented data ship with the others (OS-D10). Status (2026-12-25): the owner answered "Yes happy with those 3", to a post that set out three questions with a recommended option for each, and the recommended option was the one named first: context from the rules file given, with a warning when it differs from the latest run's (question 1), every stored asset (question 2), and a table as well as JSON (question 3). | 5.8 |
| OS-D23 | `plan` carries the feed credits of the run it reads, the same list `report/1` gives for that run (V2B-D21): `credits` in `upgrade-plan/3`, an added field, so the number stays (OS-D2); YAML comment lines before the first OpenRewrite recipe; the top-level `description` list of the Renovate configuration; and a closing "Where the data comes from:" section in the brief. In the three hand-off files each credit is printable ASCII on one line, with line breaks folded to spaces (choice 8). Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.8 |
| OS-D24 | `close`, `unmerge`, `exception add`, `exception revoke` and `snapshots prune` take `--format json` and print `change/1`: `action`, `dry_run`, `changed` (each record changed, with its kind and ID), `actor`, `reason` and `changed_at`. An exception add or revoke also gives the exception as `exceptions/1` writes it, an unmerge the asset it was merged into and the findings unmerged, and a prune its per-feed counts. `snapshots prune --dry-run` gives the same document with `dry_run` true. No command is added. Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.8 |
| OS-D25 | `snapshots prune` records no actor or reason, so its `change/1` gives `null` for both (choice 1). Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.8 |
| OS-D26 | `sync-feeds --format json` prints `feeds/1` after a sync, and `sync-feeds --list` (an option, not a command; choice 2) lists the stored copies without downloading, as a table or as `feeds/1`. For each feed: whether the latest sync tried it, the newest stored copy's ID and time, its age in hours, and the outcome of its latest attempt (`ok`, `failed` with its error code, or `not_tried`). Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.8 |
| OS-D27 | `sync-feeds` stores the outcome of each feed it tries, in `feed_attempts` (migration 0006), also when the sync fails, so the list can say a download failed until a later sync tries that feed again (choice 3). An `--offline` sync tries nothing and stores nothing. Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.8 |
| OS-D28 | `ingest --scope VALUE`, repeatable, names what a scan file may be about: `host:NAME` (exact, or `*.` at the start for any name under a domain), `cidr:NETWORK`, `image:REPOSITORY` (any tag or digest) and `repo:ID`. When a scope is given, every asset the file names must match one entry, otherwise `ingest` refuses the whole file, stores nothing and exits 1 with the new code `OUT_OF_SCOPE`. The message names no asset from the file. An asset matches by its ID, the one its findings are stored under: `host:` matches `fqdn:` and `host:` IDs, `cidr:` matches `ip:` IDs, so an asset named by a cloud instance or agent ID, or a filesystem path, matches no entry. A file cannot reach another asset through a link or a merge either: every asset a link names must match, and when the scan's merges, or older ones, put an asset outside the scope in the merge group of one of the file's assets, the file is refused the same way and nothing is stored. (Choice 4. The link and merge checks are a build detail from review, 2026-12-25, not put to the owner.) Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.1 |
| OS-D29 | With `--scope`, a VEX file is refused with `OUT_OF_SCOPE`, because its statements apply to the whole fleet (choice 5). Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.1 |
| OS-D30 | A `--scanner` that names an adapter (`nessus`, `trivy`, `grype`, `osv-scanner` or `sarif`) refuses a file of another format with `FILE_NOT_RECOGNISED` and stores nothing, with no fall back to the generic adapter. The message names the adapter that does read the file, when one does. Only `auto` falls back. This changes shipped behaviour: `--scanner nessus` and `--scanner trivy` read a file of another format with the generic adapter before (choice 6). Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.1 |
| OS-D31 | The package ships a JSON Schema (2020-12) for each settings file: `settings-fleet-rules-1`, `settings-teams-1`, `settings-domains-1` and `settings-csv-mapping-1`, beside the output schemas and with the same `$id` base (RN-D1). Each is generated from the model that checks the file, and a test fails if a shipped schema and its model drift apart. No option prints them (choice 7). A check a schema cannot express, such as a regular expression's syntax, stays with Patchtrain's own reading, and each schema's description says so. Built detail (2026-12-25, a build detail, not put to the owner): the names start with `settings-`, as `teams-1` is already the output document of `teams`. Status (2026-12-25): the owner answered "Ok agree" to a post that set out eight numbered choices, 1 to 8, for OS-D23 to OS-D31, each with a recommended option and its alternative, and asked whether all eight were fine. That the answer accepts the recommended option of each is a reading of it, not a separate question. | 5.8 |
| OS-D32 | `sync-feeds` reads and checks a list named with `--registry-exclude` even with `--offline` or `--no-registry`, when no name is sent, and refuses a bad or unreadable one with its usual error and exit 1. A tool can then check a list before it is used. Status (2026-12-25): the owner answered "Ok yes" to a post that asked whether `sync-feeds` should check the list anyway and refuse a bad one, recommending yes, with a separate checking option as the alternative. Built detail (2026-12-25, a build detail, not put to the owner): a list set only by `PATCHTRAIN_REGISTRY_EXCLUDE` is not checked when no name is sent, as before, so an environment setting never fails an offline sync; and the default list is not created or read then. | 5.6 |
| OS-D33 | `exception add --package` accepts letters, digits and `. _ + - : / @`, 1 to 214 characters after trimming, so an exception can be narrowed to a Maven `group:artifact`, a scoped npm name or a Go module path. The name is still matched exactly against the finding's package (a PyPI name by its PEP 503 form), stored and compared, never run or used as a path. Anything else is refused with "the package name is not valid", which never repeats the value. Status (2026-12-26): accepted by the owner ("ok yes to all 3", to the recommended option: allow these characters, still matched exactly). | 5.5 |
| OS-D34 | `exception add` refuses an exception whose scope, finding or target, advisory, package and type equal those of an exception not yet revoked or expired at the time of the add, exits 1 with `EXCEPTION_ALREADY_ACTIVE`, stores nothing, and names the exception in force (the user's own record). A different reason, approver or expiry does not make a new exception: to change one, revoke it and add the new one, so the history shows the change. A revoked or expired exception never blocks a new one. Status (2026-12-26): accepted by the owner ("ok yes to all 3", to the recommended option: refuse the second and name the first). Build detail (2026-12-26, not put to the owner): package names compare exactly, PyPI names included, because an exception carries no ecosystem and `Foo_Bar` and `foo-bar` are different Maven packages; an exception added but not yet in force (status `future`) also blocks. | 5.5 |
| OS-D35 | `snapshots prune --keep-runs N` (1 to 1000) amends V2B-D25: each feed keeps its newest `--keep` snapshots, plus every snapshot one of the newest N stored runs names (by start time, then run ID). An older run keeps its decisions, history, credits and snapshot IDs, and every command that shows it works as before; only re-running it against its exact feed data is lost. Without `--keep-runs`, every stored run keeps its snapshots, as before. The text output and `change/1` (`prune.keep_runs`, `null` without the option) say which rule was used. Status (2026-12-26): accepted by the owner ("ok yes to all 3", to the recommended option: `--keep-runs N`). | 4.3 |
| OS-D36 | Text in `upgrade-plan/3` that tells the reader what to run on the command line gets a fixed code beside it, so a program that shows the plan elsewhere, the brief included, can word the advice from the code alone. Each `missing_inputs` item gains `code`: `OSV_ECOSYSTEM_NOT_SYNCED` (one code for every ecosystem, which the existing `name` gives), `LOCKFILE_NOT_GIVEN` (no dependency graph) or `MODULE_LOCKFILES_NOT_GIVEN` (a split release train with only the scan's graph). Each package gains `hint_code`, `OSV_ECOSYSTEM_NOT_SYNCED` when its `target_reason` says its ecosystem's OSV data was not read, else null. Each stage gains `hint_code`, `BUILD_FILE_NOT_GIVEN` on the runtime stage whose Java level was not read, else null. `SUGGESTIONS_NOT_ACCEPTED` already has its code. The codes are in `errors.CODES`, the shared schema's `known_codes` and the output guide (OS-D6). The existing text keeps its wording, so the fields are only added and the plan stays `upgrade-plan/3` (OS-D2). Status (2026-12-30): accepted by the owner ("agree" to six choices: these fields, these field names, one OSV code with the ecosystem, these code names, the shared code list, and the existing JSON text left unchanged). | 5.8 |
| OS-D37 | `report --format json --limit N --after FINDING_ID` prints `report/1` in parts, so a reader can take a large run piece by piece. Parts are pages, not assets; a filter by asset can come later. A part holds at most N findings, N from 1 to 20,000, in the report's existing order, starting after the finding `--after` names (from the first when it is not given). Each part is a whole `report/1` document: the common start, `run`, `credits`, `runtimes` and warnings are repeated in every part, and only `findings` is cut. An optional top-level `page` object gives `limit`, `after`, `next_after` (the next part's `--after`, or null on the last part) and `total_findings` (within `--tier`); it is null without `--limit`, so the document stays `report/1` (OS-D2). Without `--limit` nothing changes. The options apply to `--format json` on the stored run; with the table, with `--dry-run` (which evaluates again on each call, so its parts would not add up) or `--after` without `--limit` they stop with `OPTION_NOT_APPLICABLE`. An `--after` that names no finding of the report, for example after a new evaluation, stops with `PAGE_START_NOT_FOUND`, and the guide tells readers to check that `run.run_id` is the same in every part. Status (2026-12-30): accepted by the owner ("Happy with all 7": pages, the existing order, the `page` object, the lists repeated, no change by default with JSON only and at most 20,000 findings a part, `--dry-run` refused, a clear error for a start that is gone). | 5.8 |
| OS-D38 | Text in a `report/1` finding that tells the reader what to run on the command line gets a fixed code beside it, as the plan's advice has (OS-D36): `lifecycle_hint_code` beside `lifecycle_reason`, `package_target_hint_code` beside `package_target_reason`, and `hint_code` in each parent bump, each null when the text carries no advice. The codes are `OSV_ECOSYSTEM_NOT_SYNCED` (reused from the plan), `REDHAT_LOOKUP_NOT_ENABLED` and `REGISTRY_NOT_SYNCED`, and each finding gains `ecosystem` so the OSV code names what to sync. The text keeps its wording, so the fields are only added and the report stays `report/1` (OS-D2). Status (2026-12-31): built at the owner's request before 1.0. Built details, not yet accepted by the owner: the field names, the two new codes, the finding's `ecosystem`, the same `hint_code` in the plan's parent bumps, and reading each code from the stored text when the report is printed, so a run stored before the codes existed has them too. | 5.8 |
| OS-D39 | `sync-feeds` continues an OSV download (the six language ecosystems and OSV's Debian file) that was interrupted (a dropped connection, a timeout, Ctrl-C or a stop signal) where it stopped, instead of downloading the whole file again. The bytes are written as they arrive to `all.zip` in the feed's private `download` folder, and the file's ETag to `all.zip.etag` beside it, before any byte. The next sync asks only for the rest (`Range`, with `If-Range` set to that ETag). The rest is kept only when the answer is a 206 that starts at the held size and has the held ETag. The OSV bucket (Google Cloud Storage) ignores `If-Range`: for a file that changed since, it sends the asked-for range of the new file with the new ETag, not the whole file. That answer, like a 416, drops the held bytes and asks once more from zero in the same sync, so a changed file costs one fresh download and not a failed sync. A server that follows RFC 9110 sends the whole new file instead, which replaces the partial one. A partial file is never read as a finished one: it is returned only once every byte the server announced has arrived, and it is still validated like any download. It is started over when the server sends no strong ETag, or the held file is larger than the limit; a 206 that starts at another byte fails that feed for the sync and drops the held bytes. Once every byte has arrived, a mark `all.zip.done` (holding the response's `Last-Modified`) is written beside the file, and the file, its ETag and the mark are kept until the copy is checked and stored. A stop in between (checking and storing take seconds: about 3 s for the Debian file, 8 s for npm) loses nothing: the next sync checks and stores the same file without a request, with the ETag and `Last-Modified` it was sent with. A finished file that fails its check is deleted with its ETag and mark, so the next sync downloads it again and a bad file is never offered twice. The partial file and its ETag are also deleted when the server answers 304 Not Modified, and when they cannot be continued. A feed folder or `download` folder that is a symbolic link is not written through: the download goes to a temporary folder and is not continued, as before. No new option. Status (2026-12-31): built at the owner's request ("yes" to whether core should continue an interrupted OSV download where it stopped, rather than start it again). The owner also answered "yes" (2026-12-31) to including OSV's Debian file, which is downloaded on every sync, so it is asked for with no validators and never answered 304. Keeping the finished file until it is stored was built on 2026-12-31 to close a gap found in the reader's use of 1.0 core (a stop while the Debian file was checked lost the whole download). Built details, not yet accepted by the owner: the file names, a finished file offered again without asking the server whether it changed, strong ETags only, and a 416 or a 206 of a changed file starting the download over once in the same sync. | 5.8 |

## RN: the rename to Patchtrain

Status, 2026-12-24. The owner accepted the rename plan for core with "go ahead. let me know when i need the new repos?" (2026-12-24). It answered a post that asked "Happy for both renames to go ahead?" and said the JSON format becomes `patchtrain-output/1`, the schema addresses move to Burraline, and Patchtrain can still read files saved before. The post did not name the rows by ID; that the answer accepts both rows as written here is a reading of that answer, and the exact wording of each row is a build detail, not put to the owner (decision 0031).

| ID | Rule | Design |
|---|---|---|
| RN-D1 | Each shipped JSON Schema's `$id` is `https://github.com/Burraline/patchtrain/schemas/<file>`, on the public repository. The `upgrade-plan-1` and `upgrade-plan-2` schemas take the new `$id` too. One constant in code (`services/output.SCHEMA_ID_BASE`) holds the address, and a test checks every `$id` against it. | 5.8 |
| RN-D2 | The output standard is `patchtrain-output/1`, in `patchtrain-output-1.schema.json`, and every document's `standard` says so. The schema also accepts `shisagate-output/1`, the same standard under the earlier name, for files written before the rename. The document names (`report/1`, `upgrade-plan/3` and the rest) do not change. | 5.8 |

## V4: upgrade targets, paths, evidence, graphs, VEX and SARIF (v0.4)

| ID | Rule | Design |
|---|---|---|
| V4-D2 | `package_target` is the lowest published, non-withdrawn release above the installed version that none of the package's open advisories on the asset affects. It is shown once per asset, package and installed version; each finding keeps its own `min_safe_version`. | 5.6 |
| V4-D3 | A fixed version not in the registry gives a target of the first published release the advisory does not affect, with a note; the lifecycle follows that target's line. | 5.6 |
| V4-D4 | For `last_affected` X, the target is the first published release above X. A range with only `introduced` is `UPSTREAM_UNPATCHED`, "no fixed version is known". | 5.2 |
| V4-D5 | A package whose releases are all single integers is one line. A version with a known flavour (`-jre`, `-android`) keeps its flavour in the target. | 5.2 |
| V4-D6 | A target more than one line away has a path: the crossed lines in order, each with its newest release and whether it is still vulnerable (`yes`, `no` or `unassessed`); an `unassessed` line is never the target. A line above every line an advisory names on its own major counts as assessed, so the last fix carries forward. The text report shows only the count. | 5.6 |
| V4-D7 | Compatibility evidence per crossed line comes from the runtime floor of each line's newest release, and for Maven from that release's POM, under decision 0023. | 5.6 |
| V4-D8 | Members of a shipped release train share one target, raised to the train's highest on the asset. Version management by a BOM or parent is read from the graph, never guessed. | 5.6 |
| V4-D9 | A shipped, team-extendable list of known migration points, each linked to the project's guide, shows as warnings and never changes lifecycle, queue or SLA. | 5.6 |
| V4-D10 | Lockfiles are parsed statically, never by running a package manager: `package-lock.json` v2 and v3, `poetry.lock`, `uv.lock`, `go.mod`, and a CycloneDX SBOM for Maven, not `pom.xml`. | 5.6 |
| V4-D11 | A transitive package names the direct dependency or managing BOM to bump: for npm the lowest version of it that brings in the target, for PyPI as V4-D56 says, and for Maven the manager only (V4-D57). | 5.6 |
| V4-D12 | A user's VEX `not_affected` feeds Stage 1 as `VENDOR_NOT_AFFECTED`, with its evidence and the file's hash frozen on the run. SARIF findings are repository assets in an `APPLICATION_CODE` domain. | 5.3, 5.7 |
| V4-D13 | A fix the registry marks deprecated or yanked stays the minimum safe version, and a warning names the first release that is not withdrawn and also fixes the finding. | 5.6 |
| V4-D14 | When an npm target crosses a line, each installed package's `peerDependencies` range that excludes the target gives a warning. | 5.6 |
| V4-D15 | A shipped, team-extendable list of renames, and Maven `<relocation>` read from the POMs V4-D49 fetches, name a successor for an `UPSTREAM_UNPATCHED` package, as a warning; the lifecycle does not change. | 5.6 |
| V4-D16 | A Trivy report whose `ArtifactName` is relative is refused with the exact command to rerun (`trivy fs --format json "$PWD"`). The accepted option also adds `--artifact-path /full/path` to give the path for one report: it is checked like an `ArtifactName`, applies only to a repository or filesystem report whose name is relative, and the scan records that the path came from the option (`scans.artifact_path_given`). | 5.1 |
| V4-D17 | `plan` writes one JSON document following the shipped `upgrade-plan` schema: an additive change keeps its number, and any other change raises it. Packages are keyed by purl. | 5.6 |
| V4-D18 | Go, Rust and Ruby fixes warn when their stated runtime floor is higher than the installed version's, or than the app's own. Floors come from the Go proxy, the crates.io sparse index and the RubyGems API, under decision 0023; .NET is not covered. | 5.6 |
| V4-D19 | Go floors are read by module name only: every version's `.mod` in `@v/list`, newest first, at most 60 a module and kept for good, so no version in use leaves the machine. | 5.6, 6 |
| V4-D20 | Ruby gems are an ecosystem of their own, with a RubyGems comparator and OSV's RubyGems file; Ruby gets no ceiling. | 5.2, 5.3 |
| V4-D21 | An `NSWG-ECO` record is matched to an OSV advisory of the same package with the same ranges, and takes its decision; one that does not match stays `UNKNOWN`, with a reason that says why. | 5.3 |
| V4-D22 | Ubuntu's triage status comes from Canonical's bulk VEX file (`vex-all.tar.xz`, one fixed address; off by default, `sync-feeds --ubuntu-vex`), so a CVE still being triaged is told apart from one that needs a fix. No CVE is sent to Canonical. | 5.3 |
| V4-D23 | A Trivy finding's CVSS score is that of the vendor Trivy took the severity from, V3 over V2. | 5.1 |
| V4-D24 | The dependency graph comes from the scanner's own report first (Trivy's `Relationship` and `DependsOn`), stored per asset; lockfiles add to it. | 5.6 |
| V4-D25 | An `engines.node` warning also says when the installed floor's Node.js line is past end of support, from endoflife.date. | 5.6 |
| V4-D26 | A Maven fix warns about its Java level, read from the Gradle module file or POM of the first release of each of a package's newest 20 lines (`--maven-lines` reaches older ones), so no version of the fleet's is sent. A shipped list names breaks a Java level cannot show, such as the `javax` to `jakarta` move. | 5.6 |
| V4-D27 | When the severity source has only CVSS 4.0, its `V40Score` is read after V3 and V2. | 5.1 |
| V4-D28 | When one release train has several targets on an asset and V4-D36 cannot align them, a warning names the train and its targets. | 5.6 |
| V4-D29 | A repository's Java level comes from its build file given at ingest (`--build-file`), read statically. | 5.6 |
| V4-D30 | The Java vendor whose end dates count is detected from the build files and images, else set by `java_vendor` in the fleet rules; without one, the earliest end date is used. | 5.6 |
| V4-D31 | The report shows a runtime line per repository, and the same note beside its findings' warnings; nothing else changes. | 5.6 |
| V4-D32 | A lockfile arrives beside a scan, `ingest --lockfile FILE` (repeatable), read statically with a size cap and kept until the next one for that asset. | 5.6 |
| V4-D33 | A lockfile names `direct_parents` and `dependents`, and wins over the scan's graph. The npm parent bump follows a chain up to 3 levels, and `sync-feeds` asks npm for each npm finding's direct parents by name, under decision 0023. | 5.6 |
| V4-D34 | PyPI, Go and Maven parents are named, not bumped, except where V4-D56 adds PyPI bumps. Go gets direct or indirect only. | 5.6 |
| V4-D35 | A CycloneDX document given with `--lockfile` supplies the graph only (JSON 1.4 to 1.7). | 5.6 |
| V4-D36 | `plan` aligns the members of a release train to its highest target only where the graph puts them in one module or build; others keep their own targets and the V4-D28 warning. | 5.6 |
| V4-D37 | An all-assets plan is one document, `upgrade-plan/2`, with an `assets` list. Since OS-D13 it is `upgrade-plan/3`. | 5.6 |
| V4-D38 | `plan --asset` (repeatable) narrows the plan; with none, it covers the whole latest report. | 5.6 |
| V4-D39 | With no run, or one older than the newest scan, `plan` asks to evaluate in a terminal, evaluates with `--evaluate`, and otherwise stops with a hint. | 5.6 |
| V4-D40 | When the Boot and Framework targets on one asset do not pair, `plan` raises the Boot target to the line that pairs, when Boot's own advisories allow it. | 5.6 |
| V4-D41 | VEX files are OpenVEX (v0.2.0 and earlier) or CSAF 2.0. | 5.3 |
| V4-D42 | A VEX file is stored for the whole fleet through `ingest`, applies to every finding whose package matches until a newer version of the document replaces it, and each run freezes the hashes it used. | 5.3 |
| V4-D43 | A VEX statement matches by advisory ID or alias and by purl type, namespace and name; a versioned purl matches that version only. CPE is not matched. | 5.3 |
| V4-D44 | `not_affected` needs a justification or impact statement, or it is refused and counted. `fixed`, `affected` and `under_investigation` are evidence only. | 5.3 |
| V4-D45 | A `not_affected` statement on a KEV-listed finding keeps the finding's queue, and the report flags the conflict. | 5.5 |
| V4-D46 | SARIF 2.1.0 results are kept only when security-related (a `security-severity` property or a `security` tag); others are counted and skipped. | 5.1 |
| V4-D47 | A SARIF file is one repository asset; a finding is keyed by tool, rule and fingerprint, else by a hash of file, line and rule. A later file from the same tool closes results it no longer has. | 4.2, 5.1 |
| V4-D48 | SARIF priority comes from `security-severity` (9.0 `ACT_NOW`, 7.0 `ACT_SOON`, 4.0 `TRACK`, else `DEFER`), else from `level`; every code finding goes to the `PATCH` queue. | 5.5 |
| V4-D49 | When registry look-ups are on (the default), `sync-feeds` asks for at most 200 POMs a sync, for Maven packages with an unfixed finding, to read `<relocation>`. | 5.6, 6 |
| V4-D50 | `plan` orders the work in stages from data already held: the Java level first, then paired families through interim stops when a move crosses a major, then a replacement stage for packages with no fix and a decided alternative. Accepting a suggested alternative for a retired project is a choice made when `plan` runs, and becomes part of the plan. | 5.6 |
| V4-D51 | A multi-module repository stays one asset. Each `--lockfile` document carries a short label (V4-D53), and plan packages list their modules. | 5.6 |
| V4-D52 | Repository IDs stay lower case. The name as typed is stored, and `ingest` warns when two spellings of one ID arrive. | 4.1 |
| V4-D53 | A fixed-name lockfile (`bom.cdx.json` included) takes its folder's name as label; another CycloneDX document takes its file name less `.cdx.json`, `.bom.json` or `.json`; `--lockfile NAME=FILE` sets it by hand. The path is never stored. | 5.6 |
| V4-D54 | An image's `org.opencontainers.image.source` label, when a valid `https://` URL, links the image to its repository as `built_from`. | 4.1 |
| V4-D55 | Reports count `built_from` links only (`built_into_images`, `built_from_repos`); nothing crosses a link. | 5.5 |
| V4-D56 | From registry data (on by default), `plan` names the lowest later release of a PyPI package's direct parent whose requirement allows the target, from at most 40 releases a parent, read from the first release of the installed version's major.minor line (owner, 2026-12-24), so the first request names the line, not the installed version. | 5.6 |
| V4-D57 | For a Maven package, `plan` names the managing BOM or parent, with no release and no new request. | 5.6 |
| V4-D58 | The generic mapping's `source_repository` column links a host to the repository it was deployed from, as `deployed_from`. | 4.1, 5.1 |
| V4-D59 | A repository finding counts the linked images and hosts that carry the same package, version and advisory, and apart from them those at another version. | 5.5 |
| V4-D60 | The OpenRewrite file keeps `patchtrain.UpgradePlan` and adds one recipe per stage, to run one at a time with a build between. | 5.6 |
| V4-D61 | A stage recipe moves an artifact that has more than one version in the stage, or whose installed lines the stage would not all move to one version, line by line: for each line, two guarded recipes hold the plain step to that line's target, behind a precondition on the line's current version (`DependencyInsight` for a module that declares it, `FindManagedDependency` for a `dependencyManagement` that sets it), and the header comment names the artifact. When a line cannot be guarded (an unread installed version, or one line's target is another line's current version), the artifact is left out and named in the header, as before. This is the per-line option the owner accepted, with a precondition added: per-line pattern steps alone were tried on 2026-12-24 and moved a lower line past its stage. Status (2026-12-31): built after the owner asked for another way rather than waiting on OpenRewrite ("we do it another way or drop it", 2026-12-30); tried on Maven, Gradle and a real multi-module build (design 5.6). | 5.6 |
| V4-D70 | The fixes of Debian 9, 10 and 11 come from OSV's Debian file (DSA and DLA records). | 5.3 |
| V4-D71 | Ubuntu 20.04 is read like 22.04. A fix only in Ubuntu Pro is `PATCH_AVAILABLE`, and its reason says only Ubuntu Pro publishes the fix; when the target release is fixed, the reason adds that without Pro the next supported release is fixed, and `upgrade_target` names it. | 5.3 |
| V4-D72 | A Debian, Ubuntu or Alpine release past all support (paid ELTS or Pro included) gets the end-of-life warning. A release past its free support with no free fix still gets the target check: the nearest later release with at least 12 months of free support is shown as the way out (`MAJOR_UPGRADE_REQUIRED` when it is fixed). | 5.3 |
| V4-D73 | A Grype `deb` or `apk` package whose source has a name and no version takes its own version as the source version. | 5.1 |
| V4-D74 | Debian's `sid` "not affected" decides a Debian 9 to 11 finding only when no DSA or DLA names a fix for that package and CVE on any release; otherwise it is `UNKNOWN`. | 5.3 |
| V4-D75 | Spring Security is paired with Spring Boot, as Spring Framework is, through a shipped table of Boot lines. | 5.6 |
| V4-D76 | The Debian 9 to 11 fixes OSV lacks come from the Security Tracker's `data/CVE/list`, feed `debian_cve_list`; only the stretch, buster and bullseye lines are read, and none of the file enters the repository. | 5.3, 8 |
| V4-D77 | An advisory ID that OSV lacks counts as covered, not as blocking the target, when another finding of the same group (asset, package and installed version) is in OSV, both cite the same primary reference URL, and the scanner's fixed version for the missing ID is at or below the target; the reason names the pair. Ingest keeps each finding's reference URLs for this. Accepted by the owner 2026-12-24 (the recommended option); built. Built details from its review, which narrow the row and are not the owner's decision: the shared URL must name one report (a listed host and path shape, `policy/report_links.py`), exactly one OSV-listed ID of the group must cite it, and the URLs are kept per asset. | 5.1, 5.6 |
| V4-D78 | When Spring Boot is not on the asset, Spring Security is compared with Spring Framework directly, through the shipped Boot line table, and a mismatch is a warning that names both; the targets do not change. Accepted by the owner 2026-12-24 (the recommended option); built. | 5.6 |
| V4-D79 | A shipped list names the Tomcat artifacts each `tomcat-embed-*` jar bundles, each entry checked at Tomcat's own build files; an advisory for a bundled artifact is weighed for the embed jar of the same Tomcat release too. Accepted by the owner 2026-12-24 (the recommended option); built. | 5.6 |

Left out: V4-D1 (build order). V4-D62 to D69 were never used: their rows were renumbered V4-D70 to D76.
