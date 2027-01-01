# Design: **Patchtrain**

**A lightweight, portable, context-driven vulnerability triage and routing engine**

This document describes Patchtrain as it is built. It is the one current specification: each rule is stated as it stands now, with later decisions folded in. Spec row IDs such as `V4-D31` are explained in [spec-rows.md](spec-rows.md), and decision records are in `docs/decisions/`. Compiled 2026-12-23 from the specs, the decision records, the CLI and the code at that date.

## 1. Executive Summary & Problem Statement

Traditional vulnerability management fails because scanners output flat lists of uncontextualized findings. Security teams spend hours acting as human routers, manually cross-referencing spreadsheets to determine:

1. **Who owns the fix** (SysAdmins, App Devs, or Appliance/Middleware Ops).
2. **Whether a patch exists** or if it is an EOL/backport reality (e.g., *Will not fix* in RHEL 8, fixed in RHEL 9, or an EOL OS).
3. **Whether the flaw warrants immediate action** based on active exploitation, environment, and network exposure.
4. **How far a dependency can safely be upgraded** before crossing a breaking major-version boundary, and which version clears every advisory on it.

**Patchtrain** is a portable Python CLI backed by an embedded **DuckDB** database (`patchtrain.duckdb`). It derives fleet inventory directly from scan telemetry, enriches findings against snapshotted open-source threat and vendor feeds, and applies deterministic, table-driven **Policy-as-Code** to produce ownership-routed action queues and upgrade plans. A local web UI is a separate project, `patchtrain-server` (not public yet), which reads the CLI's JSON output (decision 0026).

### Differentiation (Why Not DefectDojo or a Plugin?)

Tools like DefectDojo, Faraday, Vulcan, and Kenna focus on centralized enterprise aggregation, multi-team portals, and compliance dashboards, which need heavy server infrastructure (Postgres, Redis, Celery). **Patchtrain** is intentionally local-first and zero-infrastructure, focused on two gaps those tools handle poorly:

1. **Maintenance vs. Modernization Split:** Explicitly separating patchable OS/app flaws from verified distro backport declines and EOL major-version upgrades.
2. **Upgrade guidance:** Telling developers the *minimum safe version*, the *maximum non-breaking ceiling*, one target per package that clears every open advisory, and the path to it, rather than dumping raw CVE lists.

## 2. Core Design Principles

* **Zero Heavy Infrastructure:** Installed with `uv` or `pipx`, with an embedded DuckDB file. No Postgres, Redis, or Elastic clusters.
* **Correctness Over Heuristics:** Uses ecosystem-native version comparators (RPM EVR, `dpkg`, `apk`, PEP 440, SemVer, Maven) and distro-native trackers for OS packages rather than generic string or SemVer matching.
* **Complete Reproducibility & Offline Mode:** Every external feed, `fleet_rules.yaml`, `teams.yaml`, `domains.yaml`, each user VEX file and the evaluated scan cut-off (`included_scan_ids`) is recorded once per `evaluation_runs` row. Every decision links to its run and freezes the evaluated asset context and installed version. `--offline` reuses stored snapshots, and `--dry-run` writes nothing, so neither moves SLA baselines.
* **Local First:** Feeds are whole-file downloads the same for every user. The registry look-ups (section 5.6) are the only requests that name the user's packages: names only, never versions, hosts or CVEs, with an exclusion list and a count shown first (decision 0023).
* **Graceful Degradation (No Git Required):** The core prioritization, routing, and lifecycle engine runs standalone on scanner exports without Git access.
* **Open-Source Native:** Built on open standards and public feeds with explicit license, Terms-of-Service, attribution, and rate-limit compliance (section 8).

## 3. System Architecture

```text
[ File drop: Nessus XML/CSV | generic CSV | Trivy, Grype, OSV-Scanner JSON | SARIF | OpenVEX/CSAF VEX
             | lockfiles and CycloneDX SBOMs (--lockfile) | build files (--build-file) ]
          │
          ▼
┌─────────────────────────────────────────────────────────────────┐
│ 1. INGEST, EXTRACT & NORMALIZE (Python + defusedxml)            │
│    • Scanner adapters, Nessus plugin output extractor           │
│    • Records scan_asset_coverage (19506 text) & scan_policy     │
│    • Resolves stable asset IDs & pointer-based merges           │
│    • Updates finding_history (coverage-gated auto-closure)      │
└──────────────────────────────┬──────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│ 2. SNAPSHOTTED ENRICHMENT (sync-feeds, embedded DuckDB)         │
│    • Exploit intel: CISA KEV + FIRST EPSS                       │
│    • OS lifecycle: Red Hat VEX (opt-in), Amazon, Debian,        │
│      Alpine, Ubuntu, endoflife.date                             │
│    • App fixes & ceilings: OSV.dev + registry metadata          │
│    • Fleet context: fleet_rules.yaml, teams.yaml, domains.yaml  │
└──────────────────────────────┬──────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│ 3. 4-STAGE COMPUTE-FIRST POLICY ENGINE (Python Table Rules)     │
│    Frozen run timestamp -> evaluation_runs record               │
│    1) Lifecycle State  ->  2) Priority Tier                     │
│    3) Base Action Matrix -> 4) Scoped Exception Override        │
└──────────────────────────────┬──────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│ 4. OUTPUT                                                       │
│    report, actions, teams, priority-vs-source (table / JSON),   │
│    sanitized CSV export, coverage-review, context-coverage,     │
│    plan (upgrade-plan/2 JSON, OpenRewrite, Renovate, brief)     │
└─────────────────────────────────────────────────────────────────┘
```

Layers import downward only: `cli` → `services` → (`policy` | `ingest` | `feeds` | `store`) → `domain`, checked by `lint-imports`.

`patchtrain run FILE` ingests a file and then evaluates. `ingest` and `evaluate` stay separate commands, since `evaluate` also runs without a new scan (V2-D20).

## 4. Data Model (DuckDB Schema)

All state, history, and auditability live in a single local DuckDB file.

### 4.1. Asset Identity Resolution & Pointer-Based Merging

Because IP addresses change (DHCP, ephemeral containers), `asset_id` is resolved deterministically in priority order:

1. A cloud instance ID, `cloud:aws:<account>:<region>:<id>` (the 12-digit account, the region, and an EC2 ID, `i-` and then 8 or 17 hexadecimal characters). A row without the account and region gives an unscoped `cloud:aws:<id>`, which merges into a scoped asset only when exactly one scoped asset has that instance ID; otherwise it stays its own asset and is counted as ambiguous (ID-D8).
2. A scanner's own asset ID. A source that names itself namespaces it, `agent:<source>:<id>`, so two scanners' IDs never collide; an `agent:<id>` with no source keeps its meaning. With such an ID, a short host name needs no domain suffix and is kept as an alias and display name.
3. Normalized `fqdn` (lowercase, trailing dot stripped).
4. `hostname + /24 subnet` (fallback for non-FQDN internal hosts).
5. `ip_address` (last resort, flagged `identity_confidence = 'low'`).

Every identity a scan reports for an asset is kept in `asset_identities` (kind, value, asset, first and last seen). `asset_aliases` keeps its IP role and staleness rule. A row is matched to a stored asset by any strong identity it carries: a cloud instance ID, a scanner asset ID or an FQDN. When its strong identities point to two different assets, the lower-ranked one points to the other, by the pointer merge below. A short host name, an IP, or a name that repeats across networks (an AWS private DNS name, `localhost`, `*.localdomain`; ID-D4) never matches or merges on its own. People see a display name chosen from the asset's identities: the FQDN first, then the short name, instance ID, scanner asset ID, and IP.

**Pointer-Based Asset & Finding Merges (Zero Key Rewriting, SLA-Preserving):** When a legacy IP-only asset is merged into a canonical FQDN or agent-ID asset, merges never rewrite primary or foreign keys. This avoids DuckDB's delete-plus-insert behavior on indexed columns and `UNIQUE (run_id, finding_id)` collisions, and it keeps SLA clocks and first-seen history intact (decisions 0003 and 0012).

1. **Asset pointer.** Record the legacy identifier in `asset_aliases` (keyed by `(alias_value, asset_id)` with validity timestamps so DHCP IP reuse never collides) and set `merged_into_asset_id` on the legacy `assets` row. `findings.asset_id` is never rewritten.
   * **Trigger (V1B-D15, V1B-D28):** ingest merges an IP-only asset `ip:x` into `fqdn:h` only when one scan reports FQDN `h` and IP `x` together for the same host, and no valid alias row shows `x` with a different FQDN. Each scan that reports the pair records an alias row for it. An IP alone never merges, because IPs move (DHCP, rebuilds). An alias row for the IP on another asset blocks the merge only while it is valid, meaning its `last_seen_at` is less than 30 days (the coverage review's staleness default) before the scan, so a stale alias ends and an IP reused by another host can merge. The check runs inside the ingest transaction. A merge is refused when it would make a chain or a cycle. Ingest lists each merge (IDs, capped) and counts the skipped ones. There is no manual merge command.
   * **Reading a merged asset:** the recursive view `asset_root` resolves any asset to its root (depth cap 10). A merged asset reads its root's hostname, FQDN, IP, CPEs, and OS facts. `assets.merged_at` holds the merging scan's time.
   * **Undo (V1B-D33):** `patchtrain unmerge` reverses one merge (`store.merges.undo_asset_merge`) and records who, why and when in `asset_unmerges`; ingest never merges that pair again. The undo keeps the alias rows.
2. **Finding pointer.**
   * **Canonical finding already exists (same natural key under the root asset):** insert a row into `finding_merges` (legacy finding, canonical finding). History, decisions, and exceptions stay attached to their original `finding_id`. A merge is always an insert, never an update: DuckDB turns an update of a foreign-key column into delete plus insert, which fails when other tables reference the row.
   * **Merged-away findings** are left out of evaluation, the coverage review, and closure. A scan of the root asset also judges the legacy findings that have no match, using the root's coverage (V1B-D28).
   * **No canonical finding exists:** do **not** create a new row. The legacy finding remains the canonical finding, and its asset resolves through `asset_root`. New observations look up the natural key using the **root** asset ID, then resolve to the finding root.
3. **Resolution.** The recursive view `finding_root(finding_id, root_finding_id)` (depth cap 10) resolves chains (A→B→C). All evaluation, exception matching, and SLA baseline queries use `root_finding_id`.
4. **SLA baseline.** A finding's baseline is the most recent decision (by `evaluation_runs.started_at`) across **all findings that share its root**. When legacy and canonical rows both have a decision in the same run, the root's decision wins and inherits the earliest active `sla_due_at` in the chain.
5. **Exceptions.** An exception scoped to a finding applies to every finding that shares its root. Cluster- and owner-scoped exceptions match by attribute.
6. **Why a side table and a view.** Measured with 500,000 findings and 333,000 merge rows, the recursive view resolves everything in 0.03 s. Per-row lookups cost 17 ms each, so callers must resolve roots with one set-based join, never in a loop. A materialized root table (4 ms to repoint, 0.17 ms per lookup) is the fallback if that ever changes. `merged_into_asset_id` stays a column: it has no foreign key, and updating it works on assets that other tables reference.

**Container images and repositories (V2B-D2).** A report that scans one artifact makes it one asset: `image:NAME:TAG` (asset type `container`), `repo:NAME` (`repo`) or `fs:PATH`. The image name identifies the image and the tag separates its releases, so each tagged release has its own findings and history, and a new tag inherits nothing. The image name alone is the asset's `cluster`, so one `advisory_cluster` exception or `match_application` rule covers every tag. The image digest and Trivy's `ImageID` are scan attributes (`scans.image_digest`, `scans.image_id`), not part of the identity. An image with no tag is `latest`; one given by digest only has the tag `@` plus 12 hex characters. A SARIF log's findings belong to a `repo` asset (V4-D48).

**Links between assets (HI-D2, V4-D54).** A generic CSV row that names a host and a container image (mapped column `container_image`) puts its finding on the image asset and records the link in `asset_links` (parent, child, relation `runs`, first and last seen). One image gives one finding however many hosts run it; `report` JSON counts the hosts in `runs_on_hosts`, leaving out a link not seen for 30 days. A link is never deleted. An image is also linked to the repository it is built from (`built_from`): a Trivy image report's `org.opencontainers.image.source` label is read when it is an `https://` URL of at least two path parts, and the link is made only when that repository asset is already stored. `report` JSON counts them (`built_into_images` on a repository's row, `built_from_repos` on an image's), never names them. Nothing crosses a link: it never merges two assets, a host's scans never close an image's findings or the other way round, and an image never takes the host's owner (an image with no owner of its own is `unknown`). A row may also name the parent component that carries a dependency (`parent_vendor`, `parent_product`, `parent_fixed_version`); see section 5.7.

### 4.2. Finding Identity, Kernel Slots & Coverage-Gated Closure

* **Surrogate Finding Identity:**
  * Primary key: `finding_id UUID PRIMARY KEY`. The value is a UUIDv5 of the natural key under a fixed project namespace, so it is deterministic (re-ingesting upserts, tests can predict it) and still a surrogate: it is not a column of the key.
  * Natural uniqueness constraint: `UNIQUE (asset_id, advisory_id, package_key, arch, package_slot)` where `package_key = coalesce(package_name, raw_plugin_id, 'host')`.
  * **PyPI names:** a PyPI `package_name` (and so `package_key`) is the PEP 503 normalised name (lower case, each run of `-`, `_` and `.` as one `-`), whichever scanner reported it, so one package is one finding.
  * **One installed version in two slots (V2-D25):** a language package's slot is its version only when the report lists more than one, so two scanners can store one installed version as slot `''` and as slot `<version>`. After each scan, for the assets it reported, the two are joined with a `finding_merges` row (never a key change), and the member that is still open and was observed last is the survivor; a pointer whose pair no longer qualifies is deleted. Only the language ecosystems are joined, and a scan removes its assets' pointers before it closes absent findings, so a hidden finding is still closed by its own scanner. The owner accepted the finding pointer, and on 2026-12-24 the details, in a blanket acceptance of built details (see the note at the top of `docs/spec-rows.md`).
  * `installed_version` is excluded from the natural key so package upgrades preserve history and exceptions.
  * **Multi-arch & Kernel Slots (V1B-D41):** `arch` separates `x86_64` from `i686` (default `''`). For multi-install packages (the packages dnf installs side by side: `kernel`, `kernel-core`, `kernel-devel`, `kernel-debuginfo` and the `kernel-modules`, `-modules-core`, `-modules-extra`, `-modules-internal` and `-modules-partner` family, `-uki-virt` and `-uki-virt-addons`, and the same parts of the `-debug`, `-rt`, `-rt-debug`, `-64k`, `-64k-debug` and `-zfcpdump` variants, plus `kernel-debuginfo-common-<arch>` and RHEL 8's realtime `kernel-rt-kvm` family; `kernel-headers`, `kernel-tools`, `kernel-doc` and similar are single-version and get no slot), `package_slot` stores the specific `version-release` stream so multiple installed kernels do not collapse into one finding; all other packages use `''`. When Nessus output identifies the active kernel, `is_running_kernel` is recorded as a filterable attribute on `findings`; no priority rule reads it.
  * `advisory_id` supports `CVE-*`, `GHSA-*`, `RHSA-*`, or `NESSUS-*` so non-CVE findings are never dropped.
  * **Component identity for generic sources (V2-D2):** the component is never derived from the advisory. For a generic row `package_name` is the lower-cased product and `package_key` is `vendor/product`, so two products on one host and CVE stay two findings. The `package_ecosystem` value is `product` for these rows (vendor, product and version with no package manager). When one scan reports more than one installed version of a product on one host, `package_slot` holds the version (as for kernels); with one version the slot stays empty, so history survives an upgrade. Known limit: the slot depends on what one scan reports, so it can change. When one of two versions is upgraded to the other, the old findings keep their history and need review, and the survivor is a new finding. The SLA clock does not reset: the survivor inherits the clock of the finding it replaces, in both directions. It uses a separate link (`finding_clock_baselines`), not `finding_merges`, so the replaced finding stays in evaluation and the coverage review.
* **Coverage-Gated Auto-Closure (Preventing False Mass-Closures):**
  Absence from a scan never automatically means a finding is fixed (e.g., failed SSH credentials or a narrower scan policy). Every scan records per-asset visibility in `scan_asset_coverage` and policy metadata on `scans.scan_policy_name`:
  * **Package findings:** Auto-close (`status = 'fixed'`) **only** if `asset_id` appeared in the scan **and** `credentialed_checks_passed = TRUE` (derived by parsing the output text of Nessus plugin `19506`, "Nessus Scan Information", e.g., `Credentialed checks : yes`). Only the first word after `Credentialed checks :` is read; anything other than `yes` or `no` is unknown (`NULL`).
  * **Another scanner's finding:** a scan never closes, or marks for review, a package finding that a different scanner last observed (compared by `scans.source_format`; Nessus XML and CSV count as one scanner). It writes no row for it, so the finding stays as it was until the scanner that found it reports it again or stops reporting it. One scanner's silence says nothing about what another found.
  * **Non-package findings:** Because `.nessus` reports omit plugin families that produced zero results, family presence cannot prove execution. Auto-close a non-package finding **only** if `asset_id` appeared in the scan **and** `scans.scan_policy_name` (from `<Policy><policyName>`) matches the scan that last observed the finding; otherwise leave it `open` and record `needs_review` in `finding_history`.
  * **History at ingest:** Saving a scan writes one `finding_history` row for each finding of every asset in that scan. A finding the scan reports is `open`, or `reopened` if its latest status was `fixed`. A finding the scan does not report is `fixed` when the rules above allow it, otherwise `needs_review` with the blocking reason in `reason` (`credentialed checks not confirmed`, `scan policy differs from the last observation`, or for a SARIF log that failed or gave no results list `the code scan failed or gave no results list`). A finding already `fixed` and still absent gets no row. Assets that are not in the scan are untouched. `needs_review` findings stay open and are still evaluated. "Last observed" means the latest `open` or `reopened` row, so a `needs_review` scan never moves it.
  * **`needs_review` Lifecycle & View:** Findings marked `needs_review` exit automatically when a later scan with matching policy or credentials confirms them `open` or `fixed`, or manually via `patchtrain close <finding_id> --reason <text>`. Manual closes record `actor` and `reason` in `finding_history`. A manual close appends a `fixed` row under the scan that last recorded the finding (decision 0013), only for findings not already `fixed`. `patchtrain coverage-review` lists `needs_review` and stale findings, and lists package closures that relied on assumed coverage.
  * **Staleness (all sources):** A finding not observed in $N$ days (default 30) is flagged `stale` regardless of source, so a permanent scan-policy change cannot trap findings in `needs_review`. Staleness is computed when the report runs, from the latest `open` or `reopened` row. It is a flag, not a status, so it is not stored.
  * **CSV Imports:** Nessus CSV exports lack coverage metadata (`credentialed_checks_passed = NULL`, `scan_policy_name = NULL`) and never auto-close by default. Three things cover them: (a) the staleness flag above, (b) the manual `patchtrain close` command, and (c) an explicit `--assume-credentialed` flag for trusted CSV exports. That flag sets `scans.coverage_assumed = TRUE` so reports can identify closures based on an assumption. The flag fills only unknown (`NULL`) credentialed results with `TRUE`; an explicit `no` is kept. The coverage review marks every package closure from a scan with `coverage_assumed`, even for assets whose result was known (per-asset provenance is not stored).
  * **Derived Coverage View:** Asset `partial_coverage` status is derived dynamically via a SQL view over the latest `scan_asset_coverage` row per asset rather than stored as a mutable flag on `assets`.

### 4.3. Core Tables & Schema Migrations

The whole schema is one file, `0001_initial_schema.sql` (MV-D2). Later schema changes add numbered files after it, tracked in `schema_migrations`. `schema_generation` marks a database made from the one file. A database the old chain made has no such marker, so it is refused with a message to start a new database and ingest the scans again; nothing in it is changed. Before applying any migration, the CLI automatically creates a timestamped backup (`patchtrain.duckdb.bak.<timestamp>`) with `0600` file permissions and enforces a retention cap of the 5 most recent backups.

Tables are ordered strictly to satisfy foreign-key dependencies (`findings` $\rightarrow$ `exceptions` $\rightarrow$ `decisions`):

```sql
CREATE TABLE schema_generation (
    generation            INTEGER NOT NULL CHECK (generation = 2)
);

CREATE TABLE schema_migrations (
    version               INTEGER PRIMARY KEY,
    description           VARCHAR NOT NULL,
    applied_at            TIMESTAMP NOT NULL
);

CREATE TABLE assets (
    asset_id              VARCHAR PRIMARY KEY,
    merged_into_asset_id  VARCHAR,          -- non-null if superseded by identity upgrade
    merged_at             TIMESTAMP,        -- scan time of the merging ingest; NULL when not merged or after an unmerge
    asset_type            VARCHAR NOT NULL, -- 'host', 'appliance', 'container', 'repo'
    identity_confidence   VARCHAR NOT NULL, -- 'high', 'medium', 'low'
    hostname              VARCHAR,
    fqdn                  VARCHAR,
    ip_address            VARCHAR,
    cluster               VARCHAR,          -- optional grouping key (e.g., 'prod-k8s-us-east')
    operating_system      VARCHAR,          -- raw OS string (e.g., Nessus plugin 11936)
    os_major_branch       VARCHAR,          -- normalized: 'rhel-8', 'rocky-8', 'ubuntu-22.04'
    is_derivative_approx  BOOLEAN DEFAULT FALSE, -- TRUE when Rocky/Alma uses Red Hat data
    environment           VARCHAR DEFAULT 'unknown', -- 'production', 'non-production', 'unknown'
    exposure              VARCHAR DEFAULT 'unknown', -- 'internet', 'internal', 'unknown'
    owner_team            VARCHAR,
    first_seen            TIMESTAMP NOT NULL,
    last_seen             TIMESTAMP NOT NULL,
    os_observed_at        TIMESTAMP,        -- latest scan that gave OS text; NULL = unknown (V1B-D36)
    spelling              VARCHAR           -- a repository's name as typed, before the ID lower-cased it (V4-D52); NULL otherwise
);

CREATE TABLE asset_cpes (
    asset_id              VARCHAR NOT NULL REFERENCES assets(asset_id),
    cpe                   VARCHAR NOT NULL, -- lower-case CPE name; a scan that has CPEs replaces the asset's rows
    last_seen             TIMESTAMP,        -- the time of the scan that last wrote the row (scan time, else ingest time) (V1B-D43)
    PRIMARY KEY (asset_id, cpe)
);

CREATE TABLE asset_aliases (
    alias_value           VARCHAR NOT NULL, -- previous IP, hostname, or agent_id
    asset_id              VARCHAR NOT NULL REFERENCES assets(asset_id),
    first_seen_at         TIMESTAMP NOT NULL,
    last_seen_at          TIMESTAMP NOT NULL,
    PRIMARY KEY (alias_value, asset_id)
);

-- Every identity a scan reports (ID-D3).
CREATE TABLE asset_identities (
    kind                  VARCHAR NOT NULL, -- 'cloud', 'instance', 'agent', 'fqdn', 'hostname', 'ip'
    value                 VARCHAR NOT NULL, -- lowercase
    asset_id              VARCHAR NOT NULL REFERENCES assets(asset_id),
    first_seen_at         TIMESTAMP NOT NULL,
    last_seen_at          TIMESTAMP NOT NULL,
    PRIMARY KEY (kind, value, asset_id)
);

-- Links between assets that stay separate (HI-D2, HI-D9).
CREATE TABLE asset_links (
    parent_asset_id       VARCHAR NOT NULL REFERENCES assets(asset_id), -- the host or image
    child_asset_id        VARCHAR NOT NULL REFERENCES assets(asset_id), -- the image or repository
    relation              VARCHAR NOT NULL, -- 'runs' (a host runs an image); 'built_from' (parent = image, child = repository; V4-D54); 'deployed_from' (parent = host or function, child = repository; V4-D58)
    first_seen_at         TIMESTAMP NOT NULL,
    last_seen_at          TIMESTAMP NOT NULL,
    PRIMARY KEY (parent_asset_id, child_asset_id, relation)
);

CREATE TABLE scans (
    scan_id               VARCHAR PRIMARY KEY,
    source_format         VARCHAR NOT NULL, -- 'nessus_xml', 'nessus_csv', 'cyclonedx_json', 'qualys_csv', 'generic_csv', 'trivy_json', 'grype_json', 'osv_scanner_json', 'sarif_json'
    source_filename       VARCHAR NOT NULL,
    scan_policy_name      VARCHAR,          -- parsed from <Policy><policyName>; for a SARIF log, the tool's name (each tool closes only its own findings, V4-D47); NULL for CSV
    coverage_assumed      BOOLEAN DEFAULT FALSE, -- TRUE when imported with --assume-credentialed
    ingested_at           TIMESTAMP NOT NULL,
    asset_count           INTEGER NOT NULL,
    finding_count         INTEGER NOT NULL,
    scan_time             TIMESTAMP,        -- when the scan ran, from the file (earliest HOST_START of a .nessus); NULL for a CSV, which stand in as ingested_at (V1B-D42)
    image_digest          VARCHAR,          -- the sha256: digest an image scan covered; NULL otherwise
    image_id              VARCHAR,          -- Trivy's ImageID, the digest of the image configuration; NULL otherwise
    artifact_path_given   BOOLEAN DEFAULT FALSE -- TRUE when ingest --artifact-path gave the folder's path for a relative ArtifactName (V4-D16)
);

CREATE TABLE scan_asset_coverage (
    scan_id                    VARCHAR REFERENCES scans(scan_id),
    asset_id                   VARCHAR REFERENCES assets(asset_id),
    credentialed_checks_passed BOOLEAN,          -- parsed from plugin 19506 text; NULL if unavailable
    PRIMARY KEY (scan_id, asset_id)
);

CREATE TABLE findings (
    finding_id             UUID PRIMARY KEY,
    asset_id               VARCHAR REFERENCES assets(asset_id),
    advisory_id            VARCHAR NOT NULL,    -- 'CVE-...', 'GHSA-...', 'NESSUS-...'
    cve_id                 VARCHAR,             -- nullable for non-CVE findings
    package_key            VARCHAR NOT NULL,    -- coalesce(package_name, raw_plugin_id, 'host')
    package_name           VARCHAR,             -- nullable for host/config/appliance findings (binary name from scanner)
    source_component       VARCHAR,             -- the scanner's source package (Trivy SrcName); read for deb and apk only (V2B-D18), not for RPM (VEX names binary packages); nullable
    arch                   VARCHAR NOT NULL DEFAULT '', -- 'x86_64', 'i686', 'noarch', ''
    package_slot           VARCHAR NOT NULL DEFAULT '', -- kernel version-release for multi-install pkgs, else ''
    is_running_kernel      BOOLEAN DEFAULT FALSE,       -- filterable metadata when Nessus identifies active kernel
    package_ecosystem      VARCHAR,             -- 'rpm', 'deb', 'apk', 'pypi', 'npm', 'maven', 'go', 'cargo', 'appliance', 'product'
    installed_version      VARCHAR,             -- latest observed version
    scanner_fixed_ver      VARCHAR,             -- raw value from scanner (lowest precedence)
    cvss_score             DOUBLE,
    reachability           VARCHAR DEFAULT 'unknown', -- reserved: no input sets it yet
    raw_plugin_id          VARCHAR,             -- NULL for sources with no plugin (Trivy, Grype, OSV-Scanner, generic CSV)
    title                  VARCHAR,             -- human-readable name (for example the Nessus plugin name)
    source_version         VARCHAR,             -- the source package's [epoch:]version[-release] (V2B-D18); NULL with no source_component
    parent_component       VARCHAR,             -- vendor/product of the component that carries this library (HI-D5); NULL when none is named
    parent_fixed_ver       VARCHAR,             -- that parent's fixed version; NULL when not given
    direct_parents         VARCHAR,             -- direct dependencies pulling in a transitive package, space-joined scanner IDs (V4-D24); NULL when none named
    dependents             VARCHAR,             -- npm packages listing this one in DependsOn (peers included), space-joined scanner IDs, at most 10; NULL when none
    dependency             VARCHAR,             -- 'direct' or 'indirect' as the asset's lockfile has the package (V4-D32); NULL when no lockfile lists it
    dev_only               BOOLEAN,             -- the lockfile marks the package development-only; NULL when no lockfile lists it
    dev_parents            VARCHAR,             -- direct parents the lockfile marks development-only, space-joined; NULL when none
    locations              VARCHAR,             -- where the scanner found the package (V4-D81): JSON [[target, path, type], ...], sorted, at most 8; NULL when the scan does not say
    UNIQUE (asset_id, advisory_id, package_key, arch, package_slot)
);

CREATE TABLE finding_merges (
    finding_id             UUID PRIMARY KEY,    -- the finding that was merged away
    merged_into_finding_id UUID NOT NULL        -- no foreign keys on purpose; see section 4.1
);

CREATE TABLE finding_source_facts (
    finding_id             UUID NOT NULL REFERENCES findings(finding_id),
    scan_id                VARCHAR NOT NULL REFERENCES scans(scan_id),
    row_number             INTEGER NOT NULL,    -- the row's order among this finding's rows in this scan, 0 for the first (V2-D18)
    severity               VARCHAR,             -- the severity the source gave: 'critical', 'high', 'medium', 'low', 'informational'; NULL if absent or unrecognised
    sla_days               INTEGER,             -- the SLA in days the source gave; NULL if absent
    sla_breached           BOOLEAN,             -- whether the source says the SLA is breached; NULL if absent
    observed_at            TIMESTAMP NOT NULL,
    vendor_status          VARCHAR,             -- a Trivy report's own Status ('affected', 'fixed', 'not_affected', 'will_not_fix', 'fix_deferred', 'end_of_life', 'under_investigation', 'unknown'); NULL if absent, unrecognised, or from a generic CSV
    PRIMARY KEY (finding_id, scan_id, row_number)  -- one row per source row (V2-D18); all three facts NULL means the source said nothing usable, and that scan then judges the finding
);
-- Growth: each generic scan adds about one row per finding it holds
-- (127,546 rows for the full dataset), and nothing is deleted. Only the newest scan per finding is read,
-- so older rows are history. There is no retention rule; one is worth planning before weekly
-- or more frequent generic scans, or about 10 million rows (a suggestion, not an owner decision).

CREATE TABLE finding_history (
    finding_id            UUID REFERENCES findings(finding_id),
    scan_id               VARCHAR REFERENCES scans(scan_id),
    status                VARCHAR NOT NULL,    -- 'open', 'fixed', 'reopened', 'needs_review'
    installed_version     VARCHAR,             -- version snapshot at this scan
    observed_at           TIMESTAMP NOT NULL,
    actor                 VARCHAR,             -- required for manual closes
    reason                VARCHAR,             -- required for manual closes
    PRIMARY KEY (finding_id, scan_id, observed_at) -- manual closes add a row under the last scan (decision 0013)
);

CREATE TABLE exceptions (
    exception_id          VARCHAR PRIMARY KEY,
    scope_type            VARCHAR NOT NULL,    -- 'finding', 'advisory_cluster', 'advisory_owner'
    finding_id            UUID REFERENCES findings(finding_id), -- required when scope_type = 'finding'
    advisory_id           VARCHAR,             -- required when scope_type != 'finding'
    package_name          VARCHAR,             -- optional narrowing when scope_type != 'finding'
    scope_target          VARCHAR,             -- cluster (assets.cluster) or owner (decisions.evaluated_owner) when scope_type != 'finding'
    exception_type        VARCHAR NOT NULL,    -- 'risk_accepted', 'false_positive', 'compensating_control'
    approved_by           VARCHAR NOT NULL,    -- human username
    reason                VARCHAR NOT NULL,
    created_at            TIMESTAMP NOT NULL,
    expires_at            TIMESTAMP,           -- required for risk_accepted & compensating_control; max 180 days
    revoked_at            TIMESTAMP,           -- unused by the CLI: revocations are rows in exception_revocations; read as revoked when set
    CHECK (scope_type IN ('finding', 'advisory_cluster', 'advisory_owner')),
    CHECK (exception_type IN ('risk_accepted', 'false_positive', 'compensating_control')),
    CHECK (scope_type <> 'finding' OR finding_id IS NOT NULL),
    CHECK (scope_type = 'finding' OR (advisory_id IS NOT NULL AND scope_target IS NOT NULL)),
    CHECK (exception_type = 'false_positive' OR expires_at IS NOT NULL),
    CHECK (expires_at IS NULL OR expires_at <= created_at + INTERVAL 180 DAY)
);

CREATE TABLE exception_revocations (
    exception_id          VARCHAR PRIMARY KEY, -- no foreign key (decision 0012 pattern); a row here means revoked
    revoked_at            TIMESTAMP NOT NULL,
    revoked_by            VARCHAR NOT NULL,    -- audit text, not authentication
    reason                VARCHAR NOT NULL
);

CREATE TABLE asset_unmerges (            -- ingest never merges a pair listed here again
    legacy_asset_id       VARCHAR NOT NULL,    -- no foreign key (decision 0012 pattern); rows only appended
    canonical_asset_id    VARCHAR NOT NULL,
    actor                 VARCHAR NOT NULL,    -- audit text, not authentication
    reason                VARCHAR NOT NULL,
    unmerged_at           TIMESTAMP NOT NULL
);

CREATE TABLE finding_clock_baselines (   -- a new finding whose version slot changed keeps this one's SLA clock
    finding_id            UUID PRIMARY KEY,    -- the new finding; no foreign key, rows only appended
    baseline_finding_id   UUID NOT NULL,       -- the finding it replaces, which stays a normal finding
    linked_at             TIMESTAMP NOT NULL,  -- the scan time
    reason                VARCHAR NOT NULL     -- 'version slot changed'
);

CREATE TABLE feed_snapshots (
    snapshot_id           VARCHAR PRIMARY KEY,
    feed_name             VARCHAR NOT NULL,    -- 'cisa_kev', 'first_epss', 'redhat_csaf', 'endoflife', 'endoflife_nodejs', 'endoflife_java_temurin', 'endoflife_java_corretto', 'endoflife_java_redhat', 'endoflife_java_oracle', 'endoflife_debian', 'endoflife_ubuntu', 'endoflife_alpine', 'amazon_al2', 'amazon_al2023', 'debian_tracker', 'alpine_secdb', 'osv_debian', 'debian_cve_list', 'ubuntu_focal', 'ubuntu_jammy', 'ubuntu_noble', 'ubuntu_vex', 'osv', 'osv_pypi', 'osv_npm', 'osv_maven', 'osv_go', 'osv_crates_io', 'osv_rubygems', 'registry_npm', 'registry_pypi', 'registry_maven', 'registry_crates', 'registry_go', 'registry_rubygems', 'registry_meta'
    fetched_at            TIMESTAMP NOT NULL,
    content_sha256        VARCHAR NOT NULL,
    local_path            VARCHAR NOT NULL
);

CREATE TABLE feed_validators (               -- the HTTP validators of a feed's newest snapshot, for "only if changed"
    feed_name             VARCHAR PRIMARY KEY,
    snapshot_id           VARCHAR NOT NULL,    -- the snapshot they came with; another newest snapshot ignores them
    etag                  VARCHAR,             -- printable ASCII, at most 200 characters
    last_modified         VARCHAR
);

CREATE TABLE feed_attempts (                 -- each feed's latest download attempt (OS-D27), for the feeds page
    feed_name             VARCHAR PRIMARY KEY,
    attempted_at          TIMESTAMP NOT NULL,  -- the sync's start; feeds sharing the newest one were in the latest sync
    outcome               VARCHAR NOT NULL,    -- ok or failed
    error_code            VARCHAR              -- the failure's error code, such as FEED_SYNC_FAILED
);

CREATE TABLE feed_extracts (                 -- an extract of a snapshot, read by evaluate instead of the whole file
    snapshot_id           VARCHAR PRIMARY KEY, -- the snapshot it was built from
    format_version        INTEGER NOT NULL,    -- the extract format; another format is rebuilt
    content_sha256        VARCHAR NOT NULL,    -- checked on every read
    local_path            VARCHAR NOT NULL,    -- '<feed>/<snapshot_id>.extract.json.gz'
    built_at              TIMESTAMP NOT NULL
);

CREATE TABLE installed_packages (           -- packages a scan lists as installed, npm so far
    scan_id               VARCHAR NOT NULL REFERENCES scans(scan_id),
    asset_id              VARCHAR NOT NULL,
    ecosystem             VARCHAR NOT NULL,     -- 'npm'
    package_name          VARCHAR NOT NULL,
    version               VARCHAR NOT NULL      -- evaluate reads each asset's newest scan that listed any
);

CREATE TABLE advisory_references (          -- a scanner's reference URLs per asset and advisory ID (V4-D77)
    asset_id              VARCHAR NOT NULL,
    advisory_id           VARCHAR NOT NULL,     -- upper case; the asset's newest scan naming it replaces it
    primary_url           VARCHAR,              -- Trivy PrimaryURL, Grype dataSource; NULL for OSV-Scanner
    urls                  VARCHAR,              -- space-separated, at most 64, http(s) only
    PRIMARY KEY (asset_id, advisory_id)
);

CREATE TABLE run_assets (                   -- each asset's own context in each run (OS-D4)
    run_id                VARCHAR NOT NULL,
    asset_id              VARCHAR NOT NULL,
    exposure              VARCHAR NOT NULL,     -- as the run decided it for the asset
    environment           VARCHAR NOT NULL,
    owner                 VARCHAR NOT NULL,     -- asset_overrides, else the first ownership rule with no domains; else unknown
    PRIMARY KEY (run_id, asset_id)
);

CREATE TABLE asset_runtimes (               -- the Java an asset's build files state (V4-D29 to V4-D31)
    asset_id              VARCHAR NOT NULL,
    runtime               VARCHAR NOT NULL,     -- 'java'
    level                 VARCHAR,              -- '8', '17'; NULL when the files state none or several
    level_from            VARCHAR,              -- 'pom', 'gradle'
    vendor                VARCHAR,              -- 'temurin', 'corretto', 'redhat', 'oracle'
    vendor_from           VARCHAR,              -- 'dockerfile', 'gradle'
    recorded_at           TIMESTAMPTZ NOT NULL, -- the newest reading replaces the last
    status                VARCHAR,              -- the line the newest stored run wrote, for the report
    ended                 BOOLEAN,
    status_run            VARCHAR,
    PRIMARY KEY (asset_id, runtime)
);

CREATE TABLE lockfiles (                    -- an asset's lockfiles, from ingest --lockfile (V4-D10, V4-D32, V4-D33)
    asset_id              VARCHAR NOT NULL,
    file_sha256           VARCHAR NOT NULL,
    kind                  VARCHAR NOT NULL,     -- 'package-lock', 'uv', 'poetry', 'pyproject', 'go-mod', 'cyclonedx'
    packages              INTEGER NOT NULL,
    skipped               INTEGER NOT NULL,     -- entries with a name or version not usable
    recorded_at           TIMESTAMPTZ NOT NULL, -- the newest set replaces the asset's last one
    label                 VARCHAR,              -- the module, the name of the file's folder (V4-D51)
    PRIMARY KEY (asset_id, file_sha256)
);

CREATE TABLE lockfile_packages (            -- each installed package of the asset's lockfiles
    asset_id              VARCHAR NOT NULL,
    package_id            VARCHAR NOT NULL,     -- 'name@version', as Trivy writes it
    relationship          VARCHAR NOT NULL,     -- 'root', 'workspace', 'direct', 'indirect', 'unknown' (poetry.lock alone)
    dev                   BOOLEAN NOT NULL,     -- installed only for development
    PRIMARY KEY (asset_id, package_id)
);

CREATE TABLE lockfile_edges (               -- who depends on whom, as Node resolves it
    asset_id              VARCHAR NOT NULL,
    parent_id             VARCHAR NOT NULL,
    child_id              VARCHAR NOT NULL,
    PRIMARY KEY (asset_id, parent_id, child_id)
);

CREATE TABLE lockfile_documents (           -- which file lists each package (V4-D36), so train members can be placed in one module
    asset_id              VARCHAR NOT NULL,
    file_sha256           VARCHAR NOT NULL,
    package_id            VARCHAR NOT NULL,
    PRIMARY KEY (asset_id, file_sha256, package_id)
);

CREATE TABLE evaluation_runs (
    run_id                VARCHAR PRIMARY KEY,
    started_at            TIMESTAMP NOT NULL,  -- frozen evaluation timestamp for exception expiry & SLAs
    rule_version          VARCHAR NOT NULL,
    fleet_rules_hash      VARCHAR NOT NULL,    -- SHA-256 of fleet_rules.yaml at evaluation time; 'none' when evaluated without fleet rules
    included_scan_ids     VARCHAR[] NOT NULL,  -- exact scan cut-off evaluated by this run
    feed_snapshot_ids     VARCHAR[] NOT NULL,  -- normalized once per run for full reproducibility
    teams_hash            VARCHAR DEFAULT 'none', -- SHA-256 of teams.yaml at evaluation time; 'none' without one
    domains_hash          VARCHAR DEFAULT 'none', -- SHA-256 of domains.yaml at evaluation time; 'none' without one
    operating_systems     VARCHAR[],           -- OS families read (`--operating-system`), sorted; NULL for every family
    vex_sha256s           VARCHAR[]            -- SHA-256 of each user VEX file the run read, sorted (V4-D12, V4-D42)
);

CREATE TABLE vex_documents (                -- a user VEX file given to `ingest`, for the whole fleet (V4-D41 to V4-D45)
    document_id           VARCHAR PRIMARY KEY, -- OpenVEX `@id` or CSAF `tracking.id`; a later version with the same ID replaces it
    kind                  VARCHAR NOT NULL,    -- 'openvex' or 'csaf_vex'
    file_sha256           VARCHAR NOT NULL,
    author                VARCHAR NOT NULL,    -- author or publisher, printable, at most 500 characters
    issued_at             TIMESTAMPTZ NOT NULL, -- the document's own time; an older version is not kept
    statements            INTEGER NOT NULL,
    refused               INTEGER NOT NULL,    -- not_affected with no justification or impact statement (V4-D44)
    unmatched             INTEGER NOT NULL,    -- products with no supported package URL
    recorded_at           TIMESTAMPTZ NOT NULL
);

CREATE TABLE vex_statements (               -- one advisory (or alias) and one package per row
    document_id           VARCHAR NOT NULL,
    advisory_id           VARCHAR NOT NULL,    -- upper case
    purl_type             VARCHAR NOT NULL,    -- 'npm', 'maven', 'pypi', 'golang', 'cargo' or 'gem'
    name                  VARCHAR NOT NULL,    -- as findings store the package
    version               VARCHAR,             -- NULL: every version
    status                VARCHAR NOT NULL,    -- 'not_affected', 'affected', 'fixed', 'under_investigation'
    justification         VARCHAR,
    impact                VARCHAR,
    issued_at             TIMESTAMPTZ NOT NULL
);

CREATE TABLE decisions (
    decision_id                   VARCHAR PRIMARY KEY,
    run_id                        VARCHAR REFERENCES evaluation_runs(run_id),
    finding_id                    UUID REFERENCES findings(finding_id),
    evaluated_installed_version   VARCHAR,             -- frozen installed_version evaluated in this run
    evaluated_env                 VARCHAR NOT NULL,    -- frozen asset context used for this decision
    evaluated_exposure            VARCHAR NOT NULL,
    evaluated_owner               VARCHAR NOT NULL,
    decided_on_unknown_context    BOOLEAN NOT NULL,    -- TRUE if env, exposure, or owner was 'unknown'
    asset_eol_warning             BOOLEAN NOT NULL,    -- TRUE if host os_major_branch is EOL
    unsupported_component_flag    BOOLEAN DEFAULT FALSE, -- TRUE when distro marks 'Out of support scope'
    lifecycle_state               VARCHAR NOT NULL,    -- 'PATCH_AVAILABLE', 'MAJOR_UPGRADE_REQUIRED', 'UPSTREAM_UNPATCHED', 'VENDOR_NOT_AFFECTED', 'SCANNER_FALSE_POSITIVE', 'UNKNOWN'
    priority_tier                 VARCHAR NOT NULL,    -- 'ACT_NOW', 'ACT_SOON', 'TRACK', 'DEFER', 'UNSCORED'
    priority_rule                 INTEGER,             -- number of the Stage 2 rule that matched
    evaluated_kev                 BOOLEAN,             -- frozen inputs to the priority decision
    evaluated_epss                DOUBLE,
    evaluated_cvss                DOUBLE,
    hysteresis_held               BOOLEAN NOT NULL DEFAULT FALSE, -- TRUE if the prior tier was kept by the EPSS hysteresis margin
    primary_queue                 VARCHAR NOT NULL,    -- 'PATCH', 'MODERNIZATION', 'COMPENSATING_CONTROL', 'TRIAGE_REVIEW', 'SUPPRESSED', 'DEFERRED'
    requires_compensating_control BOOLEAN NOT NULL,    -- TRUE when MODERNIZATION/UNPATCHED needs urgent mitigation
    exception_id                  VARCHAR REFERENCES exceptions(exception_id), -- non-null if Stage 4 override applied
    sla_hours                     INTEGER,             -- integer hours (48, 168, 336, 720, 2160); NULL for deferred/suppressed/cc-exception
    sla_due_at                    TIMESTAMP,           -- immutable per-run due date (see §5.5)
    prior_sla_breached            BOOLEAN DEFAULT FALSE, -- monotonic: stays TRUE once breached until closed
    remediation_key               VARCHAR NOT NULL,    -- grouping key: e.g., 'sysadmin-ops:os_package:openssl:1.1.1k-12.el8'
    min_safe_version              VARCHAR,             -- the OSV fix to move to (V2B-D7, V2B-D22); NULL with no OSV fix
    upgrade_target                VARCHAR,             -- nearest supported major target (e.g., 'RHEL 9')
    upgrade_ceiling               VARCHAR,             -- newest registry release on the installed branch (V2B-D22); NULL when not computed
    upgrade_class                 VARCHAR,             -- 'SAME_BRANCH', 'POTENTIALLY_BREAKING', 'MAJOR_BREAKING', 'UNKNOWN' (V2B-D22)
    upgrade_warnings              VARCHAR[],           -- evidence beside the class that the move may break (upgrade-evidence UE-D4)
    package_target                VARCHAR,             -- one version clearing every open advisory on the package at this installed version on the asset (V4-D2)
    package_target_reason         VARCHAR,             -- how many advisories it clears and where it came from, or which advisory blocks a target
    upgrade_path                  VARCHAR,             -- JSON list of [line, newest release, still vulnerable] (V4-D6) for a target two or more lines away; NULL otherwise
    parent_bumps                  VARCHAR,             -- JSON list of [parent, installed, version or null, reason] for an npm package target (V4-D11, decision 0028); NULL otherwise
    target_evidence               VARCHAR,             -- JSON [advisory IDs that set the target, floor, registry checked, aligned]; NULL when it says nothing
    owner_source                  VARCHAR,             -- OS-D18: asset_override, ownership_rule, domain_owner, ecosystem_owner, team_registry or none; NULL before it was recorded
    remediation_domain            VARCHAR DEFAULT 'UNKNOWN', -- what kind of change fixes it (V2-D5, V2B-D4, V2B-D10): 'OS_PACKAGE', 'APPLIANCE', 'INSTALLED_SOFTWARE', 'APPLICATION_DEPENDENCY', 'APPLICATION_CODE', 'CONTAINER_IMAGE', 'UNKNOWN', plus any domain a `domains.yaml` adds; never changes tier, lifecycle, queue or SLA
    domain_evidence               VARCHAR DEFAULT '',  -- the classifier rule that placed it and the input it read
    evaluated_cluster             VARCHAR,             -- the asset's cluster (application name) the decision used, frozen as evaluated_owner is (V2-D17); NULL when the asset had none
    rationale                     VARCHAR NOT NULL,    -- human-readable rule trace
    UNIQUE (run_id, finding_id)
);
```

## 5. Key Functional Modules

### 5.1. Ingestion, OS Normalization & Plugin Output Extraction

`patchtrain ingest FILE` reads one scan file. `--scanner auto|nessus|trivy|grype|osv-scanner|sarif|generic` picks the adapter (default `auto`, V2-D16). `auto` detects the format from the content, never the extension, and falls back to generic, saying why; an explicit `--scanner` that names an adapter refuses a file of another format, with no fall back, and names the adapter that does read it (OS-D30). `--scope` limits what a file may be about (OS-D28, OS-D29): every asset the file names must match an entry by its asset ID, otherwise the file is refused before anything is stored, also when the same file was stored before. Link targets count as assets the file names. `store/merges.apply_scan` takes the scope too and, after the merges and inside the scan's transaction, refuses a scan whose merge group (by `asset_root`) holds an asset outside it, so the transaction rolls back; a stored file's groups are checked the same way. A VEX file is refused with a scope, since it applies to the whole fleet. An OpenVEX or CSAF VEX file is recognised by its content and stored as a VEX document (section 5.3). `patchtrain run FILE` ingests and then evaluates. Every file is untrusted input: size caps (`--max-size-mb`), caps on rows, results and packages, strict types, text cleaned of control characters, no value echoed in a message, and a record with a missing or malformed field refused and counted, not guessed. There is no OS option: the OS branch always comes from the scan.

* **Nessus `.nessus` XML:** Parsed with `defusedxml` (no entity expansion, capped size). Extracts `<Policy><policyName>` into `scans.scan_policy_name`.
* **Nessus CSV:** A shipped YAML column mapping (`ingest/mappings/nessus_csv.yaml`). Coverage data is absent (`credentialed_checks_passed = NULL`, `scan_policy_name = NULL`), so CSV imports never trigger auto-closure unless `--assume-credentialed` is passed (section 4.2).
* **OS Branch Normalization:** Derives `os_major_branch` (e.g., `rhel-8`, `rocky-8`, `alma-9`, `amazon-2023`, `debian-12`, `alpine-3.20`, `ubuntu-22.04`) using explicit rules against Nessus OS Identification (plugin `11936`) or the scanner's OS fields. A Nessus CSV has no OS column, so a CSV-only asset has no OS text and no branch. A scan with no OS text never overwrites the OS text, branch, or derivative flag an earlier scan gave; a scan with OS text replaces all three, even when the text is not recognised, and sets `assets.os_observed_at` to that scan's time for the host (the age of the OS facts, V1B-D36; stored only, nothing reads it). A Nessus host whose OS text names Ubuntu `YY.04` or `YY.10` gets that branch; derivatives such as Mint are refused (V2B-D24). With no branch, Stage 1 gives `UNKNOWN` with a reason that says whether the scans had no OS information or the OS was not recognised.
* **Nessus Plugin Output Extractor:** Parses free-text `plugin_output` blocks (e.g., `Remote package installed : openssl-1.1.1k-9.el8.x86_64` / `Should be : openssl-1.1.1k-12.el8.x86_64`) into `package_name`, `installed_version`, `arch`, `package_slot` (for kernels), and `is_running_kernel`. Findings without extractable packages set `package_name = NULL` and use `raw_plugin_id` as `package_key`. A finding with an extracted RPM package sets `package_ecosystem = 'rpm'`; the lifecycle engine and the ownership fallback read it (V1B-D10).
* **CPE Extraction:** Fills `asset_cpes` (one row per asset and lower-case CPE name, decision 0018) from plugin 45590 output, in both Nessus formats, so `asset_ownership_rules` with `match_cpe` (section 5.4) can match appliances. Tenable documents the plugin ID and the CPE 2.2 name forms but not the output layout, so only a line whose first word is a well-formed `cpe:/` or `cpe:2.3:` name is used. The layout has not been checked against a real export. A scan that has CPEs for an asset replaces its rows; a scan that has none leaves them, and an asset never gets a guessed CPE.
* **Coverage Extraction:** Parses the output text of Nessus plugin `19506` (`Credentialed checks : yes/no`) to populate `scan_asset_coverage`.
* **Generic CSV (V2-D1 to V2-D3, DI-D2 to DI-D8):** one mapping-driven adapter for reports that are not Nessus exports (`--mapping FILE`; a shipped example is `ingest/mappings/generic_csv.yaml`). The mapping names the columns for host, advisory, component vendor, product and version, and optional source severity, SLA days and breach flag. A row with no component fields and no source finding ID is refused and counted, so a missing column cannot collapse findings. A source with short host names can declare a `domain_suffix` to build an FQDN, which the user asserts is unique. Optional columns add identity and facts: `cloud_instance_id` with `cloud_account_id` and `cloud_region`, `agent_id` (namespaced by the mapping's `agent_source`, DI-D4), `application`, `fixed_versions`, `container_image`, the parent component columns (section 5.7) and `source_repository` (V4-D58). Every generic finding is a `product` finding. The source's fixed versions fill `scanner_fixed_ver` as evidence, and vendor data wins (V2B-D29). The `os` and `os_release` columns give a host its OS text and, for a family that `os_branch.from_family` or `normalize` reads, its branch; Windows, macOS and other names keep the text with no branch, and a host whose rows disagree keeps none (DI-D5). A finding is a `product` finding unless the `ecosystem` column names another ecosystem, or its version's RPM dist tag matches its host's release, which makes it `rpm` (DI-D6, `ingest/generic_evidence.py`). The finding key stays the component either way. A CSV export never closes a finding: one missing from a later export goes to review (DI-D8). There is no adapter for a particular CSV product (for example Microsoft Defender or Qualys): a scanner that differs only in column names is a mapping for the generic adapter.
* **Choosing between Nessus and generic (V2-D16):** both stay. The Nessus adapter keeps what a column mapping cannot express (plugin output, coverage, CPE, the OS tag, the running kernel).
* **Trivy JSON (V2B-D3, V2B-D9, V2B-D11):** reads a Trivy report of an image, a repository or a filesystem (`ingest/trivy.py`). `VulnerabilityID` is the advisory, `PkgName` the package, `InstalledVersion` and `FixedVersion` the versions; for an OS package result, the source name and version come from `Packages`. `Metadata.OS` gives an image's OS branch, and `Type` gives each package's ecosystem; a type with no ecosystem of its own (PHP, .NET) is kept as a `product` and counted. A repository or filesystem `ArtifactName` that is a relative path is refused, unless `ingest --artifact-path` gives the full path for that report (V4-D16); the path is checked like an `ArtifactName`, is part of the scan ID, and `scans.artifact_path_given` records it. `Status` and `Severity` are kept as the source's facts, never used to change lifecycle or priority (V2B-D13). A finding absent from a later scan of the same artifact closes as fixed, unless the report looks filtered: when a whole class (a severity band, no source severity, or no fixed version) has vanished, its absent findings go to `needs_review`, and `ingest --complete` says the report is unfiltered.
* **Grype and OSV-Scanner JSON (GO-D1 to GO-D5, SB-D1):** each has its own parser (`ingest/grype.py`, `ingest/osv_scanner.py`). OSV-Scanner's group of records for one vulnerability is one finding, and its fix comes from the embedded record's ranges, kept as the scanner's fix; Patchtrain's own OSV snapshot decides when present. Grype's `fixed` versions are the scanner's fix; `wont-fix` is counted, never used for lifecycle or priority; `not-fixed` and `unknown` give no fix. Grype's `binary` matches have no ecosystem, and are skipped and counted. A Grype `deb` or `apk` source with a name and no version takes the package's own version (V4-D73).
* **SARIF 2.1.0 (V4-D46 to V4-D48):** a SARIF log is one repository asset (`--asset` names it when the log does not). Results are kept only when security-related (a `security-severity` property or a `security` tag); others are counted and skipped. A finding is keyed by tool, rule and fingerprint, else by a hash of file, line and rule. A later log from the same tool closes results it no longer has; a log that failed or gave no results list closes nothing (section 4.2).
* **Lockfiles and SBOMs (`--lockfile`, V4-D10, V4-D32 to V4-D36, V4-D51, V4-D53):** `package-lock.json` v2 and v3, `uv.lock`, `poetry.lock`, `pyproject.toml`, `go.mod`, and a CycloneDX JSON document (1.4 to 1.7, the graph only) are parsed statically, never by running a package manager, into `lockfiles`, `lockfile_packages`, `lockfile_edges` and `lockfile_documents`. They give each finding's `dependency` (`direct` or `indirect`), `dev_only` and `dev_parents`, and the graph the parent bumps of section 5.6 read. A fixed-name lockfile takes its folder's name as label; another CycloneDX document takes its file name less `.cdx.json`, `.bom.json` or `.json`; `--lockfile NAME=FILE` sets it by hand. The path is never stored.
* **Build files (`--build-file`, V4-D29 to V4-D31):** the project's `pom.xml`, `build.gradle(.kts)` and Dockerfile, read statically for the Java level and JDK vendor (section 5.6).
* **Not built:** no CycloneDX vulnerability ingest (CycloneDX documents give the graph only), no scanner run as a subprocess, and no vendor API puller. Running scanners and pulling from vendor APIs belong to the `patchtrain-server` project (decision 0026).

### 5.2. Ecosystem-Specific Version Comparators & Fix Selection

| Ecosystem | Authoritative Source | Version Comparator | Notes |
| :--- | :--- | :--- | :--- |
| **RPM (RHEL)** | Red Hat CSAF VEX (opt-in mirror) + `endoflife.date` | `rpmvercmp` (EVR: `epoch:ver-rel`) | Authoritative for RHEL; handles distro backports natively. |
| **RPM derivatives (Rocky, Alma)** | Red Hat CSAF VEX (approximation) | `rpmvercmp` (strip `.rocky`/`.alma` dist tags) | Marked `is_derivative_approx = TRUE` on `assets`. CentOS, Oracle Linux and SUSE are not recognised, so they get no branch. |
| **RPM (Amazon Linux 2, 2023)** | Amazon's `updateinfo.xml.gz` advisories | `rpmvercmp` | A package with no advisory stays `UNKNOWN` (V2B-D14). |
| **DEB (Debian)** | Debian Security Tracker; for Debian 9 to 11, OSV's Debian file and the tracker's CVE list | `dpkg` | Never uses OSV SemVer ranges. |
| **DEB (Ubuntu 20.04, 22.04, 24.04)** | Canonical's per-release CVE OVAL; optional Canonical VEX archive | `dpkg` | A fix only in Ubuntu Pro has its own reason. |
| **APK (Alpine)** | Alpine SecDB, every release | `apk` | Never uses OSV SemVer ranges. |
| **PyPI** | OSV.dev + PyPI JSON API | PEP 440 (`packaging.version`) | Handles pre-releases and epochs. |
| **npm / Cargo / Go / RubyGems** | OSV.dev + registry API | Ecosystem SemVer and the Go and Cargo forms | **`0.x` minor bumps flagged `POTENTIALLY_BREAKING`.** |
| **Maven** | OSV.dev + Maven Central | Maven `ComparableVersion` | Handles loose non-SemVer strings. |
| **`product`** (vendor, product, version) | None | Strict dotted numbers (one to eight) | Only a scanner fix can decide it (V2B-D29); anything else is unreadable and counted. |

* **Snapshots:** every source is a bulk snapshot stored in `feed_snapshots` and reused by `--offline`, and none of its requests names a package or CVE of the user's (the registry look-ups of section 5.6 are the one exception, decision 0023). `patchtrain snapshots prune` keeps each feed's newest 3 snapshots (`--keep`), plus every snapshot a stored run names (V2B-D25). With `--keep-runs N` only the newest N runs (by start time) protect theirs (OS-D35). An older run's results stay in `decisions`, `findings`, `finding_history` and `evaluation_runs`, and every command reads the newest snapshot of each feed, so only re-running an older evaluation against its exact feed data is lost.
* **OSV Multi-Branch Fix Selection (V2B-D7, V2B-D19):**
  1. First verify `installed_version` falls **inside an affected range** (skipping unaffected versions).
  2. Select the **lowest `fixed` version on the same major branch** (below 1.0, the same minor) where `fixed > installed_version`.
  3. If no fix exists on that branch, select the lowest `fixed` version on the next major branch and flag `MAJOR_UPGRADE_REQUIRED`.
* **Source-of-Truth Precedence:** **Distro Tracker > OSV.dev > Scanner Reported Fixed Version**. A scanner's fix is used only when no vendor or OSV data decides the finding, and the reason names the scanner (V2B-D29).

### 5.3. Lifecycle & "Won't Fix" Taxonomy (Component-Keyed Target-Major Check)

All Red Hat Security Data lookups are keyed strictly by **`(cve_id, product, package)`** so a `Not affected` or `Fixed` status on one package never masks another affected package under the same CVE.

**Binary versus source names (decision 0011):** the Nessus extractor yields binary RPM names (for example `openssl-libs`), while Red Hat's CVE JSON uses source components (`openssl`). The source of record is therefore the **Red Hat CSAF VEX file per CVE**, whose `product_status` lists binary packages (name, epoch, version-release, arch) per release stream. Installed packages are matched by binary name, arch, and epoch, so no stored binary-to-source map is needed and `findings.source_component` stays unused for RPM (it is read for Debian and Alpine, which publish fixes by source package; V2B-D18). The one exception (V1B-D30): a binary with no entry of its own is matched to its source component through the `.src` row that shares its epoch and version-release within a stream, and then uses that component's bare rows (a no-fix or workaround status); an ambiguous or missing match stays `UNKNOWN` with its own reason, and the lifecycle reason names the source. Fixes are per stream (`BaseOS-8.7.0.Z.MAIN`, `...EUS`, and so on): a standard host uses the `MAIN` stream (Red Hat names the main stream of a minor that also carries EUS `...Z.MAIN.EUS`, as for 8.10 and 9.8; that counts as `MAIN`, a host below both a `MAIN.EUS` minor and a plain `MAIN` one takes the plain one, so it is not shown a fix only extended support ships) at or above its installed minor release (from the dist tag, for example `el8_9`), else the highest `MAIN` stream. When the dist tag has no minor (plain `el8`), the highest `MAIN` stream is used **only for the fix-version checks** (`PATCH_AVAILABLE`, `SCANNER_FALSE_POSITIVE`), where it can over-report a patch but never hide a vulnerable host. `VENDOR_NOT_AFFECTED` needs a known minor and gives `UNKNOWN` otherwise, because a later stream can be not affected while an earlier one is affected. VEX files are stored gzipped, content-addressed, with a manifest of CVE hashes as the snapshot (about 60 KB for a widely shipped CVE); the opt-in mirror seeds from the 432 MB bulk archive and then fetches every file `changes.csv` lists (decision 0017). `patchtrain sync-feeds` always writes a `redhat_csaf` snapshot, empty when the lookup is off (the default) or the fleet has no RPM CVEs, so `evaluate` always has one to read. With the lookup off, RPM findings are `UNKNOWN` with the reason "Red Hat lookup not enabled". A CVE with no usable record gives `UNKNOWN`, and the report separates "Red Hat has no record" from "not fetched yet" (the CVE was first reported after the mirror's last change time, V1B-D30); a `404` is recorded in the snapshot manifest as "no record, checked on <date>". When several remediations are listed for a product, the strongest wins: `vendor_fix`, `no_fix_planned`, `workaround`, `mitigation`, `none_available`. `no_fix_planned` maps to "Will not fix"; a VEX status the code does not recognize gives `UNKNOWN`, never a guess. A `known_affected` entry with `no_fix_planned` goes to the target-major check; one with `workaround`, `mitigation`, `none_available`, or no remediation is `UPSTREAM_UNPATCHED` on a supported release and goes to the target-major check on a release past its end of life; `known_affected` with `vendor_fix` but no fixed version is `UNKNOWN`. `unsupported_component_flag` is set when Red Hat plans no fix and the target release has no record. A scanner that omits the epoch is read as having the fix's epoch, and the report reason says so. `VENDOR_NOT_AFFECTED` also needs the chosen stream to be at or above the installed minor; a lower stream gives `UNKNOWN`. No Red Hat request runs by default. The opt-in path is a bulk archive seed plus a full `changes.csv` mirror, so no request names a fleet CVE (section 8).

**Other operating systems (V2B-D5, V2B-D12, V2B-D14, V2B-D17, V2B-D18, V2B-D20, V2B-D24, V2B-D27, V4-D70 to V4-D76).** Each is a bulk download, on by default, and every newly supported OS is on by default; `--no-amazon-linux`, `--no-debian`, `--no-alpine` and `--no-ubuntu` turn one off, and `--operating-system` picks the families read (a host whose family is not picked stays in the report as `UNKNOWN`, with a reason).
* **Amazon Linux 2 and 2023:** Amazon's advisories. A package with no advisory stays `UNKNOWN`.
* **Debian:** the Debian Security Tracker for Debian 12 and later. Debian 9 to 11 are no longer in the tracker's file: their fixes come from OSV's Debian file (DSA and DLA records), and the fixes it lacks from the tracker's `data/CVE/list` (feed `debian_cve_list`, only the stretch, buster and bullseye lines read). Debian's `sid` "not affected" decides a Debian 9 to 11 finding only when no DSA or DLA names a fix for that package and CVE on any release; otherwise it is `UNKNOWN`.
* **Alpine:** Alpine SecDB for every release.
* **Ubuntu 20.04, 22.04 and 24.04:** Canonical's per-release CVE OVAL file. A fix only in Ubuntu Pro is `PATCH_AVAILABLE`, and its reason says only Ubuntu Pro publishes the fix; when the target release is fixed, the reason adds that without Pro the next supported release is fixed, and `upgrade_target` names it. With `--ubuntu-vex` (off by default: one file of about 89 MB packed and 32 GB unpacked, read once in about 6 minutes), Canonical's VEX archive tells a CVE Canonical has not yet evaluated from one that needs a fix.
* **Rules shared by all four:** a Debian or Alpine finding is matched by its source package when the scanner gives one. Each file is checked for shape and size before use, and a bad file is refused whole. A Debian, Ubuntu or Alpine release past all support (paid ELTS or Pro included) gets the end-of-life warning. A release past its free support with no free fix still gets the target check: the nearest later release with at least 12 months of free support is shown as the way out (`MAJOR_UPGRADE_REQUIRED` when it is fixed).

**User VEX files (V4-D12, V4-D41 to V4-D45).** OpenVEX (v0.2.0 and earlier) or CSAF 2.0 files given to `ingest` are stored for the whole fleet (`vex_documents`, `vex_statements`) and apply to every finding whose package matches until a newer version of the document replaces it; each run freezes the hashes it used (`evaluation_runs.vex_sha256s`). A statement matches by advisory ID or alias and by purl type, namespace and name; a versioned purl matches that version only, and CPE is not matched. `not_affected` needs a justification or impact statement, or it is refused and counted; `fixed`, `affected` and `under_investigation` are evidence only.

Lifecycle state is evaluated in strict precedence order:

1. **`VENDOR_NOT_AFFECTED`:** Assigned whenever Red Hat Security Data marks `(cve_id, current_branch, package_name)` as `Not affected`, another OS source says the release is not affected, or a user VEX statement says `not_affected`. A `not_affected` statement on a KEV-listed finding keeps the finding's queue, and the report flags the conflict (V4-D45). Routes directly to `SUPPRESSED` in the Stage 3 matrix—never written as a synthetic row into `exceptions`.
2. **`SCANNER_FALSE_POSITIVE`:** Assigned when `installed_version >= fixed_version` under the ecosystem-native comparator (e.g., scanner failed to recognize a distro backport). Routes directly to `SUPPRESSED` in the Stage 3 matrix.
3. **`PATCH_AVAILABLE` (Takes Precedence Over OS EOL):** Verified fix exists in the host's current `os_major_branch` or current app major line and `installed_version < fixed_version`. Even if the host OS is past EOL, an available patch routes to `PATCH` (a 48h patch is executable; a 48h OS migration is not). The EOL status is recorded independently via `asset_eol_warning = TRUE` on `decisions`. For a language package (V4-D3, V4-D4), the fix is the published target of section 5.6: an unpublished advisory fix, or a `last_affected` bound with a published release above it, is read through that target, so `PATCH_AVAILABLE` or `MAJOR_UPGRADE_REQUIRED` follows the line of a version the user can install.
4. **Target-Major Fix Verification (for `Will not fix`, `Out of support scope`, or EOL OS without a current-branch patch):**
   Determine the **nearest supported major release** above `os_major_branch` with at least **12 months of remaining support** (derived from `endoflife.date`, e.g., RHEL 8 $\rightarrow$ RHEL 9 rather than skipping to 10; RHEL 7 $\rightarrow$ RHEL 9 if RHEL 8 has $< 12$ months left). Read the status for `(cve_id, target_major_product, package_name)` from the same per-CVE VEX file (the target product is another product in that file, so there is no second query):
   * If `(cve_id, target_major_product, package_name)` is **`Fixed`** or **`Not affected`** $\rightarrow$ **`MAJOR_UPGRADE_REQUIRED`**, recording `decisions.upgrade_target = target_major_product` (e.g., `RHEL 9`).
   * If **`Affected`**, **`Will not fix`**, or **`Fix deferred`** $\rightarrow$ **`UPSTREAM_UNPATCHED`** (upgrading the OS will not resolve the flaw).
   * If no record exists for `(cve_id, target_major_product, package_name)` $\rightarrow$ **`UNKNOWN`** (setting `unsupported_component_flag = TRUE` if the current branch state was `Out of support scope`).
   * If no major release has at least 12 months of support remaining $\rightarrow$ **`UNKNOWN`** with `upgrade_target = NULL`.
5. **`UPSTREAM_UNPATCHED`:** Verified `Affected` / `Fix deferred` with no fixed version in any maintained branch.
6. **`UNKNOWN` (Safe Default):** Used whenever distro/OSV data is missing or ambiguous. A finding whose package ecosystem has no lifecycle source (a `product` with a vendor, product and version but no package manager, and `appliance` findings; `deb`, `apk` and the language ecosystems have sources, and are `UNKNOWN` only when a release is not read or the data has no entry, each with its own reason) is `UNKNOWN` with a reason that names the ecosystem, such as "no lifecycle source for product-version findings", and never "not an RPM package finding" (V2-D8). A scanner-reported fixed version decides only when no vendor or OSV data does, as section 5.2 says (V2B-D29).

### 5.4. Fleet Context & Ownership Precedence (`fleet_rules.yaml`)

Evaluation rules are **first-match-wins**. `exposure_rules` and `environment_rules` are evaluated **independently**, and explicit `asset_overrides` win above all pattern rules.

```yaml
defaults:
  environment: "unknown"
  exposure: "unknown"

asset_overrides:
  - fqdn: "legacy-pay-01.corp.local"
    environment: "production"
    exposure: "internet"
    owner: "payments-platform"
  - ip_address: "203.0.113.10"   # an asset known only by IP (set one of fqdn or ip_address)
    exposure: "internet"
    owner: "edge-ops"

exposure_rules:
  - cidr: "10.0.0.0/8"
    exposure: "internal"
  - cidr: "198.51.100.0/24"
    exposure: "internet"
  - hostname_regex: "^(ext|dmz|edge)-.*"
    exposure: "internet"

environment_rules:
  - hostname_regex: "^(prod|prd)-.*"
    environment: "production"
  - hostname_regex: "^(dev|stg|qa|uat)-.*"
    environment: "non-production"

# Ownership Precedence (V2-D6): asset_overrides -> asset_ownership_rules -> domain_owners -> ecosystem_owners -> unknown
asset_ownership_rules:
  - name: "Broadcom Layer7 API Gateway"
    match_cpe: "cpe:/a:broadcom:layer7_api_gateway"
    owner: "middleware-ops"
  - name: "BMC Control-M"
    match_hostname: ".*ctm-(srv|agt).*"
    owner: "workload-automation-ops"
  - name: "Billing application"        # any asset (host, repository or container) whose application name is exactly this
    match_application: "billing"
    domains: [installed_software, application_dependency]   # optional (V2-D15): claim only these domains, so the host's OS packages fall through to domain_owners
    owner: "billing-dev"

# Owner by the kind of change that fixes a finding (section 5.7). One key per domain: os_package, appliance, installed_software, application_dependency, application_code, container_image (and any domain added in `domains.yaml`).
domain_owners:
  os_package: "os-platform"
  appliance: "middleware-ops"

# Optional. Margin for EPSS hysteresis (section 5.5); default 0.02, range 0 to 0.05.
policy:
  epss_hysteresis: 0.02
```

**Loading & Safety:** `patchtrain evaluate --fleet-rules <file>` (or `PATCHTRAIN_FLEET_RULES`) loads the file. Each run stores its SHA-256 in `evaluation_runs.fleet_rules_hash`, and each decision freezes the evaluated environment, exposure, and owner. Without a file, everything evaluates to `unknown` and the hash is `none`. Rules are checked against a strict schema: unknown keys, wrong types, bad CIDRs, duplicate rules, and rules with no matcher are errors. Overrides match by `fqdn` or `ip_address`, and an override sets only the fields it names. YAML tags that build objects, aliases, and duplicate keys are refused, and the file is limited to 1 MiB. Hostname patterns are searched case-insensitively in the hostname or FQDN, and must stay small and simple (decision 0014). The optional `policy:` section carries `epss_hysteresis` (default 0.02, allowed range 0 to 0.05) and goes through the same strict schema. The `domain_owners` map (V2-D6) gives an owner by remediation domain after the asset rules, with one key per domain and no key for `UNKNOWN`; the `package_ecosystem` owner fallback reads an optional `ecosystem_owners` map (`rpm: os-platform`) after it. A finding's owner is therefore resolved per finding, from its asset, ecosystem and domain, and frozen on its decision. The `match_application` matcher covers any asset with an application name, host, repository or container alike, since `cluster` holds the name a source gave; the match is exact and case-sensitive. A `cpe` match is the CPE name itself or the name extended with more `:` fields. Exposure and environment rules and asset overrides can name an image or a repository (V2B-D28). The file may also add packages whose minor releases may break (UE-D2), successors and decided alternatives for retired projects (V4-D15), and `java_vendors` by team or asset (V4-D30).

**First-Run Coverage Report & Unknown-Context Flag:** Every decision sets `decided_on_unknown_context = TRUE` if `environment`, `exposure`, or `owner` evaluated to `unknown`. After evaluation, `patchtrain evaluate` prints a **Context Coverage Report** showing the percentage of findings decided on unknown context and suggesting top CIDR blocks and hostname prefixes to add to `fleet_rules.yaml`. `patchtrain context-coverage` prints the same report on its own, read-only (V1B-D26). It counts assets and findings with an unknown environment, exposure, or owner under the rules given (or none), and suggests IPv4 /24 blocks for exposure and hostname prefixes for environment and owner, each as a snippet the loader accepts. It prints counts and the suggested block or prefix only, never a scanned hostname or address.

### 5.5. 4-Stage Compute-First Policy Engine, SLA Semantics & Action Matrix

Each evaluation creates a single `evaluation_runs` row with a frozen timestamp `run.started_at` and `included_scan_ids` (skipped when `--dry-run` is passed). Decisions execute in **compute-first order** using Python table-driven rules (`pytest`-verified) so `lifecycle_state` and `priority_tier` are always computed and preserved for audit even when an exception overrides the final queue:

1. **Stage 1 — Lifecycle State:** Evaluate Section 5.3 (`VENDOR_NOT_AFFECTED`, `SCANNER_FALSE_POSITIVE`, `PATCH_AVAILABLE`, `MAJOR_UPGRADE_REQUIRED`, `UPSTREAM_UNPATCHED`, `UNKNOWN`).
2. **Stage 2 — Priority Tier (SSVC-Inspired, Top-Down First-Match-Wins):**
   * *Role of CVSS:* Used **only as a fallback** when `epss IS NULL`.
   * *Conservative Unknown Convention:* `unknown` exposure is treated conservatively (identical to `internet`) across **all** rules, including KEV.
   * *Unscored Findings:* Findings with `epss IS NULL` and a CVSS below 7.0 or none map to `UNSCORED` so they route to `TRIAGE_REVIEW` rather than being silently deferred: a missing EPSS score means unknown, not unlikely.
   * *Code Findings:* A SARIF finding (V4-D48) skips the rules above: rules 17 to 23 read the rule's `security-severity` (>= 9.0 `ACT_NOW`, >= 7.0 `ACT_SOON`, >= 4.0 `TRACK`, lower `DEFER`), else the result's level (`error` `ACT_SOON`, `warning` or none `TRACK`, `note` `DEFER`). Its Stage 1 state is `PATCH_AVAILABLE`, so it goes to `PATCH`. `policy.priority.CODE_RULES`.
   * *EPSS Hysteresis:* EPSS changes daily, so findings near a threshold must not move between tiers, queues, and SLAs on noise. `EPSS_HYSTERESIS = 0.02` (configurable in `fleet_rules.yaml` under `policy:`).
     * **Escalation is immediate.** If the raw-EPSS tier is stricter than the prior tier, apply it. A KEV addition always escalates immediately.
     * **De-escalation requires clearance.** If the raw tier is looser than the prior tier, recompute the tier with `epss + EPSS_HYSTERESIS`. If that padded tier is still as strict as the prior tier, keep the prior tier, set `hysteresis_held = TRUE`, and note the rule in `rationale`. Otherwise apply the raw tier.
     * **Report and boundary (V1B-D32).** `report` marks a held finding `HELD` after its tier and adds `hysteresis_held` to the JSON. `epss + EPSS_HYSTERESIS` is rounded to 12 decimal places before the comparison, so an EPSS of exactly threshold minus margin is still held.
     * **Scope:** hysteresis applies only to EPSS threshold crossings (0.05, 0.10, 0.50). It does not apply to KEV, exposure, environment, or the CVSS fallback.
     * The prior tier comes from the baseline decision (same source as the SLA baseline), so `--dry-run` produces identical results without writing.
     * **Which prior can be held (V1B-D27).** Only a prior decision made by an EPSS rule (5 to 12) is held, so a prior set by KEV or the CVSS fallback never is. A held decision stores the prior tier and the prior rule number (so tier and rule agree and the hold can continue), and its rationale names the rule today's EPSS would give. A finding that was reopened after its prior decision has no prior. A margin of 0 turns the hold off.

| Rule # | CISA KEV | EPSS / CVSS | Exposure | Environment | Priority Tier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `True` | Any | `internet` or `unknown` | `production` or `unknown` | **`ACT_NOW`** |
| **2** | `True` | Any | `internal` | `production` or `unknown` | **`ACT_NOW`** |
| **3** | `True` | Any | `internet` or `unknown` | `non-production` | **`ACT_NOW`** |
| **4** | `True` | Any | `internal` | `non-production` | **`ACT_SOON`** |
| **5** | `False` | EPSS $\ge 0.50$ | `internet` or `unknown` | `production` or `unknown` | **`ACT_NOW`** |
| **6** | `False` | EPSS $\ge 0.10$ | `internet` or `unknown` | Any | **`ACT_SOON`** |
| **7** | `False` | EPSS $\ge 0.10$ | `internal` | `production` or `unknown` | **`ACT_SOON`** |
| **8** | `False` | EPSS $\ge 0.10$ | `internal` | `non-production` | **`TRACK`** |
| **9** | `False` | EPSS $\in [0.05, 0.10)$ | `internet` or `unknown` | `production` or `unknown` | **`ACT_SOON`** |
| **10** | `False` | EPSS $\in [0.05, 0.10)$ | Any other | Any other | **`TRACK`** |
| **11** | `False` | EPSS $< 0.05$ | `internet` or `unknown` | `production` or `unknown` | **`TRACK`** |
| **12** | `False` | EPSS $< 0.05$ | Any other | Any other | **`DEFER`** |
| **13** | `False` | EPSS `NULL`, CVSS $\ge 9.0$ | Any | `production` or `unknown` | **`ACT_SOON`** |
| **14** | `False` | EPSS `NULL`, CVSS $\ge 7.0$ | Any | Any | **`TRACK`** |
| **15** | `False` | EPSS `NULL`, CVSS $< 7.0$ or `NULL` | Any | Any | **`UNSCORED`** |
| **16** | *Catch-All* | None left (kept as a guard) | Any | Any | **`DEFER`** |

3. **Stage 3 — Base Action Matrix (`primary_queue` / `requires_compensating_control` / `sla_hours`):**

| Priority Tier | `PATCH_AVAILABLE` | `MAJOR_UPGRADE_REQUIRED` | `UPSTREAM_UNPATCHED` | `UNKNOWN` | `VENDOR_NOT_AFFECTED` / `SCANNER_FALSE_POSITIVE` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ACT_NOW`** | `PATCH` / `False` / **`48h`** | `MODERNIZATION` / **`True`** / **`48h`** | `COMPENSATING_CONTROL` / **`True`** / **`48h`** | `TRIAGE_REVIEW` / `False` / **`48h`** | `SUPPRESSED` / `False` / `NULL` |
| **`ACT_SOON`** | `PATCH` / `False` / **`336h`** (14d) | `MODERNIZATION` / **`True`** / **`336h`** | `COMPENSATING_CONTROL` / **`True`** / **`336h`** | `TRIAGE_REVIEW` / `False` / **`168h`** (7d) | `SUPPRESSED` / `False` / `NULL` |
| **`TRACK`** | `PATCH` / `False` / **`2160h`** (90d) | `MODERNIZATION` / `False` / **`2160h`** | `COMPENSATING_CONTROL` / `False` / **`2160h`** | `TRIAGE_REVIEW` / `False` / **`720h`** (30d) | `SUPPRESSED` / `False` / `NULL` |
| **`UNSCORED`** | `TRIAGE_REVIEW` / `False` / **`168h`** | `TRIAGE_REVIEW` / `False` / **`168h`** | `TRIAGE_REVIEW` / `False` / **`168h`** | `TRIAGE_REVIEW` / `False` / **`168h`** | `SUPPRESSED` / `False` / `NULL` |
| **`DEFER`** | `DEFERRED` / `False` / `NULL` | `DEFERRED` / `False` / `NULL` | `DEFERRED` / `False` / `NULL` | `DEFERRED` / `False` / `NULL` | `SUPPRESSED` / `False` / `NULL` |

4. **Stage 4 — Scoped Human Exception Override:**
   Match active exceptions (added by `run.started_at`, not revoked (a row in `exception_revocations`, or a set `revoked_at`), and `expires_at IS NULL OR expires_at > run.started_at`, so at exactly the expiry instant it is expired) in specificity order: `finding` $\rightarrow$ `advisory_cluster` $\rightarrow$ `advisory_owner`. A finding-scoped exception applies to every finding that shares its root (Section 4.1). `advisory_cluster` matches `assets.cluster`, which the generic CSV's application column and image names fill (V1B-D12, V2-D11); `advisory_owner` matches the frozen `evaluated_owner`. An optional `package_name` narrows either scope; it is the finding's stored name, matched exactly (a PyPI name by its PEP 503 form), and may hold `:`, `/` and `@` for Maven, scoped npm and Go names (OS-D33). `exception add` refuses an exception whose scope, finding or target, advisory, package and type equal those of one not yet revoked or expired (OS-D34). If two active exceptions have the same specificity, the one with the latest `created_at` wins.
   * `risk_accepted` (requires `expires_at`, max cap 180d) or `false_positive` $\rightarrow$ overrides `primary_queue = 'SUPPRESSED'`, `requires_compensating_control = FALSE`, `sla_hours = NULL`, `sla_due_at = NULL`, and records `exception_id`.
   * `compensating_control` (requires `expires_at`, max cap 180d) $\rightarrow$ overrides `primary_queue = 'COMPENSATING_CONTROL'`, `requires_compensating_control = TRUE`, `sla_hours = NULL`, `sla_due_at = exceptions.expires_at` (the mandatory review deadline), and records `exception_id`.

* **`remediation_key`:** `owner:domain:component:fix`, for example `sysadmin-ops:os_package:openssl:1.1.1k-12.el8` (section 5.7). The fix is the fixed version (no epoch), else the upgrade target, else `none`; the advisory ID replaces the package when there is none. Details in V1B-D23.
* **Queue View Definition:** The **Compensating-Control Queue View** (used by the CLI reports and exports) is explicitly defined as `primary_queue = 'COMPENSATING_CONTROL' OR requires_compensating_control = TRUE`.
* **Anti-Flapping, Immutable SLA Clock Semantics:**
  All SLAs are stored as integer `sla_hours` and `sla_due_at` on `decisions`. Each run reads the **immediately preceding `decisions` row** for the canonical `finding_id` as its baseline (`--dry-run` replays never write and never alter SLA baselines):
  * **First evaluation (including historical imports):** `sla_due_at = run.started_at + sla_hours` (starts at first evaluation rather than historical `first_seen`).
  * **Reopened (after `fixed`):** `sla_due_at = run.started_at + sla_hours` (fresh clock, `prior_sla_breached = FALSE`).
  * **Transition from NULL baseline** (e.g., exiting `DEFER`, `SUPPRESSED`, or an expired `compensating_control` into an active SLA): `sla_due_at = run.started_at + sla_hours`. *(Trade-off: a finding that legitimately moves into `DEFER` and back restarts the clock. EPSS hysteresis makes this rare, but SLA tracking remains advisory in that case.)*
  * **Stricter SLA (`new_sla_hours < prior_sla_hours`):**
    * If `existing_sla_due_at > run.started_at` (not yet breached): `sla_due_at = min(existing_sla_due_at, run.started_at + new_sla_hours)`.
    * If `existing_sla_due_at <= run.started_at` (already breached): **explicit policy**—grant a fresh full window (`run.started_at + new_sla_hours`) for the escalated tier and record `prior_sla_breached = TRUE`.
  * **Same or looser SLA (`new_sla_hours >= prior_sla_hours`):** **Keep `existing_sla_due_at` unchanged.** Deadlines never slide forward due to daily EPSS jitter while a finding remains open. This is intentional: a finding that drops from `ACT_NOW` to `TRACK` keeps its original 48h deadline.
  * **Monotonic Breach Flag:** On every subsequent decision while open, `prior_sla_breached = prior.prior_sla_breached OR (prior.sla_due_at IS NOT NULL AND prior.sla_due_at < run.started_at)` so breach history is never lost.

### 5.6. Compatibility & Upgrade Ceiling Engine

* **Registry versions (No Git Required, V2B-D6, V2B-D16, decision 0023):** `sync-feeds` fetches published version lists from npm, PyPI, Maven Central, crates.io, the Go proxy and RubyGems, snapshotting them in `feed_snapshots` for `--offline` reproducibility. The look-up is on by default and is the one request that names the user's packages: it sends the package name only (for Go also the `go.mod` of listed versions, never the one in use), prints how many names go to which host before sending, and never sends a name on the user's exclusion list (`<database>.registry-exclude.txt`, created empty on the first run, which therefore sends every name). With `--offline` or `--no-registry` (`PATCHTRAIN_REGISTRY=0`) nothing is sent and the ceiling is reported as not computed. A list typed with `--registry-exclude` is still read and checked then, and a bad one fails the sync (OS-D32); one set only by `PATCHTRAIN_REGISTRY_EXCLUDE` is not. Requests are limited in number and size.
* **Ceiling (V2B-D7, V2B-D22, V2B-D23, V2B-D30):** `min_safe_version` is the OSV fix (section 5.2), and `upgrade_ceiling` is the highest published version before a major SemVer or `0.x` minor boundary. A ceiling is never a withdrawn, pre-release or unpublished version. The class is `SAME_BRANCH`, `POTENTIALLY_BREAKING`, `MAJOR_BREAKING` or `UNKNOWN`; the same-branch class is named `SAME_BRANCH` so nobody reads it as safe.
  * **When `min_safe_version > upgrade_ceiling`:** sets `lifecycle_state = MAJOR_UPGRADE_REQUIRED`, displays `upgrade_ceiling` explicitly marked as **still vulnerable**, and routes via the Stage 3 matrix. This includes a fix on the installed branch past every published release on it, until a sync sees the release.
  * **Amendments to V2B-D22, built first and accepted by the owner on 2026-12-24 in a blanket acceptance of built details (see the note at the top of `docs/spec-rows.md`):** with no registry data, a fix on the installed branch is `SAME_BRANCH` from version numbers alone; and when every release on the installed branch is withdrawn, the reason says so, names the first usable later release, and the class is `SAME_BRANCH`.
* **Published fixes only (V4-D3 to V4-D5, V4-D13):** a fix counts only when it is published in the registry snapshot (not withdrawn, not a pre-release). An advisory fix that is not published gives the first published unaffected release as the target, with a note that the advisory's fix is not publicly released, and the lifecycle follows that target, so `PATCH_AVAILABLE` or `MAJOR_UPGRADE_REQUIRED` follows the line of a version the user can install. Without a snapshot the advisory's version is kept and the reason says the registry was not checked. `last_affected` X with a published release above it targets the first such release; a range with only `introduced` is `UPSTREAM_UNPATCHED` with the reason "no fixed version is known". A package whose releases are all single integers (dates, build numbers) is one line. A known flavour qualifier (`-jre`, `-android`; a shipped list teams can extend) keeps the installed flavour. An advisory fix the registry marks deprecated or yanked still counts, with an `upgrade_warnings` entry naming the first release that is not withdrawn and also fixes the finding.
* **Last known affected (V4-D80):** GitHub marks a package that stopped holding the vulnerable code without a fix by leaving its range open (`introduced` only) and writing `database_specific.last_known_affected_version_range`, such as `< 1.3.0`. `domain/osv_record` reads that bound and ends each open range of the package with a `limit` (`<`) or `last_affected` (`<=`) event, and records it as the range's `known_end`; a range with its own end is left as the file wrote it. `policy/osv._ordered_range` drops the added end when its version cannot be read or is not above the range's `introduced` versions, so the field can only shorten an open range, never empty it or make an advisory unusable. The reasons say `last known affected < 1.3.0`, inside the range or past it. Past it, `assess` returns `PAST_KNOWN_END` (`UNKNOWN`, `OSV_PAST_KNOWN_END`), never `NOT_IN_RANGE`: the field is GitHub's estimate and can be wrong, so the finding stays visible, and a fix the scanner names stands in (V2B-D29) with the range kept in the evidence. Package targets read the ended range, so a release past the end can be a target. Inside the end, the reason is `OSV_NO_FIX_KNOWN_END` (later versions are only likely not affected, according to GitHub), not `OSV_NO_FIX`. `report/1` gives a past-the-end `UNKNOWN` finding `likely_not_affected` (`advisory`, `last_known_affected`), which `services/report.likely_not_affected` reads from the stored evidence with `osv.past_known_end`, so a reader need not parse the text; it is added, so `report/1` keeps its number. In the OSV files of 2027-01-01 the field closes 233 open ranges in 116 advisories (Go 49, Maven 39, npm 18, PyPI 6, crates.io 4).
* **Per-package target (V4-D2):** `package_target`, the lowest published release above the installed version that none of the package's open advisories on the asset affects, once per (asset, package, installed version), in `report`, `plan` and JSON; each finding keeps its `min_safe_version`. With none, the target is empty and `package_target_reason` names the blocking advisory. A target never moves below a finding's own fix and is recomputed when an advisory is withdrawn or a VEX statement clears it. `target_evidence` records the advisory IDs that set it, the floor, whether the registry was checked, and whether it was aligned. Two amendments were accepted by the owner on 2026-12-24 and are not yet built, and a fix to the reason text does not change the rule:
  * **Duplicate IDs (V4-D77):** an ID that OSV lacks does not block the target when another finding of the group is in OSV, exactly one OSV-listed ID of the group cites the missing ID's primary reference URL on the same asset (kept at ingest from Trivy, Grype and OSV-Scanner, per asset and ID), that URL names one report (a listed host and path shape in `policy/report_links.py`, such as a HackerOne report or a GitHub issue, never a home page or bare host), and the scanner's fix for the missing ID is at or below the target. The reason names the pair, such as `NSWG-ECO-408 is the same report as CVE-2018-3750`. Without such a pair the group keeps no target.
  * **Tomcat bundles (V4-D79):** a shipped list, checked at Tomcat's build files, names what each `tomcat-embed-*` jar bundles (for example `tomcat-embed-core`: Catalina, Coyote, the utilities and the servlet API; `tomcat-embed-websocket`: the WebSocket implementation and API). OSV's ranges for a bundled artifact are weighed for the embed jar of the same release, since Tomcat releases every artifact at one version.
  * **The reason when OSV names other packages (V4-D2 reason text):** when a blocking ID is in OSV only for other packages, the reason says so and names up to three of them.
* **Path (V4-D6):** for a target more than one line away, `upgrade_path` lists each crossed line in order with its newest published release and whether it is still vulnerable (`yes`, `no`, or `unassessed` where the advisory data names lines on both sides but not this one; `unassessed` is never a target). A line above every line an advisory names on its own major counts as assessed, so the last fix carries forward. Lines are major or `0.x` minor, or feature releases for projects on a shipped list (`FEATURE_RELEASE_PROJECTS`: Django, `org.springframework`). The newest release of a line prefers one not withdrawn. The path is in the report JSON, the plan and the brief; the text report shows a count. There is no `explain` command.
* **Compatibility evidence (V4-D7 to V4-D9, V4-D75):** per crossed line, the npm or PyPI runtime floor of its newest release; for Maven, that release's POM (one request per line, names and versions only, under decision 0023) gives the Java level, the framework line it depends on and `javax` or `jakarta`. With registry look-ups on, `sync-feeds` also asks for at most 200 POMs a sync, for Maven packages with an unfixed finding, to read `<relocation>` (V4-D49). A shipped list of release trains (artifacts sharing one version, such as the Spring Framework artifacts) raises every member's target to the train's highest on the asset; version management by a BOM or parent is read from the graph, never guessed. Spring Framework and Spring Security are paired with Spring Boot through a shipped table of Boot lines. A shipped, team-extendable list of known migration points links each project's migration guide. All of it is warnings beside the class: it never changes the lifecycle, queue, SLA or ceiling. Unreadable POMs give no evidence, counted.
  * **Security without Boot (V4-D78, accepted by the owner on 2026-12-24, built):** when Spring Boot is not on the asset, as in a source scan whose parent POM sets Boot, Spring Security is compared with Spring Framework through the same Boot line table. A mismatch is a warning, such as `Spring Security 7.0.9 needs Spring Framework 7.0; the Framework target here is 6.2.19`, and the targets do not change.
* **Static graph and parent bumps (V4-D10, V4-D11, V4-D33, V4-D34, V4-D56, V4-D57, decision 0028):** the lockfiles and SBOMs of section 5.1 give each package's place in the graph, and a lockfile's `direct_parents` and `dependents` win over the scan's graph. For a transitive npm package, `policy/parent_bump.py` names the direct dependency to bump and the lowest published version of it that brings in `package_target`, reading each parent version's ranges from the npm snapshot (cut to names with findings) and following a chain up to 3 levels; `sync-feeds` asks npm for each npm finding's direct parents by name, under decision 0023. It is stored as `decisions.parent_bumps` and shown in the report JSON, the text report's reason, the plan and the brief. From registry data, `plan` names the lowest later release of a PyPI package's direct parent whose requirement allows the target, from at most 40 releases a parent, starting at the first release of the installed version's major.minor line (epoch included; owner, 2026-12-24, decision 0023), so the first request names the line, not the installed version. With no readable installed version, the newest 20 are read. For Maven, `plan` names the managing BOM or parent, with no release and no new request. Go parents are named, not bumped, and Go gets direct or indirect only. `actions` only counts per queue and domain, so it does not list bumps.
* **The app's own Java (V4-D29 to V4-D31):** `ingest --build-file` reads the project's `pom.xml`, `build.gradle(.kts)` and Dockerfile statically (`ingest/build_files.py`, defusedxml, 1 MB cap, no execution) into `asset_runtimes`, one row per asset, the newest reading winning. The vendor is the Dockerfile's last `FROM` image, else the Gradle toolchain vendor; the fleet rules' `java_vendors.assets` entry wins over both, and `java_vendors.teams` is the last fallback; without one, the earliest end date is used. `evaluate` reads the four optional endoflife.date JDK snapshots (`endoflife_java_*`) only when some asset has a reading, writes each asset's line (`policy/java_runtime.py`) back to `asset_runtimes` for the report, and adds the line to the asset's findings' warnings when the Java has ended. Warning only.
* **Warnings beside the class (UE-D1 to UE-D6, V4-D25, V4-D26):** the class stays a fact about branches from version numbers alone, because `still vulnerable` and the `actions` counts depend on it. These sources add `upgrade_warnings`, a list of short reasons in the decision, the rationale and the report JSON, and never change the class, lifecycle, queue, SLA or ceiling:
  1. The fix's PyPI `requires-python` or npm `engines.node` floor is higher than the installed version's, read from the registry snapshot already downloaded. When the installed version's `engines.node` floor is on a Node.js line that endoflife.date's `nodejs` list says has ended by the evaluation date, the warning ends with the end date, for example `(Node.js 14 ended 2023-04-30)` (snapshot `endoflife_nodejs`, optional: a database that never synced it gives the warning without the date).
  2. The package is on a shipped list of packages whose own policy allows breaking changes in minor releases (`typescript`, `numpy`); teams may add entries in the fleet rules, not remove shipped ones.
  3. Maven Java level: the registry reads the Gradle module file, else the POM, of the first release of each of a package's newest lines (20, `sync-feeds --maven-lines` up to 200), only for packages with a scanner fix on a later line, and stores the level per line start; an installed or fix version takes its line's level, so no fleet version is sent. A shipped known-break list (`upgrade_warnings.KNOWN_BREAKS`: Spring Framework 6, Spring Security 6, Spring Boot 3, each with its release notes or announcement as the source) warns when the installed major is below the entry's and the fix's at or above it.

  Unreadable requirements are skipped and counted. Changelogs are not read (UE-D3).
* **Upgrade plan (V4-D17, V4-D36 to V4-D40, V4-D50, V4-D51, decision 0026):** `patchtrain plan` (`services/plan.py`, `policy/upgrade_plan.py`) builds one JSON document from the latest stored run's report rows for every asset, or those `--asset` names, following the shipped schema `src/patchtrain/schemas/upgrade-plan-2.schema.json` and contract-tested against it. An additive schema change keeps its number; any other change raises it. Packages are keyed by purl, one entry per package and installed version, listing their modules; OS packages and products are counted under `not_planned`. With no run, or one older than the newest scan, `plan` asks to evaluate in a terminal, evaluates with `--evaluate`, and otherwise stops with a hint. The plan orders the work in stages from data already held: the Java level first, then paired families through interim stops when a move crosses a major, then a replacement stage for packages with no fix and a decided alternative (accepted with `--accept-suggestions`). Release-train members are aligned to the train's highest target only where the graph puts them in one module; when the Boot and Framework targets on one asset do not pair, the Boot target is raised to the line that pairs, when Boot's own advisories allow it.
* **Brief by asset type (V4-D84, V4-D85, decision 0033):** `upgrade_plan.instruction` picks the brief's instruction from the asset object's `type` (repository, container image, host or appliance; the repository's for any other), and `upgrade_plan.not_planned_line` writes each asset's `Left out:` line from its `not_planned` counts, with a reason per group. Both read only the plan, so `upgrade-plan/3` does not change.
* **Package locations (V4-D81, decision 0033):** `ingest/trivy._location` reads each result's `Target` and `Type` (a known type only) and each vulnerability's `PkgPath` (`records.PackageLocation`); `store/locations` keeps them as JSON `[target, path, type]` in `findings.locations` (migration 0007), replaced by each newer scan as the direct parents are. `store/runs` and the dry run read them into `ReportRow.locations`, `report/1` gives them per finding, and `upgrade_plan._package` joins a package's members' locations. The brief names the path, or the target where there is no path.
* **A target beside a finding it does not clear (#74):** `upgrade_plan._package` takes a package's target, reason and checks from its findings that carry the target: the ones weighed for it. A finding left out of that weighing, such as one likely not affected (V4-D80), goes in `not_cleared` with its reason, and the brief and owner steps name it beside the target, never in its place.
* **Owner steps (V4-D82, V4-D83, V4-D86, decision 0033):** `policy/package_owners.owner_of` reads a location: a `gobinary` or `rustbinary` type is a program (its target is the path), and a path under `site-packages/OWNER/_vendor/` or `lib/node_modules/OWNER/node_modules/` under npm's usual global prefixes (`usr/`, `usr/local/`, `opt/homebrew/`, an nvm version) (a global npm install, not an application's nested `node_modules`) is bundled in OWNER, the outermost, keyed by its folder (`Owner.path`) so copies in different folders stay apart. `upgrade_plan._package` adds `owners` and `changed_alone` (false when every location has an owner), `owner_steps` groups the packages per owner with `describe`'s step and why, `upgrade_stages.stages` and the Renovate rules leave out packages not changed alone, and `services/plan._missing` passes only the ecosystems of packages changed alone to the graph check. The brief writes each step with the scanned names cut to printable text, then one line saying no lockfile applies to them. The fields are added, so the document stays `upgrade-plan/3`.
* **Emitters (`plan --emit openrewrite|renovate|brief`, V4-D60, V4-D61):** each reads only the plan. The OpenRewrite file keeps `patchtrain.UpgradePlan` and adds one recipe per stage, to run one at a time with a build between. An artifact that has more than one version in a stage, or whose installed lines the stage would not all move to one version, gets two line recipes per line it moves, listed in the stage recipe in place of a plain step (V4-D61, from 2026-12-31): each holds the plain `UpgradeDependencyVersion` step to the line's target behind a precondition on the line's current version, `org.openrewrite.java.dependencies.DependencyInsight` for a module that declares it and `org.openrewrite.maven.search.FindManagedDependency` for a `dependencyManagement` that sets it. The header comment names each such artifact. When a line cannot be guarded (an unread installed version, or one line's target is another line's current version), the artifact is left out and named in the header, as before. Tried on 2026-12-31 with rewrite-maven-plugin 6.46.1, rewrite-java-dependencies 1.60.2 and rewrite-gradle-plugin 7.39.0, each module stayed on its own line in: two Maven modules declaring 4.3.29.RELEASE and 6.2.1 (directly, or in a property); a parent `dependencyManagement` setting 4.3.29.RELEASE (directly, or in a property) with one module overriding 6.2.1, and the reverse; a two-project Gradle build; and the real multi-module Spring PetClinic microservices build (commit `0c39b29a45925503fabdffa810e25ca330b21f17`) with its parent managing `jolokia-core` 1.7.1 and one service changed to 1.6.1 for the trial, where the plain steps removed the service's 1.6.1 and moved it to 1.7.2, and the line recipes moved it to 1.6.2 and the parent to 1.7.2. Left as they are, and named in the header so each module is checked: a version from an imported BOM or a registry parent; a Gradle version catalog or `gradle.properties` (in a trial the line recipes changed neither, and a plain step moved only the higher line's `gradle.properties` version); and a Maven child that overrides only its parent's version property while the parent declares the dependency (the parent moved within its line, the child stayed). The earlier attempt follows. Per-line pattern steps (`newVersion: 4.3.x`, `6.2.x`) were accepted, then tried on a real build on 2026-12-24 and found not to work. The build was a synthetic two-module Maven project, with `spring-core` 4.3.29.RELEASE in one module and 6.2.1 in the other. It ran `org.openrewrite.java.dependencies.UpgradeDependencyVersion` from rewrite-java-dependencies 1.60.2 with rewrite-maven-plugin 6.46.1. The `4.3.x` step alone moved the 4.3 module to 4.3.30.RELEASE and left the 6.2.1 module alone, and an exact `4.3.30.RELEASE` step did the same. With both steps, however, the `6.2.x` step moved the 4.3 module to 6.2.19, because the recipe only refuses a downgrade and never keeps a module on its line. A pattern step also picks the newest release of its line, not the plan's target. The line recipes above keep the plan's exact target and add the precondition the pattern steps lacked.

### 5.7. Remediation Domain & Domain-Aware Routing (V2-D5 to V2-D7)

Priority says how urgent a finding is. The remediation domain says what kind of change fixes it, which decides who can make that change. The same component name can sit in several domains: an `openssl` RPM on a server (OS package), an OpenSSL embedded in a vendor appliance (the vendor controls the supported fix), an OpenSSL installed as a standalone product on a workstation (installed software, with no package manager behind it), and an OpenSSL linked into an application (the development team controls the dependency). Ownership is therefore not inferred from the package name or the host (decision 0019).

* **Classifier.** `RemediationDomain` is a name. Seven ship: `OS_PACKAGE`, `APPLIANCE`, `INSTALLED_SOFTWARE`, `APPLICATION_DEPENDENCY`, `APPLICATION_CODE` (a SARIF finding, V4-D12), `CONTAINER_IMAGE` (an operating-system package in a container image, V2B-D4) and `UNKNOWN`; an optional `domains.yaml` adds others and rules that place findings in them (V2B-D10, decision 0022, `domain/domains.py`). A table of rules runs once per finding, first match wins: an appliance asset, a matching CPE ownership rule, or the `appliance` ecosystem gives `APPLIANCE`; an `rpm`, `deb`, or `apk` package on a host gives `OS_PACKAGE`; a `product` finding on a host gives `INSTALLED_SOFTWARE`, placed after the two stronger rules and before the dependency rule; a language ecosystem (`pypi`, `npm`, `maven`, `go`, `cargo`, `rubygems`) or an SBOM source gives `APPLICATION_DEPENDENCY`; anything else is `UNKNOWN`, which gives no owner from the domain and leaves the queue as Stage 3 set it. Asset-level evidence beats package-level evidence, so an embedded package on an appliance routes to the appliance owner. Nothing is guessed.
* **Evidence.** `decisions.remediation_domain` and `decisions.domain_evidence` (the rule number and the inputs it read) are frozen with each decision, so a later run can explain the route. The domain never changes the tier, lifecycle, queue, or SLA, and `UNKNOWN` is not a Stage 3 input.
* **Ownership precedence** is `asset_overrides`, `asset_ownership_rules`, the `domain_owners` map in `fleet_rules.yaml`, `ecosystem_owners`, then `unknown`. A `match_application` matcher covers any asset with an application name (`assets.cluster`): hosts, repositories and containers. An ownership rule may carry a `domains` list and then claims only findings in those domains, so one server can have a different owner per layer (V2-D15).
* **Work unit.** `remediation_key` is `owner:domain:component:fix`. For an appliance the component is the appliance product and the fix is the vendor release, so one vendor patch groups every embedded finding. For installed software the component is `vendor/product` and the fix is the fixed version when a lifecycle source gives one, else `none`. A finding with fix `none` (installed software, or domain `UNKNOWN`) counts as its own action rather than sharing one key per product and owner (V2-D7). The appliance product is read from the asset's CPEs as `vendor/product`; with none, the embedded component is kept (V2-D12). `patchtrain actions` reports the count of distinct keys per queue and domain, with the findings each resolves and how many are `ACT_NOW`. Counts only, never host names.
* **Teams and destinations (V2-D10, V2-D14).** Each team is registered in a separate `teams.yaml`, with its own hash frozen on each run, listing the domains it `accepts` and a `destination`. The only destination is the sanitized CSV export per team (`export --owner TEAM`), so nothing leaves the machine. A finding whose domain its owner does not accept goes to the reserved owner `unassigned` and shows in triage; its queue, tier and SLA do not change. The exception is an owner a person chose for one asset in `asset_overrides`: it keeps the finding, and `evaluate` warns with a count and the team and domain names only, never the asset. Team names are limited to a safe pattern with no path parts, and the sanitized export's file rules apply to the output directory. When `teams.yaml` exists, every owner string in `fleet_rules.yaml` must name a registered team. With no `teams.yaml`, owners stay free text. Commands: `evaluate --teams FILE` applies the registry; `teams --teams FILE [--format table|json]` counts actions per team and domain; `export --owner TEAM [--queue Q] [--output FILE] [--teams FILE]` writes one team's findings. Network destinations and backup contacts are not built.
* **Images and parents (HI-D2 to HI-D5).** A finding a host row places on an image is classified by the image rules (`CONTAINER_IMAGE` for its OS packages, `APPLICATION_DEPENDENCY` for language packages), never by the host's. A row that names a parent component puts the finding in the parent's domain (`APPLIANCE` on an appliance asset, else `INSTALLED_SOFTWARE`) and makes the parent `vendor/product` the action's component, with the parent's fixed version or `none` as the fix; an appliance asset's own product still wins (V2-D12).
* **Not here.** Cloud configuration is not a domain. Repository and filesystem findings are placed by the same rules (a language package gives `APPLICATION_DEPENDENCY`). Version selection and the upgrade ceiling are section 5.6.

### 5.8. Output Standard (`patchtrain-output/1`, OS-D1 to OS-D27, OS-D36 to OS-D39)

Status 2026-12-24: the owner answered questions 2 and 3, and the status of each row is recorded with the OS rows; for OS-D13 and the table below, the owner's "yes bring plan in line as well" answers the `plan` question, and its covering the rest of the table is a reading of that answer, not a separate question, which the owner was told of and has not objected to (decision 0030). Source: SV-D9 of the `patchtrain-server` design, accepted 2026-12-24.

* **Common start.** Every JSON document begins the same way, then carries its own body:

  ```json
  {
    "schema": "evaluation/1",
    "standard": "patchtrain-output/1",
    "core_version": "1.0.0",
    "generated_at": "2026-12-24T08:15:00Z",
    "status": "ok",
    "warnings": [{"code": "FEED_STALE", "message": "osv_npm is 9 days old"}],
    "error": null,
    "run": {"run_id": "run-1a2b3c4d", "rule_version": "0.1b", "started_at": "2026-12-24T08:14:51Z"}
  }
  ```

  A failure has the same start with `"status": "error"` and `"error": {"code": "NO_RUN", "message": "no evaluation run yet", "hint": "run evaluate first"}`, and exit code 1.
* **One shared schema.** `src/patchtrain/schemas/patchtrain-output-1.schema.json` holds `$defs` for the common start, the error, a warning, the asset object and the six shared words (tier, queue, lifecycle, asset type, exposure, environment). Each document's schema (`ingest-1.schema.json`, `evaluation-1.schema.json`, later `report-1.schema.json` and so on) refers to it. Samples sit in `src/patchtrain/schemas/samples/`. A test compares the shared words with `domain/enums.py`; contract tests validate real command output and the samples.
* **Codes.** Errors map from `services/errors.UserError`, which gains a `code` and a `hint`; the CLI's `_fail` prints text, or the error document with `--format json`. The first codes come from the failures that exist today, such as `NO_RUN`, `FILE_TOO_LARGE`, `FILE_UNREADABLE`, `FILE_NOT_RECOGNISED`, `SETTINGS_INVALID`, `DATABASE_TOO_OLD`, `DATABASE_LOCKED` and `FEED_MISSING`; the guide lists each code. `INTERNAL_ERROR` covers anything unexpected; it is printed as `error/1` with exit code 1, since the failure can come before the command is known, and the `error/1` schema allows only `USAGE_ERROR` (exit 2) and `INTERNAL_ERROR` (exit 1).
* **Names and addresses (RN-D1, RN-D2).** Every schema's `$id` is `services/output.SCHEMA_ID_BASE` plus its file name, on `https://github.com/Burraline/patchtrain/schemas/`. The schema's `standard` also accepts `shisagate-output/1`, the earlier name, for files written before the rename; core writes `patchtrain-output/1` only.
* **Times.** Every document writes `Z`. Readers also accept `+00:00`, which `upgrade-plan/1` and `upgrade-plan/2` wrote.
* **Streams.** With `--format json`, the lines that `ingest` and `evaluate` print today (such as which adapter read a file, and the coverage table) go to standard error, and standard output holds the document only.
* **`evaluation/1` changes.** The comparison is by finding ID between this run's decisions and the decisions of `previous_run_id`. Each entry has `finding_id`, `asset`, `advisory`, `package` and `kind`: `new` (not in the run before), `closed` (open before, closed now) or `changed` (tier, queue, owner or exposure differ), with `before` and `after`. A dry run's `run` object has `run_id` `null`, and it is compared with the latest stored run. There is no cap; a fleet of 30,000 findings whose rules all change gives a document of a few megabytes.
* **`ingest/1` for a VEX file (OS-D11).** A VEX file has no scan or assets, so `scan_id` and `counts` are `null`, `assets` is empty, and a `vex` object carries `document_id`, `author`, `outcome`, `statements`, `refused` and `unmatched`. This shape is a build detail, not put to the owner, recorded with OS-D11.
* **The asset's own context (OS-D4).** `evaluate` resolves each asset's context once with no domain or ecosystem, so `owner` comes from `asset_overrides` or the first `asset_ownership_rules` entry with no `domains`, else `unknown`, and `save_run` stores it with the run's exposure and environment in `run_assets`, keyed by run and asset. Readers take the latest stored run that holds the asset. The domain and ecosystem owners never name an asset's owner, as they depend on the finding; each finding's owner stays on its decision. Choosing this over the owner every finding shares is a build detail, not put to the owner, recorded with OS-D4.
* **Wrong command line.** When the command line asks for JSON, a usage failure prints the common start with `"schema": "error/1"`, `"status": "error"`, `"error": {"code": "USAGE_ERROR", ...}` and `"run": null`, sends the parser's usage text to standard error, and exits 2. `error/1` is the common start alone, as the command line did not get far enough to give a document. The check reads the raw arguments before the parser runs, so a mistyped option still gets JSON. It walks the arguments up to the first `--`, skips the value of each option that takes one (so `--reason --format` is a reason, not a format), and takes the last `--format`: `--format json --format table` asks for text, as the parser keeps the last one. It applies to a command that has no `--format` as well, such as `sync-feeds --format json`. A value given to `--format` that is not `table` or `json` gets text.
* **Tidying the JSON that has no schema, and `plan` (OS-D13).** Every one of the seven documents, and `plan` as `upgrade-plan/3`, gains the common start and writes times with `Z`. The fixed prose of each `note` field moves to the guide's page for the command; text that depends on the data becomes a warning with a code. The tidy covers all eight documents, each with its schema, built in pull requests small enough to review. Old and new forms:

  | Document | Old form | New form |
  |---|---|---|
  | all eight | no common start | `schema`, `standard`, `core_version`, `generated_at`, `status`, `warnings`, `error`, `run` (OS-D1) |
  | all eight | times written `+00:00` | times written `Z` |
  | `report` | `run.scans` | `run.scan_ids` |
  | `report` | `run.snapshots` | `run.feed_snapshot_ids` |
  | `report` | `run.vex_files` | `run.vex_sha256s` |
  | `report` | `run.stored` (false for a dry run) | `dry_run` at the top (true for a dry run), as in `evaluation/1` |
  | `report` | `findings[].asset` (the asset ID) and `findings[].asset_name` | `findings[].asset`, the asset object (OS-D4); `findings[].owner` stays, as a finding's owner can differ from its asset's |
  | `report` | `findings[].exception` | `findings[].exception_id` |
  | `report` | `findings[].sla_due` | `findings[].sla_due_at` |
  | `report` | `notes` (a list of prose) | `credits`: the feed credits, which must still be shown. The no-fleet-rules note becomes warning `NO_FLEET_RULES`; the OS families note is removed, as `run.operating_systems` holds the same facts |
  | `report` | `runtimes[].asset` (the asset ID) | `runtimes[].asset`, the asset object |
  | `actions` | `run_id` | `run.run_id` |
  | `actions` | `rows` | `groups` |
  | `actions` | `note` | removed; the text moves to the guide |
  | `teams` | `run_id` | `run.run_id` |
  | `teams` | `rows` | `groups` |
  | `teams` | `current` | removed; a run that did not use the teams file gives warning `TEAMS_FILE_NOT_USED` |
  | `teams` | `unknown_domains` | stays, and a list that is not empty also gives warning `UNKNOWN_DOMAINS` |
  | `teams` | `note` | removed; the text moves to the guide |
  | `priority-vs-source` | `run_id` | `run.run_id` |
  | `priority-vs-source` | `note` | removed; the text moves to the guide |
  | `exception list` | a bare array | the list under `exceptions`, with `run` `null` |
  | `exception list` | `[].id` | `exceptions[].exception_id` |
  | `exception list` | `[].finding` | `exceptions[].finding_id` |
  | `coverage-review` | `generated_at` | the common start's `generated_at`, written `Z`; `run` is `null` |
  | `coverage-review` | `needs_review[].asset` and `assumed_closures[].asset` (the asset ID) | the asset object |
  | `coverage-review` | `needs_review[].last_observed` | `needs_review[].last_observed_at` |
  | `context-coverage` | no `run` | `run` `null`; its other fields stay |
  | `plan` | `"schema": "upgrade-plan/2"` | `upgrade-plan/3`; `upgrade-plan-2.schema.json` stays in the package for readers of older files |
  | `plan` | `run.scans` | `run.scan_ids` |
  | `plan` | `run.snapshots` | `run.feed_snapshot_ids` |
  | `plan` | `assets[].asset.id` and `assets[].asset.name` | `assets[].asset`, the asset object (OS-D4), which adds `type`, `exposure`, `environment` and `owner` |
  | `plan` | `packages[].findings[].exception` | `packages[].findings[].exception_id` |
  | `plan` | warnings printed as text on standard error only | also in `warnings` with a code; a failure with JSON asked for gives the error document (OS-D5) |
  | `plan` | `stages[].id`, the stage's number | the stage key (OS-D14), such as `runtime` or `family-target` |
  | `plan` | no fixed versions | `packages[].own_target` and `packages[].findings[].fixed_version` (OS-D15) |

  Fields not in the table keep their names and meanings. `advisory` holds an advisory ID such as a CVE and stays; `context-coverage`'s `skipped_provider_ids` is a count and stays. In `plan`, a stage's `id` is the stage key of OS-D14, not a stored record, and stays; so does `run.fleet_rules_hash`. In the repository, the readers of the old forms are the tests of each command and the guide's lines on `report`'s `asset_name` and `vex_files` and on `actions`' `changes` (`commands.md`, `how-it-works.md`); they change in the same pull request as the document. `plan`'s tidy to `upgrade-plan/3` is built with its common start, with OS-D14 and OS-D15; the `--emit` files (OpenRewrite, Renovate, brief) are not JSON documents of the standard and do not change.
* **Why a finding is where it is (OS-D16 to OS-D18).** `report/1` adds three fields to each finding, so its number stays (OS-D2). `first_seen_at` is the earliest `finding_history.observed_at` with status `open` or `reopened` for the finding, read when the report is made (`store/runs.first_seen`). `compensating_control_required` is `decisions.requires_compensating_control`. `steps` is built by `policy/decision_steps` from what the decision stored: the lifecycle state and reason, the remediation domain and its evidence, the owner and `decisions.owner_source` (migration 0005), the tier and rule (the rule's description from Stage 2's table, and the held note), the queue the matrix cell gave (read from the rationale's `action` part, so an exception's queue does not hide it), and the exception's note. `policy/fleet_context.resolve` records which layer named the owner, and `assign_team` sets `team_registry` when it moves a finding to `unassigned`. A dry run builds the same rows in memory.
* **The asset list (OS-D19 to OS-D22).** `services/asset_list` builds `assets/1` for `context-coverage --assets`. It lists each root asset (`repository.asset_roots`), and `policy/fleet_context.explain` says what set its own exposure, environment and owner, with the same rules and order as `resolve` with no domain or ecosystem. The open counts are the latest run's decisions by asset and tier (`runs.tiers_by_asset`), and the last scan is the newest `scan_asset_coverage` row (`repository.last_scans`). The counts and scans of merged assets are added to their root's. The warning compares the rules file's SHA-256 with the latest run's `fleet_rules_hash`. A failure with `--assets` and `--format json` gives the error document as `assets/1`.
* **Plan credits (OS-D23).** `services/report.run_credits(run, rows)` gives the credits of a run, and `report/1` and `plan` both call it, so the two lists cannot differ. `services/plan.build` passes the run's rows, not only the planned assets', so a plan of one asset credits the same feeds as the report. `policy/upgrade_plan.credit_lines` folds each credit to printable ASCII on one line for the OpenRewrite comment, the Renovate `description` and the brief's last section.
* **Change documents (OS-D24, OS-D25).** `services/changes` writes `change/1` for the five commands that change data. The services return what they stored: `coverage_review.close_finding` a `Closed` (the finding ID and the stripped actor and reason), `merges.undo_merge` its `UndoneMerge` with the checked actor and reason, and `exceptions.revoke_exception` a `Revoked` (the exception with `revoked_at` set, and the revoke's name and reason). `exceptions.entry` writes one exception for both `exceptions/1` and `change/1`. `snapshots prune` gives `null` actor and reason, as nothing records them.
* **Settings schemas (OS-D31).** `services/settings_schemas` makes each settings file's schema from its pydantic model (`SettingsModel` in `services/fleet_rules`, `services/teams`, `services/domains` and `ingest/generic_csv`) with `model_json_schema()`. It drops the leading underscore of private model names and adds `$schema`, `$id`, a title and a description of what the schema cannot check. `tools/gen_settings_schemas.py` writes the files, and `tests/settings_schemas_test.py` compares each shipped file with a fresh one and checks the example files against them.
* **Codes beside the plan's advice (OS-D36).** Text in `upgrade-plan/3` that tells the reader what to run keeps its command-line wording, and a fixed code is added beside it, so a reader such as the server or a copied brief can word the advice itself: each `missing_inputs` item gains `code` (`OSV_ECOSYSTEM_NOT_SYNCED`, with the ecosystem in its `name`; `LOCKFILE_NOT_GIVEN`; `MODULE_LOCKFILES_NOT_GIVEN`), each package gains `hint_code` (`OSV_ECOSYSTEM_NOT_SYNCED` when `target_reason` says its ecosystem's OSV data was not read, with the ecosystem in `ecosystem`), and each stage gains `hint_code` (`BUILD_FILE_NOT_GIVEN` on the runtime stage whose Java level was not read). `policy/upgrade_plan.HINT_CODES` lists them, and each is in `errors.CODES`, the shared schema's `known_codes` and the output guide (OS-D6). The fields are only added, so the document stays `upgrade-plan/3` (OS-D2). `SUGGESTIONS_NOT_ACCEPTED` already has its code. The brief, OpenRewrite and Renovate files are unchanged.
* **Codes beside the report's advice (OS-D38).** `services/report` adds `lifecycle_hint_code` and `package_target_hint_code` to each finding, and `upgrade_plan.bump_json` adds `hint_code` to each parent bump in the report and the plan. `upgrade_plan.lifecycle_hint`, `target_hint` and `bump_hint` read the code from the stored reason when the document is printed, so no migration is needed and older runs get the codes too: `REDHAT_LOOKUP_NOT_ENABLED` for the Red Hat lookup reason, `OSV_ECOSYSTEM_NOT_SYNCED` for the OSV reasons, and `REGISTRY_NOT_SYNCED` for the four registry bump reasons in `parent_bump.NOT_SYNCED_REASONS` (the npm and PyPI "parent is not in the registry snapshot" texts included). The Red Hat code also matches when `lifecycle.Result.describe` adds notes after the reason. A reworded advice text keeps its old wording in the list beside the new one, so stored runs keep their codes; `tests/report_hint_codes_test.py` holds the literal texts and fails on a new or reworded one. Each finding also gains `ecosystem`. `upgrade_plan.REPORT_HINT_CODES` lists the report's codes. The lifecycle step in `steps` repeats `lifecycle_reason`, so it has no code of its own; the warnings already have codes.
* **Continued OSV downloads (OS-D39).** `services/feeds._osv_fetch` (the six language ecosystems) and `_osv_whole_file` (OSV's Debian file, asked for with no validators, as it is downloaded on every sync) give the conditional downloader a file in the feed's `download` folder (`snapshots.download_path`, which keeps `all.zip` and `all.zip.etag` and deletes anything else there). `feeds/http.fetch_if_changed` writes the response's strong ETag beside the file before the first byte, streams the body into it, and on the next call sends `Range: bytes=N-` and `If-Range` with that ETag. A 206 is appended only when its `Content-Range` starts at N and its ETag is the held one. Google Cloud Storage, which serves OSV, ignores `If-Range` and answers a changed file with a 206 of the new file at N, so the ETag of a 206 is compared, not trusted: a 206 at N with another ETag, like a 416, deletes the partial file and asks once more from zero in the same call (`_StartOver`). A 206 at another byte deletes the partial file and fails. The body is returned only when the file's size equals the announced size (`Content-Length`, or the total in `Content-Range`), so a connection that closes early leaves a partial file and never a short body. When the last byte has arrived, `_finished` writes the mark `all.zip.done` (the `Last-Modified` value) and returns the body, keeping the file and its ETag. `fetch_if_changed` asks again for a marked file (`_completed`) with `If-None-Match` set to its ETag and no `Range`, returns it on a 304, replaces it on a 200 and keeps it on an error, and `services/feeds._osv_clear` calls `http.drop_partial` once the copy is stored or has failed its check, so a stop while a file is checked costs no download and a bad file is not offered again. A linked feed or `download` folder makes the download use a temporary folder instead (no resume).
* **The report in parts (OS-D37).** `services/report.render` takes a `Page` (`limit`, `after`): it filters by `--tier`, finds the `after` finding's place in the report's order, and keeps the next `limit` rows; the rest of `report/1` is built as for the whole report, so every part validates alone. `page` is null for the whole report. `MAX_PAGE_LIMIT` is 20,000, under the 64 MB a reader such as the server takes. `cli.report` refuses the options with the table, with `--dry-run` and for `--after` alone (`OPTION_NOT_APPLICABLE`); an `after` not in the report is `PAGE_START_NOT_FOUND`.
* **Feeds (OS-D26, OS-D27).** `services/feeds.recording_attempts` wraps a sync. Each step that downloads a feed notes `ok` or `failed` with the error code (`_note`), including an optional feed whose failure the sync only warns about, and the outcomes are stored in `feed_attempts` when the sync ends, also when it fails. `services/feed_list` reads the newest snapshot and attempt of every feed for `feeds/1` and the `--list` table; feeds sharing the newest `attempted_at` were in the latest sync.
* **Not here.** The other documents of SV-D9, such as `change/1` and `feeds/1`, come later, each on this standard.

## 6. Security, Concurrency & Operational Model

* **DuckDB Concurrency Model:** DuckDB does not allow concurrent read-only and read-write connections across processes. The CLI is a single process, so there is no lock contention; a second process that finds the database locked stops with a clear message, and nothing is written. A server that reads the CLI's output is the `patchtrain-server` project's concern (decision 0026).
* **Output Safety:** All scanner-derived strings are treated as untrusted on output: control and bidirectional characters are replaced, and no message repeats a value from an input file. Upload and XML file sizes are strictly capped.
* **CSV Formula Injection Protection:** Exported CSV cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` (or the full-width `＝ ＋ － ＠`, or one of these after leading blanks) are prefixed with a single quote (`'`). `patchtrain export --queue Q --output PATH [--force]` writes one queue of the latest run: control and bidirectional characters become `?`, the file is created with mode 0600 and moved into place atomically, an existing file is replaced only with `--force`, and a symbolic link is refused (V1B-D29). `plan --output` follows the same file rules.
* **Feed Integrity:** All feed downloads use TLS only and trust the operating system's certificate store (decision 0021), validate payloads against strict schemas (treating external JSON and XML as untrusted), refuse a malformed file whole rather than repairing it, and record SHA-256 hashes in `feed_snapshots`. HTTP validators (`feed_validators`) make a re-sync download only a changed file.
* **Outbound Data:** Feeds are whole-file downloads the same for every user and disclose nothing about the fleet. The registry look-ups of section 5.6 send package names only, with the exclusion list and a count shown first. Red Hat data is opt-in and never names a fleet CVE (section 8).
* **Secrets & Data at Rest:** No credentials are stored in DuckDB or YAML; the CLI uses none. Pre-migration backups (`patchtrain.duckdb.bak.*`) are created with `0600` permissions (5-backup retention). Documentation recommends storing `patchtrain.duckdb` on an OS-encrypted volume (FileVault, BitLocker, LUKS).

## 7. Testing & Validation Strategy

1. **Synthetic Fixtures:** Committed test fixtures are synthetic (`.nessus` XML, Nessus CSV, generic CSV, Trivy, Grype, OSV-Scanner, SARIF, VEX, lockfiles and feed samples) and cover RHEL 8/9 backports, component-keyed Red Hat `Not affected` and `SCANNER_FALSE_POSITIVE` cases, EOL OSes with available patches, multi-kernel/multi-arch hosts, failed credentialed scans & mismatched scan policies (coverage gating), pointer-based asset merges, appliances, and non-CVE plugins. No real scan or customer data is committed.
2. **Table-Driven Policy & Comparator Tests:** Parameterized `pytest` suites covering every cell of the Stage 2 and Stage 3 tables, boundary values (`0.0499`, `0.05`, `0.0999`, `0.10`), explicit test for `KEV + unknown exposure + non-production` $\rightarrow$ `ACT_NOW`, scoped exception expiry/revocation at `run.started_at`, anti-flapping SLA math and monotonic breach persistence, EPSS hysteresis (oscillation around 0.10 and 0.05 holds the tier; a drop below threshold minus margin releases it; KEV escalation ignores hysteresis), exception `CHECK` constraints and same-specificity conflicts, merge continuity (three-level merge chains, merge with no canonical finding preserves the SLA clock, merge with a canonical finding inherits the earliest due date, exceptions on legacy findings still apply), RPM EVR epochs, and derivative dist-tag stripping.
3. **Schema Parity:** `tests/schema_parity_test.py` checks that the tables in section 4.3 match the database the migrations build, and that the enum values in the DDL comments match the code's enums.
4. **Scanner Benchmark (SB-D1):** public, deliberately vulnerable images and applications are scanned (never run or built) with Trivy, Grype and OSV-Scanner, and the three are compared against trimmed copies of the public feeds in `tests/fixtures/benchmark/feeds/` (section 8).
5. **Validation Benchmarks:** a hand-labelled validation set (200+ anonymized findings, labelling rubric in `tests/LABELING.md`) measures routing precision, suppression precision, and upgrade-ceiling accuracy; the accuracy test scores "`SAME_BRANCH` with no warning", and no upgrade that did not break may be flagged (UE-D6).

## 8. Licensing & Feed Compliance

* **Project License:** **Apache License 2.0**.
* **Feed Terms of Use, Attribution & Rate Limits:** External feeds are fetched at runtime via `patchtrain sync-feeds`, and the installed package bundles none of them. Trimmed copies are kept only as scanner benchmark test data in `tests/fixtures/benchmark/feeds/`, each under its source's terms (`LICENSES.md` there; the real EPSS scores are kept by MV-D1). `THIRD_PARTY_FEEDS.md` documents each feed's Terms of Use, license, attribution, and rate-limit budget, and `report` credits each feed whose snapshot the run used, once, with its licence (V2B-D21):
  * **CISA KEV:** Public Domain (US Gov).
  * **FIRST EPSS:** Public API (**FIRST attribution required** in documentation and reports).
  * **Red Hat Security Data (CSAF VEX):** CC BY 4.0, attribution to Red Hat, Inc. required.
  * **`endoflife.date`:** MIT.
  * **Amazon Linux advisories:** `updateinfo.xml.gz` from Amazon's package repository; terms recorded as open in `THIRD_PARTY_FEEDS.md`.
  * **Debian Security Tracker:** the tracker's JSON and, for Debian 9 to 11, its `data/CVE/list`. The tracker states no licence for its data, so no line of the list is kept in the repository: the tests use synthetic entries in its form (V4-D76).
  * **Alpine SecDB, Canonical OVAL and VEX:** per-source terms in `THIRD_PARTY_FEEDS.md`.
  * **OSV.dev & Package Registry APIs:** per-source upstream licenses; npm, PyPI, Maven Central, crates.io, Go proxy and RubyGems terms and client-side rate-limit budgets and caching.
* **Red Hat lookups (decisions 0011, 0017):** A per-CVE fetch of Red Hat VEX would send the CVE IDs of the fleet's RPM findings to `security.access.redhat.com`, so Red Hat and anyone on the network path could read which CVEs the fleet is affected by. Patchtrain is local-first, so **no Red Hat network lookup runs by default**: `sync-feeds` writes an empty `redhat_csaf` snapshot, and RPM findings get lifecycle `UNKNOWN` with the reason "Red Hat lookup not enabled". The opt-in path seeds once from the bulk VEX archive and then mirrors every file listed in `changes.csv`, not only the fleet's CVEs, so no request names a fleet CVE. `sync-feeds --redhat-mirror` (or `PATCHTRAIN_REDHAT_MIRROR=1`) turns it on and prints a notice.
* **External scanners:** Trivy, Grype, OSV-Scanner and SARIF producers are run by the user; Patchtrain reads their output files only and never links or invokes them.

## 9. Scope

Patchtrain is the CLI described above: ingest, sync, evaluate, report, export and plan, all on one machine with one DuckDB file. Built and not built, as of the date at the top:

* **Built:** every command in sections 4 to 8, the adapters and feeds of sections 5.1 to 5.3, the upgrade engine and plan of section 5.6, and the domain routing of section 5.7.
* **Not built here:** a web UI, a server, scanner wrappers and vendor API pullers, which belong to the `patchtrain-server` project and read the CLI's versioned JSON (decision 0026); CycloneDX vulnerability ingest; an `explain` command; a retention rule for `finding_source_facts`.
* **Releases (RP-D1 to RP-D7):** the version follows SemVer, written by hand in `pyproject.toml` as the one source, and a release tag must match it. `CHANGELOG.md` follows the "Keep a Changelog" layout, one entry per release, written from the change notes. Releases support Python 3.14 only, as a pure-Python wheel. A release is a GitHub release only: nothing is uploaded to PyPI or any other package index, and the workflow stores no publishing token. A pushed tag builds and checks; the release job then waits for the owner's approval in the `github-release` environment and makes a draft release with the built files, a `SHA256SUMS` file and a provenance attestation for each file, which the owner publishes by hand. A final version is tagged directly, with no release candidate first (owner, 2026-12-31). (RP-D1, RP-D4 and RP-D5 in this form were accepted by the owner on 2026-12-31, and RP-D1 changed by the owner the same day; the `SHA256SUMS` file, the upload test and the draft step are built details not yet accepted.)
