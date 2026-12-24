-- The whole Patchtrain schema, as one file (owner decision MV-D2, 2026-12-23).
--
-- It replaces the chain of 50 migrations that built the schema step by step.
-- It was generated from a database that chain built, and a database built
-- from it has the same tables, columns, defaults, constraints and views.
-- Later changes add new numbered files after this one.
--
-- `schema_generation` marks a database made from this file. A database made
-- by the old chain does not have it, and is refused rather than migrated.

CREATE TABLE schema_generation (
    generation INTEGER NOT NULL CHECK (generation = 2)
);

INSERT INTO schema_generation VALUES (2);

CREATE TABLE schema_migrations (
    "version" INTEGER PRIMARY KEY,
    description VARCHAR NOT NULL,
    applied_at TIMESTAMP NOT NULL
);

CREATE TABLE assets (
    asset_id VARCHAR PRIMARY KEY,
    merged_into_asset_id VARCHAR,
    asset_type VARCHAR NOT NULL,
    identity_confidence VARCHAR NOT NULL,
    hostname VARCHAR,
    fqdn VARCHAR,
    ip_address VARCHAR,
    "cluster" VARCHAR,
    operating_system VARCHAR,
    os_major_branch VARCHAR,
    is_derivative_approx BOOLEAN DEFAULT(false),
    environment VARCHAR DEFAULT('unknown'),
    exposure VARCHAR DEFAULT('unknown'),
    owner_team VARCHAR,
    first_seen TIMESTAMP NOT NULL,
    last_seen TIMESTAMP NOT NULL,
    os_observed_at TIMESTAMP,
    merged_at TIMESTAMP,
    spelling VARCHAR
);

CREATE TABLE asset_aliases (
    alias_value VARCHAR,
    asset_id VARCHAR,
    first_seen_at TIMESTAMP NOT NULL,
    last_seen_at TIMESTAMP NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id),
    PRIMARY KEY(alias_value, asset_id)
);

CREATE TABLE asset_cpes (
    asset_id VARCHAR,
    cpe VARCHAR,
    last_seen TIMESTAMP,
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id),
    PRIMARY KEY(asset_id, cpe)
);

CREATE TABLE asset_identities (
    kind VARCHAR,
    "value" VARCHAR,
    asset_id VARCHAR,
    first_seen_at TIMESTAMP NOT NULL,
    last_seen_at TIMESTAMP NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id),
    PRIMARY KEY(kind, "value", asset_id)
);

CREATE TABLE asset_links (
    parent_asset_id VARCHAR,
    child_asset_id VARCHAR,
    relation VARCHAR,
    first_seen_at TIMESTAMP NOT NULL,
    last_seen_at TIMESTAMP NOT NULL,
    FOREIGN KEY (parent_asset_id) REFERENCES assets(asset_id),
    FOREIGN KEY (child_asset_id) REFERENCES assets(asset_id),
    CHECK((relation IN ('runs', 'built_from', 'deployed_from'))),
    PRIMARY KEY(parent_asset_id, child_asset_id, relation)
);

CREATE TABLE asset_runtimes (
    asset_id VARCHAR,
    runtime VARCHAR,
    "level" VARCHAR,
    level_from VARCHAR,
    vendor VARCHAR,
    vendor_from VARCHAR,
    recorded_at TIMESTAMP WITH TIME ZONE NOT NULL,
    status VARCHAR,
    ended BOOLEAN,
    status_run VARCHAR,
    PRIMARY KEY(asset_id, runtime)
);

CREATE TABLE asset_unmerges (
    legacy_asset_id VARCHAR NOT NULL,
    canonical_asset_id VARCHAR NOT NULL,
    actor VARCHAR NOT NULL,
    reason VARCHAR NOT NULL,
    unmerged_at TIMESTAMP NOT NULL
);

CREATE TABLE evaluation_runs (
    run_id VARCHAR PRIMARY KEY,
    started_at TIMESTAMP NOT NULL,
    rule_version VARCHAR NOT NULL,
    fleet_rules_hash VARCHAR NOT NULL,
    included_scan_ids VARCHAR[] NOT NULL,
    feed_snapshot_ids VARCHAR[] NOT NULL,
    teams_hash VARCHAR DEFAULT('none'),
    domains_hash VARCHAR DEFAULT('none'),
    operating_systems VARCHAR[],
    vex_sha256s VARCHAR[]
);

CREATE TABLE findings (
    finding_id UUID PRIMARY KEY,
    asset_id VARCHAR,
    advisory_id VARCHAR NOT NULL,
    cve_id VARCHAR,
    package_key VARCHAR NOT NULL,
    package_name VARCHAR,
    source_component VARCHAR,
    arch VARCHAR DEFAULT('') NOT NULL,
    package_slot VARCHAR DEFAULT('') NOT NULL,
    is_running_kernel BOOLEAN DEFAULT(false),
    package_ecosystem VARCHAR,
    installed_version VARCHAR,
    scanner_fixed_ver VARCHAR,
    cvss_score DOUBLE,
    reachability VARCHAR DEFAULT('unknown'),
    raw_plugin_id VARCHAR,
    title VARCHAR,
    source_version VARCHAR,
    parent_component VARCHAR,
    parent_fixed_ver VARCHAR,
    direct_parents VARCHAR,
    dependents VARCHAR,
    dependency VARCHAR,
    dev_only BOOLEAN,
    dev_parents VARCHAR,
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id),
    UNIQUE(asset_id, advisory_id, package_key, arch, package_slot)
);

CREATE TABLE exceptions (
    exception_id VARCHAR PRIMARY KEY,
    scope_type VARCHAR NOT NULL,
    finding_id UUID,
    advisory_id VARCHAR,
    package_name VARCHAR,
    scope_target VARCHAR,
    exception_type VARCHAR NOT NULL,
    approved_by VARCHAR NOT NULL,
    reason VARCHAR NOT NULL,
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP,
    revoked_at TIMESTAMP,
    FOREIGN KEY (finding_id) REFERENCES findings(finding_id),
    CHECK((scope_type IN ('finding', 'advisory_cluster', 'advisory_owner'))),
    CHECK((exception_type IN ('risk_accepted', 'false_positive', 'compensating_control'))),
    CHECK(((scope_type != 'finding') OR (finding_id IS NOT NULL))),
    CHECK(((scope_type = 'finding') OR ((advisory_id IS NOT NULL) AND (scope_target IS NOT NULL)))),
    CHECK(((exception_type = 'false_positive') OR (expires_at IS NOT NULL))),
    CHECK(((expires_at IS NULL) OR (expires_at <= (created_at + to_days(CAST(trunc(CAST(180 AS DOUBLE)) AS INTEGER))))))
);

CREATE TABLE decisions (
    decision_id VARCHAR PRIMARY KEY,
    run_id VARCHAR,
    finding_id UUID,
    evaluated_env VARCHAR NOT NULL,
    evaluated_exposure VARCHAR NOT NULL,
    evaluated_owner VARCHAR NOT NULL,
    evaluated_installed_version VARCHAR,
    decided_on_unknown_context BOOLEAN NOT NULL,
    asset_eol_warning BOOLEAN NOT NULL,
    unsupported_component_flag BOOLEAN DEFAULT(false),
    lifecycle_state VARCHAR NOT NULL,
    priority_tier VARCHAR NOT NULL,
    hysteresis_held BOOLEAN DEFAULT(false) NOT NULL,
    primary_queue VARCHAR NOT NULL,
    requires_compensating_control BOOLEAN NOT NULL,
    exception_id VARCHAR,
    sla_hours INTEGER,
    sla_due_at TIMESTAMP,
    prior_sla_breached BOOLEAN DEFAULT(false),
    remediation_key VARCHAR NOT NULL,
    min_safe_version VARCHAR,
    upgrade_ceiling VARCHAR,
    upgrade_target VARCHAR,
    upgrade_class VARCHAR,
    rationale VARCHAR NOT NULL,
    evaluated_kev BOOLEAN,
    evaluated_epss DOUBLE,
    evaluated_cvss DOUBLE,
    priority_rule INTEGER,
    remediation_domain VARCHAR DEFAULT('UNKNOWN'),
    domain_evidence VARCHAR DEFAULT(''),
    evaluated_cluster VARCHAR,
    upgrade_warnings VARCHAR[],
    package_target VARCHAR,
    package_target_reason VARCHAR,
    upgrade_path VARCHAR,
    parent_bumps VARCHAR,
    target_evidence VARCHAR,
    FOREIGN KEY (run_id) REFERENCES evaluation_runs(run_id),
    FOREIGN KEY (finding_id) REFERENCES findings(finding_id),
    FOREIGN KEY (exception_id) REFERENCES exceptions(exception_id),
    UNIQUE(run_id, finding_id)
);

CREATE TABLE exception_revocations (
    exception_id VARCHAR PRIMARY KEY,
    revoked_at TIMESTAMP NOT NULL,
    revoked_by VARCHAR NOT NULL,
    reason VARCHAR NOT NULL
);

CREATE TABLE feed_extracts (
    snapshot_id VARCHAR PRIMARY KEY,
    format_version INTEGER NOT NULL,
    content_sha256 VARCHAR NOT NULL,
    local_path VARCHAR NOT NULL,
    built_at TIMESTAMP NOT NULL
);

CREATE TABLE feed_snapshots (
    snapshot_id VARCHAR PRIMARY KEY,
    feed_name VARCHAR NOT NULL,
    fetched_at TIMESTAMP NOT NULL,
    content_sha256 VARCHAR NOT NULL,
    local_path VARCHAR NOT NULL
);

CREATE TABLE feed_validators (
    feed_name VARCHAR PRIMARY KEY,
    snapshot_id VARCHAR NOT NULL,
    etag VARCHAR,
    last_modified VARCHAR
);

CREATE TABLE finding_clock_baselines (
    finding_id UUID PRIMARY KEY,
    baseline_finding_id UUID NOT NULL,
    linked_at TIMESTAMP NOT NULL,
    reason VARCHAR NOT NULL
);

CREATE TABLE scans (
    scan_id VARCHAR PRIMARY KEY,
    source_format VARCHAR NOT NULL,
    source_filename VARCHAR NOT NULL,
    scan_policy_name VARCHAR,
    coverage_assumed BOOLEAN DEFAULT(false),
    ingested_at TIMESTAMP NOT NULL,
    asset_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,
    scan_time TIMESTAMP,
    image_digest VARCHAR,
    image_id VARCHAR
);

CREATE TABLE finding_history (
    finding_id UUID,
    scan_id VARCHAR,
    status VARCHAR NOT NULL,
    installed_version VARCHAR,
    observed_at TIMESTAMP,
    actor VARCHAR,
    reason VARCHAR,
    FOREIGN KEY (finding_id) REFERENCES findings(finding_id),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id),
    PRIMARY KEY(finding_id, scan_id, observed_at)
);

CREATE TABLE finding_merges (
    finding_id UUID PRIMARY KEY,
    merged_into_finding_id UUID NOT NULL
);

CREATE TABLE finding_source_facts (
    finding_id UUID,
    scan_id VARCHAR,
    row_number INTEGER,
    severity VARCHAR,
    sla_days INTEGER,
    sla_breached BOOLEAN,
    observed_at TIMESTAMP NOT NULL,
    vendor_status VARCHAR,
    FOREIGN KEY (finding_id) REFERENCES findings(finding_id),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id),
    PRIMARY KEY(finding_id, scan_id, row_number)
);

CREATE TABLE installed_packages (
    scan_id VARCHAR NOT NULL,
    asset_id VARCHAR NOT NULL,
    ecosystem VARCHAR NOT NULL,
    package_name VARCHAR NOT NULL,
    "version" VARCHAR NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE lockfile_documents (
    asset_id VARCHAR,
    file_sha256 VARCHAR,
    package_id VARCHAR,
    PRIMARY KEY(asset_id, file_sha256, package_id)
);

CREATE TABLE lockfile_edges (
    asset_id VARCHAR,
    parent_id VARCHAR,
    child_id VARCHAR,
    PRIMARY KEY(asset_id, parent_id, child_id)
);

CREATE TABLE lockfile_packages (
    asset_id VARCHAR,
    package_id VARCHAR,
    relationship VARCHAR NOT NULL,
    dev BOOLEAN NOT NULL,
    PRIMARY KEY(asset_id, package_id)
);

CREATE TABLE lockfiles (
    asset_id VARCHAR,
    file_sha256 VARCHAR,
    kind VARCHAR NOT NULL,
    packages INTEGER NOT NULL,
    skipped INTEGER NOT NULL,
    recorded_at TIMESTAMP WITH TIME ZONE NOT NULL,
    "label" VARCHAR,
    PRIMARY KEY(asset_id, file_sha256)
);

CREATE TABLE scan_asset_coverage (
    scan_id VARCHAR,
    asset_id VARCHAR,
    credentialed_checks_passed BOOLEAN,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id),
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id),
    PRIMARY KEY(scan_id, asset_id)
);

CREATE TABLE vex_documents (
    document_id VARCHAR PRIMARY KEY,
    kind VARCHAR NOT NULL,
    file_sha256 VARCHAR NOT NULL,
    author VARCHAR NOT NULL,
    issued_at TIMESTAMP WITH TIME ZONE NOT NULL,
    statements INTEGER NOT NULL,
    refused INTEGER NOT NULL,
    unmatched INTEGER NOT NULL,
    recorded_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE TABLE vex_statements (
    document_id VARCHAR NOT NULL,
    advisory_id VARCHAR NOT NULL,
    purl_type VARCHAR NOT NULL,
    "name" VARCHAR NOT NULL,
    "version" VARCHAR,
    status VARCHAR NOT NULL,
    justification VARCHAR,
    impact VARCHAR,
    issued_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE VIEW asset_coverage AS SELECT asset_id, scan_id, credentialed_checks_passed, (CAST(credentialed_checks_passed AS BOOLEAN) IS DISTINCT FROM true) AS partial_coverage FROM (SELECT c.asset_id, c.scan_id, c.credentialed_checks_passed, row_number() OVER (PARTITION BY c.asset_id ORDER BY s.ingested_at DESC, s.scan_id DESC) AS "position" FROM (scan_asset_coverage AS c INNER JOIN scans AS s ON ((s.scan_id = c.scan_id)))) WHERE ("position" = 1);

CREATE VIEW asset_root AS WITH RECURSIVE "chain" (asset_id, root_asset_id, depth) AS ((SELECT asset_id, asset_id, 0 FROM assets WHERE (merged_into_asset_id IS NULL)) UNION ALL (SELECT a.asset_id, c.root_asset_id, (c.depth + 1) FROM (assets AS a INNER JOIN "chain" AS c ON ((a.merged_into_asset_id = c.asset_id))) WHERE (c.depth < 10))) SELECT asset_id, root_asset_id FROM "chain";

CREATE VIEW finding_root AS WITH RECURSIVE "chain" (finding_id, root_finding_id, depth) AS ((SELECT f.finding_id, f.finding_id, 0 FROM findings AS f WHERE (NOT (f.finding_id = ANY(SELECT finding_id FROM finding_merges)))) UNION ALL (SELECT m.finding_id, c.root_finding_id, (c.depth + 1) FROM (finding_merges AS m INNER JOIN "chain" AS c ON ((m.merged_into_finding_id = c.finding_id))) WHERE (c.depth < 10))) SELECT finding_id, root_finding_id FROM "chain";
