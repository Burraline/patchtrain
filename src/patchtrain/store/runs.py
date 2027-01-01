"""Reads and writes evaluation runs and their decisions."""

import datetime
import json
from collections.abc import Iterable, Mapping, Sequence
from typing import NamedTuple

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import identity
from patchtrain.domain import ranking
from patchtrain.domain import records
from patchtrain.domain import trace
from patchtrain.store import bulk
from patchtrain.store import links
from patchtrain.store import locations
from patchtrain.store import timeutil


def _decision_row(d: records.DecisionRecord) -> list[object]:
    """One decision as the values of an `INSERT INTO decisions` row."""
    return [
        d.decision_id,
        d.run_id,
        str(d.finding_id),
        d.evaluated_env.value,
        d.evaluated_exposure.value,
        d.evaluated_owner,
        d.evaluated_kev,
        d.evaluated_epss,
        d.evaluated_cvss,
        d.decided_on_unknown_context,
        d.asset_eol_warning,
        d.lifecycle_state.value,
        d.priority_tier.value,
        d.priority_rule,
        d.primary_queue.value,
        d.requires_compensating_control,
        d.remediation_key,
        d.rationale,
        d.evaluated_installed_version,
        d.unsupported_component_flag,
        d.upgrade_target,
        d.sla_hours,
        timeutil.to_db(d.sla_due_at) if d.sla_due_at else None,
        d.prior_sla_breached,
        d.exception_id,
        d.hysteresis_held,
        d.remediation_domain.value,
        d.domain_evidence,
        d.evaluated_cluster,
        d.min_safe_version,
        d.upgrade_ceiling,
        d.upgrade_class.value if d.upgrade_class else None,
        list(d.upgrade_warnings),
        d.package_target,
        d.package_target_reason,
        path_json(d.upgrade_path),
        bumps_json(d.parent_bumps),
        evidence_json(d.target_evidence),
        d.owner_source.value if d.owner_source else None,
    ]


def save_run(
    con: duckdb.DuckDBPyConnection,
    run: records.EvaluationRun,
    decisions: list[records.DecisionRecord],
    assets: Mapping[str, fleet.FleetContext] | None = None,
) -> None:
    """Stores a run and all its decisions in one transaction.

    Args:
        con: An open, writable connection.
        run: The evaluation run.
        decisions: The run's decisions.
        assets: Each evaluated asset's own context (OS-D4), or None.

    Raises:
        duckdb.Error: Any database failure; nothing is stored.
    """
    con.execute("BEGIN")
    try:
        con.execute(
            "INSERT INTO evaluation_runs (run_id, started_at, rule_version,"
            " fleet_rules_hash, included_scan_ids, feed_snapshot_ids,"
            " teams_hash, domains_hash, operating_systems, vex_sha256s)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                run.run_id,
                timeutil.to_db(run.started_at),
                run.rule_version,
                run.fleet_rules_hash,
                list(run.included_scan_ids),
                list(run.feed_snapshot_ids),
                run.teams_hash,
                run.domains_hash,
                (
                    None
                    if run.operating_systems is None
                    else list(run.operating_systems)
                ),
                list(run.vex_sha256s),
            ],
        )
        bulk.insert_rows(
            con,
            "INSERT INTO decisions (decision_id, run_id, finding_id,"
            " evaluated_env, evaluated_exposure, evaluated_owner,"
            " evaluated_kev, evaluated_epss, evaluated_cvss,"
            " decided_on_unknown_context, asset_eol_warning, lifecycle_state,"
            " priority_tier, priority_rule, primary_queue,"
            " requires_compensating_control, remediation_key, rationale,"
            " evaluated_installed_version, unsupported_component_flag,"
            " upgrade_target, sla_hours, sla_due_at, prior_sla_breached,"
            " exception_id, hysteresis_held, remediation_domain,"
            " domain_evidence, evaluated_cluster, min_safe_version,"
            " upgrade_ceiling, upgrade_class, upgrade_warnings, package_target,"
            " package_target_reason, upgrade_path, parent_bumps,"
            " target_evidence, owner_source)"
            " VALUES",
            [_decision_row(d) for d in decisions],
        )
        bulk.insert_rows(
            con,
            "INSERT INTO run_assets (run_id, asset_id, exposure,"
            " environment, owner) VALUES",
            [
                [
                    run.run_id,
                    asset_id,
                    context.exposure.value,
                    context.environment.value,
                    context.owner,
                ]
                for asset_id, context in sorted((assets or {}).items())
            ],
        )
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise


def latest_run(
    con: duckdb.DuckDBPyConnection,
) -> records.EvaluationRun | None:
    """Returns the most recent run, or None if there is none."""
    row = con.execute(
        "SELECT run_id, started_at, rule_version, fleet_rules_hash,"
        " included_scan_ids, feed_snapshot_ids, teams_hash, domains_hash,"
        " operating_systems, vex_sha256s"
        " FROM evaluation_runs"
        " ORDER BY started_at DESC, run_id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return None
    return records.EvaluationRun(
        run_id=row[0],
        started_at=timeutil.from_db(row[1]),
        rule_version=row[2],
        fleet_rules_hash=row[3],
        included_scan_ids=tuple(row[4]),
        feed_snapshot_ids=tuple(row[5]),
        teams_hash=row[6] or "none",
        domains_hash=row[7] or "none",
        operating_systems=None if row[8] is None else tuple(row[8]),
        vex_sha256s=tuple(row[9] or ()),
    )


def _upgrade_class(value: object) -> enums.UpgradeClass | None:
    """Reads a stored `upgrade_class`.

    Args:
        value: The column's value.

    Returns:
        The class, or None for NULL (no class was computed) or a
        value this version does not know (written outside the CLI).
    """
    try:
        return enums.UpgradeClass(value) if value is not None else None
    except ValueError:
        return None


class DecisionSummary(NamedTuple):
    """What `evaluation/1` compares of one decision between runs (OS-D12).

    Attributes:
        finding_id: The finding.
        asset_id: Its asset.
        advisory_id: Its advisory.
        package_key: Its package, or the plugin ID with no package.
        tier: The priority tier.
        queue: The primary queue.
        owner: The finding's owner.
        exposure: Its asset's exposure.
    """

    finding_id: str
    asset_id: str
    advisory_id: str
    package_key: str
    tier: str
    queue: str
    owner: str
    exposure: str


def decision_summaries(
    con: duckdb.DuckDBPyConnection, run_id: str
) -> dict[str, DecisionSummary]:
    """Reads the compared values of each decision of a stored run.

    Args:
        con: An open connection.
        run_id: The run.

    Returns:
        By finding ID; empty for a run that is not stored.
    """
    rows = con.execute(
        "SELECT CAST(d.finding_id AS VARCHAR), f.asset_id, f.advisory_id,"
        " f.package_key, d.priority_tier, d.primary_queue, d.evaluated_owner,"
        " d.evaluated_exposure FROM decisions d"
        " JOIN findings f ON f.finding_id = d.finding_id WHERE d.run_id = ?",
        [run_id],
    ).fetchall()
    return {str(row[0]): DecisionSummary(*map(str, row)) for row in rows}


class RunAsset(NamedTuple):
    """One asset as a run saw it (OS-D4).

    Attributes:
        asset_type: Host, appliance, container or repo.
        name: The display name (`asset_names`).
        exposure: As the run decided it, or `unknown` with no run.
        environment: As the run decided it, or `unknown` with no run.
        owner: The asset's own owner, or `unknown` with no run.
    """

    asset_type: enums.AssetType
    name: str
    exposure: enums.Exposure
    environment: enums.Environment
    owner: str


def run_assets(
    con: duckdb.DuckDBPyConnection,
    asset_ids: Iterable[str],
    run_id: str | None = None,
) -> dict[str, RunAsset]:
    """Reads each asset's type, name and context in a run.

    Args:
        con: An open connection.
        asset_ids: The assets to read.
        run_id: The run, or None for the latest stored run that holds each
            asset.

    Returns:
        By asset ID. An asset no run holds has an unknown exposure,
        environment and owner; an asset that is not stored is absent.
    """
    wanted = sorted(set(asset_ids))
    names = asset_names(con, wanted)
    rows = con.execute(
        "SELECT a.asset_id, a.asset_type, c.exposure, c.environment, c.owner"
        " FROM assets a LEFT JOIN ("
        "  SELECT ra.asset_id, ra.exposure, ra.environment, ra.owner"
        "  FROM run_assets ra"
        "  JOIN evaluation_runs r ON r.run_id = ra.run_id"
        "  WHERE $run IS NULL OR ra.run_id = $run"
        "  QUALIFY row_number() OVER (PARTITION BY ra.asset_id"
        "   ORDER BY r.started_at DESC, r.run_id DESC) = 1"
        " ) c ON c.asset_id = a.asset_id"
        " WHERE a.asset_id IN (SELECT unnest($ids))",
        {"ids": wanted, "run": run_id},
    ).fetchall()
    return {
        str(row[0]): RunAsset(
            enums.AssetType(row[1]),
            names.get(str(row[0]), str(row[0])),
            enums.Exposure(row[2] or enums.Exposure.UNKNOWN.value),
            enums.Environment(row[3] or enums.Environment.UNKNOWN.value),
            row[4] or fleet.UNKNOWN_OWNER,
        )
        for row in rows
    }


def asset_names(
    con: duckdb.DuckDBPyConnection, asset_ids: Iterable[str]
) -> dict[str, str]:
    """Names each asset as people see it (ID-D6).

    A merged asset is named by its root, which holds the identities.

    Args:
        con: An open connection.
        asset_ids: The assets to name.

    Returns:
        The display name by asset ID (`identity.display_name`); an asset
        that is not stored is absent.
    """
    rows = con.execute(
        "SELECT a.asset_id, r.root_asset_id, ra.fqdn, ra.hostname,"
        " ra.ip_address FROM assets a"
        " JOIN asset_root r ON r.asset_id = a.asset_id"
        " JOIN assets ra ON ra.asset_id = r.root_asset_id"
        " WHERE a.asset_id IN (SELECT unnest(?))",
        [sorted(set(asset_ids))],
    ).fetchall()
    return {
        str(row[0]): identity.display_name(
            str(row[1]), fqdn=row[2], hostname=row[3], ip_address=row[4]
        )
        for row in rows
    }


def path_json(path: Sequence[records.PathStep]) -> str | None:
    """The stored form of an upgrade path (V4-D6).

    Args:
        path: The steps.

    Returns:
        JSON text, or None for no path.
    """
    if not path:
        return None
    return json.dumps(
        [[step.line, step.newest, step.still_vulnerable] for step in path]
    )


def path_from_json(text: str | None) -> tuple[records.PathStep, ...]:
    """Reads an upgrade path written by `path_json`.

    Args:
        text: The stored JSON, or None.

    Returns:
        The steps, or empty.
    """
    if not text:
        return ()
    return tuple(records.PathStep(*map(str, step)) for step in json.loads(text))


def bumps_json(bumps: Sequence[records.ParentBump]) -> str | None:
    """The stored form of a finding's parent bumps (V4-D11).

    Args:
        bumps: The bumps.

    Returns:
        JSON text, or None for none.
    """
    if not bumps:
        return None
    return json.dumps(
        [[b.parent, b.installed, b.version, b.reason] for b in bumps]
    )


def bumps_from_json(text: str | None) -> tuple[records.ParentBump, ...]:
    """Reads parent bumps written by `bumps_json`.

    Args:
        text: The stored JSON, or None.

    Returns:
        The bumps, or empty.
    """
    if not text:
        return ()
    return tuple(
        records.ParentBump(
            str(p), str(i), None if v is None else str(v), str(r)
        )
        for p, i, v, r in json.loads(text)
    )


def evidence_json(evidence: records.TargetEvidence) -> str | None:
    """The stored form of a package target's evidence.

    Args:
        evidence: The evidence.

    Returns:
        JSON text, or None when it says nothing.
    """
    if evidence == records.TargetEvidence():
        return None
    return json.dumps(
        [
            list(evidence.set_by),
            evidence.floor,
            evidence.registry_checked,
            evidence.aligned,
            evidence.own_target,
        ]
    )


def evidence_from_json(text: str | None) -> records.TargetEvidence:
    """Reads evidence written by `evidence_json`.

    Args:
        text: The stored JSON, or None.

    Returns:
        The evidence; empty when there is none.
    """
    if not text:
        return records.TargetEvidence()
    # A run stored before OS-D15 wrote four values, with no own target.
    set_by, floor, checked, aligned, *rest = json.loads(text)
    own = rest[0] if rest else None
    return records.TargetEvidence(
        tuple(str(i) for i in set_by),
        bool(floor),
        bool(checked),
        bool(aligned),
        str(own) if own is not None else None,
    )


def report_rows(
    con: duckdb.DuckDBPyConnection, run_id: str
) -> list[records.ReportRow]:
    """Returns the report rows of one run, unsorted, with the link counts.

    The counts of a repository's findings across its links (V4-D59) are
    set from the run's own rows.
    """
    rows = _stored_rows(con, run_id)
    return trace.reach(
        rows, links.live_sources(con, {row.asset_id for row in rows})
    )


def first_seen(
    con: duckdb.DuckDBPyConnection, finding_ids: Iterable[object]
) -> dict[str, datetime.datetime]:
    """When a stored scan first reported each finding open (OS-D16).

    The first time ever counts, also for a finding that was closed and
    reopened since; the reopening shows in its history.

    Args:
        con: An open connection.
        finding_ids: The findings, as UUIDs or their text.

    Returns:
        Each finding's first time, by its ID as text, in UTC; a finding no
        scan reported open is left out.
    """
    ids = sorted({str(finding_id) for finding_id in finding_ids})
    if not ids:
        return {}
    rows = con.execute(
        "SELECT CAST(finding_id AS VARCHAR), MIN(observed_at)"
        " FROM finding_history WHERE status IN ('open', 'reopened')"
        " AND observed_at IS NOT NULL"
        " AND CAST(finding_id AS VARCHAR) IN (SELECT UNNEST(?))"
        " GROUP BY finding_id",
        [ids],
    ).fetchall()
    return {row[0]: timeutil.from_db(row[1]) for row in rows}


def _stored_rows(
    con: duckdb.DuckDBPyConnection, run_id: str
) -> list[records.ReportRow]:
    """The report rows of one run as stored."""
    rows = con.execute(
        "SELECT d.finding_id, d.priority_tier, d.priority_rule,"
        " d.lifecycle_state, d.rationale, f.advisory_id, f.title,"
        " f.asset_id, f.package_key, d.evaluated_kev,"
        " d.evaluated_epss, d.evaluated_cvss, d.primary_queue, d.sla_due_at,"
        " d.exception_id, d.requires_compensating_control,"
        " d.hysteresis_held, d.evaluated_owner, d.min_safe_version,"
        " d.upgrade_ceiling, d.upgrade_class, d.upgrade_warnings,"
        " d.evaluated_installed_version, d.package_target,"
        " d.package_target_reason, f.direct_parents, f.package_ecosystem,"
        " d.upgrade_path, d.parent_bumps, d.target_evidence,"
        " f.dependency, f.dev_only, f.dev_parents, d.remediation_domain,"
        " d.domain_evidence, d.owner_source, f.locations"
        " FROM decisions d JOIN findings f ON f.finding_id = d.finding_id"
        " WHERE d.run_id = ?",
        [run_id],
    ).fetchall()
    names = asset_names(con, (str(row[7]) for row in rows))
    hosts = links.hosts_running(con, (str(row[7]) for row in rows))
    ids = [str(row[7]) for row in rows]
    built_into, built_from = links.built_counts(con, ids)
    deployed_to, deployed_from = links.deployed_counts(con, ids)
    seen = first_seen(con, (row[0] for row in rows))
    return [
        records.ReportRow(
            finding_id=row[0],
            priority_tier=enums.PriorityTier(row[1]),
            priority_rule=row[2],
            lifecycle_state=enums.LifecycleState(row[3]),
            rationale=row[4],
            advisory_id=row[5],
            title=row[6],
            asset_id=row[7],
            package_key=row[8],
            kev=bool(row[9]),
            epss=row[10],
            cvss=row[11],
            primary_queue=enums.PrimaryQueue(row[12]),
            sla_due_at=timeutil.from_db(row[13]) if row[13] else None,
            exception_id=row[14],
            requires_compensating_control=bool(row[15]),
            hysteresis_held=bool(row[16]),
            owner=row[17],
            min_safe_version=row[18],
            upgrade_ceiling=row[19],
            upgrade_class=_upgrade_class(row[20]),
            upgrade_warnings=tuple(row[21] or ()),
            installed_version=row[22],
            package_target=row[23],
            package_target_reason=row[24],
            direct_parents=tuple((row[25] or "").split()),
            package_ecosystem=(
                enums.PackageEcosystem(row[26]) if row[26] else None
            ),
            upgrade_path=path_from_json(row[27]),
            parent_bumps=bumps_from_json(row[28]),
            target_evidence=evidence_from_json(row[29]),
            dependency=row[30],
            dev_only=row[31],
            dev_parents=tuple((row[32] or "").split()),
            remediation_domain=enums.RemediationDomain(row[33] or "UNKNOWN"),
            domain_evidence=row[34] or "",
            owner_source=enums.OwnerSource(row[35]) if row[35] else None,
            first_seen_at=seen.get(str(row[0])),
            locations=locations.from_json(row[36]),
            asset_name=names.get(row[7], ""),
            runs_on_hosts=hosts.get(row[7], 0),
            built_into_images=built_into.get(row[7], 0),
            built_from_repos=built_from.get(row[7], 0),
            deployed_to_hosts=deployed_to.get(row[7], 0),
            deployed_from_repos=deployed_from.get(row[7], 0),
        )
        for row in rows
    ]


_BASELINES_SQL = """
WITH chain AS (
  SELECT r.root_finding_id, d.sla_hours, d.sla_due_at,
         d.prior_sla_breached, e.started_at, e.run_id
  FROM decisions d
  JOIN evaluation_runs e ON e.run_id = d.run_id
  JOIN finding_root r ON r.finding_id = d.finding_id
),
newest AS (
  SELECT root_finding_id, max((started_at, run_id)) AS newest_run
  FROM chain GROUP BY root_finding_id
),
merged AS (
  SELECT c.root_finding_id,
         arg_min(
           c.sla_hours, struct_pack(d := c.sla_due_at, h := c.sla_hours)
         ) FILTER (WHERE c.sla_due_at IS NOT NULL) AS sla_hours,
         min(c.sla_due_at) AS sla_due_at,
         bool_or(c.prior_sla_breached) AS prior_sla_breached,
         min(c.started_at) AS started_at
  FROM chain c
  JOIN newest n ON n.root_finding_id = c.root_finding_id
   AND (c.started_at, c.run_id) = n.newest_run
  GROUP BY c.root_finding_id
)
SELECT f.finding_id, m.sla_hours, m.sla_due_at, m.prior_sla_breached,
       m.started_at
FROM finding_root f
JOIN merged m ON m.root_finding_id = f.root_finding_id
"""


def baselines(con: duckdb.DuckDBPyConnection) -> dict[str, records.SlaBaseline]:
    """Reads the SLA baseline of every finding that has an earlier decision.

    A finding's baseline is the most recent run's decision for any finding
    that shares its root, so a merge keeps the clock (design 4.1). When
    several findings of the chain were decided in that run, the baseline
    takes the earliest due date, with its hours, and a breach in any of
    them. One set-based query, never one per finding.

    Args:
        con: An open connection.

    Returns:
        The baseline by finding ID (as text). A finding with no earlier
        decision is absent.
    """
    rows = con.execute(_BASELINES_SQL).fetchall()
    return {
        str(row[0]): records.SlaBaseline(
            sla_hours=row[1],
            sla_due_at=timeutil.from_db(row[2]) if row[2] else None,
            prior_sla_breached=bool(row[3]),
            decided_at=timeutil.from_db(row[4]),
        )
        for row in rows
    }


_PRIOR_TIERS_SQL = """
WITH chain AS (
  SELECT r.root_finding_id, d.priority_tier, d.priority_rule, e.started_at,
         e.run_id
  FROM decisions d
  JOIN evaluation_runs e ON e.run_id = d.run_id
  JOIN finding_root r ON r.finding_id = d.finding_id
  WHERE d.priority_rule IS NOT NULL
),
newest AS (
  SELECT root_finding_id, max((started_at, run_id)) AS newest_run
  FROM chain GROUP BY root_finding_id
)
SELECT CAST(f.finding_id AS VARCHAR), c.priority_tier, c.priority_rule,
       c.started_at
FROM finding_root f
JOIN chain c ON c.root_finding_id = f.root_finding_id
JOIN newest n ON n.root_finding_id = c.root_finding_id
 AND (c.started_at, c.run_id) = n.newest_run
"""


def prior_tiers(con: duckdb.DuckDBPyConnection) -> dict[str, records.PriorTier]:
    """Reads the previous priority tier of every finding that has one.

    The previous decision is the newest run's decision for any finding that
    shares the root (the same source as the SLA baseline). If several chain
    findings were decided in that run, the strictest tier wins, then the
    lowest rule number. One set-based query.

    Args:
        con: An open connection.

    Returns:
        The prior tier by finding ID (as text). A finding with no earlier
        decision is absent.
    """
    prior: dict[str, records.PriorTier] = {}
    for finding_id, tier, rule, started in con.execute(
        _PRIOR_TIERS_SQL
    ).fetchall():
        candidate = records.PriorTier(
            enums.PriorityTier(tier), rule, timeutil.from_db(started)
        )
        known = prior.get(finding_id)
        if known is None or _stricter(candidate, known):
            prior[finding_id] = candidate
    return prior


def _stricter(first: records.PriorTier, second: records.PriorTier) -> bool:
    return (ranking.tier_sort_key(first.tier), first.rule) < (
        ranking.tier_sort_key(second.tier),
        second.rule,
    )


def tiers_by_asset(
    con: duckdb.DuckDBPyConnection, run_id: str
) -> dict[str, dict[enums.PriorityTier, int]]:
    """Counts one run's decisions by asset and tier (OS-D19).

    Args:
        con: An open connection.
        run_id: The run.

    Returns:
        For each asset ID the run decided findings on, the count per tier;
        a tier with none is left out.
    """
    rows = con.execute(
        "SELECT f.asset_id, d.priority_tier, count(*)"
        " FROM decisions d JOIN findings f ON f.finding_id = d.finding_id"
        " WHERE d.run_id = ? GROUP BY f.asset_id, d.priority_tier",
        [run_id],
    ).fetchall()
    found: dict[str, dict[enums.PriorityTier, int]] = {}
    for asset_id, tier, count in rows:
        found.setdefault(str(asset_id), {})[enums.PriorityTier(tier)] = count
    return found
