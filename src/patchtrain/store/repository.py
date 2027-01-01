"""Reads and writes scans, assets, and findings.

All SQL is parameterized. Each write runs in one transaction and rolls back
completely on any error, so a failed ingest leaves no partial scan.
"""

import dataclasses
import datetime
from collections.abc import Callable, Collection, Sequence

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.store import bulk
from patchtrain.store import clock_links
from patchtrain.store import filtered
from patchtrain.store import links
from patchtrain.store import locations
from patchtrain.store import merges
from patchtrain.store import slot_links
from patchtrain.store import source_facts
from patchtrain.store import timeutil


class DuplicateScanError(ValueError):
    """The scan ID is already stored."""


class OutOfOrderScanError(ValueError):
    """The scan is older than a stored scan of the same hosts.

    Ingesting it would put its history before rows that were written after
    it, so a finding could be closed or reopened against the wrong baseline.
    The message has counts and times only, never a host name.

    Attributes:
        hosts: How many of the scan's hosts have a newer stored scan.
        scan_time: The time the new scan is dated.
        newest: The newest stored scan time among those hosts.
    """

    def __init__(
        self,
        hosts: int,
        scan_time: datetime.datetime,
        newest: datetime.datetime,
    ) -> None:
        super().__init__(
            f"this scan ran at {scan_time:%Y-%m-%d %H:%M}Z, before the newest"
            f" stored scan of {hosts} of its hosts ({newest:%Y-%m-%d %H:%M}Z);"
            " ingest scans oldest first, because an older scan stored after a"
            " newer one would give those hosts a wrong history"
        )
        self.hosts = hosts
        self.scan_time = scan_time
        self.newest = newest


def _refuse_older_scan(
    con: duckdb.DuckDBPyConnection,
    asset_ids: list[str],
    scan_at: datetime.datetime,
) -> None:
    """Refuses a scan dated before a stored scan of the same hosts.

    The caller passes only a time the file itself gave, so the comparison is
    between file times (the same scanner writes the same zone). Only stored
    scans that have a scan time count: one ingested before the
    scan time was kept has only its ingest time, which is later than its real
    time and would refuse good scans. A scan of the same time is allowed.

    Args:
        con: An open connection, inside the ingest transaction.
        asset_ids: The assets of the new scan.
        scan_at: The new scan's time as stored (naive UTC).

    Raises:
        OutOfOrderScanError: Some of the hosts have a newer stored scan.
    """
    if not asset_ids:
        return
    row = con.execute(
        "SELECT count(DISTINCT c.asset_id), max(s.scan_time)"
        " FROM scan_asset_coverage c JOIN scans s ON s.scan_id = c.scan_id"
        " WHERE c.asset_id IN (SELECT unnest(?)) AND s.scan_time > ?",
        [asset_ids, scan_at],
    ).fetchone()
    if row and row[0]:
        raise OutOfOrderScanError(
            int(row[0]),
            timeutil.from_db(scan_at),
            timeutil.from_db(row[1]),
        )


def scan_exists(con: duckdb.DuckDBPyConnection, scan_id: str) -> bool:
    """Returns True if a scan with this ID is stored."""
    row = con.execute(
        "SELECT count(*) FROM scans WHERE scan_id = ?", [scan_id]
    ).fetchone()
    return bool(row and row[0])


def new_findings(con: duckdb.DuckDBPyConnection, scan_id: str) -> int:
    """Counts the findings a scan saw for the first time.

    Args:
        con: An open connection.
        scan_id: The scan.

    Returns:
        Findings whose only history rows are this scan's.
    """
    row = con.execute(
        "SELECT count(DISTINCT h.finding_id) FROM finding_history h"
        " WHERE h.scan_id = $scan AND NOT EXISTS ("
        "  SELECT 1 FROM finding_history o WHERE o.finding_id = h.finding_id"
        "  AND (o.scan_id IS NULL OR o.scan_id <> $scan))",
        {"scan": scan_id},
    ).fetchone()
    return int(row[0]) if row else 0


def scan_asset_ids(con: duckdb.DuckDBPyConnection, scan_id: str) -> list[str]:
    """Lists the assets a scan covered.

    Args:
        con: An open connection.
        scan_id: The scan.

    Returns:
        The asset IDs, sorted.
    """
    return [
        str(row[0])
        for row in con.execute(
            "SELECT DISTINCT asset_id FROM scan_asset_coverage"
            " WHERE scan_id = ? ORDER BY asset_id",
            [scan_id],
        ).fetchall()
    ]


def _insert_scan(
    con: duckdb.DuckDBPyConnection,
    scan: records.ScanRecord,
    observed_at: datetime.datetime,
) -> None:
    """Inserts the `scans` row.

    Args:
        con: An open connection, inside the ingest transaction.
        scan: The scan row to insert.
        observed_at: The ingest time as stored.
    """
    con.execute(
        "INSERT INTO scans (scan_id, source_format, source_filename,"
        " scan_policy_name, coverage_assumed, ingested_at, asset_count,"
        " finding_count, scan_time, image_digest, image_id,"
        " artifact_path_given)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            scan.scan_id,
            scan.source_format.value,
            scan.source_filename,
            scan.scan_policy_name,
            scan.coverage_assumed,
            observed_at,
            scan.asset_count,
            scan.finding_count,
            timeutil.to_db(scan.scan_time) if scan.scan_time else None,
            scan.image_digest,
            scan.image_id,
            scan.artifact_path_given,
        ],
    )


def _case_spellings(
    con: duckdb.DuckDBPyConnection, assets: Sequence[records.AssetRecord]
) -> tuple[tuple[str, str, str], ...]:
    """Finds repositories stored under a path that differs only in case.

    Args:
        con: An open connection.
        assets: The scan's assets.

    Returns:
        (asset ID, stored spelling, new spelling) for each asset whose
        stored spelling is not the one this scan typed (V4-D52).
    """
    named = {a.asset_id: a.spelling for a in assets if a.spelling}
    if not named:
        return ()
    stored = dict(
        con.execute(
            "SELECT asset_id, spelling FROM assets"
            " WHERE spelling IS NOT NULL AND asset_id IN (SELECT unnest(?))",
            [list(named)],
        ).fetchall()
    )
    return tuple(
        (asset, stored[asset], new)
        for asset, new in named.items()
        if asset in stored and stored[asset] != new
    )


def _upsert_assets(
    con: duckdb.DuckDBPyConnection,
    assets: Sequence[records.AssetRecord],
) -> tuple[tuple[str, str, str], ...]:
    """Inserts the scan's assets, or refreshes the ones already stored.

    Args:
        con: An open connection, inside the ingest transaction.
        assets: Every asset in the file.

    Returns:
        The repositories typed with other case than stored (V4-D52).
    """
    spellings = _case_spellings(con, assets)
    bulk.insert_rows(
        con,
        "INSERT INTO assets (asset_id, asset_type, identity_confidence,"
        " hostname, fqdn, ip_address, operating_system, first_seen,"
        " last_seen, os_major_branch, is_derivative_approx,"
        " os_observed_at, cluster, spelling) VALUES",
        [
            [
                a.asset_id,
                a.asset_type.value,
                a.identity_confidence.value,
                a.hostname,
                a.fqdn,
                a.ip_address,
                a.operating_system,
                timeutil.to_db(a.first_seen),
                timeutil.to_db(a.last_seen),
                a.os_major_branch,
                a.is_derivative_approx,
                None
                if a.operating_system is None
                else timeutil.to_db(a.last_seen),
                a.cluster,
                a.spelling,
            ]
            for a in assets
        ],
        "ON CONFLICT (asset_id) DO UPDATE SET"
        # A scan with no application name keeps the one an earlier scan
        # gave (VARCHAR update, allowed on referenced rows).
        " cluster = coalesce(excluded.cluster, assets.cluster),"
        " spelling = coalesce(excluded.spelling, assets.spelling),"
        " identity_confidence = excluded.identity_confidence,"
        " hostname = excluded.hostname, fqdn = excluded.fqdn,"
        " ip_address = excluded.ip_address,"
        # A scan with no OS text (a CSV export) keeps the OS facts an
        # earlier scan gave; a scan with OS text replaces all three and
        # sets `os_observed_at`, the age of those facts (V1B-D24, V1B-D36).
        " operating_system = coalesce(excluded.operating_system,"
        " assets.operating_system),"
        " os_major_branch = CASE WHEN excluded.operating_system IS NULL"
        " THEN assets.os_major_branch ELSE excluded.os_major_branch END,"
        " is_derivative_approx = CASE WHEN excluded.operating_system"
        " IS NULL THEN assets.is_derivative_approx"
        " ELSE excluded.is_derivative_approx END,"
        " os_observed_at = CASE WHEN excluded.operating_system"
        " IS NULL THEN assets.os_observed_at"
        " ELSE excluded.os_observed_at END,"
        " last_seen = excluded.last_seen",
    )
    return spellings


def _replace_cpes(
    con: duckdb.DuckDBPyConnection,
    assets: Sequence[records.AssetRecord],
    seen_at: datetime.datetime,
) -> None:
    """Replaces the CPEs of the assets that came with a CPE list.

    Args:
        con: An open connection, inside the ingest transaction.
        assets: Every asset in the file.
        seen_at: The time this scan stands for.
    """
    # A scan with CPEs for an asset replaces its CPEs; a scan without
    # keeps the earlier ones. Child rows are deleted and inserted, never
    # updated in place (migration 0007).
    with_cpes = [a for a in assets if a.cpe_list is not None]
    con.execute(
        "DELETE FROM asset_cpes WHERE asset_id IN (SELECT unnest(?))",
        [[a.asset_id for a in with_cpes]],
    )
    bulk.insert_rows(
        con,
        "INSERT INTO asset_cpes (asset_id, cpe, last_seen) VALUES",
        [
            [a.asset_id, cpe, seen_at]
            for a in with_cpes
            for cpe in a.cpe_list or ()
        ],
    )


def _stored_finding_ids(
    con: duckdb.DuckDBPyConnection,
    keyed: Sequence[tuple[str, records.FindingRecord]],
) -> set[str]:
    """Returns which of the scan's finding IDs are already stored.

    Args:
        con: An open connection, inside the ingest transaction.
        keyed: Each finding with its finding ID.

    Returns:
        The IDs that are stored before this scan writes anything.
    """
    return {
        str(found)
        for (found,) in con.execute(
            "SELECT CAST(finding_id AS VARCHAR) FROM findings"
            " WHERE finding_id IN (SELECT CAST(unnest(?) AS UUID))",
            [[fid for fid, _ in keyed]],
        ).fetchall()
    }


def _write_findings(
    con: duckdb.DuckDBPyConnection,
    scan: records.ScanRecord,
    keyed: Sequence[tuple[str, records.FindingRecord]],
    stored: Collection[str],
    observed_at: datetime.datetime,
) -> None:
    """Writes the findings, their SLA clock links and their source facts.

    Args:
        con: An open connection, inside the ingest transaction.
        scan: The scan row.
        keyed: Each finding with its finding ID.
        stored: The IDs that were stored before this scan.
        observed_at: The ingest time as stored.
    """
    _upsert_findings(con, keyed)
    clock_links.link_new(
        con,
        (
            fid
            for fid, f in keyed
            if fid not in stored
            and f.package_ecosystem == enums.PackageEcosystem.PRODUCT
        ),
        scan.ingested_at,
    )
    source_facts.insert(
        con,
        scan.scan_id,
        observed_at,
        [
            (fid, number, facts)
            for fid, f in keyed
            if f.source_facts is not None
            for number, facts in enumerate(
                (f.source_facts, *f.more_source_facts)
            )
        ],
    )


def _upsert_findings(
    con: duckdb.DuckDBPyConnection,
    keyed: Sequence[tuple[str, records.FindingRecord]],
) -> None:
    """Inserts the scan's findings, or updates the ones already stored.

    Args:
        con: An open connection, inside the ingest transaction.
        keyed: Each finding with its finding ID.
    """
    bulk.insert_rows(
        con,
        "INSERT INTO findings (finding_id, asset_id, advisory_id, cve_id,"
        " package_key, package_name, arch, package_slot, installed_version,"
        " scanner_fixed_ver, is_running_kernel, cvss_score, raw_plugin_id,"
        " title, package_ecosystem, source_component, source_version,"
        " parent_component, parent_fixed_ver, direct_parents, dependents,"
        " locations)"
        " VALUES",
        [
            [
                fid,
                f.asset_id,
                f.advisory_id,
                f.cve_id,
                f.package_key,
                f.package_name,
                f.arch,
                f.package_slot,
                f.installed_version,
                f.scanner_fixed_ver,
                f.is_running_kernel,
                f.cvss_score,
                f.raw_plugin_id,
                f.title,
                f.package_ecosystem.value if f.package_ecosystem else None,
                f.source_component,
                f.source_version,
                f.parent_component,
                f.parent_fixed_ver,
                " ".join(f.direct_parents) or None,
                " ".join(f.dependents) or None,
                locations.to_json(f.locations),
            ]
            for fid, f in keyed
        ],
        "ON CONFLICT (finding_id) DO UPDATE SET"
        " cve_id = excluded.cve_id, cvss_score = excluded.cvss_score,"
        " title = excluded.title,"
        " installed_version = excluded.installed_version,"
        " scanner_fixed_ver = excluded.scanner_fixed_ver,"
        " is_running_kernel = excluded.is_running_kernel,"
        " package_ecosystem = excluded.package_ecosystem,"
        # The newest scan's source facts replace older ones, as the
        # installed version does; a scan without them clears them, so
        # the two never describe different builds (V2B-D18).
        " source_component = excluded.source_component,"
        " source_version = excluded.source_version,"
        # The same for the parent component (HI-D5).
        " parent_component = excluded.parent_component,"
        " parent_fixed_ver = excluded.parent_fixed_ver,"
        # And for the direct parents (V4-D24).
        " direct_parents = excluded.direct_parents,"
        # And for the npm dependents.
        " dependents = excluded.dependents,"
        # And for where the package was found (V4-D81).
        " locations = excluded.locations",
    )


def _insert_coverage(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    parsed: records.ParsedScan,
) -> None:
    """Writes a `scan_asset_coverage` row for every asset of the scan.

    Args:
        con: An open connection, inside the ingest transaction.
        scan_id: The scan's ID.
        parsed: The assets and their credential results.
    """
    flags = {c.asset_id: c.credentialed_checks_passed for c in parsed.coverage}
    bulk.insert_rows(
        con,
        "INSERT INTO scan_asset_coverage (scan_id, asset_id,"
        " credentialed_checks_passed) VALUES",
        [[scan_id, a.asset_id, flags.get(a.asset_id)] for a in parsed.assets],
    )


def _insert_installed(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    parsed: records.ParsedScan,
) -> None:
    """Writes the packages the scan lists as installed.

    Args:
        con: An open connection, inside the ingest transaction.
        scan_id: The scan's ID.
        parsed: The scan, with its `installed` packages.
    """
    if not parsed.installed:
        return
    bulk.insert_rows(
        con,
        "INSERT INTO installed_packages (scan_id, asset_id, ecosystem,"
        " package_name, version) VALUES",
        [[scan_id, *row] for row in parsed.installed],
    )


def _upsert_references(
    con: duckdb.DuckDBPyConnection, parsed: records.ParsedScan
) -> None:
    """Stores the reference URLs a scan gives, per asset (V4-D77).

    Each asset that has a finding for an ID gets the scan's URLs for that
    ID, replacing what an older scan of that asset gave. Other assets keep
    theirs.

    Args:
        con: An open connection, inside the ingest transaction.
        parsed: The scan, with each advisory ID's (upper case) URLs.
    """
    found = dict(parsed.references)
    rows = sorted(
        {
            (finding.asset_id, advisory)
            for finding in parsed.findings
            if (advisory := (finding.advisory_id or "").upper()) in found
        }
    )
    bulk.insert_rows(
        con,
        "INSERT INTO advisory_references"
        " (asset_id, advisory_id, primary_url, urls) VALUES",
        [
            [
                asset,
                advisory,
                found[advisory].primary,
                " ".join(found[advisory].urls) or None,
            ]
            for asset, advisory in rows
        ],
        "ON CONFLICT (asset_id, advisory_id) DO UPDATE SET"
        " primary_url = excluded.primary_url, urls = excluded.urls",
    )


def advisory_references(
    con: duckdb.DuckDBPyConnection, keys: Collection[tuple[str, str]]
) -> dict[tuple[str, str], records.AdvisoryReferences]:
    """Reads the stored reference URLs of some assets' IDs (V4-D77).

    Args:
        con: An open connection.
        keys: `(asset ID, advisory ID)` pairs, the advisory upper case.

    Returns:
        Each pair that has a stored row, to its reference URLs.
    """
    if not keys:
        return {}
    wanted = {advisory for _, advisory in keys}
    rows = con.execute(
        "SELECT asset_id, advisory_id, primary_url, urls"
        " FROM advisory_references WHERE advisory_id IN (SELECT unnest(?))",
        [sorted(wanted)],
    ).fetchall()
    return {
        (asset, advisory): records.AdvisoryReferences(
            primary, tuple((urls or "").split())
        )
        for asset, advisory, primary, urls in rows
        if (asset, advisory) in keys
    }


def installed_packages(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, dict[tuple[str, str], tuple[str, ...]]]:
    """Reads each asset's installed packages from its newest Trivy scan.

    Only the asset's newest Trivy scan counts (by ingest time, then scan
    ID). When that scan listed no packages (Trivy run without
    `--list-all-pkgs`), the asset has none, rather than an older list
    that may be stale.

    Args:
        con: An open connection.

    Returns:
        Asset ID to `(ecosystem, name)` to the installed versions, sorted.
        An asset whose newest Trivy scan listed no packages is absent.
    """
    rows = con.execute(
        "WITH newest AS ("
        " SELECT c.asset_id, arg_max(c.scan_id, (s.ingested_at, s.scan_id))"
        " AS scan_id FROM scan_asset_coverage c"
        " JOIN scans s ON s.scan_id = c.scan_id"
        " WHERE s.source_format = ? GROUP BY c.asset_id)"
        " SELECT p.asset_id, p.ecosystem, p.package_name, p.version"
        " FROM installed_packages p JOIN newest n"
        " ON n.asset_id = p.asset_id AND n.scan_id = p.scan_id"
        " ORDER BY 1, 2, 3, 4",
        [enums.SourceFormat.TRIVY_JSON.value],
    ).fetchall()
    found: dict[str, dict[tuple[str, str], list[str]]] = {}
    for asset_id, ecosystem, name, version in rows:
        found.setdefault(asset_id, {}).setdefault((ecosystem, name), []).append(
            version
        )
    return {
        asset: {key: tuple(versions) for key, versions in packages.items()}
        for asset, packages in found.items()
    }


def save_java_runtime(
    con: duckdb.DuckDBPyConnection,
    asset_id: str,
    runtime: records.JavaRuntime,
    now: datetime.datetime,
) -> None:
    """Stores what an asset's build files say about its Java (V4-D29).

    The reading replaces the asset's last one, and its status waits for the
    next run.

    Args:
        con: An open, writable connection.
        asset_id: The asset.
        runtime: The reading.
        now: When it was read.
    """
    con.execute(
        "INSERT OR REPLACE INTO asset_runtimes (asset_id, runtime, level,"
        " level_from, vendor, vendor_from, recorded_at, status, ended,"
        " status_run) VALUES (?, 'java', ?, ?, ?, ?, ?, NULL, NULL, NULL)",
        [
            asset_id,
            runtime.level,
            runtime.level_from.value if runtime.level_from else None,
            runtime.vendor.value if runtime.vendor else None,
            runtime.vendor_from.value if runtime.vendor_from else None,
            now,
        ],
    )


def _utc_day(value: datetime.datetime) -> datetime.date:
    """The UTC day of a stored TIMESTAMPTZ (DuckDB returns local time)."""
    return value.astimezone(datetime.timezone.utc).date()


def java_runtimes(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, records.JavaRuntime]:
    """Reads every asset's stored Java reading.

    Args:
        con: An open connection.

    Returns:
        Asset ID to its reading.
    """
    rows = con.execute(
        "SELECT asset_id, level, level_from, vendor, vendor_from,"
        " recorded_at FROM asset_runtimes WHERE runtime = 'java'"
        " ORDER BY asset_id"
    ).fetchall()
    return {
        asset_id: records.JavaRuntime(
            level,
            enums.BuildFileKind(level_from) if level_from else None,
            enums.JavaVendor(vendor) if vendor else None,
            enums.BuildFileKind(vendor_from) if vendor_from else None,
            _utc_day(read_at),
        )
        for asset_id, level, level_from, vendor, vendor_from, read_at in rows
    }


def save_runtime_status(
    con: duckdb.DuckDBPyConnection,
    run_id: str,
    statuses: dict[str, tuple[str, bool]],
) -> None:
    """Records the runtime line a run worked out for each asset (V4-D31).

    Args:
        con: An open, writable connection.
        run_id: The run.
        statuses: Asset ID to the line and whether the Java has ended.
    """
    for asset_id, (text, ended) in sorted(statuses.items()):
        con.execute(
            "UPDATE asset_runtimes SET status = ?, ended = ?, status_run = ?"
            " WHERE asset_id = ? AND runtime = 'java'",
            [text, ended, run_id, asset_id],
        )


def runtime_lines(
    con: duckdb.DuckDBPyConnection, run_id: str
) -> tuple[tuple[str, str, bool], ...]:
    """Reads the runtime lines a run wrote, for the report.

    Args:
        con: An open connection.
        run_id: The run.

    Returns:
        `(asset ID, line, ended)`, by asset ID.
    """
    return tuple(
        (asset_id, text, bool(ended))
        for asset_id, text, ended in con.execute(
            "SELECT asset_id, status, ended FROM asset_runtimes"
            " WHERE status_run = ? ORDER BY asset_id",
            [run_id],
        ).fetchall()
    )


def _insert_history(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    keyed: Sequence[tuple[str, records.FindingRecord]],
    reopened: Collection[str],
    observed_at: datetime.datetime,
) -> None:
    """Writes `finding_history` for the findings this scan saw.

    Args:
        con: An open connection, inside the ingest transaction.
        scan_id: The scan's ID.
        keyed: Each finding with its finding ID.
        reopened: The IDs of findings that were `fixed` before.
        observed_at: The ingest time as stored.
    """
    bulk.insert_rows(
        con,
        "INSERT INTO finding_history (finding_id, scan_id, status,"
        " installed_version, observed_at) VALUES",
        [
            [
                fid,
                scan_id,
                (
                    enums.FindingStatus.REOPENED
                    if fid in reopened
                    else enums.FindingStatus.OPEN
                ).value,
                f.installed_version,
                observed_at,
            ]
            for fid, f in keyed
        ],
    )


def _close_absent(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    observed_at: datetime.datetime,
) -> None:
    """Writes history for the findings this scan did not see (design 4.2).

    Args:
        con: An open connection, inside the ingest transaction.
        scan_id: The scan's ID.
        observed_at: The ingest time as stored.
    """
    con.execute(
        _ABSENT_SQL,
        {
            "scan_id": scan_id,
            "observed_at": observed_at,
            "fixed": enums.FindingStatus.FIXED.value,
            "review": enums.FindingStatus.NEEDS_REVIEW.value,
            "open": enums.FindingStatus.OPEN.value,
            "reopened": enums.FindingStatus.REOPENED.value,
            "no_credentials": enums.ClosureBlock.NO_CREDENTIALS.value,
            "policy_mismatch": enums.ClosureBlock.POLICY_MISMATCH.value,
            "incomplete": enums.ClosureBlock.INCOMPLETE_RUN.value,
        },
    )


def _check_scan_time(
    con: duckdb.DuckDBPyConnection,
    scan: records.ScanRecord,
    parsed: records.ParsedScan,
) -> None:
    """Refuses a scan older than one stored for the same assets.

    File times only: a file with no scan time of its own is dated by the
    ingest time, which cannot be compared with another file's zone-less
    time (a Sydney `.nessus` reads 11 hours ahead).
    """
    if scan.scan_time is not None:
        _refuse_older_scan(
            con,
            [a.asset_id for a in parsed.assets],
            timeutil.to_db(scan.scan_time),
        )


def save_scan(
    con: duckdb.DuckDBPyConnection,
    scan: records.ScanRecord,
    parsed: records.ParsedScan,
    *,
    hold_filtered: bool = False,
    allow: Callable[[str], bool] | None = None,
) -> records.HistorySummary:
    """Stores a scan with its assets and findings atomically.

    Assets and findings are upserted: `first_seen` is kept, `last_seen` and
    descriptive fields are refreshed, and the same finding seen again is
    updated, never duplicated. `scan_asset_coverage` gets a row for every
    asset, then `finding_history` gets one row per finding of those assets
    (design 4.2):

    * seen in this scan: `open`, or `reopened` if it was `fixed` before;
    * absent, and the scan proves it is gone: `fixed`;
    * absent, and the scan cannot prove it: `needs_review`, with the reason.

    With `hold_filtered`, an absent finding in a class the report looks
    filtered of is `needs_review` too (V2B-D11 d).

    Args:
        con: An open connection.
        scan: The scan row to insert.
        parsed: The assets and findings from the file.
        hold_filtered: Hold absent findings of a vanished class (a Trivy
            report not given `--complete`).
        allow: The caller's scope (`merges.apply_scan`), or None.

    Returns:
        How many history rows of each status this scan wrote.

    Raises:
        merges.OutOfScopeError: A merge reaches an asset outside `allow`.
        DuplicateScanError: The scan ID is already stored.
        duckdb.Error: Any database failure; the transaction is rolled back.
    """
    observed_at = timeutil.to_db(scan.ingested_at)
    # The time this scan stands for: its own, else the ingest time.
    seen_at = timeutil.to_db(scan.scan_time or scan.ingested_at)
    con.execute("BEGIN")
    try:
        if scan_exists(con, scan.scan_id):
            raise DuplicateScanError(scan.scan_id)
        _check_scan_time(con, scan, parsed)
        _insert_scan(con, scan, observed_at)
        spellings = _upsert_assets(con, parsed.assets)
        _replace_cpes(con, parsed.assets, seen_at)
        keyed = [
            (str(identity.finding_id(*f.natural_key)), f)
            for f in parsed.findings
        ]
        # Read before the findings are written: which findings are new (for
        # the SLA clock links), and the stored fixed versions the
        # filter plan needs, which this scan replaces.
        stored = _stored_finding_ids(con, keyed)
        holds = (
            filtered.plan(con, parsed, (fid for fid, _ in keyed))
            if hold_filtered
            else filtered.Holds()
        )
        _write_findings(con, scan, keyed, stored, observed_at)
        merged, merges_skipped, ambiguous = merges.apply_scan(
            con, parsed.assets, observed_at, allow
        )
        links.record(con, parsed.links, observed_at)
        built = links.record_sources(
            con, parsed.sources, parsed.deployed, observed_at
        )
        _insert_coverage(con, scan.scan_id, parsed)
        _insert_installed(con, scan.scan_id, parsed)
        _upsert_references(con, parsed)
        reopened = _previously_fixed(con, [a.asset_id for a in parsed.assets])
        _insert_history(con, scan.scan_id, keyed, reopened, observed_at)
        # A finding behind a slot pointer would be skipped by the closure
        # below, so its own scanner could never close it.
        slot_links.unlink(con, [a.asset_id for a in parsed.assets])
        _close_absent(con, scan.scan_id, observed_at)
        held = filtered.apply(con, scan.scan_id, holds)
        # Last, once every history row of this scan is written: which copy of
        # a version stored in two slots survives depends on them.
        slot_links.relink(con, [a.asset_id for a in parsed.assets])
        summary = dataclasses.replace(
            _summary(con, scan.scan_id),
            merges=tuple(merged),
            merges_skipped=merges_skipped,
            ambiguous_instances=ambiguous,
            held_filtered=held,
            filtered_classes=holds.classes if held else (),
            case_spellings=spellings,
            built_from_linked=built[0],
            built_from_unlinked=built[1],
        )
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return summary


# Latest history row per finding, newest first by observation time.
_LATEST_STATUS_SQL = """
SELECT finding_id, status
FROM (
  SELECT h.finding_id, h.status,
         row_number() OVER (
           PARTITION BY h.finding_id
           ORDER BY h.observed_at DESC, h.scan_id DESC
         ) AS position
  FROM finding_history h
  JOIN findings f ON f.finding_id = h.finding_id
  WHERE f.asset_id IN (SELECT unnest(?))
)
WHERE position = 1
"""


def _previously_fixed(
    con: duckdb.DuckDBPyConnection, asset_ids: list[str]
) -> set[str]:
    """Returns IDs of findings on these assets whose latest status is fixed."""
    rows = con.execute(_LATEST_STATUS_SQL, [asset_ids]).fetchall()
    return {
        str(finding_id)
        for finding_id, status in rows
        if status == enums.FindingStatus.FIXED.value
    }


# Writes a row for every finding of this scan's assets that the scan did not
# report, unless it is already fixed. It is fixed only when the scan proves it
# (design 4.2): a package finding needs confirmed credentialed checks; any
# other finding needs a policy name equal to the scan that last saw it. A
# package finding last seen by another scanner gets no row at all: one
# scanner's silence says nothing about what another one found (owner,
# 2026-12-13). Nessus XML and CSV are one scanner.
_ABSENT_SQL = """
INSERT INTO finding_history
  (finding_id, scan_id, status, installed_version, observed_at, reason)
WITH ranked AS (
  SELECT h.finding_id, h.status, h.scan_id, h.installed_version,
         row_number() OVER (
           PARTITION BY h.finding_id
           ORDER BY h.observed_at DESC, h.scan_id DESC
         ) AS position
  FROM finding_history h
  JOIN findings f ON f.finding_id = h.finding_id
  JOIN asset_root x ON x.asset_id = f.asset_id
  JOIN scan_asset_coverage c
    ON c.asset_id = x.root_asset_id AND c.scan_id = $scan_id
  WHERE h.scan_id <> $scan_id
    AND f.finding_id NOT IN (SELECT finding_id FROM finding_merges)
),
last_seen AS (
  SELECT finding_id, scan_id
  FROM (
    SELECT h.finding_id, h.scan_id,
           row_number() OVER (
             PARTITION BY h.finding_id
             ORDER BY h.observed_at DESC, h.scan_id DESC
           ) AS position
    FROM finding_history h
    JOIN findings f ON f.finding_id = h.finding_id
    JOIN asset_root x ON x.asset_id = f.asset_id
    JOIN scan_asset_coverage c
      ON c.asset_id = x.root_asset_id AND c.scan_id = $scan_id
    WHERE h.scan_id <> $scan_id AND h.status IN ($open, $reopened)
  )
  WHERE position = 1
),
verdict AS (
  SELECT l.finding_id, l.installed_version,
         CASE WHEN f.package_name IS NOT NULL
              THEN coalesce(c.credentialed_checks_passed, FALSE)
              -- A SARIF log closes only when it proves it is complete: every
              -- run gave a results list and none failed (V4-D47).
              ELSE coalesce(
                cur.scan_policy_name = prev.scan_policy_name
                AND (cur.source_format <> 'sarif_json'
                     OR c.credentialed_checks_passed),
                FALSE)
         END AS can_close,
         CASE WHEN f.package_name IS NOT NULL THEN $no_credentials
              WHEN cur.source_format = 'sarif_json' THEN $incomplete
              ELSE $policy_mismatch
         END AS blocked_by
  FROM ranked l
  JOIN findings f ON f.finding_id = l.finding_id
  JOIN asset_root x ON x.asset_id = f.asset_id
  JOIN scan_asset_coverage c
    ON c.asset_id = x.root_asset_id AND c.scan_id = $scan_id
  JOIN scans cur ON cur.scan_id = $scan_id
  LEFT JOIN last_seen s ON s.finding_id = l.finding_id
  LEFT JOIN scans prev ON prev.scan_id = s.scan_id
  WHERE l.position = 1
    AND l.status <> $fixed
    AND NOT (
      f.package_name IS NOT NULL
      AND prev.scan_id IS NOT NULL
      AND replace(cur.source_format, 'nessus_csv', 'nessus_xml')
          <> replace(prev.source_format, 'nessus_csv', 'nessus_xml')
    )
    -- A SARIF log judges only what the same tool reported, and nothing
    -- else judges a SARIF finding (V4-D47).
    AND NOT (
      prev.scan_id IS NOT NULL
      AND (cur.source_format = 'sarif_json'
           OR prev.source_format = 'sarif_json')
      AND (cur.source_format <> prev.source_format
           OR coalesce(cur.scan_policy_name, '')
              <> coalesce(prev.scan_policy_name, ''))
    )
    AND NOT EXISTS (
      SELECT 1 FROM finding_history x
      WHERE x.finding_id = l.finding_id AND x.scan_id = $scan_id
    )
)
SELECT finding_id, $scan_id,
       CASE WHEN can_close THEN $fixed ELSE $review END,
       installed_version, $observed_at,
       CASE WHEN can_close THEN NULL ELSE blocked_by END
FROM verdict
"""


def _summary(
    con: duckdb.DuckDBPyConnection, scan_id: str
) -> records.HistorySummary:
    """Counts the history rows a scan wrote, by status."""
    counts = dict(
        con.execute(
            "SELECT status, count(*) FROM finding_history"
            " WHERE scan_id = ? GROUP BY status",
            [scan_id],
        ).fetchall()
    )
    return records.HistorySummary(
        open=counts.get(enums.FindingStatus.OPEN.value, 0),
        reopened=counts.get(enums.FindingStatus.REOPENED.value, 0),
        fixed=counts.get(enums.FindingStatus.FIXED.value, 0),
        needs_review=counts.get(enums.FindingStatus.NEEDS_REVIEW.value, 0),
    )


_LATEST_FINDINGS_SQL = """
WITH seen AS (
  SELECT DISTINCT f.asset_id, h.scan_id, s.ingested_at,
         -- Each code scanner of a SARIF log is a scanner of its own (V4-D47).
         CASE WHEN s.source_format = 'sarif_json'
              THEN 'sarif_json:' || coalesce(s.scan_policy_name, '')
              ELSE replace(s.source_format, 'nessus_csv', 'nessus_xml')
         END AS scanner
  FROM finding_history h
  JOIN findings f ON f.finding_id = h.finding_id
  JOIN scans s ON s.scan_id = h.scan_id
),
newest AS (
  SELECT asset_id, scan_id
  FROM (
    SELECT asset_id, scan_id,
           row_number() OVER (
             PARTITION BY asset_id, scanner
             ORDER BY ingested_at DESC, scan_id DESC
           ) AS position
    FROM seen
  )
  WHERE position = 1
),
last_row AS (
  SELECT finding_id, scan_id, status
  FROM (
    SELECT finding_id, scan_id, status,
           row_number() OVER (
             PARTITION BY finding_id ORDER BY observed_at DESC, scan_id DESC
           ) AS position
    FROM finding_history
  )
  WHERE position = 1
)
SELECT f.finding_id, n.scan_id, f.asset_id, f.advisory_id, f.cve_id,
       f.package_key, f.raw_plugin_id, f.title, f.cvss_score, f.arch,
       f.package_slot, f.package_name, f.installed_version,
       CASE WHEN trim(coalesce(f.scanner_fixed_ver, '')) <> ''
            THEN f.scanner_fixed_ver
            ELSE coalesce(
              (SELECT p.scanner_fixed_ver
               FROM finding_merges m
               JOIN findings p ON p.finding_id = m.finding_id
               WHERE m.merged_into_finding_id = f.finding_id
                 AND p.asset_id = f.asset_id
                 AND trim(coalesce(p.scanner_fixed_ver, '')) <> ''),
              f.scanner_fixed_ver)
       END AS scanner_fixed_ver,
       f.is_running_kernel, f.package_ecosystem,
       f.source_component, f.source_version,
       f.parent_component, f.parent_fixed_ver,
       (SELECT max(x.observed_at) FROM finding_history x
        WHERE x.finding_id = f.finding_id AND x.status = ?) AS reopened_at,
       f.dependents, f.direct_parents, f.locations
FROM findings f
JOIN last_row h ON h.finding_id = f.finding_id
JOIN newest n ON n.asset_id = f.asset_id AND n.scan_id = h.scan_id
WHERE h.status <> ?
  AND f.finding_id NOT IN (SELECT finding_id FROM finding_merges)
ORDER BY f.asset_id, f.advisory_id, f.package_key
"""


def has_findings(con: duckdb.DuckDBPyConnection) -> bool:
    """Tells whether any finding has ever been stored, fixed or not.

    Args:
        con: An open connection.

    Returns:
        True when at least one finding row exists.
    """
    row = con.execute("SELECT count(*) FROM findings").fetchone()
    return bool(row and row[0])


def latest_findings(
    con: duckdb.DuckDBPyConnection,
) -> list[records.StoredFinding]:
    """Returns the findings seen in each asset's most recent scans.

    Each scanner's most recent scan of the asset counts (Nessus XML and
    CSV are one scanner), because a scan never judges a package finding
    that another scanner last observed. A finding is returned from
    the scan that holds its latest history row. One whose latest status is
    `fixed` (including a manual close) is left out. One that is
    `needs_review` stays in, because nothing has proved it gone.

    Args:
        con: An open connection.

    Returns:
        The outstanding findings, ordered by asset, advisory and package.
    """
    rows = con.execute(
        _LATEST_FINDINGS_SQL,
        [
            enums.FindingStatus.REOPENED.value,
            enums.FindingStatus.FIXED.value,
        ],
    ).fetchall()
    return [
        records.StoredFinding(
            finding_id=row[0],
            scan_id=row[1],
            finding=records.FindingRecord(
                asset_id=row[2],
                advisory_id=row[3],
                cve_id=row[4],
                package_key=row[5],
                raw_plugin_id=row[6],
                title=row[7],
                cvss_score=row[8],
                arch=row[9],
                package_slot=row[10],
                package_name=row[11],
                installed_version=row[12],
                scanner_fixed_ver=row[13],
                is_running_kernel=bool(row[14]),
                package_ecosystem=(
                    enums.PackageEcosystem(row[15]) if row[15] else None
                ),
                source_component=row[16],
                source_version=row[17],
                parent_component=row[18],
                parent_fixed_ver=row[19],
                dependents=tuple((row[21] or "").split()),
                direct_parents=tuple((row[22] or "").split()),
                locations=locations.from_json(row[23]),
            ),
            reopened_at=timeutil.from_db(row[20]) if row[20] else None,
        )
        for row in rows
    ]


def asset_facts(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, fleet.AssetFacts]:
    """Returns what the fleet rules may look at, by asset ID.

    A merged asset (decision 0003) gets its root's facts, read through
    `asset_root` with one join (ADR 0018).

    Args:
        con: An open connection.

    Returns:
        The hostname, FQDN, IP address, CPEs, type, and cluster (application
        name) of every asset's root.
    """
    rows = con.execute(
        "SELECT a.asset_id, r.hostname, r.fqdn, r.ip_address,"
        " (SELECT list(cpe ORDER BY cpe) FROM asset_cpes c"
        "  WHERE c.asset_id = r.asset_id), r.asset_type, r.cluster"
        " FROM assets a"
        " LEFT JOIN asset_root x ON x.asset_id = a.asset_id"
        " JOIN assets r ON r.asset_id = coalesce(x.root_asset_id, a.asset_id)"
    ).fetchall()
    return {
        row[0]: fleet.AssetFacts(
            hostname=row[1],
            fqdn=row[2],
            ip_address=row[3],
            cpes=tuple(row[4] or ()),
            asset_type=enums.AssetType(row[5]),
            cluster=row[6],
        )
        for row in rows
    }


def scan_formats(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, enums.SourceFormat]:
    """Returns the source format of every stored scan.

    Args:
        con: An open connection.

    Returns:
        The format by scan ID.
    """
    rows = con.execute("SELECT scan_id, source_format FROM scans").fetchall()
    return {row[0]: enums.SourceFormat(row[1]) for row in rows}


def cve_first_seen(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, datetime.datetime]:
    """Returns when a scan first reported each CVE (V1B-D30).

    Args:
        con: An open connection.

    Returns:
        The earliest history time (time-zone aware) by upper-case CVE ID.
        One set-based query. A late ingest of an old scan counts as a first
        sighting, so such a CVE can read "not fetched" (UNKNOWN either way).
    """
    rows = con.execute(
        "SELECT upper(f.cve_id), min(h.observed_at) FROM findings f"
        " JOIN finding_history h ON h.finding_id = f.finding_id"
        " WHERE f.cve_id IS NOT NULL GROUP BY 1"
    ).fetchall()
    return {row[0]: timeutil.from_db(row[1]) for row in rows}


def asset_roots(con: duckdb.DuckDBPyConnection) -> dict[str, str]:
    """Maps every asset to its root after merges (one set-based query).

    Args:
        con: An open connection.

    Returns:
        The root asset ID by asset ID. An asset with no merge maps to itself.
    """
    rows = con.execute(
        "SELECT a.asset_id, coalesce(x.root_asset_id, a.asset_id)"
        " FROM assets a LEFT JOIN asset_root x ON x.asset_id = a.asset_id"
    ).fetchall()
    return {row[0]: row[1] for row in rows}


def asset_os(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, records.AssetOs]:
    """Reads each asset's OS branch, derivative flag, and OS text.

    A merged asset gets its root's OS facts (one join through `asset_root`).

    Args:
        con: An open connection.

    Returns:
        `AssetOs` by asset ID. The branch is None when unknown, and the
        OS text is None when no scan gave any.
    """
    rows = con.execute(
        "SELECT a.asset_id, r.os_major_branch, r.is_derivative_approx,"
        " r.operating_system FROM assets a"
        " LEFT JOIN asset_root x ON x.asset_id = a.asset_id"
        " JOIN assets r ON r.asset_id = coalesce(x.root_asset_id, a.asset_id)"
    ).fetchall()
    return {
        row[0]: records.AssetOs(row[1], bool(row[2]), row[3]) for row in rows
    }


def last_scans(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, tuple[str, datetime.datetime]]:
    """The newest scan that named each asset (OS-D19).

    A scan's time is the one its file gives, else when it was ingested.

    Args:
        con: An open connection.

    Returns:
        By asset ID, the scan ID and its time in UTC.
    """
    rows = con.execute(
        "SELECT c.asset_id, s.scan_id, coalesce(s.scan_time, s.ingested_at)"
        " FROM scan_asset_coverage c JOIN scans s ON s.scan_id = c.scan_id"
        " QUALIFY row_number() OVER (PARTITION BY c.asset_id"
        "  ORDER BY coalesce(s.scan_time, s.ingested_at) DESC,"
        "  s.scan_id DESC) = 1"
    ).fetchall()
    return {
        str(row[0]): (str(row[1]), timeutil.from_db(row[2])) for row in rows
    }
