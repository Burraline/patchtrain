"""Tests for storing and reading scans, using a real temporary database."""

import dataclasses
import datetime
import pathlib

import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.ingest import nessus_xml
from patchtrain.store import db
from patchtrain.store import repository
from patchtrain.store import timeutil

_FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "nessus"
_T1 = datetime.datetime(2026, 11, 17, 8, 0, tzinfo=datetime.timezone.utc)
_T2 = datetime.datetime(2026, 11, 24, 8, 0, tzinfo=datetime.timezone.utc)


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


def _parsed(name="minimal.nessus", observed_at=_T1):
    with (_FIXTURE / name).open("rb") as stream:
        return nessus_xml.parse(stream, observed_at=observed_at)


def _scan(scan_id, parsed, ingested_at):
    return records.ScanRecord(
        scan_id=scan_id,
        source_format=enums.SourceFormat.NESSUS_XML,
        source_filename="minimal.nessus",
        scan_policy_name=parsed.scan_policy_name,
        ingested_at=ingested_at,
        asset_count=len(parsed.assets),
        finding_count=len(parsed.findings),
    )


def _count(con, table):
    return con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


def _save(con, scan_id, parsed, when):
    repository.save_scan(con, _scan(scan_id, parsed, when), parsed)


def test_save_scan_stores_everything(con):
    parsed = _parsed()
    _save(con, "scan-1", parsed, _T1)
    assert _count(con, "scans") == 1
    assert _count(con, "assets") == 2
    assert _count(con, "findings") == 5
    assert _count(con, "finding_history") == 5
    statuses = con.execute("SELECT DISTINCT status FROM finding_history")
    assert statuses.fetchall() == [("open",)]
    assert repository.scan_exists(con, "scan-1")
    assert not repository.scan_exists(con, "scan-2")


def test_finding_ids_are_the_deterministic_uuids(con):
    parsed = _parsed()
    _save(con, "scan-1", parsed, _T1)
    rows = con.execute("SELECT finding_id FROM findings").fetchall()
    stored = {row[0] for row in rows}
    expected = {identity.finding_id(*f.natural_key) for f in parsed.findings}
    assert stored == expected


def test_duplicate_scan_id_is_rejected_without_side_effects(con):
    parsed = _parsed()
    _save(con, "scan-1", parsed, _T1)
    with pytest.raises(repository.DuplicateScanError):
        _save(con, "scan-1", parsed, _T2)
    assert _count(con, "scans") == 1
    assert _count(con, "finding_history") == 5


def test_second_scan_updates_instead_of_duplicating(con):
    first = _parsed(observed_at=_T1)
    _save(con, "scan-1", first, _T1)
    changed = dataclasses.replace(
        first.findings[0], title="Renamed", cvss_score=9.9
    )
    second = dataclasses.replace(
        _parsed(observed_at=_T2), findings=(changed,) + first.findings[1:]
    )
    _save(con, "scan-2", second, _T2)

    assert _count(con, "scans") == 2
    assert _count(con, "findings") == 5
    assert _count(con, "finding_history") == 10
    title, score = con.execute(
        "SELECT title, cvss_score FROM findings WHERE finding_id = ?",
        [str(identity.finding_id(*changed.natural_key))],
    ).fetchone()
    assert (title, score) == ("Renamed", 9.9)


def test_asset_keeps_first_seen_and_refreshes_last_seen(con):
    _save(con, "scan-1", _parsed(observed_at=_T1), _T1)
    _save(con, "scan-2", _parsed(observed_at=_T2), _T2)
    first, last = con.execute(
        "SELECT first_seen, last_seen FROM assets"
        " WHERE asset_id = 'fqdn:host-001.example.test'"
    ).fetchone()
    assert timeutil.from_db(first) == _T1
    assert timeutil.from_db(last) == _T2


def test_failed_save_rolls_back_everything(con):
    parsed = _parsed()
    orphan = dataclasses.replace(parsed.findings[0], asset_id="fqdn:unknown")
    broken = dataclasses.replace(parsed, findings=parsed.findings + (orphan,))
    with pytest.raises(Exception):
        _save(con, "scan-1", broken, _T1)
    for table in ("scans", "assets", "findings", "finding_history"):
        assert _count(con, table) == 0
    # The connection is still usable and the same scan can be stored.
    _save(con, "scan-1", parsed, _T1)
    assert _count(con, "scans") == 1


def test_latest_findings_uses_each_assets_newest_scan(con):
    first = _parsed(observed_at=_T1)
    _save(con, "scan-1", first, _T1)
    # The second scan sees only host-001, and only one of its findings.
    host = "fqdn:host-001.example.test"
    kept = next(
        f
        for f in first.findings
        if f.asset_id == host and f.advisory_id == "CVE-2099-10001"
    )
    second = records.ParsedScan(
        scan_policy_name=None,
        assets=tuple(a for a in first.assets if a.asset_id == host),
        findings=(kept,),
    )
    _save(con, "scan-2", second, _T2)

    stored = repository.latest_findings(con)
    by_asset = {}
    for row in stored:
        by_asset.setdefault(row.finding.asset_id, set()).add(
            (row.scan_id, row.finding.advisory_id)
        )
    # Nothing proves the unreported findings are gone (no coverage data), so
    # they stay open as `needs_review` and are stamped with the new scan.
    assert by_asset[host] == {
        ("scan-2", "CVE-2099-10001"),
        ("scan-2", "CVE-2099-10002"),
        ("scan-2", "NESSUS-900002"),
    }
    # The other host was not in the second scan, so its findings stand.
    assert by_asset["ip:192.0.2.20"] == {
        ("scan-1", "CVE-2099-10001"),
        ("scan-1", "CVE-2099-10003"),
    }


def test_latest_findings_round_trips_fields(con):
    _save(con, "scan-1", _parsed(), _T1)
    stored = {
        (s.finding.asset_id, s.finding.advisory_id): s
        for s in repository.latest_findings(con)
    }
    row = stored[("fqdn:host-001.example.test", "CVE-2099-10001")]
    assert row.finding.title == "Example OpenSSL update available"
    assert row.finding.cvss_score == 8.8
    assert row.finding.cve_id == "CVE-2099-10001"
    assert row.finding.package_key == "900001"
    assert row.finding_id == identity.finding_id(*row.finding.natural_key)


def test_latest_findings_on_empty_database(con):
    assert repository.latest_findings(con) == []


def test_timeutil_round_trip_and_validation():
    assert timeutil.from_db(timeutil.to_db(_T1)) == _T1
    offset = datetime.timezone(datetime.timedelta(hours=10))
    local = datetime.datetime(2026, 11, 24, 18, 0, tzinfo=offset)
    assert timeutil.to_db(local) == datetime.datetime(2026, 11, 24, 8, 0)
    with pytest.raises(ValueError):
        timeutil.to_db(datetime.datetime(2026, 1, 1))


def test_os_branch_columns_round_trip(con):
    _save(con, "scan-1", _parsed(), _T1)
    rows = con.execute(
        "SELECT os_major_branch, is_derivative_approx FROM assets"
        " WHERE os_major_branch IS NOT NULL"
    ).fetchall()
    assert rows == [("rhel-8", False)]


def test_package_fields_round_trip(con):
    parsed = _parsed("packages.nessus")
    _save(con, "scan-1", parsed, _T1)
    stored = {
        (
            s.finding.advisory_id,
            s.finding.package_key,
            s.finding.arch,
            s.finding.package_slot,
        ): s.finding
        for s in repository.latest_findings(con)
    }
    kernel = stored[("CVE-2099-20003", "kernel", "", "4.18.0-477.el8")]
    assert kernel.is_running_kernel
    assert kernel.package_name == "kernel"
    assert kernel.installed_version == "4.18.0-477.el8"
    assert kernel.scanner_fixed_ver == "4.18.0-513.el8"
    other = stored[("CVE-2099-20003", "kernel", "", "4.18.0-425.el8")]
    assert not other.is_running_kernel
