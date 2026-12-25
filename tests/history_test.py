"""Tests for finding history and coverage-gated closure (design 4.2)."""

import datetime

import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.store import db
from patchtrain.store import repository
from patchtrain.store import runs

_ASSET = "fqdn:host-001.example.test"
_OTHER = "fqdn:host-002.example.test"
_DAY = datetime.timedelta(days=1)
_T0 = datetime.datetime(2026, 11, 1, 8, 0, tzinfo=datetime.timezone.utc)
_STATUS = enums.FindingStatus


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


def _asset(asset_id=_ASSET):
    host = asset_id.split(":", 1)[1]
    return records.AssetRecord(
        asset_id=asset_id,
        asset_type=enums.AssetType.HOST,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn=host,
        ip_address=None,
        operating_system=None,
        first_seen=_T0,
        last_seen=_T0,
    )


def _package(asset_id=_ASSET, version="1.0-1.el8"):
    return records.FindingRecord(
        asset_id=asset_id,
        advisory_id="CVE-2099-40001",
        cve_id="CVE-2099-40001",
        package_key="openssl",
        raw_plugin_id="900001",
        title="Package finding",
        cvss_score=7.0,
        package_name="openssl",
        installed_version=version,
    )


def _plain(asset_id=_ASSET):
    return records.FindingRecord(
        asset_id=asset_id,
        advisory_id="CVE-2099-40002",
        cve_id="CVE-2099-40002",
        package_key="900002",
        raw_plugin_id="900002",
        title="Non-package finding",
        cvss_score=5.0,
    )


def _scan(
    con,
    number,
    *findings,
    policy="P1",
    creds=None,
    assets=(_ASSET,),
    fmt=enums.SourceFormat.NESSUS_XML,
):
    """Stores scan `number`, one day after the previous one."""
    when = _T0 + _DAY * number
    scan_id = f"scan-{number}"
    parsed = records.ParsedScan(
        scan_policy_name=policy,
        assets=tuple(_asset(a) for a in assets),
        findings=tuple(findings),
        coverage=tuple(records.AssetCoverage(a, creds) for a in assets),
    )
    scan = records.ScanRecord(
        scan_id=scan_id,
        source_format=fmt,
        source_filename="x.nessus",
        scan_policy_name=policy,
        ingested_at=when,
        asset_count=len(parsed.assets),
        finding_count=len(findings),
    )
    return repository.save_scan(con, scan, parsed)


def _history(con, finding):
    fid = str(identity.finding_id(*finding.natural_key))
    return con.execute(
        "SELECT scan_id, status, installed_version, reason"
        " FROM finding_history WHERE finding_id = ? ORDER BY observed_at",
        [fid],
    ).fetchall()


def _statuses(con, finding):
    return [row[1] for row in _history(con, finding)]


def test_seen_findings_are_open_with_a_version_snapshot(con):
    finding = _package()
    summary = _scan(con, 1, finding, creds=True)
    assert summary == records.HistorySummary(open=1)
    assert _history(con, finding) == [("scan-1", "open", "1.0-1.el8", None)]


def test_package_finding_closes_when_credentials_passed(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    summary = _scan(con, 2, creds=True)
    assert summary == records.HistorySummary(fixed=1)
    assert _history(con, finding)[-1] == ("scan-2", "fixed", "1.0-1.el8", None)
    assert repository.latest_findings(con) == []


@pytest.mark.parametrize("creds", [False, None])
def test_package_finding_does_not_close_without_credentials(con, creds):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    summary = _scan(con, 2, creds=creds)
    assert summary == records.HistorySummary(needs_review=1)
    assert _history(con, finding)[-1] == (
        "scan-2",
        "needs_review",
        "1.0-1.el8",
        enums.ClosureBlock.NO_CREDENTIALS.value,
    )
    # It is not proved gone, so it is still evaluated.
    assert len(repository.latest_findings(con)) == 1


def test_non_package_finding_closes_when_the_policy_matches(con):
    finding = _plain()
    _scan(con, 1, finding, policy="P1")
    _scan(con, 2, policy="P1")
    assert _statuses(con, finding) == ["open", "fixed"]


@pytest.mark.parametrize("policy", ["P2", None])
def test_non_package_finding_needs_review_when_the_policy_differs(con, policy):
    finding = _plain()
    _scan(con, 1, finding, policy="P1")
    _scan(con, 2, policy=policy)
    assert _history(con, finding)[-1][1:] == (
        "needs_review",
        None,
        enums.ClosureBlock.POLICY_MISMATCH.value,
    )


def test_a_missing_policy_name_never_matches(con):
    finding = _plain()
    _scan(con, 1, finding, policy=None)
    _scan(con, 2, policy=None)
    assert _statuses(con, finding) == ["open", "needs_review"]


def test_policy_is_compared_with_the_scan_that_last_saw_the_finding(con):
    finding = _plain()
    _scan(con, 1, finding, policy="P1")
    _scan(con, 2, policy="P2")  # cannot prove anything
    _scan(con, 3, policy="P1")  # the same policy as the last observation
    assert _statuses(con, finding) == ["open", "needs_review", "fixed"]


def test_needs_review_clears_when_seen_again(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    _scan(con, 2, creds=False)
    _scan(con, 3, finding, creds=True)
    assert _statuses(con, finding) == ["open", "needs_review", "open"]


def test_needs_review_closes_once_a_scan_proves_it(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    _scan(con, 2, creds=False)
    _scan(con, 3, creds=True)
    assert _statuses(con, finding) == ["open", "needs_review", "fixed"]


def test_a_fixed_finding_that_returns_is_reopened_then_open(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    _scan(con, 2, creds=True)
    summary = _scan(con, 3, finding, creds=True)
    assert summary == records.HistorySummary(reopened=1)
    _scan(con, 4, finding, creds=True)
    assert _statuses(con, finding) == ["open", "fixed", "reopened", "open"]


def test_a_fixed_finding_gets_no_further_rows_while_absent(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    _scan(con, 2, creds=True)
    summary = _scan(con, 3, creds=True)
    assert summary == records.HistorySummary()
    assert _statuses(con, finding) == ["open", "fixed"]


def test_assets_missing_from_the_scan_are_left_alone(con):
    kept, other = _package(), _package(_OTHER)
    _scan(con, 1, kept, other, creds=True, assets=(_ASSET, _OTHER))
    _scan(con, 2, kept, creds=True)
    assert _statuses(con, other) == ["open"]


def test_findings_on_other_assets_do_not_leak_between_rows(con):
    first, second = _package(), _package(_OTHER)
    _scan(con, 1, first, second, creds=True, assets=(_ASSET, _OTHER))
    # Both assets are in scan 2; only the second reports its finding.
    _scan(con, 2, second, creds=True, assets=(_ASSET, _OTHER))
    assert _statuses(con, first) == ["open", "fixed"]
    assert _statuses(con, second) == ["open", "open"]


def test_failed_save_leaves_no_coverage_or_history_rows(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    with pytest.raises(repository.DuplicateScanError):
        _scan(con, 1, creds=True)
    assert con.execute(
        "SELECT count(*) FROM scan_asset_coverage"
    ).fetchone() == (1,)
    assert con.execute("SELECT count(*) FROM finding_history").fetchone() == (
        1,
    )


def test_coverage_rows_exist_for_every_asset(con):
    _scan(con, 1, creds=None, assets=(_ASSET, _OTHER))
    rows = con.execute(
        "SELECT asset_id, credentialed_checks_passed FROM scan_asset_coverage"
        " ORDER BY asset_id"
    ).fetchall()
    assert rows == [(_ASSET, None), (_OTHER, None)]


def test_partial_coverage_view_uses_the_latest_scan_per_asset(con):
    _scan(con, 1, creds=True, assets=(_ASSET, _OTHER))
    _scan(con, 2, creds=False, assets=(_ASSET,))
    rows = con.execute(
        "SELECT asset_id, scan_id, partial_coverage FROM asset_coverage"
        " ORDER BY asset_id"
    ).fetchall()
    assert rows == [(_ASSET, "scan-2", True), (_OTHER, "scan-1", False)]


def test_partial_coverage_view_treats_unknown_as_partial(con):
    _scan(con, 1, creds=None)
    rows = con.execute("SELECT partial_coverage FROM asset_coverage").fetchall()
    assert rows == [(True,)]


_FMT = enums.SourceFormat


def test_a_scan_from_another_scanner_leaves_a_package_finding_alone(con):
    # Owner, 2026-12-13: Trivy not reporting what an SBOM scan found says
    # nothing about it, so the finding gets no row and stays open.
    finding = _package()
    _scan(con, 1, finding, creds=True, fmt=_FMT.CYCLONEDX_JSON)
    summary = _scan(con, 2, creds=True, fmt=_FMT.TRIVY_JSON)
    assert summary == records.HistorySummary()
    assert _statuses(con, finding) == ["open"]
    # The scanner that found it can still close it.
    _scan(con, 3, creds=True, fmt=_FMT.CYCLONEDX_JSON)
    assert _statuses(con, finding) == ["open", "fixed"]


def test_another_scanner_reporting_the_finding_makes_it_its_own(con):
    finding = _package()
    _scan(con, 1, finding, creds=True, fmt=_FMT.CYCLONEDX_JSON)
    _scan(con, 2, finding, creds=True, fmt=_FMT.TRIVY_JSON)
    # Last seen by Trivy now, so the SBOM scan's silence no longer closes it ...
    _scan(con, 3, creds=True, fmt=_FMT.CYCLONEDX_JSON)
    assert _statuses(con, finding) == ["open", "open"]
    # ... and Trivy's does.
    _scan(con, 4, creds=True, fmt=_FMT.TRIVY_JSON)
    assert _statuses(con, finding) == ["open", "open", "fixed"]


def test_nessus_xml_and_csv_are_one_scanner(con):
    finding = _package()
    _scan(con, 1, finding, creds=True, fmt=_FMT.NESSUS_XML)
    _scan(con, 2, creds=True, fmt=_FMT.NESSUS_CSV)
    assert _statuses(con, finding) == ["open", "fixed"]


def test_a_non_package_finding_still_follows_the_policy_rule(con):
    finding = _plain()
    _scan(con, 1, finding, policy="P1", fmt=_FMT.NESSUS_XML)
    _scan(con, 2, policy="P1", fmt=_FMT.GENERIC_CSV)
    assert _statuses(con, finding) == ["open", "fixed"]


def test_a_finding_another_scanner_skipped_is_still_outstanding(con):
    # Evaluation reads each scanner's newest scan of the asset, so the
    # finding Trivy left alone is still evaluated.
    finding = _package()
    _scan(con, 1, finding, creds=True, fmt=_FMT.CYCLONEDX_JSON)
    _scan(con, 2, _plain(), creds=True, fmt=_FMT.TRIVY_JSON)
    assert sorted(
        (s.finding.advisory_id, s.scan_id)
        for s in repository.latest_findings(con)
    ) == [("CVE-2099-40001", "scan-1"), ("CVE-2099-40002", "scan-2")]
    # Once its own scanner stops reporting it, it is fixed and left out.
    _scan(con, 3, creds=True, fmt=_FMT.CYCLONEDX_JSON)
    assert _statuses(con, finding) == ["open", "fixed"]
    assert "CVE-2099-40001" not in {
        s.finding.advisory_id for s in repository.latest_findings(con)
    }


# --- first seen (OS-D16) ------------------------------------------------------


def test_first_seen_is_the_first_time_ever_after_a_reopening(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    _scan(con, 2, creds=True)
    _scan(con, 3, finding, creds=True)
    fid = str(identity.finding_id(*finding.natural_key))
    assert runs.first_seen(con, [fid]) == {fid: _T0 + _DAY}


def test_first_seen_leaves_out_findings_no_scan_reported(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    fid = str(identity.finding_id(*finding.natural_key))
    other = "00000000-0000-0000-0000-000000000001"
    assert runs.first_seen(con, [fid, other]) == {fid: _T0 + _DAY}
    assert runs.first_seen(con, []) == {}
