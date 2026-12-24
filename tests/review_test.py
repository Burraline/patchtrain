"""Tests for Coverage Review, manual close and assumed coverage (4.2)."""

import dataclasses
import datetime
import json

import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.services import coverage_review as review_service
from patchtrain.services import errors
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report
from patchtrain.store import db
from patchtrain.store import repository

_ASSET = "fqdn:host-001.example.test"
_DAY = datetime.timedelta(days=1)
_T0 = datetime.datetime(2026, 11, 1, 8, 0, tzinfo=datetime.timezone.utc)


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


def _asset():
    return records.AssetRecord(
        asset_id=_ASSET,
        asset_type=enums.AssetType.HOST,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn="host-001.example.test",
        ip_address=None,
        operating_system=None,
        first_seen=_T0,
        last_seen=_T0,
    )


def _package():
    return records.FindingRecord(
        asset_id=_ASSET,
        advisory_id="CVE-2099-40001",
        cve_id="CVE-2099-40001",
        package_key="openssl",
        raw_plugin_id="900001",
        title="Package finding",
        cvss_score=7.0,
        package_name="openssl",
        installed_version="1.0-1.el8",
    )


def _plain():
    return records.FindingRecord(
        asset_id=_ASSET,
        advisory_id="CVE-2099-40002",
        cve_id="CVE-2099-40002",
        package_key="900002",
        raw_plugin_id="900002",
        title="Non-package finding",
        cvss_score=5.0,
    )


def _fid(finding):
    return identity.finding_id(*finding.natural_key)


def _day(number):
    return _T0 + _DAY * number


def _scan(con, number, *findings, creds=None, assumed=False, policy="P1"):
    parsed = records.ParsedScan(
        scan_policy_name=policy,
        assets=(_asset(),),
        findings=tuple(findings),
        coverage=(records.AssetCoverage(_ASSET, creds),),
    )
    scan = records.ScanRecord(
        scan_id=f"scan-{number}",
        source_format=enums.SourceFormat.NESSUS_XML,
        source_filename="x.nessus",
        scan_policy_name=policy,
        ingested_at=_day(number),
        asset_count=1,
        finding_count=len(findings),
        coverage_assumed=assumed,
    )
    repository.save_scan(con, scan, parsed)


def _review(con, days_after, stale_days=30):
    return review_service.coverage_review(
        con, now=_day(days_after), stale_days=stale_days
    )


def test_review_lists_needs_review_findings_with_the_reason(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    _scan(con, 2, creds=False)
    (item,) = _review(con, 3).items
    assert item.finding_id == _fid(finding)
    assert item.status == enums.FindingStatus.NEEDS_REVIEW
    assert item.reason == enums.ClosureBlock.NO_CREDENTIALS.value
    assert item.days_unobserved == 2
    assert not item.stale


def test_review_leaves_out_open_fresh_and_fixed_findings(con):
    kept, closed = _package(), _plain()
    _scan(con, 1, kept, closed, creds=True)
    _scan(con, 2, kept, creds=True)
    assert not _review(con, 3).items


def test_stale_flags_findings_of_any_status_at_the_limit(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    assert not _review(con, 30).items
    (item,) = _review(con, 31).items
    assert item.stale
    assert item.status == enums.FindingStatus.OPEN
    assert item.days_unobserved == 30


def test_stale_days_option_changes_the_limit(con):
    _scan(con, 1, _package(), creds=True)
    assert len(_review(con, 8, stale_days=7).items) == 1
    assert not _review(con, 8, stale_days=10).items


def test_needs_review_stays_listed_and_marked_stale_after_the_limit(con):
    _scan(con, 1, _package(), creds=True)
    _scan(con, 2, creds=None)
    (item,) = _review(con, 40).items
    assert item.status == enums.FindingStatus.NEEDS_REVIEW
    assert item.stale


@pytest.mark.parametrize(
    "value",
    [0, -1, review_service.MAX_STALE_DAYS + 1, 10**30],
)
def test_stale_days_outside_the_range_is_refused(con, value):
    with pytest.raises(errors.UserError, match="between 1 and"):
        _review(con, 1, stale_days=value)


def test_the_largest_stale_days_is_accepted(con):
    longest = review_service.MAX_STALE_DAYS
    assert not _review(con, 1, stale_days=longest).items


def test_manual_close_records_actor_and_reason(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    _scan(con, 2, creds=None)
    review_service.close_finding(
        con,
        str(_fid(finding)),
        actor=" alice ",
        reason=" retired by hand ",
        now=_day(3),
    )
    rows = con.execute(
        "SELECT scan_id, status, installed_version, actor, reason"
        " FROM finding_history WHERE finding_id = ? ORDER BY observed_at",
        [str(_fid(finding))],
    ).fetchall()
    assert rows[-1] == (
        "scan-2",
        "fixed",
        "1.0-1.el8",
        "alice",
        "retired by hand",
    )
    assert len(rows) == 3
    assert not _review(con, 3).items
    assert repository.latest_findings(con) == []


def test_manual_close_applies_to_an_open_finding_once(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    args = (con, str(_fid(finding)))
    review_service.close_finding(*args, actor="a", reason="r", now=_day(2))
    with pytest.raises(errors.UserError, match="already fixed"):
        review_service.close_finding(*args, actor="a", reason="r", now=_day(3))


def test_a_later_scan_reopens_a_manually_closed_finding(con):
    finding = _package()
    _scan(con, 1, finding, creds=True)
    review_service.close_finding(
        con, str(_fid(finding)), actor="a", reason="r", now=_day(2)
    )
    _scan(con, 3, finding, creds=True)
    last = con.execute(
        "SELECT status FROM finding_history WHERE scan_id = 'scan-3'"
    ).fetchone()
    assert last == ("reopened",)
    assert len(repository.latest_findings(con)) == 1


# A fixed ID, not uuid4(): pytest-xdist workers must collect the same tests.
_ABSENT_ID = "00000000-0000-4000-8000-000000000000"


@pytest.mark.parametrize(
    "finding_id, actor, reason, message",
    [
        ("not-a-uuid", "a", "r", "not a finding ID"),
        (_ABSENT_ID, "a", "r", "no finding"),
        (_ABSENT_ID, "a", "  ", "actor and a reason"),
        (_ABSENT_ID, " ", "r", "actor and a reason"),
        # The actor is checked as unmerge checks it.
        (
            _ABSENT_ID,
            "k\u200bim",
            "r",
            r"^--actor \(default: the current user name\) must be plain text"
            r" of at most 100 characters$",
        ),
        (
            _ABSENT_ID,
            "\x1b[31mkim",
            "r",
            r"^--actor \(default: the current user name\) must be plain text",
        ),
        (
            _ABSENT_ID,
            "k" * 101,
            "r",
            r"^--actor \(default: the current user name\) must be plain text",
        ),
    ],
)
def test_close_refuses_bad_input(con, finding_id, actor, reason, message):
    with pytest.raises(errors.UserError, match=message):
        review_service.close_finding(
            con, finding_id, actor=actor, reason=reason, now=_day(1)
        )


def test_assumed_coverage_closure_is_marked_in_the_report(con):
    package, plain = _package(), _plain()
    _scan(con, 1, package, plain, creds=True)
    _scan(con, 2, creds=True, assumed=True)
    data = _review(con, 3)
    assert {c.finding_id for c in data.assumed_closures} == {_fid(package)}
    assert data.assumed_closures[0].scan_id == "scan-2"
    assert "Closed on assumed credentialed coverage" in review_service.render(
        data, report.ReportFormat.TABLE
    )


_LONG_NAME = "image:registry.example.test/team/payments/ledger-api:1.4.2"
_CUT_NAME = "image:regis…ayments/ledger-api:1.4.2"


def test_a_long_asset_name_keeps_its_end_in_the_review_table(con):
    # The end of `image:NAME:TAG` tells two tags apart.
    _scan(con, 1, _package(), creds=True)
    _scan(con, 2, creds=False)
    data = _review(con, 3)
    (item,) = data.items
    shown = dataclasses.replace(
        data, items=[dataclasses.replace(item, asset_id=_LONG_NAME)]
    )
    assert _CUT_NAME in review_service.render(shown, report.ReportFormat.TABLE)


def test_a_long_asset_name_keeps_its_end_in_the_assumed_closure_list(con):
    _scan(con, 1, _package(), creds=True)
    _scan(con, 2, creds=True, assumed=True)
    data = _review(con, 3)
    (closure,) = data.assumed_closures
    shown = dataclasses.replace(
        data,
        assumed_closures=[dataclasses.replace(closure, asset_id=_LONG_NAME)],
    )
    assert _CUT_NAME in review_service.render(shown, report.ReportFormat.TABLE)


def test_closure_on_a_real_scan_and_manual_closes_are_not_marked(con):
    package = _package()
    _scan(con, 1, package, creds=True)
    _scan(con, 2, creds=True)
    assert not _review(con, 3).assumed_closures
    other = _plain()
    _scan(con, 3, other, creds=True, assumed=True)
    review_service.close_finding(
        con, str(_fid(other)), actor="a", reason="r", now=_day(4)
    )
    assert not _review(con, 5).assumed_closures


def test_render_json_has_both_lists(con):
    _scan(con, 1, _package(), creds=True)
    _scan(con, 2, creds=None)
    document = json.loads(
        review_service.render(_review(con, 3), report.ReportFormat.JSON)
    )
    assert document["stale_days"] == 30
    assert document["needs_review"][0]["status"] == "needs_review"
    assert document["assumed_closures"] == []


def _ingest(con, tmp_path, name, text, day, **kwargs):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return ingest_service.ingest_file(con, path, now=_day(day), **kwargs)


def test_ingest_assume_credentialed_closes_and_marks_the_scan(tmp_path, con):
    first = _ingest(con, tmp_path, "a.csv", _FULL, 1)
    assert first.history.open == 2
    result = _ingest(
        con, tmp_path, "b.csv", _HOST_ONLY, 2, assume_credentialed=True
    )
    assert (result.history.fixed, result.history.needs_review) == (1, 1)
    assert con.execute(
        "SELECT coverage_assumed FROM scans ORDER BY ingested_at"
    ).fetchall() == [(False,), (True,)]
    (closure,) = _review(con, 3).assumed_closures
    assert closure.advisory_id == "CVE-2099-10001"


def test_csv_without_the_flag_never_closes_package_findings(tmp_path, con):
    _ingest(con, tmp_path, "a.csv", _FULL, 1)
    result = _ingest(con, tmp_path, "b.csv", _HOST_ONLY, 2)
    assert result.history.fixed == 0
    assert result.history.needs_review == 2


def test_assume_credentialed_does_not_override_an_explicit_no():
    parsed = records.ParsedScan(
        scan_policy_name=None,
        assets=(_asset(),),
        findings=(),
        coverage=(records.AssetCoverage(_ASSET, False),),
    )
    # pylint: disable-next=protected-access
    result = ingest_service._assume_credentialed(parsed)
    assert result.coverage == (records.AssetCoverage(_ASSET, False),)


_HEADER = (
    "Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,"
    "Synopsis,Description,Solution,See Also,Plugin Output\n"
)
_PACKAGE_ROW = (
    "900001,CVE-2099-10001,7.5,High,host-001.example.test,tcp,0,Example,s,d,"
    'u,,"Remote package installed : openssl-1.1.1k-9.el8.x86_64\n'
    'Should be                : openssl-1.1.1k-12.el8.x86_64\n"\n'
)
_PLAIN_ROW = (
    "900002,,5.0,Medium,host-001.example.test,tcp,443,Weak TLS,s,d,f,,\n"
    "900002,,5.0,Medium,host-001.example.test,tcp,8443,Weak TLS,s,d,f,,\n"
)
_FULL = _HEADER + _PACKAGE_ROW + _PLAIN_ROW
_HOST_ONLY = _HEADER + "900003,,,None,host-001.example.test,tcp,0,OS,s,d,,,\n"


def test_the_summary_says_one_finding_and_one_day(con):
    _scan(con, 1, _package(), creds=True)
    text = review_service.render(
        _review(con, 3, stale_days=1), report.ReportFormat.TABLE
    )
    assert "1 finding needs review. Stale: not observed for 1 day or more." in (
        text
    )


def test_the_summary_says_findings_and_days_for_other_counts(con):
    _scan(con, 1, _package(), _plain(), creds=True)
    text = review_service.render(
        _review(con, 3, stale_days=2), report.ReportFormat.TABLE
    )
    assert (
        "2 findings need review. Stale: not observed for 2 days or more."
        in (text)
    )
