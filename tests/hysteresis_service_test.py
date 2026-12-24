"""EPSS hysteresis through evaluate: the prior tier comes from the store."""

import dataclasses
import datetime
import json
import uuid

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import repository
from patchtrain.store import runs

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_HOUR = datetime.timedelta(hours=1)
_A = "fqdn:a.example.test"
_CVE = "CVE-2099-10002"  # EPSS 0.0499 in the sample: TRACK, rule 11.
_T = enums.PriorityTier


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    yield con, directory, tmp_path
    con.close()


def _finding():
    return records.FindingRecord(
        asset_id=_A,
        advisory_id=_CVE,
        cve_id=_CVE,
        package_key="900001",
        raw_plugin_id="900001",
        title="T",
        cvss_score=5.0,
    )


def _scan(con, number, *findings, hours=0):
    when = _T0 + hours * _HOUR
    asset = records.AssetRecord(
        asset_id=_A,
        asset_type=enums.AssetType.HOST,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn="a.example.test",
        ip_address=None,
        operating_system=None,
        first_seen=when,
        last_seen=when,
    )
    parsed = records.ParsedScan(
        "P1",
        (asset,),
        tuple(findings),
        coverage=(records.AssetCoverage(_A, True),),
    )
    scan = records.ScanRecord(
        f"scan-{number}",
        enums.SourceFormat.NESSUS_XML,
        "x",
        "P1",
        when,
        1,
        len(findings),
    )
    repository.save_scan(con, scan, parsed)


def _evaluate(env, hours, rules=None, **kwargs):
    con, directory, _ = env
    result = evaluate_service.evaluate(
        con,
        directory,
        now=_T0 + hours * _HOUR,
        fleet_rules_path=rules,
        **kwargs,
    )
    assert len(result.decisions) == 1
    return result.decisions[0]


def _pretend_yesterday_was(con, tier, rule):
    """Rewrites the stored prior decision, as if EPSS had been higher."""
    con.execute(
        "UPDATE decisions SET priority_tier = ?, priority_rule = ?",
        [tier.value, rule],
    )


def test_the_first_run_is_not_held_and_a_held_tier_is_stored(env):
    con, _, _ = env
    _scan(con, 1, _finding())
    first = _evaluate(env, 1)
    assert (first.priority_tier, first.priority_rule) == (_T.TRACK, 11)
    assert not first.hysteresis_held
    _pretend_yesterday_was(con, _T.ACT_SOON, 9)  # EPSS was 0.0501.
    second = _evaluate(env, 2)
    assert (second.priority_tier, second.priority_rule) == (_T.ACT_SOON, 9)
    assert second.hysteresis_held
    assert "held: today's EPSS gives rule 11, TRACK" in second.rationale
    stored = con.execute(
        "SELECT priority_tier, hysteresis_held FROM decisions"
        " ORDER BY (SELECT started_at FROM evaluation_runs e"
        " WHERE e.run_id = decisions.run_id) DESC LIMIT 1"
    ).fetchone()
    assert stored == ("ACT_SOON", True)
    # The hold carries on: the next run reads the held decision as its prior.
    assert _evaluate(env, 3).hysteresis_held


def test_dry_run_gives_the_same_answer_and_writes_nothing(env):
    con, _, _ = env
    _scan(con, 1, _finding())
    _evaluate(env, 1)
    _pretend_yesterday_was(con, _T.ACT_SOON, 9)
    dry = _evaluate(env, 2, dry_run=True)
    assert con.execute("SELECT count(*) FROM decisions").fetchone() == (1,)
    real = _evaluate(env, 2)
    assert (dry.priority_tier, dry.hysteresis_held) == (
        real.priority_tier,
        real.hysteresis_held,
    )


def test_the_margin_comes_from_the_fleet_rules(env, tmp_path):
    con, _, _ = env
    _scan(con, 1, _finding())
    _evaluate(env, 1)
    _pretend_yesterday_was(con, _T.ACT_SOON, 9)
    off = tmp_path / "off.yaml"
    off.write_text("policy:\n  epss_hysteresis: 0\n")
    assert not _evaluate(env, 2, rules=off).hysteresis_held
    wide = tmp_path / "wide.yaml"
    wide.write_text("policy:\n  epss_hysteresis: 0.05\n")
    _pretend_yesterday_was(con, _T.ACT_SOON, 9)
    assert _evaluate(env, 3, rules=wide).hysteresis_held


def test_a_prior_from_before_a_reopen_is_not_held(env):
    con, _, _ = env
    _scan(con, 1, _finding(), hours=0)
    _evaluate(env, 1)
    _pretend_yesterday_was(con, _T.ACT_SOON, 9)
    _scan(con, 2, hours=10)  # Fixed.
    _scan(con, 3, _finding(), hours=100)  # Reopened.
    decision = _evaluate(env, 110)
    assert (decision.priority_tier, decision.hysteresis_held) == (
        _T.TRACK,
        False,
    )


def test_prior_tiers_follow_the_merge_chain_and_take_the_strictest(env):
    con, _, _ = env
    legacy = _finding()
    other = records.FindingRecord(
        _A, "CVE-2099-10003", "CVE-2099-10003", "900002", "900002", "T", 5.0
    )
    _scan(con, 1, legacy, other)
    evaluate_service.evaluate(con, env[1], now=_T0 + _HOUR)
    legacy_id = str(identity.finding_id(*legacy.natural_key))
    other_id = str(identity.finding_id(*other.natural_key))
    con.execute(
        "INSERT INTO finding_merges VALUES (?, ?)", [legacy_id, other_id]
    )
    priors = runs.prior_tiers(con)
    assert priors[legacy_id] == priors[other_id]
    # CVE-2099-10003 (EPSS 0.10) is ACT_SOON, stricter than TRACK.
    assert priors[other_id].tier == _T.ACT_SOON
    assert uuid.UUID(legacy_id) and priors[legacy_id].decided_at == _T0 + _HOUR


def test_a_held_finding_is_marked_in_the_report_table_and_json(env):
    con, _, _ = env
    _scan(con, 1, _finding())
    _evaluate(env, 1)
    fresh = report_service.render(
        report_service.stored_report(con), report_service.ReportFormat.TABLE
    )
    assert "HELD" not in fresh
    _pretend_yesterday_was(con, _T.ACT_SOON, 9)
    result = evaluate_service.evaluate(
        con, env[1], now=_T0 + 2 * _HOUR, dry_run=True
    )
    data = report_service.ReportData(result.run, result.rows, stored=False)
    assert result.rows[0].hysteresis_held
    table = report_service.render(data, report_service.ReportFormat.TABLE)
    assert "ACT_SOON HELD" in table
    assert "9 (now 11)" in table  # The held rule, and today's.
    document = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )
    assert document["findings"][0]["hysteresis_held"] is True
    assert (
        document["findings"][0]["rule"],
        document["findings"][0]["rule_today"],
    ) == (9, 11)
    _evaluate(env, 2)  # Stored run: the marker survives the round trip.
    stored = report_service.stored_report(con)
    assert stored.rows[0].hysteresis_held
    assert "ACT_SOON HELD" in report_service.render(
        stored, report_service.ReportFormat.TABLE
    )
    assert "9 (now 11)" in report_service.render(
        stored, report_service.ReportFormat.TABLE
    )


def test_a_row_that_is_not_held_shows_one_rule(env):
    con, _, _ = env
    _scan(con, 1, _finding())
    _evaluate(env, 1)
    stored = report_service.stored_report(con)
    row = stored.rows[0]
    assert not row.hysteresis_held
    assert report_service.held_rule(row) is None
    table = report_service.render(stored, report_service.ReportFormat.TABLE)
    assert "(now" not in table
    document = json.loads(
        report_service.render(stored, report_service.ReportFormat.JSON)
    )
    assert document["findings"][0]["rule_today"] is None


def test_held_rule_reads_only_a_held_row_with_the_note(env):
    con, _, _ = env
    _scan(con, 1, _finding())
    _evaluate(env, 1)
    row = report_service.stored_report(con).rows[0]
    held = dataclasses.replace(
        row,
        hysteresis_held=True,
        rationale="rule 9: x (held: today's EPSS gives rule 11, TRACK); y",
    )
    assert report_service.held_rule(held) == 11
    no_note = dataclasses.replace(held, rationale="rule 9: x; y")
    assert report_service.held_rule(no_note) is None
    not_held = dataclasses.replace(held, hysteresis_held=False)
    assert report_service.held_rule(not_held) is None
    # Rule numbers are 1 to 16: a longer number is not read.
    long = dataclasses.replace(
        held, rationale="held: today's EPSS gives rule 99999999999999999999"
    )
    assert report_service.held_rule(long) is None
