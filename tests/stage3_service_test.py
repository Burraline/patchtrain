"""Stage 3 through the services: queues, SLA clocks across runs."""

import dataclasses
import datetime

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import repository
from patchtrain.store import runs

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_HOUR = datetime.timedelta(hours=1)
_ASSET = "fqdn:a.example.test"
_KEV = "CVE-2099-10001"  # In the sample KEV file: ACT_NOW, 48 h.


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    yield con, directory
    con.close()


def _finding(cve=_KEV):
    return records.FindingRecord(
        asset_id=_ASSET,
        advisory_id=cve,
        cve_id=cve,
        package_key="900001",
        raw_plugin_id="900001",
        title="T",
        cvss_score=9.0,
    )


def _scan(con, number, *findings, hours):
    when = _T0 + hours * _HOUR
    asset = records.AssetRecord(
        asset_id=_ASSET,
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
        coverage=(records.AssetCoverage(_ASSET, True),),
    )
    scan = records.ScanRecord(
        f"scan-{number}",
        enums.SourceFormat.NESSUS_XML,
        "x.nessus",
        "P1",
        when,
        1,
        len(findings),
    )
    repository.save_scan(con, scan, parsed)


def _evaluate(env, hours, **kwargs):
    con, directory = env
    result = evaluate_service.evaluate(
        con, directory, now=_T0 + hours * _HOUR, **kwargs
    )
    return result.decisions


def _one(decisions):
    assert len(decisions) == 1
    return decisions[0]


def test_first_evaluation_fills_queue_and_sla(env):
    con, _ = env
    _scan(con, 1, _finding(), hours=0)
    decision = _one(_evaluate(env, 1))
    assert decision.primary_queue == enums.PrimaryQueue.TRIAGE_REVIEW
    assert decision.sla_hours == 48
    assert decision.sla_due_at == _T0 + 49 * _HOUR
    assert not decision.prior_sla_breached
    assert "action ACT_NOW x UNKNOWN -> TRIAGE_REVIEW" in decision.rationale
    assert decision.remediation_key == "unknown:unknown:cve-2099-10001:none"


def test_stored_row_holds_the_clock_columns(env):
    con, _ = env
    _scan(con, 1, _finding(), hours=0)
    _evaluate(env, 1)
    row = con.execute(
        "SELECT primary_queue, sla_hours, sla_due_at, prior_sla_breached"
        " FROM decisions"
    ).fetchone()
    assert row == (
        "TRIAGE_REVIEW",
        48,
        (_T0 + 49 * _HOUR).replace(tzinfo=None),
        False,
    )


def test_a_rescan_and_a_second_run_do_not_restart_the_clock(env):
    con, _ = env
    _scan(con, 1, _finding(), hours=0)
    first = _one(_evaluate(env, 1))
    _scan(con, 2, _finding(), hours=10)  # The same finding, seen again.
    second = _one(_evaluate(env, 20))
    third = _one(_evaluate(env, 30))
    assert first.sla_due_at == second.sla_due_at == third.sla_due_at


def test_a_breach_stays_flagged_while_the_finding_is_open(env):
    con, _ = env
    _scan(con, 1, _finding(), hours=0)
    _evaluate(env, 1)  # Due at hour 49.
    on_time = _one(_evaluate(env, 40))
    assert on_time.sla_due_at == _T0 + 49 * _HOUR
    assert not on_time.prior_sla_breached
    late = _one(_evaluate(env, 60))
    assert late.sla_due_at == _T0 + 49 * _HOUR
    assert late.prior_sla_breached
    assert _one(_evaluate(env, 90)).prior_sla_breached


def test_a_fixed_finding_stops_its_clock_and_a_reopen_restarts_it(env):
    con, _ = env
    _scan(con, 1, _finding(), hours=0)
    first = _one(_evaluate(env, 1))
    _scan(con, 2, hours=10)  # A credentialed scan no longer reports it.
    assert not _evaluate(env, 20)  # Nothing open: no decision, no clock.
    _scan(con, 3, _finding(), hours=100)  # It is back.
    reopened = _one(_evaluate(env, 110))
    assert reopened.sla_due_at == _T0 + 158 * _HOUR != first.sla_due_at
    assert not reopened.prior_sla_breached
    # Evaluating again does not restart it a second time.
    assert _one(_evaluate(env, 120)).sla_due_at == reopened.sla_due_at


def test_a_second_scan_before_the_next_run_does_not_hide_a_reopen(env):
    con, _ = env
    _scan(con, 1, _finding(), hours=0)
    _evaluate(env, 1)  # Due at hour 49.
    _scan(con, 2, hours=10)  # Fixed.
    _scan(con, 3, _finding(), hours=100)  # Reopened.
    _scan(
        con, 4, _finding(), hours=110
    )  # Open again: the latest row is "open".
    decision = _one(_evaluate(env, 112))
    assert decision.sla_due_at == _T0 + 160 * _HOUR
    assert not decision.prior_sla_breached
    assert _one(_evaluate(env, 130)).sla_due_at == decision.sla_due_at


def test_a_reopen_older_than_the_baseline_does_not_restart_the_clock(env):
    con, _ = env
    _scan(con, 1, _finding(), hours=0)
    _evaluate(env, 1)
    _scan(con, 2, hours=10)
    _scan(con, 3, _finding(), hours=100)  # Reopened.
    seen = _one(_evaluate(env, 105))  # This run starts the new clock.
    _scan(con, 4, _finding(), hours=110)
    later = _one(_evaluate(env, 120))
    assert seen.sla_due_at == later.sla_due_at == _T0 + 153 * _HOUR


def test_merge_chain_ties_on_the_due_date_take_the_smaller_hours(env):
    con, _ = env
    legacy = dataclasses.replace(_finding("CVE-2099-10001"), package_key="2")
    canonical = _finding("CVE-2099-10003")
    _scan(con, 1, legacy, canonical, hours=0)
    _evaluate(env, 1)
    legacy_id = str(identity.finding_id(*legacy.natural_key))
    canonical_id = str(identity.finding_id(*canonical.natural_key))
    due = (_T0 + 50 * _HOUR).replace(tzinfo=None)
    con.execute("UPDATE decisions SET sla_due_at = ?", [due])
    con.execute(
        "INSERT INTO finding_merges VALUES (?, ?)", [legacy_id, canonical_id]
    )
    for _ in range(3):  # Same answer however the rows come back.
        assert runs.baselines(con)[canonical_id].sla_hours == 48


def test_a_dry_run_matches_and_changes_no_baseline(env):
    con, _ = env
    _scan(con, 1, _finding(), hours=0)
    dry = _one(_evaluate(env, 1, dry_run=True))
    assert con.execute("SELECT count(*) FROM decisions").fetchone() == (0,)
    real = _one(_evaluate(env, 1))
    assert dry.sla_due_at == real.sla_due_at
    assert dry.rationale == real.rationale


def test_baseline_follows_the_merge_chain(env):
    """A merged finding keeps the earliest clock in its chain (design 4.1)."""
    con, _ = env
    legacy, canonical = _finding("CVE-2099-10001"), _finding("CVE-2099-10003")
    legacy = dataclasses.replace(legacy, package_key="900002")
    _scan(con, 1, legacy, canonical, hours=0)
    first = {str(d.finding_id): d for d in _evaluate(env, 1)}
    legacy_id = str(identity.finding_id(*legacy.natural_key))
    canonical_id = str(identity.finding_id(*canonical.natural_key))
    con.execute(
        "INSERT INTO finding_merges VALUES (?, ?)", [legacy_id, canonical_id]
    )
    baselines = runs.baselines(con)
    earliest = min(d.sla_due_at for d in first.values())
    assert baselines[canonical_id].sla_due_at == earliest
    assert baselines[legacy_id].sla_due_at == earliest
    assert baselines[canonical_id].sla_hours == 48  # The earliest one's hours.
