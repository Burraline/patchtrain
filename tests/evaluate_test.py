"""Tests for decisions, run storage, and the evaluate service."""

import dataclasses
import datetime
import hashlib
import json
import pathlib

import duckdb
import pytest

import feed_fakes

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import identity
from patchtrain.domain import ranking
from patchtrain.domain import records
from patchtrain.ingest import nessus_xml
from patchtrain.policy import domain as remediation_domain
from patchtrain.policy import evaluation
from patchtrain.policy import lifecycle
from patchtrain.policy import priority
from patchtrain.policy import sla
from patchtrain.services import coverage_review
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import repository
from patchtrain.store import runs

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 24, 8, 15, tzinfo=datetime.timezone.utc)
_T = enums.PriorityTier


def _finding(cve="CVE-2099-1", cvss=None, advisory=None):
    finding = records.FindingRecord(
        asset_id="fqdn:a.example.test",
        advisory_id=advisory or cve or "NESSUS-1",
        cve_id=cve,
        package_key="1",
        raw_plugin_id="1",
        title="T",
        cvss_score=cvss,
    )
    return records.StoredFinding(
        identity.finding_id(*finding.natural_key), "scan-1", finding
    )


_UNKNOWN = fleet.FleetContext()
_STAGE1 = lifecycle.Result(
    enums.LifecycleState.UNKNOWN, enums.LifecycleReason.NOT_RPM
)
_CLOCK = sla.Clock(_NOW)


# --- policy: decide ------------------------------------------------------


def test_decide_kev_finding():
    d = evaluation.decide(
        _finding(),
        run_id="run-1",
        kev_ids={"CVE-2099-1"},
        epss_scores={},
        context=_UNKNOWN,
        stage1=_STAGE1,
        clock=_CLOCK,
        finding_root_id="root",
        exceptions=(),
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    assert (d.priority_tier, d.priority_rule) == (_T.ACT_NOW, 1)
    assert d.evaluated_kev and d.evaluated_epss is None
    assert d.rationale.startswith("rule 1: ")


@pytest.mark.parametrize(
    "epss, tier, rule",
    [
        (0.0499, _T.TRACK, 11),
        (0.05, _T.ACT_SOON, 9),
        (0.0999, _T.ACT_SOON, 9),
        (0.10, _T.ACT_SOON, 6),
        (0.50, _T.ACT_NOW, 5),
    ],
)
def test_decide_epss_boundaries_with_unknown_context(epss, tier, rule):
    d = evaluation.decide(
        _finding(),
        run_id="r",
        kev_ids=set(),
        epss_scores={"CVE-2099-1": epss},
        context=_UNKNOWN,
        stage1=_STAGE1,
        clock=_CLOCK,
        finding_root_id="root",
        exceptions=(),
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    assert (d.priority_tier, d.priority_rule) == (tier, rule)


def test_decide_without_cve_uses_cvss_or_is_unscored():
    scored = evaluation.decide(
        _finding(cve=None, cvss=9.5),
        run_id="r",
        kev_ids=set(),
        epss_scores={},
        context=_UNKNOWN,
        stage1=_STAGE1,
        clock=_CLOCK,
        finding_root_id="root",
        exceptions=(),
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    assert (scored.priority_tier, scored.priority_rule) == (_T.ACT_SOON, 13)
    unscored = evaluation.decide(
        _finding(cve=None),
        run_id="r",
        kev_ids=set(),
        epss_scores={},
        context=_UNKNOWN,
        stage1=_STAGE1,
        clock=_CLOCK,
        finding_root_id="root",
        exceptions=(),
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    assert unscored.priority_tier == _T.UNSCORED


def test_decide_placeholders_and_unknown_context():
    d = evaluation.decide(
        _finding(),
        run_id="r",
        kev_ids=set(),
        epss_scores={},
        context=_UNKNOWN,
        stage1=_STAGE1,
        clock=_CLOCK,
        finding_root_id="root",
        exceptions=(),
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    assert d.lifecycle_state == enums.LifecycleState.UNKNOWN
    assert d.primary_queue == enums.PrimaryQueue.TRIAGE_REVIEW
    assert not d.requires_compensating_control
    assert not d.asset_eol_warning
    assert d.decided_on_unknown_context
    assert (d.evaluated_env, d.evaluated_exposure, d.evaluated_owner) == (
        enums.Environment.UNKNOWN,
        enums.Exposure.UNKNOWN,
        "unknown",
    )
    assert d.remediation_key == "unknown:unknown:cve-2099-1:none"


def test_decision_ids_are_deterministic_per_run_and_finding():
    item = _finding()
    a = evaluation.decide(
        item,
        run_id="r1",
        kev_ids=set(),
        epss_scores={},
        context=_UNKNOWN,
        stage1=_STAGE1,
        clock=_CLOCK,
        finding_root_id="root",
        exceptions=(),
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    b = evaluation.decide(
        item,
        run_id="r1",
        kev_ids=set(),
        epss_scores={},
        context=_UNKNOWN,
        stage1=_STAGE1,
        clock=_CLOCK,
        finding_root_id="root",
        exceptions=(),
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    c = evaluation.decide(
        item,
        run_id="r2",
        kev_ids=set(),
        epss_scores={},
        context=_UNKNOWN,
        stage1=_STAGE1,
        clock=_CLOCK,
        finding_root_id="root",
        exceptions=(),
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    assert a.decision_id == b.decision_id != c.decision_id


def test_describe_rule():
    assert "KEV" in priority.describe_rule(1)
    with pytest.raises(ValueError):
        priority.describe_rule(99)


def test_report_sort_key_orders_by_tier_then_epss_then_names():
    def row(tier, epss, advisory="A", asset="x", package="p"):
        return records.ReportRow(
            identity.finding_id(asset, advisory, "p"),
            tier,
            1,
            advisory,
            None,
            asset,
            package,
            False,
            epss,
            None,
        )

    rows = [
        row(_T.TRACK, 0.9),
        row(_T.ACT_NOW, 0.1, "B"),
        row(_T.ACT_NOW, 0.5, "C"),
        row(_T.ACT_NOW, None, "A"),
        row(_T.UNSCORED, None),
    ]
    ordered = sorted(rows, key=ranking.report_sort_key)
    assert [(r.priority_tier, r.epss) for r in ordered] == [
        (_T.ACT_NOW, 0.5),
        (_T.ACT_NOW, 0.1),
        (_T.ACT_NOW, None),
        (_T.UNSCORED, None),
        (_T.TRACK, 0.9),
    ]


# --- service -------------------------------------------------------------


_Fetcher = feed_fakes.Fetcher


def _ingest(con, name, scan_id, when):
    with (_FIXTURES / "nessus" / name).open("rb") as stream:
        parsed = nessus_xml.parse(stream, observed_at=when)
    scan = records.ScanRecord(
        scan_id,
        enums.SourceFormat.NESSUS_XML,
        name,
        parsed.scan_policy_name,
        when,
        len(parsed.assets),
        len(parsed.findings),
    )
    repository.save_scan(con, scan, parsed)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    yield con, directory
    con.close()


def _ready(env):
    con, directory = env
    _ingest(con, "minimal.nessus", "scan-min", _T0)
    feed_service.sync_feeds(con, directory, now=_T0, fetcher=_Fetcher())
    return con, directory


def _by_key(result):
    return {(r.asset_id, r.advisory_id): r for r in result.rows}


def test_evaluate_classifies_fixture_findings(env):
    con, directory = _ready(env)
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="run-test"
    )
    rows = _by_key(result)
    host, ip = "fqdn:host-001.example.test", "ip:192.0.2.20"
    expected = {
        (host, "CVE-2099-10001"): (_T.ACT_NOW, 1, True),
        (host, "CVE-2099-10002"): (_T.TRACK, 11, False),
        # No EPSS, CVSS below 7.0: triage, not DEFER.
        (host, "NESSUS-900002"): (_T.UNSCORED, 15, False),
        (ip, "CVE-2099-10001"): (_T.ACT_NOW, 1, True),
        (ip, "CVE-2099-10003"): (_T.ACT_SOON, 6, False),
    }
    assert {
        k: (r.priority_tier, r.priority_rule, r.kev) for k, r in rows.items()
    } == expected
    assert result.stored and result.run.run_id == "run-test"
    assert result.run.rule_version == priority.RULE_VERSION
    assert result.run.fleet_rules_hash == "none"
    assert result.run.started_at == _NOW
    assert result.run.included_scan_ids == ("scan-min",)
    # KEV, EPSS, Red Hat, endoflife.date, and the two Amazon Linux, the
    # Debian and the Alpine snapshots a default sync downloads.
    assert len(result.run.feed_snapshot_ids) == 8


def test_rows_are_sorted_for_display(env):
    con, directory = _ready(env)
    result = evaluate_service.evaluate(con, directory, now=_NOW)
    keys = [ranking.report_sort_key(r) for r in result.rows]
    assert keys == sorted(keys)
    assert result.rows[0].priority_tier == _T.ACT_NOW


def test_evaluate_stores_run_and_decisions(env):
    con, directory = _ready(env)
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="run-test"
    )
    count = con.execute("SELECT count(*) FROM decisions").fetchone()[0]
    assert count == len(result.decisions) == 5
    assert runs.latest_run(con) == result.run
    stored_rows = runs.report_rows(con, "run-test")
    assert sorted(stored_rows, key=ranking.report_sort_key) == result.rows


def test_dry_run_writes_nothing(env):
    con, directory = _ready(env)
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    assert not result.stored and len(result.rows) == 5
    assert (
        con.execute("SELECT count(*) FROM evaluation_runs").fetchone()[0] == 0
    )
    assert con.execute("SELECT count(*) FROM decisions").fetchone()[0] == 0


def test_repeat_evaluation_creates_a_new_run(env):
    con, directory = _ready(env)
    first = evaluate_service.evaluate(con, directory, now=_NOW)
    second = evaluate_service.evaluate(
        con, directory, now=_NOW + datetime.timedelta(hours=1)
    )
    assert first.run.run_id != second.run.run_id
    assert (
        con.execute("SELECT count(*) FROM evaluation_runs").fetchone()[0] == 2
    )
    assert [r.priority_tier for r in first.rows] == [
        r.priority_tier for r in second.rows
    ]
    assert runs.latest_run(con).run_id == second.run.run_id


def test_no_cve_no_score_finding_is_unscored(env):
    con, directory = env
    _ingest(con, "no_policy.nessus", "scan-np", _T0)
    feed_service.sync_feeds(con, directory, now=_T0, fetcher=_Fetcher())
    result = evaluate_service.evaluate(con, directory, now=_NOW)
    assert [r.priority_tier for r in result.rows] == [_T.UNSCORED]


def test_missing_snapshots_say_to_sync(env):
    con, directory = env
    _ingest(con, "minimal.nessus", "scan-min", _T0)
    with pytest.raises(feed_service.MissingSnapshotError, match="sync-feeds"):
        evaluate_service.evaluate(con, directory, now=_NOW)


def test_nothing_ingested_says_to_ingest(env):
    con, directory = env
    feed_service.sync_feeds(con, directory, now=_T0, fetcher=_Fetcher())
    with pytest.raises(
        evaluate_service.NothingToEvaluateError,
        match="^no findings stored; ingest a scan first$",
    ):
        evaluate_service.evaluate(con, directory, now=_NOW)


def test_an_all_fixed_fleet_writes_an_empty_run(env):
    con, directory = _ready(env)
    stored = repository.latest_findings(con)
    assert stored
    for item in stored:
        coverage_review.close_finding(
            con,
            str(item.finding_id),
            actor="alice",
            reason="patched",
            now=_NOW,
        )
    assert not repository.latest_findings(con)
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="run-clean"
    )
    assert (len(result.decisions), len(result.rows)) == (0, 0)
    assert runs.latest_run(con).run_id == "run-clean"
    assert con.execute(
        "SELECT count(*) FROM decisions WHERE run_id = 'run-clean'"
    ).fetchone() == (0,)


def test_failed_save_leaves_no_partial_run(env):
    con, directory = _ready(env)
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, dry_run=True, run_id="run-x"
    )
    bad = dataclasses.replace(
        result.decisions[0], finding_id=identity.finding_id("ghost", "a", "b")
    )
    with pytest.raises(Exception):
        runs.save_run(con, result.run, [bad])
    assert (
        con.execute("SELECT count(*) FROM evaluation_runs").fetchone()[0] == 0
    )


def test_latest_run_is_none_before_any_run(env):
    assert runs.latest_run(env[0]) is None


def test_new_run_ids_look_right_and_differ():
    a, b = evaluate_service.new_run_id(), evaluate_service.new_run_id()
    assert a.startswith("run-") and len(a) == 12 and a != b


def test_readonly_connection_supports_a_dry_run(tmp_path):
    path = tmp_path / "vr.duckdb"
    directory = tmp_path / "vr.duckdb.snapshots"
    con = db.connect(path)
    _ingest(con, "minimal.nessus", "scan-min", _T0)
    feed_service.sync_feeds(con, directory, now=_T0, fetcher=_Fetcher())
    con.close()
    readonly = db.connect_readonly(path)
    try:
        result = evaluate_service.evaluate(
            readonly, directory, now=_NOW, dry_run=True
        )
        assert len(result.rows) == 5
    finally:
        readonly.close()


def test_readonly_open_rejects_an_outdated_schema(tmp_path):
    path = tmp_path / "old.duckdb"
    duckdb.connect(str(path)).close()  # An empty database: no migrations.
    with pytest.raises(db.SchemaOutOfDateError):
        db.connect_readonly(path)


# --- fleet rules ---------------------------------------------------------

_FLEET = """
exposure_rules:
  - cidr: 192.0.2.0/24
    exposure: internal
environment_rules:
  - hostname_regex: "^host-"
    environment: production
asset_ownership_rules:
  - name: Hosts
    match_hostname: "^host-001"
    owner: host-team
"""


def test_evaluate_freezes_fleet_context_and_records_the_file_hash(
    env, tmp_path
):
    con, directory = _ready(env)
    rules = tmp_path / "fleet_rules.yaml"
    rules.write_text(_FLEET)
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, fleet_rules_path=rules
    )
    assert (
        result.run.fleet_rules_hash
        == hashlib.sha256(rules.read_bytes()).hexdigest()
    )
    stored = {
        row[0]: row[1:]
        for row in con.execute(
            "SELECT f.asset_id, d.evaluated_env, d.evaluated_exposure,"
            " d.evaluated_owner, d.decided_on_unknown_context"
            " FROM decisions d JOIN findings f USING (finding_id)"
        ).fetchall()
    }
    assert stored["fqdn:host-001.example.test"] == (
        "production",
        "internal",
        "host-team",
        False,
    )
    assert stored["ip:192.0.2.20"] == ("unknown", "internal", "unknown", True)
    assert (
        con.execute("SELECT fleet_rules_hash FROM evaluation_runs").fetchone()[
            0
        ]
        == result.run.fleet_rules_hash
    )


def test_loaded_rules_are_used_without_reading_the_file_again(env, tmp_path):
    con, directory = _ready(env)
    rules = tmp_path / "fleet_rules.yaml"
    rules.write_text(_FLEET)
    loaded = fleet_rules.load(rules)
    rules.unlink()  # A second read would raise FleetRulesError.
    result = evaluate_service.evaluate(
        con,
        directory,
        now=_NOW,
        fleet_rules_path=rules,
        loaded_rules=loaded,
    )
    assert result.run.fleet_rules_hash == loaded.file_hash


def test_fully_known_context_clears_the_unknown_flag(env, tmp_path):
    con, directory = _ready(env)
    rules = tmp_path / "fleet_rules.yaml"
    rules.write_text(
        "defaults:\n  environment: production\n  exposure: internal\n"
        "asset_ownership_rules:\n  - name: All\n    owner: ops\n"
        "    match_hostname: '.'\n"
        "asset_overrides:\n  - ip_address: 192.0.2.20\n    owner: ops\n"
    )
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, fleet_rules_path=rules
    )
    assert not any(d.decided_on_unknown_context for d in result.decisions)


def test_bad_fleet_rules_stop_evaluation_before_anything_is_written(
    env, tmp_path
):
    con, directory = _ready(env)
    rules = tmp_path / "fleet_rules.yaml"
    rules.write_text("exposure_rules: [oops]\n")
    with pytest.raises(fleet_rules.FleetRulesError):
        evaluate_service.evaluate(
            con, directory, now=_NOW, fleet_rules_path=rules
        )
    assert (
        con.execute("SELECT count(*) FROM evaluation_runs").fetchone()[0] == 0
    )


def test_rows_of_one_advisory_and_asset_sort_by_package_and_show_it():
    """Two plugins reporting one CVE on one host are separate findings."""

    def row(package):
        return records.ReportRow(
            identity.finding_id("a", "CVE-2099-1", package),
            _T.TRACK,
            11,
            "CVE-2099-1",
            "same title",
            "fqdn:host-002.example.test",
            package,
            False,
            0.01,
            5.0,
        )

    rows = sorted([row("900010"), row("900009")], key=ranking.report_sort_key)
    assert [r.package_key for r in rows] == ["900009", "900010"]
    run = records.EvaluationRun("r", _NOW, "0.1a", "none", ("s",), ("snap",))
    data = report_service.ReportData(run, rows, stored=True)
    table = report_service.render(data, report_service.ReportFormat.TABLE)
    header, first, second = table.splitlines()[:3]
    assert "PACKAGE" in header
    assert "900009" in first and "900010" in second
    document = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )
    assert [f["package"] for f in document["findings"]] == ["900009", "900010"]
    assert "priority rules 0.1a" in table


def test_the_fleet_rules_warning_only_shows_for_a_run_without_rules():
    def warnings(fleet_hash):
        run = records.EvaluationRun("r", _NOW, "0.1a", fleet_hash, (), ())
        data = report_service.ReportData(run, [], stored=True)
        document = json.loads(
            report_service.render(data, report_service.ReportFormat.JSON)
        )
        assert not any("No fleet rules" in c for c in document["credits"])
        return [w["code"] for w in document["warnings"]]

    assert warnings("none") == ["NO_FLEET_RULES"]
    assert not warnings("ab" * 32)
