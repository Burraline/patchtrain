"""Tests for the command line: smoke tests and the end-to-end golden run.

The golden test ingests synthetic fixtures, loads synthetic feed data (no
network), evaluates, and compares the JSON report with a committed file.
"""

import datetime
import hashlib
import json
import pathlib
import time
import tomllib
from importlib import metadata

import feed_fakes
import pytest
from typer import testing

import patchtrain
from patchtrain import cli
from patchtrain.domain import text as domain_text
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.store import db

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_FIXED_NOW = datetime.datetime(
    2099, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc
)
_runner = testing.CliRunner()


_fake_fetcher = feed_fakes.Fetcher()


@pytest.fixture(name="env")
def _env(tmp_path, monkeypatch):
    """A temporary database, fixed time and run ID, and no network."""
    monkeypatch.setattr(cli, "_now", lambda: _FIXED_NOW)
    monkeypatch.setattr(evaluate_service, "new_run_id", lambda: "run-golden")
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: _fake_fetcher)
    return tmp_path / "vr.duckdb"


def _run(path, *args):
    return _runner.invoke(cli.app, ["--db", str(path), *args])


def _nessus(name):
    return str(_FIXTURES / "nessus" / name)


# --- smoke tests -----------------------------------------------------------


def test_version():
    result = _runner.invoke(cli.app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == patchtrain.__version__


def test_the_version_has_one_source():
    # The command prints the installed metadata, which is built
    # from pyproject.toml; there is no second copy to forget.
    project = tomllib.loads(
        (pathlib.Path(__file__).parents[1] / "pyproject.toml").read_text()
    )
    assert (
        patchtrain.__version__
        == metadata.version("patchtrain")
        == project["project"]["version"]
    )


def test_priority_kev_unknown_exposure_non_production():
    result = _runner.invoke(
        cli.app, ["priority", "--kev", "--environment", "non-production"]
    )
    assert result.exit_code == 0
    assert result.stdout.strip() == "ACT_NOW (rule 3)"


def test_priority_rejects_unknown_exposure_value():
    result = _runner.invoke(cli.app, ["priority", "--exposure", "moon"])
    assert result.exit_code != 0


def test_init_db(env):
    result = _run(env, "init-db")
    assert result.exit_code == 0
    assert f"{len(db.load_migrations())} migration(s) applied" in result.stdout


def test_db_option_can_come_from_the_environment(env, monkeypatch):
    monkeypatch.setenv("PATCHTRAIN_DB", str(env))
    result = _runner.invoke(cli.app, ["init-db"])
    assert result.exit_code == 0 and str(env) in result.stdout


# --- command behavior --------------------------------------------------------


def test_ingest_reports_counts_and_repeat_is_a_no_op(env):
    first = _run(env, "ingest", _nessus("minimal.nessus"))
    assert first.exit_code == 0
    assert "2 hosts, 5 findings, 1 informational item skipped" in first.stdout
    again = _run(env, "ingest", _nessus("minimal.nessus"))
    assert again.exit_code == 0
    assert again.stdout.startswith("Already ingested scan-")


@pytest.mark.parametrize(
    "name, message",
    [
        ("malformed.nessus", "not well-formed"),
        ("external_entity.nessus", "unsafe"),
        ("not_nessus.xml", "not a Nessus"),
    ],
)
def test_ingest_failures_exit_1_with_a_message_and_no_traceback(
    env, name, message
):
    result = _run(env, "ingest", _nessus(name))
    assert result.exit_code == 1
    assert message in result.stderr
    assert "Traceback" not in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


def test_ingest_missing_file_and_size_limit(env):
    missing = _run(env, "ingest", str(env.parent / "nope.nessus"))
    assert missing.exit_code == 1 and "cannot read" in missing.stderr
    # The 1 MB option cannot be set below the fixture size here, so use the
    # service-level limit through a tiny value.
    big = _run(env, "ingest", _nessus("minimal.nessus"), "--max-size-mb", "0")
    assert big.exit_code == 1 and "larger than" in big.stderr


def test_sync_feeds_online_then_offline(env):
    online = _run(env, "sync-feeds")
    assert online.exit_code == 0
    assert (
        "cisa_kev: cisa_kev-20990102T030405Z, 3 records, changed"
        in online.stdout
    )
    assert (
        "first_epss: first_epss-20990102T030405Z, 5 records, changed"
        in online.stdout
    )
    assert "endoflife: endoflife-20990102T030405Z, 3 records, changed" in (
        online.stdout
    )
    assert "redhat_csaf: redhat_csaf-20990102T030405Z" in online.stdout
    repeat = _run(env, "sync-feeds")
    # KEV, EPSS, endoflife (RHEL, Node.js, four JDK and three OS lists), Red
    # Hat, two Amazon releases, Debian, Alpine, Ubuntu 20.04, 22.04 and 24.04.
    assert repeat.stdout.count("unchanged") == 19
    offline = _run(env, "sync-feeds", "--offline")
    assert offline.exit_code == 0 and "unchanged" in offline.stdout


def test_redhat_mirror_is_off_by_default_and_says_so_when_on(env, monkeypatch):
    archive = feed_fakes.archive_for(["CVE-2099-20001"])
    fetcher = feed_fakes.Fetcher(vex_cves=(), archive=archive)
    downloader = feed_fakes.Downloader(archive)
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)
    monkeypatch.setattr(feed_service, "default_downloader", lambda: downloader)
    off = _run(env, "sync-feeds")
    assert "Red Hat" not in off.stderr and "Finished in" in off.stderr
    assert not [u for u in fetcher.urls if "redhat.com" in u]
    assert not downloader.calls
    on = _run(env, "sync-feeds", "--redhat-mirror")
    assert on.exit_code == 0 and "No CVE ID" in on.stderr
    assert (
        "redhat_csaf: redhat_csaf-20990102T030405Z-2, 1 records, changed"
        in (on.stdout)
    )
    assert len(downloader.calls) == 1
    monkeypatch.setenv("PATCHTRAIN_REDHAT_MIRROR", "1")
    via_env = _run(env, "sync-feeds")
    assert "No CVE ID" in via_env.stderr
    offline = _run(env, "sync-feeds", "--offline", "--redhat-mirror")
    assert offline.exit_code == 0 and "No CVE ID" not in offline.stderr
    removed = _run(env, "sync-feeds", "--redhat-per-cve")
    assert removed.exit_code == 2


def test_fake_epss_bytes_do_not_depend_on_the_clock(monkeypatch):
    # gzip stamps the current second in its header; a tick between two
    # syncs once made the repeat sync look changed on slow CI.
    url = "https://example.test/epss.csv.gz"
    monkeypatch.setattr(time, "time", lambda: 1000.0)
    first = _fake_fetcher(url, 0)
    monkeypatch.setattr(time, "time", lambda: 1001.0)
    assert _fake_fetcher(url, 0) == first


def test_sync_feeds_offline_without_snapshots_fails(env):
    result = _run(env, "sync-feeds", "--offline")
    assert result.exit_code == 1 and "no cisa_kev snapshot" in result.stderr


def test_evaluate_without_feeds_or_findings_gives_guidance(env):
    _run(env, "ingest", _nessus("minimal.nessus"))
    no_feeds = _run(env, "evaluate")
    assert no_feeds.exit_code == 1 and "sync-feeds" in no_feeds.stderr
    other = env.parent / "empty.duckdb"
    _run(other, "sync-feeds")
    no_findings = _run(other, "evaluate")
    assert no_findings.exit_code == 1 and "ingest" in no_findings.stderr


def test_report_before_any_run_and_with_a_missing_database(env):
    _run(env, "init-db")
    result = _run(env, "report")
    assert result.exit_code == 1 and "run evaluate first" in result.stderr
    missing = _run(env.parent / "absent.duckdb", "report")
    assert (
        missing.exit_code == 1 and "cannot open the database" in missing.stderr
    )


# --- end-to-end golden test --------------------------------------------------


def _prepare(env):
    for name in ("minimal.nessus", "no_policy.nessus", "quirks.nessus"):
        assert _run(env, "ingest", _nessus(name)).exit_code == 0
    assert _run(env, "sync-feeds").exit_code == 0


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_golden_report_matches_the_committed_file(env):
    _prepare(env)
    evaluated = _run(env, "evaluate")
    assert evaluated.exit_code == 0
    assert "run-golden: 7 findings" in evaluated.stdout
    result = _run(env, "report", "--format", "json")
    assert result.exit_code == 0
    expected = json.loads((_FIXTURES / "expected" / "report.json").read_text())
    # The installed version, so a release's version change needs no edit.
    expected["core_version"] = patchtrain.__version__
    assert json.loads(result.stdout) == expected


def test_golden_run_covers_the_boundaries_the_spec_names(env):
    _prepare(env)
    _run(env, "evaluate")
    report = json.loads(_run(env, "report", "--format", "json").stdout)
    tiers = {
        (f["advisory"], f["asset"]["asset_id"]): (f["tier"], f["rule"])
        for f in report["findings"]
    }
    assert tiers[("CVE-2099-10001", "ip:192.0.2.20")] == ("ACT_NOW", 1)
    assert tiers[("CVE-2099-10002", "fqdn:host-001.example.test")] == (
        "TRACK",
        11,
    )
    assert tiers[("CVE-2099-10006", "host:host-003@198.51.100.0/24")] == (
        "ACT_SOON",
        9,
    )
    assert tiers[("CVE-2099-10003", "ip:192.0.2.20")] == ("ACT_SOON", 6)
    assert tiers[("NESSUS-900005", "fqdn:host-002.example.test")] == (
        "UNSCORED",
        15,
    )


def test_repeating_everything_gives_the_same_report(env):
    _prepare(env)
    _run(env, "evaluate")
    first = json.loads(_run(env, "report", "--format", "json").stdout)
    _prepare(env)
    _run(env, "evaluate")
    second = json.loads(_run(env, "report", "--format", "json").stdout)
    assert first["findings"] == second["findings"]


def test_dry_run_leaves_the_database_byte_for_byte_unchanged(env):
    _prepare(env)
    before = _digest(env)
    evaluated = _run(env, "evaluate", "--dry-run")
    assert evaluated.exit_code == 0
    assert "Dry run: nothing was written." in evaluated.stdout
    reported = _run(env, "report", "--dry-run", "--format", "json")
    assert reported.exit_code == 0
    document = json.loads(reported.stdout)
    assert document["dry_run"] is True
    assert document["run"]["run_id"] is None
    assert _digest(env) == before


def test_report_table_and_tier_filter(env):
    _prepare(env)
    _run(env, "evaluate")
    table = _run(env, "report")
    assert table.exit_code == 0
    assert table.stdout.splitlines()[0].split() == [
        "TIER",
        "RULE",
        "ADVISORY",
        "PACKAGE",
        "LIFECYCLE",
        "QUEUE",
        "OWNER",
        "SLA",
        "DUE",
        "EXCEPTION",
        "REASON",
        "KEV",
        "EPSS",
        "CVSS",
        "ASSET",
        "TITLE",
    ]
    assert "7 findings. Run run-golden" in table.stdout
    assert "treated as internet-facing production" in table.stdout
    only = _run(env, "report", "--tier", "ACT_NOW", "--format", "json")
    tiers = {f["tier"] for f in json.loads(only.stdout)["findings"]}
    assert tiers == {"ACT_NOW"}


def test_ingest_accepts_a_nessus_csv(env):
    result = _run(env, "ingest", _nessus("minimal.csv"))
    assert result.exit_code == 0
    assert "2 hosts, 5 findings, 1 informational item skipped" in result.stdout
    con = db.connect(env)
    try:
        formats = con.execute("SELECT source_format FROM scans").fetchall()
    finally:
        con.close()
    assert formats == [("nessus_csv",)]


def test_ingest_reports_what_changed_since_the_last_scan(env, tmp_path):
    assert _run(env, "ingest", _nessus("minimal.nessus")).exit_code == 0
    text = pathlib.Path(_nessus("minimal.nessus")).read_text(encoding="utf-8")
    # Drop the host-001 TLS items. They are not package findings and the
    # policy name is unchanged, so the scan proves them fixed.
    start = text.index('<ReportItem port="443"')
    end = text.index('<ReportItem port="0"', start)
    changed = tmp_path / "changed.nessus"
    changed.write_text(text[:start] + text[end:], encoding="utf-8")
    result = _run(env, "ingest", str(changed))
    assert result.exit_code == 0
    assert "Since the last scan: 1 fixed, 0 reopened, 0 need review." in (
        result.stdout
    )


def test_coverage_review_close_and_assumed_import(env, monkeypatch):
    assert _run(env, "ingest", _nessus("minimal.csv")).exit_code == 0
    review = _run(env, "coverage-review", "--format", "json")
    assert review.exit_code == 0
    assert json.loads(review.stdout)["needs_review"] == []
    con = db.connect(env)
    try:
        finding = str(
            con.execute("SELECT min(finding_id) FROM findings").fetchone()[0]
        )
    finally:
        con.close()
    listing = _run(env, "coverage-review")
    assert listing.exit_code == 0
    assert "0 findings need review" in listing.stdout
    closed = _run(
        env, "close", finding, "--reason", "retired", "--actor", "kim"
    )
    assert closed.exit_code == 0
    assert f"Closed {finding}." in closed.stdout
    again = _run(env, "close", finding, "--reason", "retired")
    assert again.exit_code == 1
    assert "already fixed" in again.stderr
    for value in ("0", "36501", "99999999999999999999"):
        bad = _run(env, "coverage-review", "--stale-days", value)
        assert bad.exit_code == 2 and "stale days" in bad.stderr
        assert "Traceback" not in bad.output
    # A later clock: both scans at one instant would tie on observed_at.
    later = _FIXED_NOW + datetime.timedelta(days=1)
    monkeypatch.setattr(cli, "_now", lambda: later)
    assumed = _run(
        env, "ingest", _nessus("minimal.nessus"), "--assume-credentialed"
    )
    assert assumed.exit_code == 0
    con = db.connect(env)
    try:
        flags = con.execute(
            "SELECT coverage_assumed FROM scans ORDER BY ingested_at, scan_id"
        ).fetchall()
    finally:
        con.close()
    assert sorted(row[0] for row in flags) == [False, True]
    final = _run(env, "coverage-review", "--format", "json")
    assert final.exit_code == 0
    closures = json.loads(final.stdout)["assumed_closures"]
    # The CSV has two package findings (openssl, CVE-2099-10001 and -10002).
    # One may be the finding closed by hand above, which is not an assumed
    # closure, so at least one and at most both are listed.
    assert 1 <= len(closures) <= 2
    assert {c["advisory"] for c in closures} <= {
        "CVE-2099-10001",
        "CVE-2099-10002",
    }
    assert {c["asset"]["asset_id"] for c in closures} == {
        "fqdn:host-001.example.test"
    }
    assert all(c["closed_at"].startswith("2099-01-03") for c in closures)
    assert finding not in {c["finding_id"] for c in closures}
    table = _run(env, "coverage-review")
    assert "Closed on assumed credentialed coverage" in table.stdout


@pytest.mark.parametrize("failure", [KeyError("uid"), OSError("no passwd")])
def test_close_without_a_user_name_asks_for_actor(env, monkeypatch, failure):
    """getpass.getuser() fails in containers with no passwd entry."""
    assert _run(env, "ingest", _nessus("minimal.csv")).exit_code == 0
    con = db.connect(env)
    try:
        finding = str(
            con.execute("SELECT min(finding_id) FROM findings").fetchone()[0]
        )
    finally:
        con.close()

    def no_user():
        raise failure

    monkeypatch.setattr(cli.getpass, "getuser", no_user)
    result = _run(env, "close", finding, "--reason", "retired")
    assert result.exit_code == 1 and "--actor" in result.stderr
    assert "Traceback" not in result.output
    named = _run(env, "close", finding, "--reason", "retired", "--actor", "kim")
    assert named.exit_code == 0


def test_evaluate_with_fleet_rules_and_with_a_bad_file(env, tmp_path):
    _run(env, "ingest", _nessus("minimal.nessus"))
    _run(env, "sync-feeds")
    good = tmp_path / "fleet_rules.yaml"
    good.write_text("defaults:\n  exposure: internal\n")
    ok = _run(env, "evaluate", "--fleet-rules", str(good))
    assert ok.exit_code == 0 and "Run run-golden" in ok.stdout
    bad = tmp_path / "bad.yaml"
    bad.write_text("x: !!python/object/apply:os.system ['id']\n")
    failed = _run(env, "evaluate", "--fleet-rules", str(bad))
    assert failed.exit_code == 1
    assert "not valid YAML" in failed.stderr
    assert "Traceback" not in failed.stderr + failed.stdout
    missing = _run(env, "evaluate", "--fleet-rules", str(tmp_path / "nope"))
    assert missing.exit_code == 1 and "cannot read" in missing.stderr


def test_evaluate_prints_the_context_coverage_block_once(env):
    _prepare(env)
    result = _run(env, "evaluate")
    assert result.exit_code == 0
    assert result.stdout.count("Context coverage:") == 1
    assert result.stdout.index("run-golden") < result.stdout.index(
        "Context coverage:"
    )


def test_a_bad_rules_file_stops_evaluate_before_a_run_is_saved(env, tmp_path):
    _prepare(env)
    bad = tmp_path / "bad.yaml"
    bad.write_text("exposure_rules: nope\n")
    assert _run(env, "evaluate", "--fleet-rules", str(bad)).exit_code == 1
    assert _run(env, "report").exit_code == 1  # no run was stored


def test_a_count_is_written_with_its_noun():
    assert domain_text.plural(0, "finding") == "0 findings"
    assert domain_text.plural(1, "finding") == "1 finding"
    assert domain_text.plural(2, "finding") == "2 findings"
    assert domain_text.plural(1, "IP-only asset") == "1 IP-only asset"


def test_an_old_variable_gets_a_warning_without_its_value(tmp_path):
    lines = cli.old_name_warnings(
        {"SHISAGATE_DB": "secret-path", "SHISAGATE_TEAMS": "t", "HOME": "h"},
        db_given=False,
        folder=tmp_path,
    )
    assert lines == [
        "warning: SHISAGATE_DB is set but is no longer read; rename it to"
        " PATCHTRAIN_DB",
        "warning: SHISAGATE_TEAMS is set but is no longer read; rename it to"
        " PATCHTRAIN_TEAMS",
    ]


def test_an_old_default_database_gets_a_rename_hint(tmp_path):
    (tmp_path / "shisagate.duckdb").write_bytes(b"")
    assert cli.old_name_warnings({}, db_given=False, folder=tmp_path) == [
        "warning: shisagate.duckdb is here but patchtrain.duckdb is not;"
        " rename shisagate.duckdb and the files beside it to"
        " patchtrain.duckdb, or pass --db shisagate.duckdb"
    ]


@pytest.mark.parametrize("db_given, new_exists", [(True, False), (False, True)])
def test_no_database_hint_when_named_or_already_moved(
    tmp_path, db_given, new_exists
):
    (tmp_path / "shisagate.duckdb").write_bytes(b"")
    if new_exists:
        (tmp_path / "patchtrain.duckdb").write_bytes(b"")
    assert cli.old_name_warnings({}, db_given, tmp_path) == []


def test_the_old_variable_warning_is_on_stderr_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SHISAGATE_DB", "secret-path")
    result = _runner.invoke(
        cli.app,
        ["--db", str(tmp_path / "t.duckdb"), "report", "--format", "json"],
    )
    assert (
        "warning: SHISAGATE_DB is set but is no longer read; rename it to"
        " PATCHTRAIN_DB"
    ) in result.stderr
    assert "secret-path" not in result.stderr + result.stdout
    assert "SHISAGATE" not in result.stdout
    assert json.loads(result.stdout)["schema"] == "report/1"
