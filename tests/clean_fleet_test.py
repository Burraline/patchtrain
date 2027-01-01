"""A clean fleet: every stored finding is fixed, or every scan is clean
(V1B-D39).

`evaluate` exits 0 and writes an empty run, so the run history shows the
clean result, and every report reads that run. An empty database (no scan
ever ingested) is still an error. Hosts are synthetic (`example.test`).
"""

import datetime
import json
import pathlib

import duckdb
import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_NOW = datetime.datetime(2099, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
_runner = testing.CliRunner()
_NESSUS = str(_FIXTURES / "nessus" / "minimal.nessus")
_TEAMS = (
    pathlib.Path(__file__).parent.parent / "examples" / "teams.example.yaml"
)
_CLEAN = (
    "Run run-2-clean: 0 findings. No open finding is stored; the run holds"
    " no decisions."
)
_CLEAN_SCAN = str(_FIXTURES / "trivy" / "no_vulnerabilities.json")


@pytest.fixture(name="path")
def _path(tmp_path, monkeypatch):
    ids = iter(["run-1-first", "run-2-clean", "run-3"])
    monkeypatch.setattr(cli, "_now", lambda: _NOW)
    monkeypatch.setattr(evaluate_service, "new_run_id", lambda: next(ids))
    fetcher = feed_fakes.Fetcher()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)
    return tmp_path / "vr.duckdb"


def _go(path, *args):
    return _runner.invoke(cli.app, ["--db", str(path), *args])


def _all_fixed(path):
    """Ingests a scan, evaluates once, then closes every finding by hand."""
    assert _go(path, "sync-feeds").exit_code == 0
    assert _go(path, "ingest", _NESSUS).exit_code == 0
    assert _go(path, "evaluate").exit_code == 0  # run-1-first
    con = duckdb.connect(str(path), read_only=True)
    try:
        rows = con.execute("SELECT finding_id FROM findings").fetchall()
        ids = [r[0] for r in rows]
    finally:
        con.close()
    assert ids
    for finding_id in ids:
        closed = _go(path, "close", str(finding_id), "--reason", "patched")
        assert closed.exit_code == 0


def _count(path, table):
    con = duckdb.connect(str(path), read_only=True)
    try:
        return con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    finally:
        con.close()


def test_evaluate_on_a_clean_fleet_exits_0_and_writes_an_empty_run(path):
    _all_fixed(path)
    result = _go(path, "evaluate")
    assert result.exit_code == 0
    assert result.stdout.splitlines()[0] == _CLEAN
    assert _count(path, "evaluation_runs") == 2
    assert _count(path, "decisions") == _count_first_run(path)


def _count_first_run(path):
    con = duckdb.connect(str(path), read_only=True)
    try:
        return con.execute(
            "SELECT count(*) FROM decisions WHERE run_id = 'run-1-first'"
        ).fetchone()[0]
    finally:
        con.close()


def test_every_report_reads_the_empty_latest_run(path):
    _all_fixed(path)
    assert _go(path, "evaluate").exit_code == 0
    table = _go(path, "report")
    assert (
        table.exit_code == 0 and "0 findings. Run run-2-clean" in table.stdout
    )
    as_json = _go(path, "report", "--format", "json")
    assert as_json.exit_code == 0
    assert json.loads(as_json.stdout)["findings"] == []
    for args in (
        ("actions",),
        ("actions", "--format", "json"),
        ("priority-vs-source",),
        ("priority-vs-source", "--format", "json"),
        ("context-coverage",),
        ("teams", "--teams", str(_TEAMS)),
    ):
        assert _go(path, *args).exit_code == 0, args
    out = path.parent / "empty.csv"
    exported = _go(path, "export", "--queue", "PATCH", "--output", str(out))
    assert exported.exit_code == 0 and "Wrote 0 findings" in exported.stdout


def test_a_dry_run_on_a_clean_fleet_writes_nothing(path):
    _all_fixed(path)
    before = _count(path, "evaluation_runs")
    result = _go(path, "evaluate", "--dry-run")
    assert result.exit_code == 0
    assert result.stdout.splitlines()[0].startswith(
        "Run run-2-clean: 0 findings"
    )
    assert _count(path, "evaluation_runs") == before


def test_an_empty_database_is_still_an_error(path):
    assert _go(path, "sync-feeds").exit_code == 0
    result = _go(path, "evaluate")
    assert result.exit_code == 1
    assert result.stderr.strip() == "error: no scan stored; ingest a scan first"
    assert _count(path, "evaluation_runs") == 0


def test_a_clean_first_scan_gets_an_empty_run_every_report_reads(path):
    assert _go(path, "sync-feeds").exit_code == 0
    ingested = _go(path, "ingest", _CLEAN_SCAN)
    assert ingested.exit_code == 0 and "0 findings" in ingested.stdout

    result = _go(path, "evaluate")

    assert result.exit_code == 0
    assert result.stdout.splitlines()[0] == (
        "Run run-1-first: 0 findings. No open finding is stored; the run"
        " holds no decisions."
    )
    assert (_count(path, "evaluation_runs"), _count(path, "decisions")) == (
        1,
        0,
    )
    as_json = _go(path, "report", "--format", "json")
    assert as_json.exit_code == 0
    assert json.loads(as_json.stdout)["findings"] == []
    for args in (
        ("report",),
        ("actions",),
        ("actions", "--format", "json"),
        ("context-coverage", "--assets"),
        ("context-coverage", "--assets", "--format", "json"),
    ):
        assert _go(path, *args).exit_code == 0, args


@pytest.mark.parametrize("clean", ["first scan", "all fixed"])
def test_plan_of_an_empty_run_exits_0_with_no_assets(path, clean):
    if clean == "all fixed":
        _all_fixed(path)
    else:
        assert _go(path, "sync-feeds").exit_code == 0
        assert _go(path, "ingest", _CLEAN_SCAN).exit_code == 0
    assert _go(path, "evaluate").exit_code == 0
    out = path.parent / "plan.json"

    result = _go(path, "plan", "--output", str(out), "--emit", "brief")

    assert result.exit_code == 0
    plan = json.loads(out.read_text(encoding="utf-8"))
    assert (plan["status"], plan["error"], plan["assets"]) == ("ok", None, [])
    assert "brief: no package has a target; no file written." in (
        result.stdout + result.stderr
    )


def test_plan_of_an_asset_not_in_an_empty_run_is_an_error(path):
    assert _go(path, "sync-feeds").exit_code == 0
    assert _go(path, "ingest", _CLEAN_SCAN).exit_code == 0
    assert _go(path, "evaluate").exit_code == 0

    result = _go(path, "plan", "--asset", "nope.example.test")

    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"]["code"] == "ASSET_NOT_IN_RUN"
