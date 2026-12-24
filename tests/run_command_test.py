"""The `run` command: ingest a file, then evaluate (V2-D20).

It calls the same code as `ingest` and `evaluate`, so its output is theirs, in
order. Every host name is synthetic (`example.test`) and no network is used.
"""

import datetime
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


@pytest.fixture(name="env")
def _env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: _NOW)
    monkeypatch.setattr(evaluate_service, "new_run_id", lambda: "run-fixed")
    fetcher = feed_fakes.Fetcher()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)
    return tmp_path


def _go(path, *args):
    return _runner.invoke(cli.app, ["--db", str(path), *args])


def _synced(path):
    _go(path, "sync-feeds")
    return path


def _count(path, table):
    con = duckdb.connect(str(path), read_only=True)
    try:
        return con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    finally:
        con.close()


def test_run_prints_what_ingest_and_evaluate_print_in_order(env):
    one = _synced(env / "one.duckdb")
    two = _synced(env / "two.duckdb")
    ingest = _go(one, "ingest", _NESSUS)
    evaluate = _go(one, "evaluate")
    ran = _go(two, "run", _NESSUS)
    assert ran.exit_code == 0
    assert ran.stdout == ingest.stdout + "\n" + evaluate.stdout
    assert ran.stdout.index("Ingested scan-") < ran.stdout.index(
        "Run run-fixed"
    )
    assert _count(two, "evaluation_runs") == 1


def test_a_file_already_ingested_is_still_evaluated(env, monkeypatch):
    ids = iter(["run-one", "run-two"])
    monkeypatch.setattr(evaluate_service, "new_run_id", lambda: next(ids))
    path = _synced(env / "vr.duckdb")
    assert _go(path, "run", _NESSUS).exit_code == 0
    again = _go(path, "run", _NESSUS)
    assert again.exit_code == 0
    assert "Already ingested scan-" in again.stdout
    assert "Run run-two" in again.stdout
    assert _count(path, "evaluation_runs") == 2


def test_a_failed_ingest_stops_before_evaluate(env):
    path = _synced(env / "vr.duckdb")
    bad = env / "bad.csv"
    bad.write_text("a,b\n1,2\n", encoding="utf-8")
    result = _go(path, "run", str(bad))
    assert result.exit_code == 1
    assert "missing required column(s)" in result.stderr
    assert "Run run-" not in result.stdout
    assert _count(path, "evaluation_runs") == 0
    assert _count(path, "scans") == 0


def test_a_missing_feed_leaves_the_scan_ingested_and_says_to_sync(env):
    path = env / "vr.duckdb"
    result = _go(path, "run", _NESSUS)
    assert result.exit_code == 1
    assert "Ingested scan-" in result.stdout
    assert "sync-feeds" in result.stderr
    assert _count(path, "scans") == 1
    assert _count(path, "evaluation_runs") == 0


def test_the_options_of_both_commands_are_passed_on(env):
    path = _synced(env / "vr.duckdb")
    rules = env / "fleet_rules.yaml"
    rules.write_text("defaults:\n  exposure: internal\n", encoding="utf-8")
    ok = _go(path, "run", _NESSUS, "--fleet-rules", str(rules))
    assert ok.exit_code == 0 and "Run run-fixed" in ok.stdout
    bad = env / "bad.yaml"
    bad.write_text("exposure_rules: nope\n", encoding="utf-8")
    refused = _go(path, "run", _NESSUS, "--fleet-rules", str(bad))
    assert refused.exit_code == 1
    assert "Already ingested scan-" in refused.stdout
    # An ingest option is refused exactly as `ingest` refuses it.
    mapping = env / "mapping.yaml"
    mapping.write_text("columns: {}\n", encoding="utf-8")
    both = _go(
        path, "run", _NESSUS, "--scanner", "nessus", "--mapping", str(mapping)
    )
    assert both.exit_code == 2
    assert "Run run-" not in both.stdout


def test_run_has_no_dry_run_option(env):
    result = _go(_synced(env / "vr.duckdb"), "run", _NESSUS, "--dry-run")
    assert result.exit_code == 2
