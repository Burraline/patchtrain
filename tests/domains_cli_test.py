"""`--domains` on the commands that read rules or teams.

One `domains.yaml` must be given to every command that reads the fleet rules or
the teams, because those files name its domains. No network is used.
"""

import datetime
import hashlib
import json

import duckdb
import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service

_NOW = datetime.datetime(2099, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
_runner = testing.CliRunner()
_SCAN = (
    "HostName,CveId,ProductName,ProductVersion,FindingId\n"
    "host-002.example.test,CVE-2099-10001,Widget,1.0,\n"
    "host-003.example.test,CVE-2099-10001,,,F-1\n"
)
_DOMAINS = (
    "domains:\n"
    "  - name: SOURCE_FINDING\n"
    "    description: A finding with no package.\n"
    "rules:\n"
    "  - domain: SOURCE_FINDING\n"
    "    cases:\n"
    "      - when: {source_format: [generic_csv]}\n"
    '        because: "a {source_format} finding with no package"\n'
)
_RULES = "domain_owners:\n  source_finding: scanner-team\n"
_TEAMS = "teams:\n  - name: scanner-team\n    accepts: [source_finding]\n"


@pytest.fixture(name="env")
def _env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: _NOW)
    monkeypatch.setattr(evaluate_service, "new_run_id", lambda: "run-1")
    fetcher = feed_fakes.Fetcher()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)
    for name, text in (
        ("scan.csv", _SCAN),
        ("domains.yaml", _DOMAINS),
        ("rules.yaml", _RULES),
        ("teams.yaml", _TEAMS),
    ):
        (tmp_path / name).write_text(text, encoding="utf-8")
    path = tmp_path / "vr.duckdb"
    assert _go(path, "sync-feeds").exit_code == 0
    assert (
        _go(path, "ingest", str(tmp_path / "scan.csv"), "--scanner", "generic")
    ).exit_code == 0
    return path, tmp_path


def _go(path, *args, env=None):
    return _runner.invoke(cli.app, ["--db", str(path), *args], env=env)


def _domain_of_host_003(path):
    con = duckdb.connect(str(path), read_only=True)
    try:
        return con.execute(
            "SELECT d.remediation_domain FROM decisions d JOIN findings f"
            " USING (finding_id) WHERE f.asset_id LIKE '%host-003%'"
        ).fetchone()
    finally:
        con.close()


def test_evaluate_with_domains_places_the_finding(env):
    path, tmp = env
    result = _go(path, "evaluate", "--domains", str(tmp / "domains.yaml"))
    assert result.exit_code == 0, result.output
    assert _domain_of_host_003(path) == ("SOURCE_FINDING",)


def test_evaluate_without_domains_leaves_it_unknown(env):
    path, _ = env
    assert _go(path, "evaluate").exit_code == 0
    assert _domain_of_host_003(path) == ("UNKNOWN",)


def _domains_hash(path):
    con = duckdb.connect(str(path), read_only=True)
    try:
        return con.execute(
            "SELECT domains_hash FROM evaluation_runs"
        ).fetchall()
    finally:
        con.close()


def test_a_run_with_the_file_stores_its_sha256(env):
    path, tmp = env
    result = _go(path, "evaluate", "--domains", str(tmp / "domains.yaml"))
    assert result.exit_code == 0, result.output
    expected = hashlib.sha256(_DOMAINS.encode()).hexdigest()
    assert _domains_hash(path) == [(expected,)]


def test_a_run_without_the_file_stores_none(env):
    path, _ = env
    assert _go(path, "evaluate").exit_code == 0
    assert _domains_hash(path) == [("none",)]


def test_run_stores_the_hash_too(env):
    path, tmp = env
    result = _go(
        path,
        "run",
        str(tmp / "scan.csv"),
        "--scanner",
        "generic",
        "--domains",
        str(tmp / "domains.yaml"),
    )
    assert result.exit_code == 0, result.output
    expected = hashlib.sha256(_DOMAINS.encode()).hexdigest()
    assert _domains_hash(path) == [(expected,)]


def test_the_environment_variable_is_the_same_option(env):
    path, tmp = env
    result = _go(
        path, "evaluate", env={"PATCHTRAIN_DOMAINS": str(tmp / "domains.yaml")}
    )
    assert result.exit_code == 0, result.output
    assert _domain_of_host_003(path) == ("SOURCE_FINDING",)


def test_a_bad_domains_file_stops_before_anything_is_saved(env):
    path, tmp = env
    bad = tmp / "bad.yaml"
    bad.write_text("domains: [{name: lower}]\n", encoding="utf-8")
    result = _go(path, "evaluate", "--domains", str(bad))
    assert result.exit_code == 1
    assert result.stderr.startswith("error: domains file is invalid")
    assert "lower" not in result.stderr.replace("lower case", "")
    assert _go(path, "report").exit_code == 1  # No run was stored.


def test_a_missing_domains_file_is_named_by_its_role(env):
    path, tmp = env
    result = _go(path, "evaluate", "--domains", str(tmp / "nope.yaml"))
    assert result.exit_code == 1 and "cannot read domains file" in result.stderr


def test_the_rules_may_name_the_added_domain_only_with_the_file(env):
    path, tmp = env
    rules = str(tmp / "rules.yaml")
    without = _go(path, "evaluate", "--fleet-rules", rules)
    assert without.exit_code == 1 and "domain_owners" in without.stderr
    with_file = _go(
        path,
        "evaluate",
        "--fleet-rules",
        rules,
        "--teams",
        str(tmp / "teams.yaml"),
        "--domains",
        str(tmp / "domains.yaml"),
    )
    assert with_file.exit_code == 0, with_file.output


def test_context_coverage_teams_and_export_read_the_same_file(env):
    path, tmp = env
    args = (
        "--fleet-rules",
        str(tmp / "rules.yaml"),
        "--teams",
        str(tmp / "teams.yaml"),
        "--domains",
        str(tmp / "domains.yaml"),
    )
    assert _go(path, "evaluate", *args).exit_code == 0
    covered = _go(
        path,
        "context-coverage",
        "--fleet-rules",
        str(tmp / "rules.yaml"),
        "--domains",
        str(tmp / "domains.yaml"),
    )
    assert covered.exit_code == 0, covered.output
    report = _go(
        path,
        "teams",
        "--teams",
        str(tmp / "teams.yaml"),
        "--domains",
        str(tmp / "domains.yaml"),
    )
    assert report.exit_code == 0 and "scanner-team" in report.stdout
    out = tmp / "scanner.csv"
    exported = _go(
        path,
        "export",
        "--owner",
        "scanner-team",
        "--teams",
        str(tmp / "teams.yaml"),
        "--domains",
        str(tmp / "domains.yaml"),
        "--output",
        str(out),
    )
    assert exported.exit_code == 0, exported.output
    assert "Wrote 1 finding" in exported.stdout
    # Without the file the same teams file is refused: it names a domain
    # that is not there.
    refused = _go(path, "teams", "--teams", str(tmp / "teams.yaml"))
    assert refused.exit_code == 1 and "accepts" in refused.stderr


def test_teams_shows_a_stored_domain_the_table_in_use_lacks(env):
    path, tmp = env
    assert (
        _go(
            path,
            "evaluate",
            "--domains",
            str(tmp / "domains.yaml"),
            "--fleet-rules",
            str(tmp / "rules.yaml"),
            "--teams",
            str(tmp / "teams.yaml"),
        ).exit_code
        == 0
    )
    shipped = tmp / "shipped_teams.yaml"
    shipped.write_text(
        "teams:\n  - name: other\n    accepts: [appliance]\n", encoding="utf-8"
    )
    table = _go(path, "teams", "--teams", str(shipped))
    assert table.exit_code == 0, table.output
    assert (
        "Domains in the run that the domain table in use does not have (give "
        "the same --domains the run used): SOURCE_FINDING"
    ) in table.output
    as_json = _go(path, "teams", "--teams", str(shipped), "--format", "json")
    document = json.loads(as_json.output)
    assert document["unknown_domains"] == ["SOURCE_FINDING"]
    # The run used another teams file too, so both warnings show.
    assert document["warnings"] == [
        {
            "code": "TEAMS_FILE_NOT_USED",
            "message": "The latest run did not use this teams file: run"
            " evaluate with --teams to apply it.",
        },
        {
            "code": "UNKNOWN_DOMAINS",
            "message": "Domains in the run that the domain table in use"
            " does not have: 1; give the same --domains the run used",
        },
    ]
    # With the same file the run used, nothing is unknown.
    same = _go(
        path,
        "teams",
        "--teams",
        str(tmp / "teams.yaml"),
        "--domains",
        str(tmp / "domains.yaml"),
        "--format",
        "json",
    )
    assert json.loads(same.output)["unknown_domains"] == []


def test_a_corrupt_stored_domain_is_counted_but_never_printed(env):
    path, tmp = env
    assert _go(path, "evaluate").exit_code == 0
    con = duckdb.connect(str(path))
    try:
        con.execute(
            "UPDATE decisions SET remediation_domain = 'bad\x1b[31m'"
            " WHERE finding_id IN (SELECT finding_id FROM decisions LIMIT 1)"
        )
    finally:
        con.close()
    shipped = tmp / "shipped_teams.yaml"
    shipped.write_text(
        "teams:\n  - name: other\n    accepts: [appliance]\n", encoding="utf-8"
    )
    result = _go(path, "teams", "--teams", str(shipped))
    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.output and "bad" not in result.output
    assert "does not have (give the same --domains the run used): " in (
        result.output
    )
    assert "(unreadable domain name)" in result.output


def test_a_run_made_with_the_file_still_reports_without_it(env):
    path, tmp = env
    assert (
        _go(path, "evaluate", "--domains", str(tmp / "domains.yaml")).exit_code
        == 0
    )
    for command in (("report",), ("actions",), ("priority-vs-source",)):
        assert _go(path, *command).exit_code == 0, command
