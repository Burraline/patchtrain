"""Tests for the first-run context coverage report."""

import datetime
import json
import pathlib

import pytest
import yaml
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import nessus_xml
from patchtrain.services import context_coverage
from patchtrain.services import fleet_rules
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report
from patchtrain.store import db
from patchtrain.store import repository

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "nessus"
_NOW = datetime.datetime(2026, 11, 25, 8, 0, tzinfo=datetime.timezone.utc)
_RULES = """
exposure_rules:
  - cidr: 192.0.2.0/24
    exposure: internal
environment_rules:
  - hostname_regex: "^web-"
    environment: production
asset_ownership_rules:
  - name: Web
    match_hostname: "^web-"
    owner: web-team
"""


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    with (_FIXTURES / "context.nessus").open("rb") as stream:
        parsed = nessus_xml.parse(stream, observed_at=_NOW)
    scan = records.ScanRecord(
        scan_id="s1",
        source_format=enums.SourceFormat.NESSUS_XML,
        source_filename="context.nessus",
        scan_policy_name=parsed.scan_policy_name,
        ingested_at=_NOW,
        asset_count=len(parsed.assets),
        finding_count=len(parsed.findings),
    )
    repository.save_scan(connection, scan, parsed)
    yield connection
    connection.close()


def _by_field(data):
    return {c.field: c for c in data.coverage}


def test_without_rules_everything_is_unknown(con):
    data = context_coverage.build(con)
    assert (data.total_assets, data.total_findings) == (7, 14)
    assert not data.rules_loaded
    for coverage in data.coverage:
        assert (coverage.known_assets, coverage.unknown_assets) == (0, 7)
        assert coverage.unknown_findings == 14


def test_suggestions_are_ranked_and_need_two_assets(con):
    data = context_coverage.build(con)
    found = [(s.field, s.value, s.assets, s.findings) for s in data.suggestions]
    assert found == [
        ("exposure", "192.0.2.0/24", 3, 6),
        ("exposure", "198.51.100.0/24", 2, 4),
        ("environment", "web", 3, 6),
        ("environment", "db", 2, 4),
        ("owner", "web", 3, 6),
        ("owner", "db", 2, 4),
    ]


def test_rules_reduce_the_unknowns_and_the_suggestions(con, tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(_RULES)
    data = context_coverage.build(con, context_coverage.load_rules(path))
    assert data.rules_loaded
    fields = _by_field(data)
    assert fields["exposure"].unknown_assets == 4
    assert fields["environment"].known_assets == 3
    assert fields["owner"].known_findings == 6
    assert [(s.field, s.value) for s in data.suggestions] == [
        ("exposure", "198.51.100.0/24"),
        ("environment", "db"),
        ("owner", "db"),
    ]


def test_every_suggested_snippet_loads_with_the_real_loader(con):
    for suggestion in context_coverage.build(con).suggestions:
        loaded = fleet_rules.parse(suggestion.snippet.encode())
        assert loaded.rules is not None
        assert yaml.safe_load(suggestion.snippet)


def test_output_names_no_scanned_host_or_address(con):
    data = context_coverage.build(con)
    for fmt in report.ReportFormat:
        text = context_coverage.render(data, fmt)
        for leaked in ("example.test", "192.0.2.1", "2001:db8", "solo", "odd_"):
            assert leaked not in text


def test_json_has_counts_and_suggestions(con):
    data = context_coverage.build(con)
    document = json.loads(
        context_coverage.render(data, report.ReportFormat.JSON)
    )
    assert document["total_assets"] == 7
    assert document["suggestions"][0]["value"] == "192.0.2.0/24"


def test_the_command_is_read_only_and_works_on_an_empty_database(tmp_path):
    runner = testing.CliRunner()
    path = tmp_path / "empty.duckdb"
    db.connect(path).close()
    result = runner.invoke(cli.app, ["--db", str(path), "context-coverage"])
    assert result.exit_code == 0
    assert "0 assets" in result.stdout
    result = runner.invoke(
        cli.app, ["--db", str(path), "context-coverage", "--format", "json"]
    )
    assert json.loads(result.stdout)["suggestions"] == []


def test_a_bad_rules_file_is_a_user_error(tmp_path):
    runner = testing.CliRunner()
    path = tmp_path / "vr.duckdb"
    db.connect(path).close()
    result = runner.invoke(
        cli.app,
        ["--db", str(path), "context-coverage", "--fleet-rules", "nope.yaml"],
    )
    assert result.exit_code == 1


_GOLDEN = """\
Context coverage: 7 assets, 14 findings.
No fleet rules given: all unknown.

FIELD        UNKNOWN ASSETS    UNKNOWN FINDINGS
exposure          7 (100%)         14 (100%)
environment       7 (100%)         14 (100%)
owner             7 (100%)         14 (100%)
Partly owner-unknown: 0 assets (some findings owned, some not).

Suggested rules: add each one under the section of the same name in
fleet_rules.yaml, then set the value in its comment:

# exposure: 192.0.2.0/24 covers 3 assets, 6 findings
exposure_rules:
  - cidr: 192.0.2.0/24
    exposure: internal  # set internal or internet

# exposure: 198.51.100.0/24 covers 2 assets, 4 findings
exposure_rules:
  - cidr: 198.51.100.0/24
    exposure: internal  # set internal or internet

# environment: web covers 3 assets, 6 findings
environment_rules:
  - hostname_regex: "^web-"
    environment: production  # set production or non-production

# environment: db covers 2 assets, 4 findings
environment_rules:
  - hostname_regex: "^db-"
    environment: production  # set production or non-production

# owner: web covers 3 assets, 6 findings
asset_ownership_rules:
  - name: Hosts named web
    match_hostname: "^web-"
    owner: set-owner-team  # set the owning team

# owner: db covers 2 assets, 4 findings
asset_ownership_rules:
  - name: Hosts named db
    match_hostname: "^db-"
    owner: set-owner-team  # set the owning team"""


def test_the_rendered_table_matches_the_golden_text(con):
    data = context_coverage.build(con)
    text = context_coverage.render(data, report.ReportFormat.TABLE)
    assert text == _GOLDEN


def test_the_blank_line_after_the_title_block_is_the_same_with_rules(
    con, tmp_path
):
    path = tmp_path / "rules.yaml"
    path.write_text(_RULES)
    data = context_coverage.build(con, context_coverage.load_rules(path))
    lines = context_coverage.render(data, report.ReportFormat.TABLE).split("\n")
    assert lines[1] == "" and lines[2].startswith("FIELD")


def test_capital_letters_in_a_hostname_give_a_lower_case_prefix(tmp_path):
    connection = db.connect(tmp_path / "caps.duckdb")
    with (_FIXTURES / "context_caps.nessus").open("rb") as stream:
        parsed = nessus_xml.parse(stream, observed_at=_NOW)
    scan = records.ScanRecord(
        scan_id="s2",
        source_format=enums.SourceFormat.NESSUS_XML,
        source_filename="context_caps.nessus",
        scan_policy_name=None,
        ingested_at=_NOW,
        asset_count=len(parsed.assets),
        finding_count=len(parsed.findings),
    )
    repository.save_scan(connection, scan, parsed)
    data = context_coverage.build(connection)
    connection.close()
    assert ("environment", "web") in [
        (s.field, s.value) for s in data.suggestions
    ]


def test_a_merged_host_counts_once(tmp_path):
    connection = db.connect(tmp_path / "merged.duckdb")
    csv = tmp_path / "a.csv"
    csv.write_text(
        "Plugin ID,CVE,Risk,Host,Name\n"
        "900001,CVE-2099-30001,High,192.0.2.7,Example finding\n"
        "900001,CVE-2099-30002,High,192.0.2.7,Example finding\n"
    )
    scan = tmp_path / "b.nessus"
    scan.write_text(
        '<?xml version="1.0" ?><NessusClientData_v2><Report name="r">'
        '<ReportHost name="web-07.example.test"><HostProperties>'
        '<tag name="host-ip">192.0.2.7</tag>'
        '<tag name="host-fqdn">web-07.example.test</tag></HostProperties>'
        '<ReportItem port="0" svc_name="general" protocol="tcp" severity="3"'
        ' pluginID="900001" pluginName="Example finding"'
        ' pluginFamily="General"><cve>CVE-2099-30001</cve></ReportItem>'
        "</ReportHost></Report></NessusClientData_v2>"
    )
    ingest_service.ingest_file(connection, csv, now=_NOW)
    result = ingest_service.ingest_file(
        connection, scan, now=_NOW + datetime.timedelta(days=1)
    )
    assert len(result.history.merges) == 1
    data = context_coverage.build(connection)
    connection.close()
    assert data.total_assets == 1
    assert data.total_findings == 2  # one merged away, one resolves up
    assert {c.unknown_assets for c in data.coverage} == {1}
    assert not data.suggestions  # one machine never meets the 2-asset minimum


def _merged_fleet(tmp_path, extra_host):
    """Ingests an IP-only host, then its FQDN scan (a merge), plus
    `extra_host` in that second scan; returns the open connection."""
    connection = db.connect(tmp_path / "roots.duckdb")
    csv = tmp_path / "a.csv"
    csv.write_text(
        "Plugin ID,CVE,Risk,Host,Name\n"
        "900001,CVE-2099-30001,High,192.0.2.7,Example finding\n"
    )
    item = (
        '<ReportItem port="0" svc_name="general" protocol="tcp" severity="3"'
        ' pluginID="900001" pluginName="Example finding"'
        ' pluginFamily="General"><cve>CVE-2099-30001</cve></ReportItem>'
    )
    hosts = [("web-07.example.test", "192.0.2.7")]
    if extra_host:
        hosts.append(extra_host)
    body = "".join(
        f'<ReportHost name="{fqdn}"><HostProperties>'
        f'<tag name="host-ip">{ip}</tag>'
        f'<tag name="host-fqdn">{fqdn}</tag></HostProperties>{item}'
        "</ReportHost>"
        for fqdn, ip in hosts
    )
    scan = tmp_path / "b.nessus"
    scan.write_text(
        '<?xml version="1.0" ?><NessusClientData_v2><Report name="r">'
        f"{body}</Report></NessusClientData_v2>"
    )
    ingest_service.ingest_file(connection, csv, now=_NOW)
    ingest_service.ingest_file(
        connection, scan, now=_NOW + datetime.timedelta(days=1)
    )
    return connection


def test_asset_roots_maps_a_merged_asset_to_its_root(tmp_path):
    """The direct test of `repository.asset_roots`."""
    connection = _merged_fleet(tmp_path, ("web-08.example.test", "192.0.2.8"))
    roots = repository.asset_roots(connection)
    connection.close()
    assert roots == {
        "ip:192.0.2.7": "fqdn:web-07.example.test",
        "fqdn:web-07.example.test": "fqdn:web-07.example.test",
        "fqdn:web-08.example.test": "fqdn:web-08.example.test",
    }


def test_a_merged_host_beside_a_same_prefix_host_is_two_assets(tmp_path):
    """Only roots are counted, so a merged host and its neighbour
    give a 2-asset suggestion, not 3."""
    connection = _merged_fleet(tmp_path, ("web-08.example.test", "192.0.2.8"))
    data = context_coverage.build(connection)
    connection.close()
    assert data.total_assets == 2
    found = {(s.field, s.value): s.assets for s in data.suggestions}
    assert found[("exposure", "192.0.2.0/24")] == 2


def test_asset_roots_follows_a_merge_chain(tmp_path):
    """A chain written outside ingest (A into B, B into C) resolves every
    link to the last root."""
    connection = _merged_fleet(tmp_path, ("web-08.example.test", "192.0.2.8"))
    connection.execute(
        "UPDATE assets SET merged_into_asset_id = ? WHERE asset_id = ?",
        ["fqdn:web-08.example.test", "fqdn:web-07.example.test"],
    )
    roots = repository.asset_roots(connection)
    connection.close()
    assert roots == {
        "ip:192.0.2.7": "fqdn:web-08.example.test",
        "fqdn:web-07.example.test": "fqdn:web-08.example.test",
        "fqdn:web-08.example.test": "fqdn:web-08.example.test",
    }


@pytest.mark.parametrize(
    ("assets", "findings", "line"),
    [
        (0, 0, "Context coverage: 0 assets, 0 findings."),
        (1, 1, "Context coverage: 1 asset, 1 finding."),
        (2, 2, "Context coverage: 2 assets, 2 findings."),
        (1, 2, "Context coverage: 1 asset, 2 findings."),
    ],
)
def test_the_header_uses_the_singular_for_one(assets, findings, line):
    data = context_coverage.ContextCoverage(
        total_assets=assets,
        total_findings=findings,
        rules_loaded=True,
        coverage=(),
        suggestions=(),
    )
    text = context_coverage.render(data, report.ReportFormat.TABLE)
    assert text.splitlines()[0] == line
    document = json.loads(
        context_coverage.render(data, report.ReportFormat.JSON)
    )
    # The JSON keeps plain numbers.
    assert (document["total_assets"], document["total_findings"]) == (
        assets,
        findings,
    )
