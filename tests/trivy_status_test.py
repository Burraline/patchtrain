"""Storing a Trivy vulnerability's status (V2B-D11 a).

Synthetic reports only (`example.test`, `CVE-2099-*`). The status is stored
per finding and scan beside the source severity, counted in
`priority-vs-source`, and never decides anything else.
"""

import datetime
import io
import json
import pathlib

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.ingest import trivy
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db
from patchtrain.store import source_facts

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "trivy"
_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 1, 3, tzinfo=_UTC)
_T1 = _T0 + datetime.timedelta(days=1)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=_UTC)
_KEV = "CVE-2099-10001"  # In the sample KEV file: ACT_NOW.
_RUNNER = testing.CliRunner()
_S = enums.SourceStatus


def _report(*statuses, cve=_KEV):
    """A report of one npm package per status; `None` leaves Status out."""
    vulnerabilities = []
    for number, status in enumerate(statuses):
        item = {
            "VulnerabilityID": cve,
            "PkgName": f"pkg-{number}",
            "InstalledVersion": "1.0.0",
            "Severity": "HIGH",
        }
        if status is not None:
            item["Status"] = status
        vulnerabilities.append(item)
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "registry.example.test/team/app:1",
            "ArtifactType": "container_image",
            "Results": [
                {
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Vulnerabilities": vulnerabilities,
                }
            ],
        }
    ).encode()


def _parse(data):
    return trivy.parse(io.BytesIO(data), observed_at=_T0)


def test_every_status_word_is_read_exactly():
    scan = trivy.parse(
        open(_FIXTURES / "statuses_and_severities.json", "rb"),
        observed_at=_T0,
    )
    got = {f.advisory_id: f.source_facts.status for f in scan.findings}
    assert got == {
        "CVE-2099-39000": _S.UNKNOWN,
        "CVE-2099-39001": _S.NOT_AFFECTED,
        "CVE-2099-39002": _S.AFFECTED,
        "CVE-2099-39003": _S.FIXED,
        "CVE-2099-39004": _S.UNDER_INVESTIGATION,
        "CVE-2099-39005": _S.WILL_NOT_FIX,
        "CVE-2099-39006": _S.FIX_DEFERRED,
        "CVE-2099-39007": _S.END_OF_LIFE,
    }
    assert scan.refused_rows == 0


@pytest.mark.parametrize(
    "word",
    ["Affected", "AFFECTED", "patched", "", " fixed", 7, ["fixed"], None],
)
def test_a_word_outside_the_eight_is_no_status_and_no_refusal(word):
    scan = _parse(_report(word))
    assert scan.refused_rows == 0
    assert scan.findings[0].source_facts.status is None


def test_a_missing_status_is_no_status():
    scan = _parse(_report(None))
    assert scan.findings[0].source_facts.status is None
    assert scan.findings[0].source_facts.severity == enums.SourceSeverity.HIGH


# --- stored --------------------------------------------------------------


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "t.duckdb")
    yield connection
    connection.close()


def _ingest(con, tmp_path, name, data, when):
    path = tmp_path / name
    path.write_bytes(data)
    return ingest_service.ingest_file(con, path, now=when)


def _stored(con, scan_name):
    return dict(
        con.execute(
            "SELECT f.package_name, s.vendor_status FROM finding_source_facts s"
            " JOIN findings f USING (finding_id)"
            " JOIN scans c ON c.scan_id = s.scan_id"
            " WHERE c.source_filename = ?",
            [scan_name],
        ).fetchall()
    )


def test_the_status_is_stored_beside_the_severity(con, tmp_path):
    _ingest(
        con,
        tmp_path,
        "one.json",
        _report("fixed", "will_not_fix", None, "bogus"),
        _T0,
    )
    assert _stored(con, "one.json") == {
        "pkg-0": "fixed",
        "pkg-1": "will_not_fix",
        "pkg-2": None,
        "pkg-3": None,
    }
    assert con.execute(
        "SELECT DISTINCT severity FROM finding_source_facts"
    ).fetchall() == [("high",)]


def test_a_later_scan_replaces_the_status_even_with_none(con, tmp_path):
    _ingest(con, tmp_path, "one.json", _report("will_not_fix"), _T0)
    _ingest(con, tmp_path, "two.json", _report("fixed"), _T1)
    _ingest(con, tmp_path, "three.json", _report(None), _T1 + (_T1 - _T0))
    assert _stored(con, "one.json") == {"pkg-0": "will_not_fix"}
    assert _stored(con, "two.json") == {"pkg-0": "fixed"}
    assert _stored(con, "three.json") == {"pkg-0": None}


def test_a_generic_csv_row_has_no_status(con, tmp_path):
    csv_path = tmp_path / "r.csv"
    csv_path.write_text(
        "HostName,CveId,ProductName,Severity\n"
        f"host-001.example.test,{_KEV},Widget,High\n",
        encoding="utf-8",
    )
    ingest_service.ingest_file(con, csv_path, now=_T0, scanner="generic")
    assert con.execute(
        "SELECT vendor_status FROM finding_source_facts"
    ).fetchall() == [(None,)]


# --- priority-vs-source ----------------------------------------------------


def _evaluated(con, tmp_path, data):
    directory = tmp_path / "t.duckdb.snapshots"
    feed_service.sync_feeds(
        con,
        directory,
        now=_T0,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
    )
    _ingest(con, tmp_path, "r.json", data, _T0)
    return evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="run-1"
    ).run


def test_the_status_counts_use_each_findings_newest_status(con, tmp_path):
    run = _evaluated(
        con,
        tmp_path,
        _report(
            "not_affected",
            "will_not_fix",
            "fix_deferred",
            "end_of_life",
            "affected",
            "affected",
            "fixed",
            "unknown",
            None,
        ),
    )
    counts = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    assert counts.findings == 9
    assert counts.status_not_affected == 1
    assert counts.status_no_fix == 3
    # The severity is HIGH for every finding, so none counts as medium or low
    # and none is "no source data": the status rows change neither.
    assert (counts.medium_or_low, counts.no_source_data) == (0, 0)
    assert counts.status_not_affected + counts.status_no_fix <= counts.findings


def test_a_status_alone_is_still_no_source_data(con, tmp_path):
    data = json.loads(_report("will_not_fix"))
    data["Results"][0]["Vulnerabilities"][0]["Severity"] = "UNKNOWN"
    run = _evaluated(con, tmp_path, json.dumps(data).encode())
    counts = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    assert (counts.findings, counts.no_source_data) == (1, 1)
    assert counts.status_no_fix == 1


def test_the_report_prints_both_rows_and_no_name(tmp_path, monkeypatch):
    monkeypatch.setattr(feed_service, "default_fetcher", feed_fakes.Fetcher)
    database = str(tmp_path / "t.duckdb")
    report = tmp_path / "r.json"
    report.write_bytes(_report("not_affected", "end_of_life", "end_of_life"))
    for args in (
        ["sync-feeds", "--no-amazon-linux"],
        ["ingest", str(report)],
        ["evaluate"],
    ):
        assert _RUNNER.invoke(cli.app, ["--db", database, *args]).exit_code == 0
    table = _RUNNER.invoke(cli.app, ["--db", database, "priority-vs-source"])
    assert table.exit_code == 0
    lines = table.stdout.splitlines()
    # V2B-D26 added the TRACK and DEFER columns; these findings are ACT_NOW.
    assert (
        "Status: not affected                    1           0           0"
        "           0"
    ) in lines
    assert (
        "Status: will not fix                    2           0           0"
        "           0"
    ) in lines
    document = json.loads(
        _RUNNER.invoke(
            cli.app,
            ["--db", database, "priority-vs-source", "--format", "json"],
        ).stdout
    )
    assert document["tiers"]["ACT_NOW"]["status_not_affected"] == 1
    assert document["tiers"]["ACT_NOW"]["status_no_fix"] == 2
    for leak in ("registry.example.test", "team/app", "pkg-"):
        assert leak not in table.stdout
