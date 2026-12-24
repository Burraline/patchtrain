"""Tests for the sanitized CSV export (services/export.py)."""

import csv
import datetime
import io
import os
import stat
import uuid

import feed_fakes
import pytest
from typer.testing import CliRunner

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import export
from patchtrain.services import feeds as feed_service
from patchtrain.services import report
from patchtrain.store import db
from patchtrain.store import repository

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_Q = enums.PrimaryQueue
_HOSTILE = '=HYPERLINK("http://x","y")'


# --- one cell ----------------------------------------------------------------


@pytest.mark.parametrize(
    "text, want",
    [
        ("plain", "plain"),
        ("", ""),
        ("=1+1", "'=1+1"),
        ("+1", "'+1"),
        ("-1", "'-1"),
        ("-", "'-"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\t=1", "'?=1"),
        ("\r=1", "'?=1"),
        ("\tplain", "'?plain"),
        ("\rplain", "'?plain"),
        (" =1+1", "' =1+1"),
        ("  \t@x", "'  ?@x"),
        ("\u202e=1", "'?=1"),  # A direction mark hides the trigger.
        ("\u200b+1", "'?+1"),
        ("＝1", "'＝1"),  # Full-width forms of = + - @.
        ("＋1", "'＋1"),
        ("－1", "'－1"),
        ("＠x", "'＠x"),
        ("a=1", "a=1"),  # Only the start matters.
        ("a\n=1", "a?=1"),
        ("line1\nline2", "line1?line2"),
        ("tab\there", "tab?here"),
        ("it's", "it's"),
        ("'=1", "'=1"),
        ("a\u202eb", "a?b"),
        ("\x1b[31mred", "?[31mred"),
        ("é=ü", "é=ü"),
        ("5", "5"),
    ],
)
def test_one_cell(text, want):
    assert export.neutralize(text) == want


@pytest.mark.parametrize(
    "lead",
    ["\u115f", "\u1160", "\uffa0", "\u2800", "\u17b4", "\u17b5"]
    + ["\u180b", "\u180c", "\u180d", "\u180f"]
    + ["\U00016fe4", "\U00013441", "\U00013442", "\U0001d159"],
)
def test_a_vul154_invisible_lead_does_not_hide_a_trigger(lead):
    assert export.neutralize(f"{lead}=1") == "'?=1"
    assert export.neutralize(f"{lead}plain") == "?plain"


def test_a_neutralized_cell_is_never_a_formula_start():
    for trigger in export.FORMULA_TRIGGERS:
        for prefix in ("", " ", "\t", "\u202e", "  \r "):
            cell = export.neutralize(prefix + trigger + "x")
            assert cell[0] == "'", (prefix, trigger)


# --- rows ----------------------------------------------------------------


def _row(n, queue=_Q.PATCH, control=False, **kwargs):
    base = {
        "finding_id": uuid.UUID(int=n),
        "priority_tier": enums.PriorityTier.ACT_NOW,
        "priority_rule": 1,
        "advisory_id": f"CVE-2099-{n:04d}",
        "title": 'Title, with "quotes" and a comma',
        "asset_id": f"fqdn:h{n}.example.test",
        "package_key": "openssl",
        "kev": True,
        "epss": 0.5,
        "cvss": 9.8,
        "lifecycle_state": enums.LifecycleState.PATCH_AVAILABLE,
        "rationale": "rule 1: x; lifecycle PATCH_AVAILABLE: a reason",
        "primary_queue": queue,
        "sla_due_at": _T0,
        "exception_id": None,
        "requires_compensating_control": control,
    }
    base.update(kwargs)
    return records.ReportRow(**base)


def _read(text):
    return list(csv.reader(io.StringIO(text, newline="")))


def test_the_header_and_column_order_are_stable():
    rows = _read(export.render([], _Q.PATCH))
    assert rows == [list(export.COLUMNS)]
    assert export.COLUMNS[0] == "finding_id" and "queue" in export.COLUMNS


def test_only_the_asked_queue_is_exported():
    rows = [
        _row(1, _Q.PATCH),
        _row(2, _Q.SUPPRESSED),
        _row(3, _Q.PATCH),
        _row(4, _Q.DEFERRED),
    ]
    out = _read(export.render(rows, _Q.PATCH))
    assert [r[0] for r in out[1:]] == [
        str(uuid.UUID(int=1)),
        str(uuid.UUID(int=3)),
    ]
    assert len(_read(export.render(rows, _Q.TRIAGE_REVIEW))) == 1  # Empty.


def test_the_compensating_control_view_includes_the_flag():
    rows = [
        _row(1, _Q.COMPENSATING_CONTROL),
        _row(2, _Q.MODERNIZATION, control=True),
        _row(3, _Q.PATCH),
    ]
    out = _read(export.render(rows, _Q.COMPENSATING_CONTROL))
    assert [r[0] for r in out[1:]] == [
        str(uuid.UUID(int=1)),
        str(uuid.UUID(int=2)),
    ]
    # A plain queue export does not pull in the flag.
    assert len(_read(export.render(rows, _Q.MODERNIZATION))) == 2


def test_quotes_commas_and_newlines_round_trip_through_csv():
    row = _row(
        1,
        title='say "hi", then\nleave',
        package_key="a,b",
        asset_id='x"y',
    )
    text = export.render([row], _Q.PATCH)
    assert text.endswith("\r\n") and "\r\n" in text
    cells = dict(zip(export.COLUMNS, _read(text)[1]))
    assert cells["title"] == 'say "hi", then?leave'
    assert cells["package"] == "a,b" and cells["asset"] == 'x"y'
    # One record per line: no raw newline inside a cell.
    assert len(text.split("\r\n")) == 3


def test_hostile_text_in_every_text_column_is_neutralized():
    row = _row(
        1,
        advisory_id=_HOSTILE,
        package_key="@pkg",
        asset_id="+asset",
        title="-title",
        exception_id="=exc",
        rationale="rule 1: x; lifecycle UNKNOWN: =cmd",
    )
    cells = dict(zip(export.COLUMNS, _read(export.render([row], _Q.PATCH))[1]))
    for name in ("advisory", "package", "asset", "title", "exception"):
        assert cells[name].startswith("'"), name
    assert cells["lifecycle_reason"] == "'=cmd"
    for value in cells.values():
        assert value[:1] not in export.FORMULA_TRIGGERS


def test_numbers_and_empty_values():
    row = _row(1, epss=None, cvss=None, sla_due_at=None, title=None)
    cells = dict(zip(export.COLUMNS, _read(export.render([row], _Q.PATCH))[1]))
    assert (cells["epss"], cells["cvss"], cells["sla_due"], cells["title"]) == (
        "",
        "",
        "",
        "",
    )
    full = dict(
        zip(export.COLUMNS, _read(export.render([_row(1)], _Q.PATCH))[1])
    )
    assert (full["epss"], full["cvss"], full["kev"]) == ("0.5000", "9.8", "yes")


# --- the file -------------------------------------------------------------


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def test_the_file_is_written_with_mode_0600_even_with_a_loose_umask(tmp_path):
    path = tmp_path / "out.csv"
    old = os.umask(0)
    try:
        export.write_atomically(path, "a,b\r\n", force=False)
    finally:
        os.umask(old)
    assert _mode(path) == 0o600
    assert path.read_bytes() == b"a,b\r\n"
    assert [p.name for p in tmp_path.iterdir()] == ["out.csv"]  # No temp file.


def test_an_existing_file_is_not_overwritten_without_force(tmp_path):
    path = tmp_path / "out.csv"
    path.write_text("old")
    with pytest.raises(errors.UserError, match="--force"):
        export.write_atomically(path, "new", force=False)
    assert path.read_text() == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["out.csv"]
    export.write_atomically(path, "new", force=True)
    assert path.read_text() == "new" and _mode(path) == 0o600


def test_force_replaces_the_file_and_tightens_its_mode(tmp_path):
    path = tmp_path / "out.csv"
    path.write_text("old")
    os.chmod(path, 0o644)
    export.write_atomically(path, "new", force=True)
    assert _mode(path) == 0o600


@pytest.mark.parametrize("force", [False, True])
def test_a_symbolic_link_is_refused_and_its_target_untouched(tmp_path, force):
    target = tmp_path / "target.txt"
    target.write_text("keep")
    link = tmp_path / "out.csv"
    link.symlink_to(target)
    with pytest.raises(errors.UserError, match="symbolic link"):
        export.write_atomically(link, "new", force=force)
    assert target.read_text() == "keep" and link.is_symlink()


def test_a_dangling_link_is_refused_too(tmp_path):
    link = tmp_path / "out.csv"
    link.symlink_to(tmp_path / "missing")
    with pytest.raises(errors.UserError, match="symbolic link"):
        export.write_atomically(link, "x", force=True)
    assert not (tmp_path / "missing").exists()


def test_a_directory_or_missing_folder_is_refused(tmp_path):
    (tmp_path / "d").mkdir()
    with pytest.raises(errors.UserError, match="not a regular file"):
        export.write_atomically(tmp_path / "d", "x", force=True)
    with pytest.raises(errors.UserError, match="folder does not exist"):
        export.write_atomically(tmp_path / "no" / "out.csv", "x", force=False)


def test_a_failed_write_leaves_no_temp_file(tmp_path, monkeypatch):
    def broken(*_):
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", broken)
    with pytest.raises(errors.UserError, match="cannot write"):
        export.write_atomically(tmp_path / "out.csv", "x", force=False)
    assert not list(tmp_path.iterdir())


# --- end to end --------------------------------------------------------------


@pytest.fixture(name="env")
def _env(tmp_path):
    path = tmp_path / "vr.duckdb"
    con = db.connect(path)
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    asset = records.AssetRecord(
        asset_id="fqdn:=evil.example.test",
        asset_type=enums.AssetType.HOST,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn="=evil.example.test",
        ip_address=None,
        operating_system=None,
        first_seen=_T0,
        last_seen=_T0,
    )
    findings = tuple(
        records.FindingRecord(
            asset_id=asset.asset_id,
            advisory_id=cve,
            cve_id=cve,
            package_key=package,
            raw_plugin_id=str(n),
            title=title,
            cvss_score=9.0,
        )
        for n, (cve, package, title) in enumerate(
            [
                ("CVE-2099-10001", "900001", "=cmd|'/C calc'!A0"),
                ("CVE-2099-10002", "900002", "@SUM(1)\nsecond line"),
                ("CVE-2099-10003", "900003", 'quote " and, comma'),
            ]
        )
    )
    parsed = records.ParsedScan(
        "P1",
        (asset,),
        findings,
        coverage=(records.AssetCoverage(asset.asset_id, True),),
    )
    scan = records.ScanRecord(
        "scan-1", enums.SourceFormat.NESSUS_XML, "x", "P1", _T0, 1, 3
    )
    repository.save_scan(con, scan, parsed)
    evaluate_service.evaluate(
        con, directory, now=_T0 + datetime.timedelta(hours=1)
    )
    yield con, tmp_path, path
    con.close()


def test_the_export_matches_the_report_rows(env):
    con, tmp_path, _ = env
    out = tmp_path / "q.csv"
    result = export.export_queue(con, _Q.TRIAGE_REVIEW, out)
    data = report.stored_report(con)
    expected = [r for r in data.rows if r.primary_queue == _Q.TRIAGE_REVIEW]
    assert result.rows == len(expected) > 0
    table = _read(out.read_text())
    assert [r[0] for r in table[1:]] == [str(r.finding_id) for r in expected]
    assert [r[3] for r in table[1:]] == [r.advisory_id for r in expected]
    assert _mode(out) == 0o600
    # Hostile scanner text did not become a formula.
    flat = [cell for row in table[1:] for cell in row]
    assert all(c[:1] not in export.FORMULA_TRIGGERS for c in flat)
    assert any(c.startswith("'=cmd") for c in flat)


def test_an_empty_queue_writes_just_the_header(env):
    con, tmp_path, _ = env
    out = tmp_path / "empty.csv"
    result = export.export_queue(con, _Q.SUPPRESSED, out)
    assert result.rows == 0
    assert _read(out.read_text()) == [list(export.COLUMNS)]


def test_no_stored_run_is_a_clear_error(tmp_path):
    con = db.connect(tmp_path / "empty.duckdb")
    with pytest.raises(errors.UserError, match="run evaluate first"):
        export.export_queue(con, _Q.PATCH, tmp_path / "x.csv")
    assert not (tmp_path / "x.csv").exists()
    con.close()


def test_cli_exports_refuses_overwrite_and_unknown_queues(env):
    con, tmp_path, path = env
    con.close()
    runner = CliRunner()

    def run(*args):
        return runner.invoke(cli.app, ["--db", str(path), "export", *args])

    out = tmp_path / "cli.csv"
    done = run("--queue", "TRIAGE_REVIEW", "--output", str(out))
    assert done.exit_code == 0, done.output
    assert "Wrote 3 findings" in done.stdout
    assert "calc" not in done.output  # No row content on the screen.
    again = run("--queue", "TRIAGE_REVIEW", "--output", str(out))
    assert again.exit_code == 1 and again.stderr.startswith("error: ")
    assert "Traceback" not in again.output
    forced = run("--queue", "TRIAGE_REVIEW", "--output", str(out), "--force")
    assert forced.exit_code == 0
    unknown = run("--queue", "NOPE", "--output", str(tmp_path / "u.csv"))
    assert unknown.exit_code == 2 and not (tmp_path / "u.csv").exists()
    link = tmp_path / "link.csv"
    link.symlink_to(out)
    linked = run("--queue", "PATCH", "--output", str(link), "--force")
    assert linked.exit_code == 1 and "symbolic link" in linked.stderr
    db.connect(path).close()
