"""A Trivy report that looks filtered holds findings (V2B-D11 d).

`--severity HIGH,CRITICAL` drops severity bands from a report, and
`--ignore-unfixed` drops findings with no fix. A finding such a report
leaves out is held as `needs_review`, never closed, until a report lists
its class again or the user says `--complete`. Everything is synthetic.
"""

import datetime
import json

import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.services import errors
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_NOW = datetime.datetime(2026, 12, 8, 1, 0, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_IMAGE = "registry.example.test/team/app"

# (CVE, package, severity, fixed version); "" is no fix.
_FULL = (
    ("CVE-2099-0001", "pkg-a", "CRITICAL", "1.0.1"),
    ("CVE-2099-0002", "pkg-b", "HIGH", "1.0.1"),
    ("CVE-2099-0006", "pkg-f", "HIGH", "1.0.1"),
    ("CVE-2099-0007", "pkg-g", "MEDIUM", "2.0.0"),
    ("CVE-2099-0005", "pkg-e", "MEDIUM", ""),
    ("CVE-2099-0003", "pkg-c", "LOW", "1.0.1"),
    ("CVE-2099-0004", "pkg-d", "LOW", ""),
)


def _report(rows, tag="1", salt=0):
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": f"{_IMAGE}:{tag}",
            "ArtifactType": "container_image",
            "Results": [
                {
                    "Target": "app",
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": cve,
                            "PkgName": pkg,
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": fix,
                            "Severity": severity,
                        }
                        for cve, pkg, severity, fix in rows
                    ],
                }
            ],
        },
        indent=salt,
    )


def _without(*cves):
    return tuple(r for r in _FULL if r[0] not in cves)


class _Db:
    """A database and a clock that moves one hour per ingest."""

    def __init__(self, tmp_path):
        self.path = tmp_path / "vr.duckdb"
        self.dir = tmp_path
        self.count = 0

    def ingest(self, rows, tag="1", complete=False, salt=0, name=None):
        self.count += 1
        file = self.dir / (name or f"r{self.count}.json")
        if name is None or not file.exists():
            file.write_text(_report(rows, tag, salt), encoding="utf-8")
        con = db.connect(self.path)
        try:
            return ingest_service.ingest_file(
                con,
                file,
                now=_NOW + datetime.timedelta(hours=self.count),
                complete=complete,
            )
        finally:
            con.close()

    def latest(self, tag="1"):
        """Each finding's latest status and reason, by CVE."""
        con = db.connect(self.path)
        try:
            rows = con.execute(
                "SELECT f.cve_id, h.status, h.reason FROM ("
                " SELECT finding_id, status, reason, row_number() OVER ("
                "  PARTITION BY finding_id"
                "  ORDER BY observed_at DESC, scan_id DESC) AS position"
                " FROM finding_history) h"
                " JOIN findings f ON f.finding_id = h.finding_id"
                " WHERE h.position = 1 AND f.asset_id = ?",
                [f"image:{_IMAGE}:{tag}"],
            ).fetchall()
        finally:
            con.close()
        return {cve: (status, reason) for cve, status, reason in rows}


@pytest.fixture(name="store")
def _store(tmp_path):
    return _Db(tmp_path)


_LOW = "the report lists no LOW findings (was it filtered?)"
_NO_FIX = "the report lists no findings without a fix (was it filtered?)"
_OPEN = ("open", None)
_FIXED = ("fixed", None)


def _counts(result):
    h = result.history
    return (h.open, h.fixed, h.needs_review, h.held_filtered)


def test_a_first_scan_has_nothing_to_compare(store):
    """(e) The first scan of a tag closes and holds nothing."""
    result = store.ingest(_without("CVE-2099-0003", "CVE-2099-0004"))
    assert _counts(result) == (5, 0, 0, 0)
    assert result.history.filtered_classes == ()


def test_a_finding_gone_while_its_class_remains_closes(store):
    """(a) HIGH is still listed (CVE-2099-0006), so CVE-2099-0002 closes."""
    store.ingest(_FULL)
    result = store.ingest(_without("CVE-2099-0002"))
    assert _counts(result) == (6, 1, 0, 0)
    assert store.latest()["CVE-2099-0002"] == _FIXED


def test_a_missing_severity_band_holds_its_findings(store):
    """(b) No LOW at all: both LOW findings are held, nothing closes."""
    store.ingest(_FULL)
    result = store.ingest(_without("CVE-2099-0003", "CVE-2099-0004"))
    assert _counts(result) == (5, 0, 2, 2)
    assert result.history.filtered_classes == ("low",)
    latest = store.latest()
    assert latest["CVE-2099-0003"] == ("needs_review", _LOW)
    # Also a no-fix finding, but no-fix is still listed (CVE-2099-0005):
    # held for its band.
    assert latest["CVE-2099-0004"] == ("needs_review", _LOW)
    assert latest["CVE-2099-0001"] == _OPEN


def test_missing_no_fix_findings_are_held(store):
    """(c) `--ignore-unfixed`: every finding without a fix is gone."""
    store.ingest(_FULL)
    result = store.ingest(_without("CVE-2099-0004", "CVE-2099-0005"))
    assert _counts(result) == (5, 0, 2, 2)
    assert result.history.filtered_classes == ("no fix",)
    latest = store.latest()
    assert latest["CVE-2099-0004"] == ("needs_review", _NO_FIX)
    assert latest["CVE-2099-0005"] == ("needs_review", _NO_FIX)


def test_two_bands_and_no_fix_together(store):
    """`--severity HIGH,CRITICAL --ignore-unfixed`: only fixed HIGH and
    CRITICAL findings are listed."""
    store.ingest(_FULL)
    result = store.ingest(
        [r for r in _FULL if r[2] in ("HIGH", "CRITICAL") and r[3]]
    )
    assert _counts(result) == (3, 0, 4, 4)
    assert result.history.filtered_classes == ("medium", "low")
    latest = store.latest()
    medium = "the report lists no MEDIUM findings (was it filtered?)"
    assert latest["CVE-2099-0007"] == ("needs_review", medium)
    assert latest["CVE-2099-0005"] == ("needs_review", medium)
    assert latest["CVE-2099-0003"] == ("needs_review", _LOW)
    assert latest["CVE-2099-0004"] == ("needs_review", _LOW)


def test_a_second_filtered_report_still_holds(store):
    """Owner's reading (2026-12-08): the classes come from the findings
    still outstanding, so a second filtered report does not close what the
    first one held."""
    store.ingest(_FULL)
    filtered = _without("CVE-2099-0003", "CVE-2099-0004")
    store.ingest(filtered)
    result = store.ingest(filtered, salt=1)
    assert _counts(result) == (5, 0, 2, 2)
    assert store.latest()["CVE-2099-0003"] == ("needs_review", _LOW)


def test_a_held_finding_listed_again_is_open(store):
    store.ingest(_FULL)
    store.ingest(_without("CVE-2099-0003", "CVE-2099-0004"))
    result = store.ingest(_FULL, salt=1)
    assert _counts(result) == (7, 0, 0, 0)
    assert result.history.reopened == 0
    assert store.latest()["CVE-2099-0003"] == _OPEN


def test_a_class_listed_again_closes_its_held_findings(store):
    """A later report lists LOW again (CVE-2099-0003 only), so the held
    CVE-2099-0004 closes."""
    store.ingest(_FULL)
    store.ingest(_without("CVE-2099-0003", "CVE-2099-0004"))
    result = store.ingest(_without("CVE-2099-0004"))
    assert _counts(result) == (6, 1, 0, 0)
    assert store.latest()["CVE-2099-0004"] == _FIXED


_UNKNOWN = "the report lists no findings of UNKNOWN severity (was it filtered?)"
_H = ("CVE-2099-0008", "pkg-h", "UNKNOWN", "1.0.1")
_I = ("CVE-2099-0009", "pkg-i", "UNKNOWN", "1.0.1")


def test_a_missing_unknown_severity_holds_its_findings(store):
    """Owner, 2026-12-08: `--severity HIGH,CRITICAL` also drops `UNKNOWN`,
    so a finding of no severity is held like a band."""
    store.ingest((*_FULL, _H))
    result = store.ingest(_FULL)
    assert _counts(result) == (7, 0, 1, 1)
    assert result.history.filtered_classes == ("unknown",)
    assert store.latest()["CVE-2099-0008"] == ("needs_review", _UNKNOWN)


def test_an_unknown_finding_gone_while_another_remains_closes(store):
    store.ingest((*_FULL, _H, _I))
    result = store.ingest((*_FULL, _I))
    assert _counts(result) == (8, 1, 0, 0)
    assert store.latest()["CVE-2099-0008"] == _FIXED


def test_complete_closes_a_held_unknown_finding(store):
    store.ingest((*_FULL, _H))
    store.ingest(_FULL, name="f.json")
    again = store.ingest((), name="f.json", complete=True)
    assert again.completed == 1
    assert store.latest()["CVE-2099-0008"] == _FIXED


def test_complete_closes_what_would_be_held(store):
    """(d) `--complete` on a new file: the report is unfiltered."""
    store.ingest(_FULL)
    result = store.ingest(
        _without("CVE-2099-0003", "CVE-2099-0004"), complete=True
    )
    assert _counts(result) == (5, 2, 0, 0)
    assert store.latest()["CVE-2099-0003"] == _FIXED


def test_complete_on_a_stored_file_closes_what_it_held(store):
    """(d) Owner's reading (2026-12-08): the same file again with
    `--complete` closes the findings it held."""
    store.ingest(_FULL)
    filtered = _without("CVE-2099-0003", "CVE-2099-0004")
    store.ingest(filtered, name="filtered.json")
    again = store.ingest(filtered, name="filtered.json", complete=True)
    assert again.already_ingested
    assert again.completed == 2
    latest = store.latest()
    assert latest["CVE-2099-0003"] == _FIXED
    assert latest["CVE-2099-0004"] == _FIXED
    # Once more: nothing left to close.
    third = store.ingest(filtered, name="filtered.json", complete=True)
    assert (third.already_ingested, third.completed) == (True, 0)


def test_complete_on_a_stored_file_leaves_other_reasons_alone(store):
    """Only rows held for a class are closed, not a row held for another
    reason."""
    store.ingest(_FULL)
    store.ingest(_without("CVE-2099-0003", "CVE-2099-0004"), name="f.json")
    con = db.connect(store.path)
    try:
        con.execute(
            "UPDATE finding_history SET reason = ?"
            " WHERE status = 'needs_review' AND finding_id IN ("
            " SELECT finding_id FROM findings WHERE cve_id = ?)",
            [enums.ClosureBlock.NO_CREDENTIALS.value, "CVE-2099-0003"],
        )
    finally:
        con.close()
    again = store.ingest((), name="f.json", complete=True)
    assert again.completed == 1
    assert store.latest()["CVE-2099-0003"][0] == "needs_review"


def test_complete_on_an_older_stored_file_is_refused(store):
    store.ingest(_FULL)
    store.ingest(_without("CVE-2099-0003", "CVE-2099-0004"), name="old.json")
    store.ingest(_FULL, salt=1)
    with pytest.raises(errors.UserError) as caught:
        store.ingest((), name="old.json", complete=True)
    assert str(caught.value) == (
        "old.json: a later scan of this artifact is stored, so --complete"
        " cannot change what this one held"
    )
    assert store.latest()["CVE-2099-0003"] == _OPEN


def test_another_tag_compares_with_nothing(store):
    """(f) A different tag is a different asset (V2B-D2)."""
    store.ingest(_FULL, tag="1")
    result = store.ingest(_without("CVE-2099-0003", "CVE-2099-0004"), tag="2")
    assert _counts(result) == (5, 0, 0, 0)
    assert set(store.latest("1").values()) == {_OPEN}


@pytest.mark.parametrize(
    ("name", "content", "adapter"),
    [
        ("x.csv", "HostName,CveId,ProductName\nh,CVE-2099-1,p\n", "generic"),
        (
            "x.nessus",
            '<?xml version="1.0"?><NessusClientData_v2></NessusClientData_v2>',
            "Nessus",
        ),
    ],
)
def test_complete_is_refused_for_other_adapters(store, name, content, adapter):
    """(h) Nothing is stored."""
    file = store.dir / name
    file.write_text(content, encoding="utf-8")
    con = db.connect(store.path)
    try:
        with pytest.raises(errors.UserError) as caught:
            ingest_service.ingest_file(con, file, now=_NOW, complete=True)
        assert con.execute("SELECT count(*) FROM scans").fetchone() == (0,)
    finally:
        con.close()
    assert str(caught.value) == (
        "--complete applies to Trivy reports only; this file is read with"
        f" the {adapter} adapter"
    )


def _cli(store, rows, *args, name=None):
    store.count += 1
    file = store.dir / (name or f"c{store.count}.json")
    if not file.exists():
        file.write_text(_report(rows), encoding="utf-8")
    return _RUNNER.invoke(
        cli.app, ["--db", str(store.path), "ingest", str(file), *args]
    )


def test_the_notice_text(store):
    """(g) Counts and severity words only."""
    assert _cli(store, _FULL).exit_code == 0
    result = _cli(
        store,
        [r for r in _FULL if r[2] != "LOW" and r[0] != "CVE-2099-0002"],
    )
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[-2:] == [
        "Since the last scan: 1 fixed, 0 reopened, 2 need review.",
        "1 finding closed; 2 held for review because this report lists no"
        " LOW findings (was it filtered? re-ingest with --complete if not).",
    ]


def test_the_notice_names_every_class(store):
    assert _cli(store, _FULL).exit_code == 0
    result = _cli(
        store, [r for r in _FULL if r[2] in ("HIGH", "CRITICAL") and r[3]]
    )
    assert result.stdout.splitlines()[-1] == (
        "0 findings closed; 4 held for review because this report lists no"
        " MEDIUM or LOW findings (was it filtered? re-ingest with --complete"
        " if not)."
    )
    result = _cli(store, _without("CVE-2099-0004", "CVE-2099-0005"))
    assert result.stdout.splitlines()[-1] == (
        "0 findings closed; 2 held for review because this report lists no"
        " findings without a fix (was it filtered? re-ingest with --complete"
        " if not)."
    )


def test_the_notice_names_unknown_severity(store):
    assert _cli(store, (*_FULL, _H)).exit_code == 0
    result = _cli(store, [r for r in _FULL if r[2] != "LOW"])
    assert result.stdout.splitlines()[-1] == (
        "0 findings closed; 3 held for review because this report lists no"
        " LOW findings and no findings of UNKNOWN severity (was it filtered?"
        " re-ingest with --complete if not)."
    )


def test_the_cli_complete_on_a_stored_file(store):
    assert _cli(store, _FULL).exit_code == 0
    filtered = _without("CVE-2099-0003", "CVE-2099-0004")
    assert _cli(store, filtered, name="f.json").exit_code == 0
    result = _cli(store, filtered, "--complete", name="f.json")
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines()[0].endswith(
        ": --complete closed 2 findings it held for review."
    )


def test_the_cli_refuses_complete_for_a_csv(store):
    file = store.dir / "x.csv"
    file.write_text("HostName,CveId,ProductName\nh,CVE-2099-1,p\n")
    result = _RUNNER.invoke(
        cli.app, ["--db", str(store.path), "ingest", str(file), "--complete"]
    )
    assert result.exit_code == 1
    assert "--complete applies to Trivy reports only" in result.stderr
