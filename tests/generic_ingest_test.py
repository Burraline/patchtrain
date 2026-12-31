"""Ingesting a generic CSV through the service and the CLI.

Every host name and product is synthetic (`example.test`, RFC 5737).
"""

import csv
import datetime
import hashlib
import io
import re

import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.services import errors
from patchtrain.services import export as export_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_HEAD = "HostName,CveId,ProductVendor,ProductName,ProductVersion,Application\n"
_MAPPING = (
    "columns:\n  host: [HostName]\n  cve: [CveId]\n  vendor: [ProductVendor]\n"
    "  product: [ProductName]\n  version: [ProductVersion]\n"
    "  application: [Application]\n"
)
_runner = testing.CliRunner()


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    yield con, tmp_path
    con.close()


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _ingest(con, path, **kwargs):
    return ingest_service.ingest_file(
        con, path, now=_NOW, scanner="generic", **kwargs
    )


def _csv(tmp_path, name="report.csv", rows=None):
    rows = rows or [
        "host-001.example.test,CVE-2099-10001,Example Corp,Widget,1.0,billing",
        "host-001.example.test,CVE-2099-10001,Example Corp,Gadget,2.0,billing",
    ]
    return _write(tmp_path, name, _HEAD + "\n".join(rows) + "\n")


def test_a_generic_csv_is_stored_with_its_format_and_application(env):
    con, tmp_path = env
    mapping = _write(tmp_path, "m.yaml", _MAPPING)
    result = _ingest(con, _csv(tmp_path), mapping_path=mapping)
    assert result.source_format == enums.SourceFormat.GENERIC_CSV
    assert (result.assets, result.findings, result.refused_rows) == (1, 2, 0)
    assert con.execute("SELECT source_format FROM scans").fetchall() == [
        ("generic_csv",)
    ]
    assert con.execute(
        "SELECT cluster FROM assets WHERE asset_id = ?",
        ["fqdn:host-001.example.test"],
    ).fetchall() == [("billing",)]
    assert con.execute(
        "SELECT package_key, package_ecosystem, installed_version"
        " FROM findings ORDER BY package_key"
    ).fetchall() == [
        ("example corp/gadget", "product", "2.0"),
        ("example corp/widget", "product", "1.0"),
    ]


def test_the_packaged_mapping_is_used_when_none_is_given(env):
    con, tmp_path = env
    result = _ingest(con, _csv(tmp_path))
    assert (result.assets, result.findings) == (1, 2)


def test_the_same_file_twice_changes_nothing_the_second_time(env):
    con, tmp_path = env
    path = _csv(tmp_path)
    first = _ingest(con, path)
    second = _ingest(con, path)
    assert not first.already_ingested
    assert second.already_ingested
    assert con.execute("SELECT count(*) FROM scans").fetchone() == (1,)


def test_the_same_file_through_another_mapping_is_a_new_scan(env):
    con, tmp_path = env
    short = "host-001,CVE-2099-10001,Example Corp,Widget,1.0,billing"
    path = _csv(tmp_path, rows=[short])
    one = _write(
        tmp_path, "one.yaml", _MAPPING + "domain_suffix: one.example.test\n"
    )
    two = _write(
        tmp_path, "two.yaml", _MAPPING + "domain_suffix: two.example.test\n"
    )
    first = _ingest(con, path, mapping_path=one)
    second = _ingest(con, path, mapping_path=two)
    assert first.scan_id != second.scan_id
    assert not second.already_ingested
    assert con.execute(
        "SELECT asset_id FROM assets ORDER BY asset_id"
    ).fetchall() == [
        ("fqdn:host-001.one.example.test",),
        ("fqdn:host-001.two.example.test",),
    ]
    assert (first.suffix_hosts, second.suffix_hosts) == (1, 1)


def test_a_later_scan_with_no_application_keeps_the_earlier_one(env):
    con, tmp_path = env
    asset = "fqdn:host-001.example.test"
    _ingest(con, _csv(tmp_path, "a.csv"))
    _ingest(
        con,
        _csv(
            tmp_path,
            "b.csv",
            ["host-001.example.test,CVE-2099-10002,Example Corp,Widget,1.0,"],
        ),
    )
    assert con.execute(
        "SELECT cluster FROM assets WHERE asset_id = ?", [asset]
    ).fetchall() == [("billing",)]


def test_a_later_scan_with_another_application_replaces_it(env):
    con, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv"))
    _ingest(
        con,
        _csv(
            tmp_path,
            "b.csv",
            [
                "host-001.example.test,CVE-2099-10002,"
                "Example Corp,Widget,1.0,payroll"
            ],
        ),
    )
    assert con.execute("SELECT cluster FROM assets").fetchall() == [
        ("payroll",)
    ]


def test_option_errors_are_clear(env):
    con, tmp_path = env
    path = _csv(tmp_path)
    mapping = _write(tmp_path, "m.yaml", _MAPPING)
    with pytest.raises(errors.UserError) as caught:
        ingest_service.ingest_file(
            con, path, now=_NOW, scanner="nessus", mapping_path=mapping
        )
    assert str(caught.value) == (
        "--mapping applies to the generic adapter only; it cannot be used "
        "with --scanner nessus"
    )
    with pytest.raises(errors.UserError) as caught:
        ingest_service.ingest_file(con, path, now=_NOW, scanner="qualys")
    assert str(caught.value) == (
        "unknown scanner; choose auto, nessus, generic, trivy, grype,"
        " osv-scanner, sarif"
    )
    with pytest.raises(
        errors.UserError, match=r"cannot read nope.yaml: FileNotFoundError"
    ):
        _ingest(con, path, mapping_path=tmp_path / "nope.yaml")
    bad = _write(tmp_path, "bad.yaml", "columns:\n  hostname: [A]\n")
    with pytest.raises(
        errors.UserError, match=r"^bad.yaml: mapping file is invalid"
    ):
        _ingest(con, path, mapping_path=bad)
    assert con.execute("SELECT count(*) FROM scans").fetchone() == (0,)


def test_nessus_scan_ids_do_not_change(env):
    _, tmp_path = env
    path = _write(tmp_path, "scan.csv", "anything\n")
    expected = "scan-" + hashlib.sha256(b"anything\n").hexdigest()[:12]
    assert ingest_service._scan_id(path) == expected  # pylint: disable=protected-access


# --- the command line -------------------------------------------------------


def _run(tmp_path, *args):
    return _runner.invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "ingest", *args],
        prog_name="patchtrain",
    )


def test_cli_prints_refused_rows_and_suffix_hosts(env):
    _, tmp_path = env
    path = _csv(
        tmp_path,
        rows=[
            "host-001,CVE-2099-10001,Example Corp,Widget,1.0,billing",
            "host-002,CVE-2099-10001,,,,",
            "host-003,,Example Corp,Widget,1.0,",
        ],
    )
    mapping = _write(
        tmp_path, "m.yaml", _MAPPING + "domain_suffix: example.test\n"
    )
    result = _run(
        tmp_path,
        str(path),
        "--scanner",
        "generic",
        "--mapping",
        str(mapping),
    )
    assert result.exit_code == 0
    lines = result.stdout.strip().splitlines()
    assert lines[0].endswith("(report.csv): 3 hosts, 1 findings.")
    assert lines[1] == "Read with the generic adapter (specified)."
    assert lines[2:] == [
        "2 rows refused: a row needs a product or a source finding ID, "
        "and a CVE or a source finding ID.",
        "3 short hosts given the mapping's domain suffix "
        "(short names are taken to be unique).",
    ]


def test_cli_errors_exit_one_with_a_message(env):
    _, tmp_path = env
    path = _csv(
        tmp_path, rows=["host-001,CVE-2099-10001,Example Corp,Widget,1.0,"]
    )
    result = _run(tmp_path, str(path), "--scanner", "generic")
    assert result.exit_code == 1
    assert "row 2 has a host name with no domain and no IP" in result.stderr
    assert "host-001" not in result.stderr
    result = _run(
        tmp_path, str(path), "--scanner", "nessus", "--mapping", str(path)
    )
    assert result.exit_code == 2
    assert result.stderr == (
        "error: --mapping applies to the generic adapter only; it cannot be "
        "used with --scanner nessus\n"
        "hint: see patchtrain ingest --help\n"
    )


def test_cli_nessus_output_is_unchanged(env):
    _, tmp_path = env
    path = _write(
        tmp_path,
        "n.csv",
        "Plugin ID,CVE,Risk,Host,Name\n"
        "900001,CVE-2099-10001,High,host-001.example.test,x\n",
    )
    result = _run(tmp_path, str(path))
    assert result.exit_code == 0
    first, second = result.stdout.strip().splitlines()
    # The first line is what it always was; the second is new (V2-D16).
    assert re.fullmatch(
        r"Ingested scan-[0-9a-f]{12} \(n.csv\): 1 hosts, 1 findings, "
        r"0 informational items skipped\.",
        first,
    )
    assert second == "Read with the Nessus adapter (detected)."
    assert result.stderr == ""


def _app_row(host, product, version, application):
    """One CSV line under `_HEAD`, quoting the cells that need it."""
    out = io.StringIO()
    csv.writer(out, lineterminator="").writerow(
        [
            f"{host}.example.test",
            "CVE-2099-10001",
            "Example Corp",
            product,
            version,
            application,
        ]
    )
    return out.getvalue() + "\n"


def test_cli_prints_how_many_assets_had_conflicting_application_names(env):
    _, tmp_path = env
    path = _write(
        tmp_path,
        "c.csv",
        _HEAD
        + _app_row("host-001", "Widget", "1.0", "billing")
        + _app_row("host-001", "Gadget", "2.0", "payroll")
        + _app_row("host-002", "Widget", "1.0", "billing")
        + _app_row("host-002", "Gadget", "2.0", "payroll")
        + _app_row("host-003", "Widget", "1.0", "billing"),
    )
    result = _run(tmp_path, str(path), "--scanner", "generic")
    assert result.exit_code == 0
    assert result.stdout.strip().splitlines()[2:] == [
        "2 assets had more than one application name; the first was kept."
    ]
    one = _write(
        tmp_path,
        "d.csv",
        _HEAD
        + _app_row("host-004", "Widget", "1.0", "billing")
        + _app_row("host-004", "Gadget", "2.0", "payroll"),
    )
    result = _run(tmp_path, str(one), "--scanner", "generic")
    assert result.stdout.strip().splitlines()[2:] == [
        "1 asset had more than one application name; the first was kept."
    ]


def test_the_application_name_is_stored_as_given_and_neutralized_on_output(env):
    """The contract for `assets.cluster`.

    `match_application` compares the name exactly, so it is stored raw. Any
    output path must therefore neutralize it, and the export helper does.
    """
    con, tmp_path = env
    name = '=HYPERLINK("http://example.test")'
    path = _write(
        tmp_path,
        "e.csv",
        _HEAD + _app_row("host-001", "Widget", "1.0", name),
    )
    _ingest(con, path)
    (stored,) = con.execute("SELECT cluster FROM assets").fetchone()
    assert stored == name
    assert export_service.neutralize(stored) == "'" + name
    assert export_service.neutralize("+1") == "'+1"
    assert export_service.neutralize("billing") == "billing"
