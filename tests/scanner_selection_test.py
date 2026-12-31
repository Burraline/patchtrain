"""Choosing the adapter that reads a file (V2-D16).

Detection reads content, never the extension; a file that does not look like
what was asked for falls back to the generic adapter and says so; and nothing
the file chose (a header, a cell) appears in a message. Every host name is
synthetic (`example.test`).
"""

import datetime
import hashlib
import pathlib
import re
import time

import pytest
from typer import testing

from patchtrain import cli
from patchtrain.ingest import common
from patchtrain.ingest import scanners
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_NESSUS_DIR = _FIXTURES / "nessus"
_NOW = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_EXPECTED = (
    "a .nessus file (the NessusClientData_v2 element) or a CSV with "
    "columns for plugin_id and host"
)
_GENERIC = (
    "HostName,CveId,ProductVendor,ProductName,ProductVersion\n"
    "host-001.example.test,CVE-2099-10001,Example Corp,Widget,1.0\n"
)
_NESSUS_XML = [
    _NESSUS_DIR / "minimal.nessus",
    _NESSUS_DIR / "no_policy.nessus",
    _NESSUS_DIR / "cpe.nessus",
    _NESSUS_DIR / "context.nessus",
    _NESSUS_DIR / "coverage.nessus",
    _NESSUS_DIR / "synthetic_small.nessus",
    _FIXTURES / "acceptance" / "v01b_scenarios.nessus",
]
_NESSUS_CSV = [
    _NESSUS_DIR / "minimal.csv",
    _NESSUS_DIR / "synthetic_small.csv",
]


def _write(tmp_path, name, content, binary=False):
    path = tmp_path / name
    if binary:
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _run(tmp_path, *args):
    return _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "ingest", *args],
        prog_name="patchtrain",
    )


def _scan_count(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    try:
        return connection.execute("SELECT count(*) FROM scans").fetchone()[0]
    finally:
        connection.close()


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


# --- what the first bytes show ---------------------------------------------


@pytest.mark.parametrize("path", _NESSUS_XML, ids=lambda p: p.name)
def test_a_nessus_xml_file_is_seen_as_nessus(path):
    seen = scanners.sniff(path)
    assert seen.is_xml and seen.nessus_root


@pytest.mark.parametrize("path", _NESSUS_CSV, ids=lambda p: p.name)
def test_a_nessus_csv_has_the_required_columns(path):
    seen = scanners.sniff(path)
    assert not seen.is_xml
    assert {"plugin_id", "host"} <= seen.fields


def test_other_xml_is_xml_but_not_nessus(tmp_path):
    path = _write(tmp_path, "x.xml", '<?xml version="1.0"?>\n<report/>\n')
    assert scanners.sniff(path) == scanners.Sniff(True, False)


@pytest.mark.parametrize(
    "prefix", [b"", b"\xef\xbb\xbf", b"  \n\t", b"\xef\xbb\xbf \r\n"]
)
def test_a_bom_and_blank_space_before_the_xml_are_ignored(tmp_path, prefix):
    body = b"<NessusClientData_v2><Report/></NessusClientData_v2>"
    path = _write(tmp_path, "x.nessus", prefix + body, binary=True)
    assert scanners.sniff(path) == scanners.Sniff(True, True)


def test_the_root_element_beyond_the_bytes_read_is_not_seen(tmp_path):
    padding = b"<!-- " + b"x" * scanners.SNIFF_BYTES + b" -->"
    body = b"<NessusClientData_v2></NessusClientData_v2>"
    path = _write(tmp_path, "x.nessus", padding + body, binary=True)
    assert scanners.sniff(path) == scanners.Sniff(True, False)


def test_a_generic_csv_has_no_nessus_columns(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    seen = scanners.sniff(path)
    assert not seen.is_xml and not seen.nessus_root
    assert not (seen.fields & {"plugin_id", "host"})


@pytest.mark.parametrize(
    "header",
    ["Plugin ID,Host", "plugin_id,HOST", "PLUGINID , host", "﻿Plugin Id,Host"],
)
def test_header_names_are_compared_the_way_the_mapping_does(tmp_path, header):
    path = _write(tmp_path, "n.csv", header + "\n")
    assert {"plugin_id", "host"} <= scanners.sniff(path).fields


@pytest.mark.parametrize(
    "content",
    [b"", b"\x00\x01\x02\xff\xfe", b"\n\n\n", b'"unterminated,header\n'],
)
def test_odd_content_never_raises_and_is_not_nessus(tmp_path, content):
    path = _write(tmp_path, "odd.bin", content, binary=True)
    seen = scanners.sniff(path)
    assert not seen.nessus_root
    assert not ({"plugin_id", "host"} <= seen.fields)


# --- the choice, as a table ------------------------------------------------

_NESSUS_X = scanners.Sniff(True, True)
_OTHER_X = scanners.Sniff(True, False)
_NESSUS_C = scanners.Sniff(
    False, False, frozenset({"plugin_id", "host", "cve"})
)
_HOST_C = scanners.Sniff(False, False, frozenset({"host", "cve"}))
_PLAIN_C = scanners.Sniff(False, False, frozenset())

_SAME = (
    "{who} does not look like a Nessus export (expected "
    + _EXPECTED
    + "; found {found})"
)


@pytest.mark.parametrize(
    "seen, scanner, mapping, adapter, how",
    [
        (_NESSUS_X, "auto", False, "nessus", "detected"),
        (_NESSUS_C, "auto", False, "nessus", "detected"),
        (_PLAIN_C, "auto", False, "generic", "fell back"),
        (_HOST_C, "auto", False, "generic", "fell back"),
        (_NESSUS_X, "nessus", False, "nessus", "specified"),
        (_NESSUS_C, "nessus", False, "nessus", "specified"),
        (_PLAIN_C, "generic", False, "generic", "specified"),
        (_NESSUS_C, "generic", False, "generic", "specified"),
        # A mapping belongs to the generic adapter, even for a Nessus file.
        (_NESSUS_C, "auto", True, "generic", "specified"),
        (_PLAIN_C, "auto", True, "generic", "specified"),
    ],
)
def test_the_choice_table(seen, scanner, mapping, adapter, how):
    choice = scanners.choose(seen, scanner, mapping)
    assert (choice.adapter.name, choice.how) == (adapter, how)


def test_the_notes_say_what_was_expected_and_found():
    auto = scanners.choose(_PLAIN_C, "auto", False)
    assert auto.note == (
        "this file does not look like a Nessus export (expected "
        + _EXPECTED
        + "; found a CSV with no column for plugin_id or host), so it was "
        "read with the generic adapter"
    )
    partial = scanners.choose(_HOST_C, "auto", False)
    assert "found a CSV with a column for host but not for plugin_id" in (
        partial.note
    )
    # A named scanner refuses the file instead of falling back (OS-D30).
    with pytest.raises(common.ScanParseError) as refused:
        scanners.choose(_PLAIN_C, "nessus", False)
    assert str(refused.value) == (
        "--scanner nessus was given, but this file does not look like a "
        "Nessus export (expected "
        + _EXPECTED
        + "; found a CSV with no column for plugin_id or host)"
    )
    assert scanners.choose(_NESSUS_C, "auto", False).note is None
    assert scanners.choose(_NESSUS_C, "generic", False).note is None


def test_a_mapping_is_explained():
    choice = scanners.choose(_NESSUS_C, "auto", True)
    assert choice.note == "--mapping was given, so the generic adapter was used"


@pytest.mark.parametrize("scanner", ["auto", "generic"])
def test_the_generic_adapter_will_not_read_xml(scanner):
    with pytest.raises(common.ScanParseError) as caught:
        scanners.choose(_OTHER_X, scanner, False)
    assert str(caught.value) == (
        "the generic adapter reads CSV files, and this file is XML that is "
        "not a Nessus v2 export"
    )


def test_xml_that_is_not_nessus_is_refused_even_when_nessus_is_named():
    with pytest.raises(common.ScanParseError):
        scanners.choose(_OTHER_X, "nessus", False)


# --- through ingest: nothing about a Nessus file changes -------------------


@pytest.mark.parametrize(
    "path", _NESSUS_XML + _NESSUS_CSV, ids=lambda p: p.name
)
def test_a_nessus_file_is_read_the_same_whatever_the_flag(tmp_path, path):
    results = {}
    for scanner in ("auto", "nessus"):
        con = db.connect(tmp_path / f"{scanner}.duckdb")
        result = ingest_service.ingest_file(
            con, path, now=_NOW, scanner=scanner
        )
        results[scanner] = (
            result.scan_id,
            result.assets,
            result.findings,
            result.skipped_informational,
            result.source_format,
        )
        con.close()
    assert results["auto"] == results["nessus"]
    # The scan ID is the file's hash, as it always was: no salt.
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert results["auto"][0] == f"scan-{digest[:12]}"


@pytest.mark.parametrize(
    "path, adapter, how",
    [
        (_NESSUS_DIR / "minimal.nessus", "nessus", "detected"),
        (_NESSUS_DIR / "minimal.csv", "nessus", "detected"),
    ],
)
def test_the_result_says_which_adapter_read_the_file(con, path, adapter, how):
    result = ingest_service.ingest_file(con, path, now=_NOW)
    assert (result.adapter, result.how, result.note) == (adapter, how, None)
    again = ingest_service.ingest_file(con, path, now=_NOW)
    assert again.already_ingested
    assert (again.adapter, again.how) == (adapter, how)


def test_a_nessus_file_renamed_to_another_extension_is_still_nessus(
    tmp_path, con
):
    renamed = _write(
        tmp_path,
        "scan.txt",
        (_NESSUS_DIR / "minimal.nessus").read_text(encoding="utf-8"),
    )
    result = ingest_service.ingest_file(con, renamed, now=_NOW)
    assert (result.adapter, result.how) == ("nessus", "detected")
    assert result.source_format.value == "nessus_xml"
    csv_named_xml = _write(
        tmp_path,
        "export.nessus",
        (_NESSUS_DIR / "minimal.csv").read_text(encoding="utf-8"),
    )
    other = ingest_service.ingest_file(con, csv_named_xml, now=_NOW)
    assert (other.adapter, other.how) == ("nessus", "detected")
    assert other.source_format.value == "nessus_csv"


def test_a_generic_file_is_read_by_the_generic_adapter_with_a_fall_back(
    tmp_path, con
):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = ingest_service.ingest_file(con, path, now=_NOW)
    assert (result.adapter, result.how) == ("generic", "fell back")
    assert result.findings == 1
    named = ingest_service.ingest_file(con, path, now=_NOW, scanner="generic")
    # The same file through the same (default) mapping is the same scan.
    assert named.already_ingested and named.scan_id == result.scan_id


# --- the real CLI, path by path --------------------------------------------


def _lines(text):
    return text.strip().splitlines()


def test_cli_a_nessus_file_is_detected(tmp_path):
    result = _run(tmp_path, str(_NESSUS_DIR / "minimal.nessus"))
    assert result.exit_code == 0, result.output
    assert re.fullmatch(
        r"Ingested scan-[0-9a-f]{12} \(minimal.nessus\): 2 hosts, \d+ "
        r"findings, \d+ informational items? skipped\.",
        _lines(result.stdout)[0],
    )
    assert _lines(result.stdout)[1:] == [
        "Read with the Nessus adapter (detected)."
    ]
    assert result.stderr == ""


def test_cli_a_nessus_file_with_the_scanner_named(tmp_path):
    result = _run(
        tmp_path, str(_NESSUS_DIR / "minimal.csv"), "--scanner", "nessus"
    )
    assert result.exit_code == 0, result.output
    assert _lines(result.stdout)[1:] == [
        "Read with the Nessus adapter (specified)."
    ]
    assert result.stderr == ""


def test_cli_a_generic_file_falls_back_with_a_notice(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(tmp_path, str(path))
    assert result.exit_code == 0, result.output
    assert _lines(result.stdout)[1:] == [
        "Read with the generic adapter (fell back)."
    ]
    assert result.stderr == (
        "Notice: this file does not look like a Nessus export (expected "
        + _EXPECTED
        + "; found a CSV with no column for plugin_id or host), so it was "
        "read with the generic adapter.\n"
    )


def test_cli_the_generic_adapter_named_gives_no_notice(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(tmp_path, str(path), "--scanner", "generic")
    assert result.exit_code == 0, result.output
    assert _lines(result.stdout)[1:] == [
        "Read with the generic adapter (specified)."
    ]
    assert result.stderr == ""


def test_cli_nessus_named_for_a_generic_file_is_refused(tmp_path):
    """A named scanner never falls back to the generic adapter (OS-D30)."""
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(tmp_path, str(path), "--scanner", "nessus")
    assert (result.exit_code, result.stdout) == (1, "")
    assert result.stderr == (
        "error: g.csv: --scanner nessus was given, but this file does not"
        " look like a Nessus export (expected "
        + _EXPECTED
        + "; found a CSV with no column for plugin_id or host)\n"
    )
    assert _scan_count(tmp_path) == 0


def test_cli_a_mapping_chooses_the_generic_adapter(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    mapping = _write(
        tmp_path,
        "m.yaml",
        "columns:\n  host: [HostName]\n  cve: [CveId]\n"
        "  vendor: [ProductVendor]\n  product: [ProductName]\n"
        "  version: [ProductVersion]\n",
    )
    result = _run(tmp_path, str(path), "--mapping", str(mapping))
    assert result.exit_code == 0, result.output
    assert _lines(result.stdout)[1:] == [
        "Read with the generic adapter (specified)."
    ]
    assert result.stderr == (
        "Notice: --mapping was given, so the generic adapter was used.\n"
    )


def test_cli_a_mapping_with_the_nessus_adapter_is_refused(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(
        tmp_path, str(path), "--scanner", "nessus", "--mapping", str(path)
    )
    assert result.exit_code == 2
    assert result.stderr == (
        "error: --mapping applies to the generic adapter only; it cannot be "
        "used with --scanner nessus\n"
        "hint: see patchtrain ingest --help\n"
    )


def test_cli_xml_that_is_not_nessus_is_refused_with_a_reason(tmp_path):
    path = _write(tmp_path, "r.xml", '<?xml version="1.0"?>\n<report/>\n')
    for args in ([], ["--scanner", "generic"]):
        result = _run(tmp_path, str(path), *args)
        assert result.exit_code == 1, args
        assert result.stderr == (
            "error: r.xml: the generic adapter reads CSV files, and this "
            "file is XML that is not a Nessus v2 export\n"
        )
    result = _run(tmp_path, str(path), "--scanner", "nessus")
    assert result.exit_code == 1
    assert result.stderr == (
        "error: r.xml: --scanner nessus was given, but this file does not"
        " look like a Nessus export (expected "
        + _EXPECTED
        + "; found XML with another root element)\n"
    )


def test_cli_a_nessus_export_with_renamed_headers_says_why_it_failed(tmp_path):
    """It loses its plugin parsing, so the error carries the reason."""
    path = _write(
        tmp_path,
        "n.csv",
        "Plugin Number,CVE,Risk,Host,Name\n"
        "900001,CVE-2099-10001,High,host-001.example.test,x\n",
    )
    result = _run(tmp_path, str(path))
    assert result.exit_code == 1
    assert result.stderr == (
        "error: n.csv: missing required column(s): product; this file does "
        "not look like a Nessus export (expected "
        + _EXPECTED
        + "; found a CSV with a column for host but not for plugin_id), so "
        "it was read with the generic adapter\n"
    )


def test_cli_a_second_ingest_still_says_which_adapter(tmp_path):
    path = _NESSUS_DIR / "minimal.nessus"
    assert _run(tmp_path, str(path)).exit_code == 0
    result = _run(tmp_path, str(path))
    assert result.exit_code == 0
    assert re.fullmatch(
        r"Already ingested scan-[0-9a-f]{12}: nothing to do\.\n"
        r"Read with the Nessus adapter \(detected\)\.",
        result.stdout.strip(),
    )


def test_cli_an_unknown_scanner_is_a_usage_error(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(tmp_path, str(path), "--scanner", "qualys")
    assert result.exit_code == 2
    assert "qualys" in result.output  # Typer's own message echoes the option.


def test_cli_the_old_format_option_is_gone(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(tmp_path, str(path), "--format", "generic_csv")
    assert result.exit_code == 2


# --- nothing the file chose is repeated ------------------------------------


def test_no_header_or_cell_text_reaches_a_message(tmp_path):
    path = _write(
        tmp_path,
        "hostile.csv",
        "\x1b[31mEVIL-HEADER,Other\nSECRET-CELL-123,\x1b]0;title\x07\n",
    )
    for args in ([], ["--scanner", "nessus"], ["--scanner", "generic"]):
        result = _run(tmp_path, str(path), *args)
        text = result.stdout + result.stderr
        assert "EVIL-HEADER" not in text, args
        assert "SECRET-CELL-123" not in text, args
        assert "\x1b" not in text, args


# --- review follow-ups -------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        b"<!-- <NessusClientData_v2> --><foo/>",
        b"<foo><NessusClientData_v2/></foo>",
        b"<?xml version='1.0'?><report><NessusClientData_v2 x='1'/></report>",
    ],
)
def test_a_mention_of_the_root_name_is_not_the_root(tmp_path, body):
    path = _write(tmp_path, "x.xml", body, binary=True)
    assert scanners.sniff(path) == scanners.Sniff(True, False)


@pytest.mark.parametrize(
    "head",
    [
        b'<?xml version="1.0" ?>\n',
        b'<?xml version="1.0"?>\n<!-- exported -->\n',
        b"<!-- first -->\n<!-- second -->\n",
    ],
)
def test_a_declaration_and_comments_may_come_before_the_root(tmp_path, head):
    body = head + b"<NessusClientData_v2><Report/></NessusClientData_v2>"
    path = _write(tmp_path, "x.nessus", body, binary=True)
    assert scanners.sniff(path) == scanners.Sniff(True, True)


@pytest.mark.parametrize("bom", [b"\xff\xfe", b"\xfe\xff"])
def test_a_utf16_file_is_refused_with_a_clear_message(tmp_path, bom):
    text = "<NessusClientData_v2/>".encode("utf-16")
    path = _write(tmp_path, "u.nessus", bom + text[2:], binary=True)
    seen = scanners.sniff(path)
    assert seen == scanners.Sniff(False, utf16=True)
    for scanner in ("auto", "nessus", "generic"):
        with pytest.raises(common.ScanParseError) as caught:
            scanners.choose(seen, scanner, False)
        assert str(caught.value) == (
            "the file is encoded as UTF-16, which is not read; save it as "
            "UTF-8 and ingest it again"
        )


def test_cli_a_utf16_file_says_so(tmp_path):
    text = "<NessusClientData_v2/>".encode("utf-16")
    path = _write(tmp_path, "u.nessus", text, binary=True)
    result = _run(tmp_path, str(path))
    assert result.exit_code == 1
    assert result.stderr == (
        "error: u.nessus: the file is encoded as UTF-16, which is not read; "
        "save it as UTF-8 and ingest it again\n"
    )


@pytest.mark.parametrize("mapping", [False, True])
def test_a_nessus_xml_given_to_the_generic_adapter_is_not_called_other_xml(
    mapping,
):
    with pytest.raises(common.ScanParseError) as caught:
        scanners.choose(_NESSUS_X, "generic", mapping)
    assert str(caught.value) == (
        "the generic adapter reads CSV files only; this is a Nessus export, "
        "which the Nessus adapter reads (leave out --scanner generic and "
        "--mapping)"
    )


def test_cli_a_nessus_export_with_scanner_generic_names_the_right_adapter(
    tmp_path,
):
    path = _NESSUS_DIR / "minimal.nessus"
    result = _run(tmp_path, str(path), "--scanner", "generic")
    assert result.exit_code == 1
    assert result.stderr == (
        "error: minimal.nessus: the generic adapter reads CSV files only; "
        "this is a Nessus export, which the Nessus adapter reads (leave out "
        "--scanner generic and --mapping)\n"
    )


# --- the root check is linear in the bytes it is given -----

_LIMIT_SECONDS = 0.5
_HOSTILE_HEADS = {
    "comments": b"<!-- a -->" * 6000 + b"<x/>",
    "doctype pairs": b"<!DOCTYPE a [" + b"] [" * 20000 + b"]><x/>",
    "unclosed comments": b"<!--" * 15000,
    "processing instructions": b"<?a?> " * 10000 + b"<x/>",
    "angle brackets": b"<" * 60000,
    "spaces": b" " * 60000,
}


@pytest.mark.parametrize("name", sorted(_HOSTILE_HEADS))
def test_a_crafted_head_cannot_make_detection_slow(tmp_path, name):
    path = _write(tmp_path, "h.xml", _HOSTILE_HEADS[name], binary=True)
    started = time.perf_counter()
    seen = scanners.sniff(path)
    assert time.perf_counter() - started < _LIMIT_SECONDS
    assert not seen.nessus_root


@pytest.mark.parametrize(
    "head, expected",
    [
        (b'<?xml version="1.0"?><?xml-stylesheet href="a"?>', True),
        (b"<!DOCTYPE a [<!ENTITY b 'c>d'>]>", True),
        (b"<!DOCTYPE a><!DOCTYPE b>", False),
        (b"<!-- never closed <NessusClientData_v2>", False),
        (b"<?pi never closed ", False),
    ],
)
def test_the_root_scan_on_unusual_heads(head, expected):
    root = b"<NessusClientData_v2>" if expected else b"<x/>"
    assert scanners.has_nessus_root(head + root) is expected


@pytest.mark.parametrize(
    "text, expected",
    [
        (b"<NessusClientData_v2>", True),
        (b"<NessusClientData_v2 a='1'>", True),
        (b"<NessusClientData_v2\n>", True),
        (b"<NessusClientData_v2", False),
        (b"<NessusClientData_v2x>", False),
        (b"<NessusClientData_v3>", False),
        (b"", False),
    ],
)
def test_the_root_name_must_be_whole(text, expected):
    assert scanners.has_nessus_root(text) is expected
