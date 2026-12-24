"""Tests for the Nessus CSV parser, using synthetic fixtures."""

import datetime
import io
import pathlib

import pytest

from patchtrain.domain import enums
from patchtrain.ingest import common
from patchtrain.ingest import nessus_csv

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "nessus"
_NOW = datetime.datetime(2026, 11, 24, 8, 15, tzinfo=datetime.timezone.utc)
_HEAD = "Plugin ID,CVE,Risk,Host,Name,CVSS v2.0 Base Score\n"


def _parse_text(text, **kwargs):
    return nessus_csv.parse(
        io.BytesIO(text.encode("utf-8")), observed_at=_NOW, **kwargs
    )


@pytest.fixture(name="minimal")
def _minimal():
    with (_FIXTURES / "minimal.csv").open("rb") as stream:
        return nessus_csv.parse(stream, observed_at=_NOW)


def test_csv_has_no_coverage_metadata(minimal):
    assert minimal.scan_policy_name is None


def test_assets(minimal):
    by_id = {a.asset_id: a for a in minimal.assets}
    assert set(by_id) == {"fqdn:host-001.example.test", "ip:192.0.2.20"}
    host = by_id["fqdn:host-001.example.test"]
    assert host.identity_confidence == enums.IdentityConfidence.HIGH
    assert host.os_major_branch is None
    assert by_id["ip:192.0.2.20"].ip_address == "192.0.2.20"


def test_findings_match_the_xml_fixture_rules(minimal):
    keys = {
        (f.asset_id, f.advisory_id, f.package_key) for f in minimal.findings
    }
    assert keys == {
        ("fqdn:host-001.example.test", "CVE-2099-10001", "openssl"),
        ("fqdn:host-001.example.test", "CVE-2099-10002", "openssl"),
        ("fqdn:host-001.example.test", "NESSUS-900002", "900002"),
        ("ip:192.0.2.20", "CVE-2099-10001", "900001"),
        ("ip:192.0.2.20", "CVE-2099-10003", "900004"),
    }
    assert minimal.skipped_informational == 1


def test_package_fields_and_cvss_preference(minimal):
    finding = next(
        f
        for f in minimal.findings
        if f.advisory_id == "CVE-2099-10001" and f.package_name
    )
    assert finding.installed_version == "1.1.1k-9.el8"
    assert finding.scanner_fixed_ver == "1.1.1k-12.el8"
    assert finding.cvss_score == 8.8


def test_repeated_rows_collapse_to_one_finding(minimal):
    tls = [f for f in minimal.findings if f.advisory_id == "NESSUS-900002"]
    assert len(tls) == 1


def test_header_variants_and_bom_are_accepted():
    text = "\ufeffplugin_id;x\n"  # wrong delimiter: no required columns
    with pytest.raises(common.ScanParseError, match="missing required"):
        _parse_text(text)
    parsed = _parse_text(
        "\ufeff PLUGIN-ID ,cves,RISK FACTOR,host ip,plugin name\n"
        "900001,CVE-2099-10001,High,192.0.2.5,Thing\n"
    )
    (finding,) = parsed.findings
    assert finding.advisory_id == "CVE-2099-10001"
    assert finding.title == "Thing"


def test_missing_required_column_names_the_field():
    with pytest.raises(common.ScanParseError, match="host"):
        _parse_text("Plugin ID,CVE\n900001,CVE-2099-1\n")


def test_empty_file_and_header_only_file():
    with pytest.raises(common.ScanParseError, match="empty"):
        _parse_text("")
    parsed = _parse_text(_HEAD)
    assert not parsed.findings
    assert not parsed.assets


def test_blank_rows_and_short_rows_are_tolerated():
    parsed = _parse_text(
        _HEAD + ",,,,,\n\n900001,CVE-2099-10001,High,192.0.2.5\n"
    )
    (finding,) = parsed.findings
    assert finding.title is None
    assert finding.cvss_score is None


@pytest.mark.parametrize(
    "row, message",
    [
        (",CVE-2099-10001,High,192.0.2.5,T,5.0", "no plugin ID"),
        ("1,CVE-2099-10001,High,,T,5.0", "an unusable host"),
        ("1,CVE-2099-10001,High,=cmd|x,T,5.0", "an unusable host"),
        ("1,CVE-2099-10001,High,bad host,T,5.0", "an unusable host"),
    ],
)
def test_bad_rows_are_rejected_with_a_row_number(row, message):
    with pytest.raises(common.ScanParseError, match=f"row 2 has {message}"):
        _parse_text(_HEAD + row + "\n")


def test_unknown_risk_without_cve_is_informational():
    parsed = _parse_text(_HEAD + "1,,Weird,192.0.2.5,T,5.0\n")
    assert not parsed.findings
    assert parsed.skipped_informational == 1
    assert len(parsed.assets) == 1


def test_formula_titles_are_neutralized():
    parsed = _parse_text(
        _HEAD + '1,CVE-2099-10001,High,192.0.2.5,"=HYPERLINK(""x"")",5.0\n'
    )
    assert parsed.findings[0].title == '\'=HYPERLINK("x")'


def test_invalid_scores_are_ignored():
    parsed = _parse_text(_HEAD + "1,CVE-2099-10001,High,192.0.2.5,T,99\n")
    assert parsed.findings[0].cvss_score is None


def test_invalid_cve_text_is_dropped():
    parsed = _parse_text(_HEAD + "1,not-a-cve,High,192.0.2.5,T,5.0\n")
    assert parsed.findings[0].advisory_id == "NESSUS-1"


def test_file_size_cap():
    with pytest.raises(common.ScanTooLargeError):
        _parse_text(_HEAD + "1,,High,192.0.2.5,T,5.0\n", max_bytes=10)


def test_non_utf8_bytes_are_rejected():
    with pytest.raises(common.ScanParseError, match="not valid CSV"):
        nessus_csv.parse(
            io.BytesIO(b"Plugin ID,Host\n\xff\xfe,1\n"), observed_at=_NOW
        )


def test_a_large_plugin_output_field_is_accepted():
    big = "x" * 300_000
    parsed = _parse_text(
        "Plugin ID,CVE,Risk,Host,Plugin Output\n"
        f"1,CVE-2099-10001,High,192.0.2.5,{big}\n"
    )
    assert len(parsed.findings) == 1


def test_mapping_validation():
    with pytest.raises(ValueError, match="malformed"):
        nessus_csv.Mapping({"columns": []})
    with pytest.raises(ValueError, match="does not map"):
        nessus_csv.Mapping(
            {"columns": {"plugin_id": ["Plugin ID"]}, "risk_levels": {}}
        )
