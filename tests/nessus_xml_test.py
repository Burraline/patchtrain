"""Tests for the Nessus XML parser, using synthetic fixtures."""

import datetime
import io
import pathlib

import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.ingest import common
from patchtrain.ingest import nessus_csv
from patchtrain.ingest import nessus_xml

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "nessus"
_NOW = datetime.datetime(2026, 11, 24, 8, 15, tzinfo=datetime.timezone.utc)


def _parse(name, **kwargs):
    with (_FIXTURES / name).open("rb") as stream:
        return nessus_xml.parse(stream, observed_at=_NOW, **kwargs)


def _finding_ids(scan):
    return {identity.finding_id(*f.natural_key) for f in scan.findings}


@pytest.fixture(name="minimal")
def _minimal():
    return _parse("minimal.nessus")


def test_policy_name_is_read(minimal):
    assert minimal.scan_policy_name == "Credentialed Linux Audit"


def test_assets(minimal):
    by_id = {a.asset_id: a for a in minimal.assets}
    assert set(by_id) == {"fqdn:host-001.example.test", "ip:192.0.2.20"}
    host = by_id["fqdn:host-001.example.test"]
    assert host.identity_confidence == enums.IdentityConfidence.HIGH
    assert host.ip_address == "192.0.2.10"
    assert host.hostname == "host-001"
    # Only the first line of a multi-line OS value is kept.
    assert host.operating_system == (
        "Linux Kernel 4.18.0 on Red Hat Enterprise Linux release 8"
    )
    assert host.first_seen == host.last_seen == _NOW
    ip_only = by_id["ip:192.0.2.20"]
    assert ip_only.identity_confidence == enums.IdentityConfidence.LOW
    assert ip_only.fqdn is None


def test_findings(minimal):
    keys = {(f.asset_id, f.advisory_id) for f in minimal.findings}
    assert keys == {
        ("fqdn:host-001.example.test", "CVE-2099-10001"),
        ("fqdn:host-001.example.test", "CVE-2099-10002"),
        ("fqdn:host-001.example.test", "NESSUS-900002"),
        ("ip:192.0.2.20", "CVE-2099-10001"),
        # An informational item that carries a CVE is kept.
        ("ip:192.0.2.20", "CVE-2099-10003"),
    }


def test_multi_cve_item_shares_title_and_score(minimal):
    rows = [
        f
        for f in minimal.findings
        if f.raw_plugin_id == "900001" and f.asset_id.startswith("fqdn:")
    ]
    assert len(rows) == 2
    assert {f.title for f in rows} == {"Example OpenSSL update available"}
    # CVSS v3 wins over v2.
    assert {f.cvss_score for f in rows} == {8.8}


def test_cvss_falls_back_to_v2(minimal):
    ip_finding = next(
        f
        for f in minimal.findings
        if f.asset_id == "ip:192.0.2.20" and f.advisory_id == "CVE-2099-10001"
    )
    assert ip_finding.cvss_score == 5.0


def test_item_without_cve_gets_a_nessus_advisory(minimal):
    finding = next(
        f for f in minimal.findings if f.advisory_id == "NESSUS-900002"
    )
    assert finding.cve_id is None
    assert finding.package_key == "900002"


def test_same_plugin_on_two_ports_is_one_finding(minimal):
    assert sum(f.advisory_id == "NESSUS-900002" for f in minimal.findings) == 1


def test_informational_items_without_cve_are_skipped_and_counted(minimal):
    assert minimal.skipped_informational == 1
    assert all(f.raw_plugin_id != "900003" for f in minimal.findings)


def test_finding_ids_are_stable_across_parses(minimal):
    again = _parse("minimal.nessus")
    assert _finding_ids(minimal) == _finding_ids(again)


def test_no_policy_block():
    scan = _parse("no_policy.nessus")
    assert scan.scan_policy_name is None
    assert [f.advisory_id for f in scan.findings] == ["NESSUS-900005"]


def test_quirks_are_tolerated():
    scan = _parse("quirks.nessus")
    (asset,) = scan.assets
    # NetBIOS name is used as the host name, with the IP for the /24.
    assert asset.asset_id == "host:host-003@198.51.100.0/24"
    advisories = {f.advisory_id for f in scan.findings}
    # The invalid CVE text is dropped; the valid CVE stays.
    assert advisories == {"CVE-2099-10006"}
    # Unparseable v3 and out-of-range v2 scores become no score.
    assert scan.findings[0].cvss_score is None
    # Non-numeric severity is treated as informational and skipped.
    assert scan.skipped_informational == 1


@pytest.mark.parametrize(
    "name",
    ["malformed.nessus", "not_nessus.xml", "host_without_identifier.nessus"],
)
def test_bad_files_raise_parse_errors(name):
    with pytest.raises(common.ScanParseError):
        _parse(name)


@pytest.mark.parametrize(
    "name", ["entity_expansion.nessus", "external_entity.nessus"]
)
def test_unsafe_xml_is_rejected(name):
    with pytest.raises(common.ScanParseError, match="unsafe"):
        _parse(name)


def test_error_messages_do_not_echo_file_content():
    with pytest.raises(common.ScanParseError) as caught:
        _parse("external_entity.nessus")
    assert "nonexistent" not in str(caught.value)


def test_size_limit():
    with pytest.raises(common.ScanTooLargeError):
        _parse("minimal.nessus", max_bytes=100)


def test_empty_input():
    with pytest.raises(common.ScanParseError):
        nessus_xml.parse(io.BytesIO(b""), observed_at=_NOW)


def test_item_without_plugin_id_is_an_error():
    xml = (
        b"<NessusClientData_v2><Report><ReportHost name='h.example.test'>"
        b"<ReportItem severity='3'/></ReportHost></Report>"
        b"</NessusClientData_v2>"
    )
    with pytest.raises(common.ScanParseError):
        nessus_xml.parse(io.BytesIO(xml), observed_at=_NOW)


def test_host_named_by_ip_or_name_without_tags():
    item = b"<ReportItem severity='1' pluginID='1'/>"
    xml = (
        b"<NessusClientData_v2><Report>"
        b"<ReportHost name='192.0.2.99'>" + item + b"</ReportHost>"
        b"<ReportHost name='Box.Example.Test.'>" + item + b"</ReportHost>"
        b"</Report></NessusClientData_v2>"
    )
    scan = nessus_xml.parse(io.BytesIO(xml), observed_at=_NOW)
    assert {a.asset_id for a in scan.assets} == {
        "ip:192.0.2.99",
        "fqdn:box.example.test",
    }


def test_os_branch_is_normalized(minimal):
    by_id = {a.asset_id: a for a in minimal.assets}
    host = by_id["fqdn:host-001.example.test"]
    assert host.os_major_branch == "rhel-8"
    assert not host.is_derivative_approx


def test_packages_are_extracted_per_cve_and_arch():
    scan = _parse("packages.nessus")
    openssl = [f for f in scan.findings if f.package_name == "openssl"]
    assert {(f.advisory_id, f.arch) for f in openssl} == {
        ("CVE-2099-20001", "x86_64"),
        ("CVE-2099-20001", "i686"),
        ("CVE-2099-20002", "x86_64"),
        ("CVE-2099-20002", "i686"),
    }
    first = next(f for f in openssl if f.arch == "x86_64")
    assert first.package_key == "openssl"
    assert first.installed_version == "1:1.1.1k-9.el8"
    assert first.scanner_fixed_ver == "1:1.1.1k-12.el8"


def test_kernels_are_slotted_and_running_one_is_flagged():
    scan = _parse("packages.nessus")
    kernels = {
        f.package_slot: f.is_running_kernel
        for f in scan.findings
        if f.package_name == "kernel"
    }
    assert kernels == {"4.18.0-477.el8": True, "4.18.0-425.el8": False}


def test_unparseable_output_falls_back_to_the_plugin_id():
    scan = _parse("packages.nessus")
    (finding,) = [f for f in scan.findings if f.advisory_id == "CVE-2099-20004"]
    assert finding.package_name is None
    assert finding.package_key == "900103"
    assert finding.installed_version is None


def test_credential_coverage_is_read_per_host():
    scan = _parse("coverage.nessus")
    flags = {
        c.asset_id.split(":")[1]: c.credentialed_checks_passed
        for c in scan.coverage
    }
    assert flags == {
        "host-010.example.test": True,
        "host-011.example.test": False,
        "host-012.example.test": None,
        "host-013.example.test": None,
    }


def test_the_scan_information_item_is_not_a_finding():
    scan = _parse("coverage.nessus")
    assert {f.advisory_id for f in scan.findings} == {"CVE-2099-30001"}
    assert scan.skipped_informational == 3


def test_csv_scans_have_no_coverage_entries():
    with (_FIXTURES / "minimal.csv").open("rb") as stream:
        scan = nessus_csv.parse(stream, observed_at=_NOW)
    assert not scan.coverage
