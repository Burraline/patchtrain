"""Tests for the generic CSV adapter (V2-D1 to V2-D3).

Every host name and product is synthetic (`example.test`, RFC 5737).
"""

import datetime
import io

import pytest

from patchtrain.domain import enums
from patchtrain.ingest import common
from patchtrain.ingest import generic_csv

_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_HEAD = "HostName,CveId,ProductVendor,ProductName,ProductVersion\n"
_HOST = "host-001.example.test"
_ASSET = f"fqdn:{_HOST}"
_CVE = "CVE-2099-10001"


def _parse(text, mapping=None, **kwargs):
    return generic_csv.parse(
        io.BytesIO(text.encode("utf-8")),
        observed_at=_NOW,
        mapping=mapping,
        **kwargs,
    )


def _mapping(extra="", columns=None):
    columns = columns or (
        "  host: [HostName]\n  cve: [CveId]\n  vendor: [ProductVendor]\n"
        "  product: [ProductName]\n  version: [ProductVersion]\n"
        "  application: [Application]\n  title: [Title]\n  cvss: [Cvss]\n"
        "  finding_id: [FindingId]\n"
    )
    return generic_csv.parse_mapping(
        f"columns:\n{columns}{extra}".encode("utf-8")
    )


def _keys(parsed):
    return {
        (f.advisory_id, f.package_key, f.package_slot) for f in parsed.findings
    }


# --- identity keeps the component (V2-D2) -----------------------------------


def test_two_products_on_one_host_and_cve_stay_two_findings():
    parsed = _parse(
        _HEAD
        + f"{_HOST},{_CVE},Example Corp,Widget,1.0\n"
        + f"{_HOST},{_CVE},Example Corp,Gadget,2.0\n"
    )
    assert _keys(parsed) == {
        (_CVE, "example corp/widget", ""),
        (_CVE, "example corp/gadget", ""),
    }
    assert {f.package_ecosystem for f in parsed.findings} == {
        enums.PackageEcosystem.PRODUCT
    }


def test_the_vendor_is_optional_and_the_key_is_lower_case():
    parsed = _parse(_HEAD + f"{_HOST},{_CVE},,Widget,1.0\n")
    (finding,) = parsed.findings
    assert (finding.package_key, finding.package_name) == ("widget", "widget")
    assert finding.installed_version == "1.0"


def test_two_versions_of_one_product_get_the_version_as_slot():
    parsed = _parse(
        _HEAD
        + f"{_HOST},{_CVE},Example Corp,Widget,1.0\n"
        + f"{_HOST},{_CVE},Example Corp,Widget,1.1\n"
    )
    assert _keys(parsed) == {
        (_CVE, "example corp/widget", "1.0"),
        (_CVE, "example corp/widget", "1.1"),
    }


def test_one_version_keeps_an_empty_slot_so_history_survives_an_upgrade():
    before = _parse(_HEAD + f"{_HOST},{_CVE},Example Corp,Widget,1.0\n")
    after = _parse(_HEAD + f"{_HOST},{_CVE},Example Corp,Widget,1.1\n")
    (old,), (new,) = before.findings, after.findings
    assert old.natural_key == new.natural_key
    assert (old.installed_version, new.installed_version) == ("1.0", "1.1")


def test_versions_on_different_hosts_do_not_trigger_slots():
    parsed = _parse(
        _HEAD
        + f"{_HOST},{_CVE},Example Corp,Widget,1.0\n"
        + f"host-002.example.test,{_CVE},Example Corp,Widget,1.1\n"
    )
    assert {slot for _, _, slot in _keys(parsed)} == {""}


def test_many_products_per_host_and_cve_are_all_kept():
    """The first real test lost 19.5% of rows by keying on the CVE alone."""
    rows = "".join(
        f"{_HOST},{_CVE},Vendor{n},Product{n},1.{n}\n" for n in range(200)
    )
    parsed = _parse(_HEAD + rows)
    assert len(parsed.findings) == 200
    assert parsed.refused_rows == 0


def test_the_same_row_twice_is_one_finding():
    row = f"{_HOST},{_CVE},Example Corp,Widget,1.0\n"
    assert len(_parse(_HEAD + row + row).findings) == 1


# --- rows that cannot be identified (V2-D1) ---------------------------------


def test_a_row_with_no_product_and_no_finding_id_is_refused_and_counted():
    parsed = _parse(
        _HEAD
        + f"{_HOST},{_CVE},,,\n"
        + f"{_HOST},{_CVE},Example Corp,Widget,1.0\n"
    )
    assert parsed.refused_rows == 1
    assert len(parsed.findings) == 1


def test_a_row_with_a_product_but_no_cve_and_no_finding_id_is_refused():
    parsed = _parse(_HEAD + f"{_HOST},,Example Corp,Widget,1.0\n")
    assert parsed.refused_rows == 1
    assert not parsed.findings


def test_a_finding_id_alone_identifies_a_row():
    parsed = _parse(
        "HostName,FindingId\n" + f"{_HOST},F-1001\n",
        mapping=_mapping(
            columns="  host: [HostName]\n  finding_id: [FindingId]\n"
        ),
    )
    (finding,) = parsed.findings
    assert finding.advisory_id == "GENERIC-F-1001"
    assert finding.cve_id is None
    assert finding.package_key == "F-1001"
    assert finding.raw_plugin_id == "F-1001"
    assert finding.package_ecosystem is None
    assert parsed.refused_rows == 0


def test_blank_rows_are_skipped_not_refused():
    parsed = _parse(
        _HEAD + ",,,,\n" + f"{_HOST},{_CVE},Example Corp,Widget,1.0\n"
    )
    assert (len(parsed.findings), parsed.refused_rows) == (1, 0)


def test_several_cves_in_one_cell_make_several_findings():
    parsed = _parse(
        _HEAD + f'{_HOST},"{_CVE}, CVE-2099-10002",Example Corp,Widget,1.0\n'
    )
    assert {a for a, _, _ in _keys(parsed)} == {_CVE, "CVE-2099-10002"}


# --- hosts (V2-D3) ----------------------------------------------------------


def test_short_names_get_the_suffix_and_are_counted():
    parsed = _parse(
        _HEAD
        + f"HOST-001,{_CVE},Example Corp,Widget,1.0\n"
        + "host-001,CVE-2099-10002,Example Corp,Widget,1.0\n"
        + f"{_HOST},{_CVE},Example Corp,Gadget,1.0\n"
        + f"192.0.2.9,{_CVE},Example Corp,Widget,1.0\n",
        mapping=_mapping("domain_suffix: Example.Test\n"),
    )
    assert sorted(a.asset_id for a in parsed.assets) == [
        f"fqdn:{_HOST}",
        "ip:192.0.2.9",
    ]
    # "HOST-001" and "host-001" are one host, and the FQDN and IP need none.
    assert parsed.suffix_hosts == 1


def test_the_suffix_count_is_per_distinct_host():
    parsed = _parse(
        _HEAD
        + f"host-a,{_CVE},Example Corp,Widget,1.0\n"
        + "host-a,CVE-2099-10002,Example Corp,Widget,1.0\n"
        + f"host-b,{_CVE},Example Corp,Widget,1.0\n",
        mapping=_mapping("domain_suffix: example.test\n"),
    )
    assert parsed.suffix_hosts == 2


def test_a_short_name_without_a_suffix_is_an_error_that_says_how_to_fix_it():
    with pytest.raises(common.ScanParseError) as caught:
        _parse(_HEAD + f"host-001,{_CVE},Example Corp,Widget,1.0\n")
    assert str(caught.value) == (
        "row 2 has a host name with no domain and no IP; "
        "set domain_suffix in the mapping"
    )


def test_an_ip_needs_no_suffix():
    parsed = _parse(_HEAD + f"192.0.2.9,{_CVE},Example Corp,Widget,1.0\n")
    assert [a.asset_id for a in parsed.assets] == ["ip:192.0.2.9"]
    assert parsed.suffix_hosts == 0


@pytest.mark.parametrize(
    "host", ["", "bad host", "x" * 300, "a;b.example.test"]
)
def test_an_unusable_host_is_an_error(host):
    with pytest.raises(
        common.ScanParseError, match="row 2 has an unusable host"
    ):
        _parse(_HEAD + f'"{host}",{_CVE},Example Corp,Widget,1.0\n')


# --- application, titles, scores --------------------------------------------


def test_the_application_becomes_the_cluster_and_the_first_one_wins():
    parsed = _parse(
        "HostName,CveId,ProductName,Application\n"
        + f"{_HOST},{_CVE},Widget,billing\n"
        + f"{_HOST},CVE-2099-10002,Widget,other\n"
        + f"host-002.example.test,{_CVE},Widget,\n",
        mapping=_mapping(),
    )
    clusters = {a.asset_id: a.cluster for a in parsed.assets}
    assert clusters == {_ASSET: "billing", "fqdn:host-002.example.test": None}


_APP_HEAD = "HostName,CveId,ProductName,Application\n"


@pytest.mark.parametrize(
    "rows, expected",
    [
        # One asset, two different names: one conflict, the first is kept.
        (
            [
                f"{_HOST},{_CVE},Widget,billing",
                f"{_HOST},{_CVE},Gadget,payroll",
            ],
            1,
        ),
        # The same name again, a blank, and no application are not conflicts.
        (
            [
                f"{_HOST},{_CVE},Widget,billing",
                f"{_HOST},{_CVE},Gadget,billing",
                f"{_HOST},CVE-2099-10002,Widget,",
            ],
            0,
        ),
        # An asset counts once however many rows disagree.
        (
            [
                f"{_HOST},{_CVE},Widget,a",
                f"{_HOST},{_CVE},Gadget,b",
                f"{_HOST},CVE-2099-10002,Widget,c",
            ],
            1,
        ),
        # Two assets that each disagree count twice.
        (
            [
                f"{_HOST},{_CVE},Widget,a",
                f"{_HOST},{_CVE},Gadget,b",
                f"host-002.example.test,{_CVE},Widget,a",
                f"host-002.example.test,{_CVE},Gadget,b",
            ],
            2,
        ),
        # The comparison is exact, so a different case is a conflict.
        (
            [
                f"{_HOST},{_CVE},Widget,Billing",
                f"{_HOST},{_CVE},Gadget,billing",
            ],
            1,
        ),
        # A blank first row sets no name, so a later one is no conflict.
        ([f"{_HOST},{_CVE},Widget,", f"{_HOST},{_CVE},Gadget,billing"], 0),
    ],
)
def test_assets_with_conflicting_application_names_are_counted(rows, expected):
    parsed = _parse(_APP_HEAD + "\n".join(rows) + "\n", mapping=_mapping())
    assert parsed.application_conflicts == expected


def test_the_first_application_name_is_kept_when_names_conflict():
    parsed = _parse(
        _APP_HEAD
        + f"{_HOST},{_CVE},Widget,billing\n{_HOST},{_CVE},Gadget,payroll\n",
        mapping=_mapping(),
    )
    assert [a.cluster for a in parsed.assets] == ["billing"]
    assert parsed.application_conflicts == 1


@pytest.mark.parametrize("name", ["x" * 129, "bad\x07name"])
def test_an_unusable_application_name_is_an_error(name):
    with pytest.raises(common.ScanParseError, match="unusable application"):
        _parse(
            "HostName,CveId,ProductName,Application\n"
            + f'{_HOST},{_CVE},Widget,"{name}"\n',
            mapping=_mapping(),
        )


def test_a_formula_title_is_neutralized_and_scores_are_read():
    parsed = _parse(
        "HostName,CveId,ProductName,Title,Cvss\n"
        + f'{_HOST},{_CVE},Widget,"=HYPERLINK(""x"")",7.5\n'
        + f"{_HOST},CVE-2099-10002,Widget,Plain,11\n",
        mapping=_mapping(),
    )
    by_cve = {f.advisory_id: f for f in parsed.findings}
    assert by_cve[_CVE].title == '\'=HYPERLINK("x")'
    assert by_cve[_CVE].cvss_score == 7.5
    assert by_cve["CVE-2099-10002"].cvss_score is None  # 11 is out of range


@pytest.mark.parametrize("position", [0, 1, 2])
def test_an_over_long_component_field_is_an_error(position):
    cells = ["V", "Widget", "1.0"]
    cells[position] = "x" * 201
    joined = ",".join(cells)
    with pytest.raises(common.ScanParseError, match="over 200 characters"):
        _parse(_HEAD + f"{_HOST},{_CVE},{joined}\n")


def test_an_unusable_finding_id_is_an_error():
    with pytest.raises(common.ScanParseError, match="unusable finding ID"):
        _parse(
            "HostName,CveId,ProductName,FindingId\n"
            + f'{_HOST},{_CVE},Widget,"bad id!"\n',
            mapping=_mapping(),
        )


# --- file level -------------------------------------------------------------


def test_missing_required_columns_are_named():
    with pytest.raises(common.ScanParseError) as caught:
        _parse("HostName,Other\nx,y\n")
    assert str(caught.value) == "missing required column(s): cve, product"


def test_an_empty_file_and_an_oversize_file_are_errors():
    with pytest.raises(common.ScanParseError, match="file is empty"):
        _parse("")
    with pytest.raises(common.ScanTooLargeError):
        _parse(_HEAD + f"{_HOST},{_CVE},V,P,1\n" * 50, max_bytes=100)


def test_a_utf8_bom_is_accepted():
    parsed = _parse("﻿" + _HEAD + f"{_HOST},{_CVE},V,P,1\n")
    assert len(parsed.findings) == 1


def test_the_scan_has_no_policy_and_no_coverage():
    parsed = _parse(_HEAD + f"{_HOST},{_CVE},V,P,1\n")
    assert parsed.scan_policy_name is None
    assert not parsed.coverage


def test_the_packaged_mapping_reads_the_documented_headers():
    parsed = _parse(
        "HostName,CveId,ProductVendor,ProductName,ProductVersion,Severity,"
        "SLA,Breached\n"
        f"{_HOST},{_CVE},Example Corp,Widget,1.0,High,30,FALSE\n"
    )
    assert len(parsed.findings) == 1


# --- the mapping file is untrusted ------------------------------------------


def _bad(text):
    with pytest.raises(common.ScanParseError) as caught:
        generic_csv.parse_mapping(text.encode("utf-8"))
    return str(caught.value)


def test_mapping_errors_name_the_problem_and_never_echo_content():
    assert _bad("columns:\n  hostname: [A]\n") == (
        "mapping file is invalid:\n  columns: Value error, unknown field; "
        "accepted: host, cve, finding_id, vendor, product, version, title, "
        "cvss, application, severity, sla_days, sla_breached, "
        "fixed_versions, cloud_instance_id, cloud_account_id, cloud_region,"
        " agent_id, container_image, parent_vendor, parent_product,"
        " parent_fixed_version, source_repository, os, os_release, ecosystem"
    )
    assert "map host, cloud_instance_id or agent_id" in _bad(
        "columns:\n  cve: [A]\n  product: [B]\n"
    )
    assert "map cve or finding_id" in _bad(
        "columns:\n  host: [A]\n  product: [B]\n"
    )
    assert "map product or finding_id" in _bad(
        "columns:\n  host: [A]\n  cve: [B]\n"
    )
    assert "lists no column names" in _bad(
        "columns:\n  host: []\n  cve: [A]\n  product: [B]\n"
    )
    assert "not a valid domain name" in _bad(
        "columns:\n  host: [A]\n  cve: [B]\n  product: [C]\n"
        "domain_suffix: 'secret value!'\n"
    )
    assert _bad(
        "columns:\n  host: [A]\n  cve: [B]\n  product: [C]\nextra: 1\n"
    ) == (
        "mapping file is invalid:\n  (unknown key): Extra inputs are not "
        "permitted"
    )


_ESC_KEY = r'"\x1b]0;pwned\x07"'  # A YAML escape: the loaded key has ESC, BEL.


def _assert_clean(message):
    """No control character (but the line breaks) and none of the key text."""
    assert not [c for c in message if ord(c) < 0x20 and c != "\n"]
    assert "pwned" not in message and "evil" not in message


@pytest.mark.parametrize(
    "text, location",
    [
        # A top-level key the schema does not know.
        (
            "columns:\n  host: [A]\n  cve: [B]\n  product: [C]\n"
            + f"{_ESC_KEY}: 1\n",
            "(unknown key)",
        ),
        # A key under `columns` with a value of the wrong type.
        (
            'columns:\n  "\\x1b[31mevil": notalist\n  host: [A]\n',
            "columns.(unknown key)",
        ),
        # A key under `columns` with a valid value: the unknown-field message.
        (f"columns:\n  {_ESC_KEY}: [A]\n  host: [A]\n", "columns"),
        # A known field with the wrong type keeps its own name.
        (
            "columns:\n  host: notalist\n  cve: [B]\n  product: [C]\n",
            "columns.host",
        ),
    ],
)
def test_file_chosen_keys_never_reach_an_error_message(text, location):
    message = _bad(text)
    _assert_clean(message)
    assert f"  {location}" in message


def test_the_ingest_command_prints_no_escape_for_a_hostile_mapping(tmp_path):
    from typer import testing  # pylint: disable=import-outside-toplevel

    from patchtrain import cli  # pylint: disable=import-outside-toplevel

    path = tmp_path / "hostile.yaml"
    path.write_text(
        f"columns:\n  host: [A]\n  cve: [B]\n  product: [C]\n{_ESC_KEY}: 1\n",
        encoding="utf-8",
    )
    report = tmp_path / "r.csv"
    report.write_text("A,B,C\nhost.example.test,CVE-2099-10001,P\n")
    result = testing.CliRunner().invoke(
        cli.app,
        [
            "--db",
            str(tmp_path / "vr.duckdb"),
            "ingest",
            str(report),
            "--scanner",
            "generic",
            "--mapping",
            str(path),
        ],
    )
    assert result.exit_code == 1
    _assert_clean(result.stderr)
    assert "(unknown key)" in result.stderr


def test_one_header_cannot_feed_two_fields():
    assert (
        _bad("columns:\n  host: [Same]\n  cve: [Same]\n  product: [C]\n")
        == "mapping file: one column name is mapped to two fields"
    )


@pytest.mark.parametrize(
    "text, expected",
    [
        ("columns: &a\n  host: [A]\nother: *a\n", "aliases are not allowed"),
        ("columns:\n  host: [A]\ncolumns:\n  host: [B]\n", "duplicate key"),
        ("columns: !!python/object:os.system {}\n", "a tag is not allowed"),
        ("columns: [\n", "syntax error"),
    ],
)
def test_yaml_tricks_are_refused_with_a_fixed_reason(text, expected):
    assert expected in _bad(text)
    assert "os.system" not in _bad(text)


def test_a_mapping_that_is_not_a_mapping_or_is_too_large_is_refused():
    assert _bad("- a\n- b\n") == (
        "mapping file must be a mapping with a columns section"
    )
    with pytest.raises(common.ScanParseError, match="larger than"):
        generic_csv.parse_mapping(b"x" * (generic_csv.MAX_MAPPING_BYTES + 1))
    with pytest.raises(common.ScanParseError, match="not valid UTF-8"):
        generic_csv.parse_mapping(b"\xff\xfe")


def test_the_suffix_is_normalized():
    mapping = _mapping("domain_suffix: .Corp.Example.Test\n")
    assert mapping.domain_suffix == "corp.example.test"
