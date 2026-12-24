"""Tests for the Node Security WG table builder."""

import importlib.util
import json
import pathlib
import sys

import pytest

from patchtrain.ingest import nswg_cves

_ROOT = pathlib.Path(__file__).parent.parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "build_nswg_table", _ROOT / "tools" / "build_nswg_table.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_nswg_table"] = module
    spec.loader.exec_module(module)
    return module


build_nswg_table = _load()


def _record(number, cves):
    return json.dumps({"id": number, "cves": cves}).encode()


def test_a_record_with_one_cve_is_kept():
    assert build_nswg_table.read_record(_record(7, ["CVE-2013-3364"])) == (
        7,
        "CVE-2013-3364",
    )


@pytest.mark.parametrize(
    "cves", [[], ["CVE-2013-3364", "CVE-2013-7380"], ["not-a-cve"]]
)
def test_a_record_without_exactly_one_usable_cve_is_left_out(cves):
    assert build_nswg_table.read_record(_record(7, cves)) is None


@pytest.mark.parametrize(
    "data", [b"not json", b"[]", b'{"id": "x", "cves": []}', b'{"id": 5}']
)
def test_an_unreadable_record_is_left_out(data):
    assert build_nswg_table.read_record(data) is None


def test_the_table_text_is_sorted_and_stable():
    text = build_nswg_table.render({9: "CVE-2020-0002", 2: "CVE-2020-0001"})
    assert text.index("2: ") < text.index("9: ")
    assert text == build_nswg_table.render(
        {2: "CVE-2020-0001", 9: "CVE-2020-0002"}
    )


def test_the_shipped_table_holds_only_cve_ids():
    assert nswg_cves.NSWG_TO_CVE
    assert all(
        value.startswith("CVE-") for value in nswg_cves.NSWG_TO_CVE.values()
    )


def _fix_record(patched, cves=None, module="deep-extend", number=408):
    return json.dumps(
        {
            "id": number,
            "module_name": module,
            "patched_versions": patched,
            "cves": cves or [],
        }
    ).encode()


def test_a_record_with_one_plain_lower_bound_gives_its_fix():
    assert build_nswg_table.read_fix(_fix_record(">=0.5.1")) == (
        408,
        "deep-extend",
        "0.5.1",
    )


@pytest.mark.parametrize(
    "patched",
    ["<0.0.0", "", ">=1.0.0 <2.0.0 || >=3.0.0", "^1.2.3", ">=1.2", None, 5],
)
def test_a_record_without_one_plain_lower_bound_has_no_fix(patched):
    assert build_nswg_table.read_fix(_fix_record(patched)) is None


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        b"[]",
        _fix_record(">=1.0.0", module="../x"),
        _fix_record(">=1.0.0", module=""),
        _fix_record(">=1.0.0", cves=["CVE-2013-3364"]),
    ],
)
def test_a_fix_is_kept_only_for_a_readable_record_with_no_cve(data):
    assert build_nswg_table.read_fix(data) is None


def test_the_fix_table_text_is_sorted_and_stable():
    table = {9: ("b-mod", "1.0.0"), 2: ("a-mod", "2.0.0")}
    text = build_nswg_table.render_fixes(table)
    assert text.index("2: ") < text.index("9: ")
    assert text == build_nswg_table.render_fixes(dict(reversed(table.items())))


def _span_record(vulnerable, patched, cves=None, module="deep-extend"):
    return json.dumps(
        {
            "id": 77,
            "module_name": module,
            "vulnerable_versions": vulnerable,
            "patched_versions": patched,
            "cves": cves or [],
        }
    ).encode()


@pytest.mark.parametrize(
    ("vulnerable", "patched"),
    [
        ("<=1.0.1", "<0.0.0"),
        ("<=1.0.1", ""),
        ("*", "<0.0.0"),
        (">=1.0.0 <1.5.0 || >=2.0.0 <2.2.0", ">=1.5.0 <2.0.0 || >=2.2.0"),
    ],
)
def test_a_record_with_a_readable_span_is_kept(vulnerable, patched):
    assert build_nswg_table.read_span(_span_record(vulnerable, patched)) == (
        77,
        "deep-extend",
        vulnerable,
        patched,
    )


@pytest.mark.parametrize(
    ("vulnerable", "patched"),
    [
        ("^1.0.0", "<0.0.0"),  # the span is not read
        ("<=1.0.1", "^2.0.0"),  # nor the fix
        ("<=1.0.1", ">=1.0.2"),  # a plain fix is matched by that fix
        ("", "<0.0.0"),
        (None, "<0.0.0"),
        ("<=1.0.1", None),
    ],
)
def test_a_record_whose_span_or_fix_is_not_read_is_left_out(
    vulnerable, patched
):
    assert build_nswg_table.read_span(_span_record(vulnerable, patched)) is None


def test_a_record_with_one_cve_or_a_bad_module_has_no_span_entry():
    assert (
        build_nswg_table.read_span(
            _span_record("<=1.0.1", "<0.0.0", cves=["CVE-2013-3364"])
        )
        is None
    )
    assert (
        build_nswg_table.read_span(
            _span_record("<=1.0.1", "<0.0.0", module="../x")
        )
        is None
    )


def test_the_span_table_text_is_sorted_and_stable():
    table = {9: ("b-mod", "<=1.0.0", "<0.0.0"), 2: ("a-mod", "*", "")}
    text = build_nswg_table.render_spans(table)
    assert text.index("2: ") < text.index("9: ")
    assert text == build_nswg_table.render_spans(dict(reversed(table.items())))
