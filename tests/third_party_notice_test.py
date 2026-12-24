"""The licence notices of third-party data that ships in the package."""

import pathlib

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_PACKAGE = _ROOT / "src" / "patchtrain"
_NSWG = (
    "ingest/nswg_cves.py",
    "domain/nswg_fixes.py",
    "domain/nswg_spans.py",
)


def test_the_package_holds_the_full_node_js_licence():
    notice = (_PACKAGE / "NOTICE.md").read_text(encoding="utf-8")
    assert "Copyright (c) Node.js Foundation" in notice
    assert (
        "The above copyright notice and this permission notice shall be"
        " included in all\ncopies or substantial portions of the Software."
    ) in notice
    assert 'THE SOFTWARE IS PROVIDED "AS IS"' in notice


def test_each_node_js_table_points_to_the_notice():
    for name in _NSWG:
        head = (_PACKAGE / name).read_text(encoding="utf-8")[:600]
        assert "full licence text is in `patchtrain/NOTICE.md`" in head, name


def test_the_benchmark_licences_hold_the_endoflife_and_cve_texts():
    text = (_ROOT / "tests/fixtures/benchmark/feeds/LICENSES.md").read_text(
        encoding="utf-8"
    )
    assert "Copyright 2020 endoflife.date contributors" in text
    assert "Copyright © 1999-2026, The MITRE Corporation." in text
    assert "reproduce MITRE's copyright\ndesignation and this license" in text
    for address in (
        "https://creativecommons.org/licenses/by/4.0/",
        "https://creativecommons.org/licenses/by-sa/4.0/",
        "https://access.redhat.com/security/data",
    ):
        assert address in text
