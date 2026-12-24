"""Tests for CPE ingest, using synthetic fixtures."""

import dataclasses
import datetime
import io
import pathlib

import pytest

from patchtrain.domain import cpe as cpe_name
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import cpe
from patchtrain.ingest import nessus_csv
from patchtrain.ingest import nessus_xml
from patchtrain.policy import fleet_context
from patchtrain.services import fleet_rules
from patchtrain.store import db
from patchtrain.store import repository

_FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "nessus" / "cpe.nessus"
_T1 = datetime.datetime(2026, 11, 17, 8, 0, tzinfo=datetime.timezone.utc)
_T2 = datetime.datetime(2026, 11, 24, 8, 0, tzinfo=datetime.timezone.utc)
_APPLIANCE = "fqdn:appliance-001.example.test"
_EXPECTED = (
    "cpe:/a:example:agent:2.1",
    "cpe:/h:example:appliance:1.0",
    "cpe:/o:example:appliance_os:1.0",
    "cpe:2.3:a:example:gateway:9.0:*:*:*:*:*:*:*",
)


@pytest.mark.parametrize(
    "output, expected",
    [
        (None, []),
        ("", []),
        ("  cpe:/a:example:app:1.0", ["cpe:/a:example:app:1.0"]),
        ("CPE:/O:Example:OS:2 -> Example OS", ["cpe:/o:example:os:2"]),
        ("cpe:/a:example:app:", ["cpe:/a:example:app:"]),
        ("cpe:/o:example:os", ["cpe:/o:example:os"]),
        (
            "cpe:2.3:h:example:box:1:*:*:*:*:*:*:*",
            ["cpe:2.3:h:example:box:1:*:*:*:*:*:*:*"],
        ),
        ("p-cpe:/a:example:pkg:1", []),
        ("x-cpe:/a:example:odd", []),
        ("cpe:/z:example:bad_part", []),
        ("cpe:/a", []),
        ("see cpe:/a:example:inline", []),
        ("cpe:/a:example:ctl\x01x", []),
        ("cpe:/a:example:" + "x" * cpe_name.MAX_LENGTH, []),
        ("cpe:/a:one:a\ncpe:/a:two:b", ["cpe:/a:one:a", "cpe:/a:two:b"]),
    ],
)
def test_parse_table(output, expected):
    assert cpe.parse(output) == expected


def test_finalize_sorts_dedupes_and_caps():
    assert cpe.finalize([]) is None
    assert cpe.finalize(["cpe:/a:b:1", "cpe:/a:a:1", "cpe:/a:b:1"]) == (
        "cpe:/a:a:1",
        "cpe:/a:b:1",
    )
    many = [f"cpe:/a:example:p{i:03d}" for i in range(cpe.MAX_PER_ASSET + 5)]
    assert len(cpe.finalize(many)) == cpe.MAX_PER_ASSET


def test_parse_and_merge_keep_the_first_names_in_bounded_memory():
    lines = "\n".join(f"cpe:/a:example:p{i:05d}" for i in range(5000))
    parsed = cpe.parse(lines)
    assert parsed == [f"cpe:/a:example:p{i:05d}" for i in range(64)]
    kept = set()
    cpe.merge(kept, reversed(parsed + ["cpe:/a:example:z"]))
    cpe.merge(kept, [f"cpe:/a:example:q{i:05d}" for i in range(5000)])
    assert len(kept) <= 2 * cpe.MAX_PER_ASSET
    assert cpe.finalize(kept) == tuple(parsed)


def _parse():
    with _FIXTURE.open("rb") as stream:
        return nessus_xml.parse(stream, observed_at=_T1)


def test_nessus_xml_reads_only_plugin_45590():
    by_id = {a.asset_id: a for a in _parse().assets}
    assert by_id[_APPLIANCE].cpe_list == _EXPECTED
    assert by_id["fqdn:host-040.example.test"].cpe_list is None
    # Plugin 900045 carries a CPE-looking line that must not be read.
    assert by_id["fqdn:host-041.example.test"].cpe_list is None


def test_nessus_csv_reads_plugin_45590_rows():
    data = (
        "Plugin ID,Host,Risk,Name,Plugin Output\n"
        '45590,192.0.2.50,None,CPE,"cpe:/h:example:appliance:1.0\ncpe:/a:x:y"\n'
        "45590,192.0.2.50,None,CPE,cpe:/h:example:appliance:1.0\n"
        "900045,192.0.2.51,None,Other,cpe:/a:example:ignored\n"
    )
    scan = nessus_csv.parse(io.BytesIO(data.encode()), observed_at=_T1)
    by_id = {a.asset_id: a for a in scan.assets}
    assert by_id["ip:192.0.2.50"].cpe_list == (
        "cpe:/a:x:y",
        "cpe:/h:example:appliance:1.0",
    )
    assert by_id["ip:192.0.2.51"].cpe_list is None


def _save(con, scan_id, parsed, when):
    scan = records.ScanRecord(
        scan_id=scan_id,
        source_format=enums.SourceFormat.NESSUS_XML,
        source_filename="cpe.nessus",
        scan_policy_name=parsed.scan_policy_name,
        ingested_at=when,
        asset_count=len(parsed.assets),
        finding_count=len(parsed.findings),
    )
    repository.save_scan(con, scan, parsed)


def test_reingest_updates_and_a_scan_without_cpes_keeps_them(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    _save(con, "s1", _parse(), _T1)
    facts = repository.asset_facts(con)
    assert facts[_APPLIANCE].cpes == _EXPECTED
    assert facts["fqdn:host-040.example.test"].cpes == ()

    changed = _parse()
    other = tuple(
        dataclasses.replace(a, cpe_list=("cpe:/h:example:other",))
        if a.asset_id == _APPLIANCE
        else a
        for a in changed.assets
    )
    changed = dataclasses.replace(changed, assets=other)
    _save(con, "s2", changed, _T2)
    assert repository.asset_facts(con)[_APPLIANCE].cpes == (
        "cpe:/h:example:other",
    )

    no_cpes = nessus_csv.parse(
        io.BytesIO(b"Plugin ID,Host\n900001,appliance-001.example.test\n"),
        observed_at=_T2,
    )
    _save(con, "s3", no_cpes, _T2)
    assert repository.asset_facts(con)[_APPLIANCE].cpes == (
        "cpe:/h:example:other",
    )
    con.close()


def test_cpe_rule_resolves_an_ingested_appliance(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    _save(con, "s1", _parse(), _T1)
    rules = fleet_rules.parse(
        b"asset_ownership_rules:\n"
        b"  - name: Appliance\n"
        b'    match_cpe: "cpe:/h:example:appliance"\n'
        b"    owner: network-team\n"
    ).rules
    facts = repository.asset_facts(con)
    owners = {
        asset_id: fleet_context.resolve(rules, f).owner
        for asset_id, f in facts.items()
    }
    assert owners[_APPLIANCE] == "network-team"
    assert owners["fqdn:host-040.example.test"] == "unknown"
    con.close()
