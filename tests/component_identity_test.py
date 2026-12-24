"""Component identity through the store (V2-D2).

`generic_csv_test` proves the key and slot rules on the parser. These tests
prove what they mean over several scans: which finding keeps its history,
and the known limit of option A. All names are synthetic (`example.test`).
"""

import datetime

import pytest

from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_T0 = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_DAY = datetime.timedelta(days=1)
_HEAD = "HostName,CveId,ProductVendor,ProductName,ProductVersion,Title\n"
_HOST = "host-001.example.test"
_CVE = "CVE-2099-10001"


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    yield con, tmp_path
    con.close()


def _scan(con, tmp_path, name, versions, day, product="Widget"):
    """Ingests one generic CSV that reports `versions` of one product."""
    # The title differs per scan, so two scans are never the same file; it
    # is not part of a finding's identity.
    rows = "".join(
        f"{_HOST},{_CVE},Example Corp,{product},{version},scan {name}\n"
        for version in versions
    )
    path = tmp_path / f"{name}.csv"
    path.write_text(_HEAD + rows, encoding="utf-8")
    return ingest_service.ingest_file(
        con, path, now=_T0 + day * _DAY, scanner="generic"
    )


def _findings(con):
    """(package_slot, installed_version, history statuses) per finding."""
    rows = con.execute(
        "SELECT f.package_slot, f.installed_version, f.finding_id"
        " FROM findings f ORDER BY f.package_slot, f.installed_version"
    ).fetchall()
    return [
        (
            slot,
            version,
            [
                status
                for (status,) in con.execute(
                    "SELECT status FROM finding_history WHERE finding_id = ?"
                    " ORDER BY observed_at, status",
                    [finding_id],
                ).fetchall()
            ],
        )
        for slot, version, finding_id in rows
    ]


def test_one_product_across_an_upgrade_is_one_finding_with_its_history(env):
    con, tmp_path = env
    _scan(con, tmp_path, "a", ["1.0"], day=0)
    first = con.execute("SELECT finding_id FROM findings").fetchone()
    _scan(con, tmp_path, "b", ["1.1"], day=1)
    assert con.execute("SELECT finding_id FROM findings").fetchall() == [first]
    assert _findings(con) == [("", "1.1", ["open", "open"])]
    assert con.execute(
        "SELECT installed_version FROM finding_history" " ORDER BY observed_at"
    ).fetchall() == [("1.0",), ("1.1",)]


def test_two_versions_are_two_findings_with_their_own_histories(env):
    con, tmp_path = env
    _scan(con, tmp_path, "a", ["1.0", "1.1"], day=0)
    _scan(con, tmp_path, "b", ["1.0", "1.1"], day=1)
    assert _findings(con) == [
        ("1.0", "1.0", ["open", "open"]),
        ("1.1", "1.1", ["open", "open"]),
    ]


def test_known_limit_when_one_of_two_versions_is_upgraded_to_the_other(env):
    """The slot changes, so the survivor starts a new finding (V2-D2, A).

    Two versions (1.0 and 1.1) are two findings, slots "1.0" and "1.1".
    Upgrading 1.0 to 1.1 leaves one version, so its slot becomes empty and
    its natural key changes. The old "1.1" finding keeps its history but is
    no longer reported, and a CSV cannot prove it is gone, so it needs
    review. The new finding starts with an empty history of its own; only
    its SLA clock carries over (`sla_clock_carry_test.py`).
    """
    con, tmp_path = env
    _scan(con, tmp_path, "a", ["1.0", "1.1"], day=0)
    _scan(con, tmp_path, "b", ["1.1"], day=1)
    assert _findings(con) == [
        ("", "1.1", ["open"]),
        ("1.0", "1.0", ["open", "needs_review"]),
        ("1.1", "1.1", ["open", "needs_review"]),
    ]


def test_a_product_with_a_new_second_version_splits_into_two_findings(env):
    """The reverse: a second version appears, so the slots appear."""
    con, tmp_path = env
    _scan(con, tmp_path, "a", ["1.0"], day=0)
    _scan(con, tmp_path, "b", ["1.0", "1.1"], day=1)
    assert _findings(con) == [
        ("", "1.0", ["open", "needs_review"]),
        ("1.0", "1.0", ["open"]),
        ("1.1", "1.1", ["open"]),
    ]


def test_two_products_keep_separate_histories(env):
    con, tmp_path = env
    _scan(con, tmp_path, "a", ["1.0"], day=0, product="Widget")
    _scan(con, tmp_path, "b", ["2.0"], day=1, product="Gadget")
    keys = con.execute(
        "SELECT package_key FROM findings ORDER BY package_key"
    ).fetchall()
    assert keys == [("example corp/gadget",), ("example corp/widget",)]


def test_a_database_with_nessus_scans_takes_a_generic_scan_too(env):
    con, tmp_path = env
    nessus = tmp_path / "n.csv"
    nessus.write_text(
        "Plugin ID,CVE,Risk,Host,Name\n"
        f"900001,{_CVE},High,{_HOST},Example finding\n",
        encoding="utf-8",
    )
    ingest_service.ingest_file(con, nessus, now=_T0)
    _scan(con, tmp_path, "g", ["1.0"], day=1)
    assert con.execute(
        "SELECT source_format FROM scans ORDER BY ingested_at"
    ).fetchall() == [("nessus_csv",), ("generic_csv",)]
    # One asset, two findings: the plugin finding and the product finding.
    assert con.execute("SELECT count(*) FROM assets").fetchone() == (1,)
    assert con.execute(
        "SELECT package_key FROM findings ORDER BY package_key"
    ).fetchall() == [("900001",), ("example corp/widget",)]
