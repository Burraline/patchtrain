"""Assets with no OS branch: CSV and .nessus scans of one host."""

import datetime
import pathlib

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import nessus_csv
from patchtrain.ingest import nessus_xml
from patchtrain.policy import lifecycle
from patchtrain.store import db
from patchtrain.store import repository

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "nessus"
_HOST = "fqdn:host-001.example.test"
_UTC = datetime.timezone.utc
_R = enums.LifecycleReason


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


def _ingest(con, name, number):
    when = datetime.datetime(2026, 11, number, 8, 0, tzinfo=_UTC)
    parser = nessus_csv if name.endswith(".csv") else nessus_xml
    with (_FIXTURES / name).open("rb") as stream:
        parsed = parser.parse(stream, observed_at=when)
    scan = records.ScanRecord(
        scan_id=f"{name}-{number}",
        source_format=(
            enums.SourceFormat.NESSUS_CSV
            if name.endswith(".csv")
            else enums.SourceFormat.NESSUS_XML
        ),
        source_filename=name,
        scan_policy_name=parsed.scan_policy_name,
        ingested_at=when,
        asset_count=len(parsed.assets),
        finding_count=len(parsed.findings),
    )
    repository.save_scan(con, scan, parsed)


def _os(con):
    return repository.asset_os(con)[_HOST]


def _reason(os_facts):
    """Classifies an RPM finding on an asset with these OS facts."""
    facts = lifecycle.Facts(
        ecosystem=enums.PackageEcosystem.RPM,
        cve_id="CVE-2099-10001",
        package="openssl",
        arch="x86_64",
        installed="1.1.1k-9.el8",
        os=os_facts,
    )
    return lifecycle.classify(
        facts,
        lifecycle.RedHat([], _R.LOOKUP_OFF),
        {},
        datetime.date(2026, 11, 25),
    ).reason


def test_csv_only_asset_has_no_branch_and_says_why(con):
    _ingest(con, "minimal.csv", 17)
    os_facts = _os(con)
    assert os_facts.branch is None
    assert os_facts.operating_system is None
    assert _reason(os_facts) == _R.NO_OS_BRANCH


def test_a_later_nessus_scan_fills_the_branch(con):
    _ingest(con, "minimal.csv", 17)
    _ingest(con, "minimal.nessus", 18)
    os_facts = _os(con)
    assert os_facts.branch == "rhel-8"
    assert os_facts.operating_system.startswith("Linux Kernel 4.18.0")
    assert _reason(os_facts) == _R.LOOKUP_OFF


def test_a_later_csv_scan_does_not_wipe_a_known_branch(con):
    _ingest(con, "minimal.nessus", 17)
    before = _os(con)
    _ingest(con, "minimal.csv", 18)
    assert _os(con) == before
    assert before.branch == "rhel-8"


def test_an_unrecognised_os_string_is_named_as_such(con):
    _ingest(con, "unknown_os.nessus", 17)
    os_facts = _os(con)
    assert os_facts.branch is None
    assert os_facts.operating_system == "Example Appliance OS 1.0"
    assert _reason(os_facts) == _R.OS_NOT_RECOGNISED


def test_a_new_os_string_replaces_the_old_branch(con):
    _ingest(con, "minimal.nessus", 17)
    _ingest(con, "unknown_os.nessus", 18)
    os_facts = _os(con)
    assert os_facts.branch is None
    assert os_facts.operating_system == "Example Appliance OS 1.0"


def test_the_derivative_flag_follows_the_kept_or_replaced_os_text(con):
    _ingest(con, "rocky_os.nessus", 17)
    assert _os(con).is_derivative_approx
    _ingest(con, "minimal.csv", 18)
    assert _os(con).branch == "rocky-8"
    assert _os(con).is_derivative_approx
    _ingest(con, "unknown_os.nessus", 19)
    assert _os(con).branch is None
    assert not _os(con).is_derivative_approx


def _observed(con):
    return con.execute(
        "SELECT os_observed_at FROM assets WHERE asset_id = ?", [_HOST]
    ).fetchone()[0]


def _at(day):
    return datetime.datetime(2026, 11, day, 8, 0)


def test_os_observed_at_is_set_kept_and_replaced(con):
    """V1B-D36: set by a scan with OS text, kept by one without, replaced."""
    _ingest(con, "minimal.nessus", 17)
    assert _observed(con) == _at(17)
    _ingest(con, "minimal.csv", 18)
    assert _observed(con) == _at(17)
    _ingest(con, "unknown_os.nessus", 19)
    assert _observed(con) == _at(19)


def test_os_observed_at_is_null_for_a_csv_only_asset(con):
    _ingest(con, "minimal.csv", 17)
    assert _observed(con) is None


# --- an Ubuntu host (V2B-D24 c) ------------------------------


def test_a_nessus_ubuntu_host_gets_a_branch_and_an_unreadable_one_does_not(
    con,
):
    _ingest(con, "ubuntu_os.nessus", 17)
    facts = repository.asset_os(con)
    readable = facts["fqdn:host-001.example.test"]
    assert readable.branch == "ubuntu-22.04"
    assert readable.operating_system == (
        "Linux Kernel 5.15.0-91-generic on Ubuntu 22.04"
    )
    assert lifecycle.is_ubuntu(readable.branch)
    assert not readable.is_derivative_approx
    unreadable = facts["fqdn:host-002.example.test"]
    assert unreadable.branch is None
    assert unreadable.operating_system == "Ubuntu"
    assert _reason(unreadable) == _R.OS_NOT_RECOGNISED


def test_a_later_scan_that_names_no_release_keeps_the_ubuntu_branch(con):
    _ingest(con, "ubuntu_os.nessus", 17)
    # The same host in a CSV export, which carries no OS text.
    _ingest(con, "minimal.csv", 18)
    assert (
        repository.asset_os(con)["fqdn:host-001.example.test"].branch
        == "ubuntu-22.04"
    )
