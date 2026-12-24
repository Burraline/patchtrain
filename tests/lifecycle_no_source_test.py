"""A finding with no lifecycle source gets a reason that names why.

Spec v0.2 V2-D8. An RPM, deb or apk finding has a lifecycle source (Red Hat,
Amazon Linux, Debian and Alpine data; V2B-D17 for the last two), and so do
PyPI, npm, Maven, Go and Cargo (OSV, V2B-D19). Every other
package ecosystem gets lifecycle UNKNOWN with a reason that names the
ecosystem, never "not an RPM package finding". Every host name and
product is synthetic (`example.test`).
"""

import datetime

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db

_E = enums.PackageEcosystem
_R = enums.LifecycleReason
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)

_EXPECTED = {
    _E.PRODUCT: "no lifecycle source for product-version findings",
    _E.APPLIANCE: "no lifecycle source for appliance findings yet",
}


def _classify(ecosystem, package="widget", cve="CVE-2099-1"):
    return lifecycle.classify(
        lifecycle.Facts(
            ecosystem=ecosystem,
            cve_id=cve,
            package=package,
            arch="",
            installed="1.0",
            os=records.AssetOs("rhel-8", False, None),
        ),
        lifecycle.RedHat(),
        {},
        datetime.date(2026, 11, 27),
    )


@pytest.mark.parametrize("ecosystem, text", sorted(_EXPECTED.items()))
def test_each_ecosystem_with_no_source_has_its_own_named_reason(
    ecosystem, text
):
    result = _classify(ecosystem)
    assert result.state == enums.LifecycleState.UNKNOWN
    assert result.reason.value == text
    assert result.describe() == f"lifecycle UNKNOWN: {text}"


def test_every_ecosystem_without_a_source_has_a_reason_none_says_not_rpm():
    # deb and apk have the Debian and Alpine sources (V2B-D17);
    # PyPI, npm, Maven, Go and Cargo have OSV (V2B-D19).
    assert set(_EXPECTED) | {_E.RPM, _E.DEB, _E.APK} | set(
        lifecycle.OSV_NOT_DOWNLOADED
    ) == set(_E)
    assert not set(_EXPECTED) & set(lifecycle.OSV_NOT_DOWNLOADED)
    assert set(lifecycle._NO_SOURCE) == set(  # pylint: disable=protected-access
        _EXPECTED
    )
    assert _R.NOT_RPM not in lifecycle._NO_SOURCE.values()  # pylint: disable=protected-access


def test_the_reason_does_not_depend_on_the_package_or_the_cve():
    # The ecosystem is what is missing a source, so it is named first.
    assert _classify(_E.PRODUCT, package=None).reason == _R.NO_SOURCE_PRODUCT
    assert _classify(_E.PRODUCT, cve=None).reason == _R.NO_SOURCE_PRODUCT


def test_a_finding_with_no_ecosystem_still_says_not_an_rpm_package():
    assert _classify(None).reason == _R.NOT_RPM
    assert _classify(_E.RPM, package=None).reason == _R.NOT_RPM


def test_an_rpm_finding_still_gets_its_own_reasons():
    assert _classify(_E.RPM, cve=None).reason == _R.NO_CVE
    assert _R.LOOKUP_OFF.value == "Red Hat lookup not enabled"


# --- through the store and the report ----------------------------------------

_NESSUS = (
    "Plugin ID,CVE,Risk,Host,Name,Plugin Output\n"
    "900001,CVE-2099-10001,High,host-001.example.test,Example update,"
    '"Remote package installed : openssl-1.1.1k-9.el8.x86_64\n'
    'Should be                : openssl-1.1.1k-12.el8.x86_64\n"\n'
)
_GENERIC = (
    "HostName,CveId,ProductName,ProductVersion\n"
    "host-002.example.test,CVE-2099-10001,Widget,1.0\n"
)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    nessus = tmp_path / "n.csv"
    nessus.write_text(_NESSUS, encoding="utf-8")
    ingest_service.ingest_file(con, nessus, now=_T0)
    generic = tmp_path / "g.csv"
    generic.write_text(_GENERIC, encoding="utf-8")
    ingest_service.ingest_file(con, generic, now=_T0, scanner="generic")
    # A CSV has no OS text, so give the RPM host a release: its lifecycle then
    # reaches the Red Hat lookup step, which is off by default.
    con.execute(
        "UPDATE assets SET os_major_branch = 'rhel-8',"
        " operating_system = 'Red Hat Enterprise Linux 8'"
        " WHERE asset_id = 'fqdn:host-001.example.test'"
    )
    yield con, directory
    con.close()


def _reasons(result):
    return {
        row.asset_id: (
            row.lifecycle_state,
            report_service.lifecycle_reason(row),
        )
        for row in result.rows
    }


def test_the_report_shows_the_named_reason_and_rpm_keeps_its_own(env):
    con, directory = env
    result = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    assert _reasons(result) == {
        "fqdn:host-001.example.test": (
            enums.LifecycleState.UNKNOWN,
            "Red Hat lookup not enabled",
        ),
        "fqdn:host-002.example.test": (
            enums.LifecycleState.UNKNOWN,
            "no lifecycle source for product-version findings",
        ),
    }


def test_a_scanner_fixed_version_now_decides_a_product_finding(env):
    # V2-D8 said nothing is inferred from `scanner_fixed_ver`; V2B-D29
    # (accepted and amended by the owner on 2026-12-11) supersedes that
    # for product findings, read with a strict dotted-number comparator.
    con, directory = env
    before = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r1", dry_run=True
    )
    key = "fqdn:host-002.example.test"
    assert _reasons(before)[key] == (
        enums.LifecycleState.UNKNOWN,
        _EXPECTED[_E.PRODUCT],
    )
    con.execute(
        "UPDATE findings SET scanner_fixed_ver = '2.0'"
        " WHERE asset_id = 'fqdn:host-002.example.test'"
    )
    after = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r2", dry_run=True
    )
    assert _reasons(after)[key] == (
        enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
        _R.SCANNER_FIX_LATER_MAJOR.value
        + " (upgrade to 2.0); scanner fixed versions 2.0, in place of: "
        + _EXPECTED[_E.PRODUCT]
        + "; ceiling not computed: no registry is read for this ecosystem",
    )
    row = next(r for r in after.rows if r.asset_id == key)
    assert row.primary_queue == enums.PrimaryQueue.MODERNIZATION
