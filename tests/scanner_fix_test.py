"""Stage 1 from a scanner's own fixed versions (V2B-D29).

The scanner's fixes are read only when no vendor or OSV data decides the
finding. The fix on the installed major release wins; a fix only on a later
one is `MAJOR_UPGRADE_REQUIRED`. Product versions are strict dotted numbers.
Synthetic data only (`CVE-2099-*`, `example.test`).
"""

import datetime
import io

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.domain import versions
from patchtrain.ingest import common
from patchtrain.ingest import generic_csv
from patchtrain.policy import ceiling
from patchtrain.policy import lifecycle
from patchtrain.policy import osv
from patchtrain.policy import product_version

_S = enums.LifecycleState
_R = enums.LifecycleReason
_E = enums.PackageEcosystem
_U = enums.UpgradeClass
_CVE = "CVE-2099-0182"
_TODAY = datetime.date(2099, 2, 1)
_TOMCAT = "9.0.99, 10.1.35, 11.0.3"


def _facts(ecosystem=_E.PRODUCT, installed="9.0.73", fixes=_TOMCAT, **more):
    return lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id=_CVE,
        package="tomcat",
        arch="",
        installed=installed,
        os=records.AssetOs(),
        scanner_fixes=fixes,
        **more,
    )


def _classify(facts, osv_data=None):
    return lifecycle.classify(
        facts, lifecycle.RedHat(), {}, _TODAY, osv_data=osv_data
    )


# --- the product comparator ---------------------------------------------------


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("9.0.73", "9.0.99", -1),
        ("10.1.35", "9.0.99", 1),
        ("9.0", "9.0.0", 0),
        ("9.0.0.0", "9", 0),
        ("10.0.17763.1234", "10.0.17763.999", 1),
        ("1.10", "1.9", 1),
    ],
)
def test_product_versions_compare_number_by_number(left, right, expected):
    assert product_version.compare(left, right) == expected


@pytest.mark.parametrize(
    "text",
    ["v9.0.1", "9.0.1-beta", "9..1", ".9", "9.", "9 0", "", "1." * 9 + "1"],
)
def test_product_versions_are_read_strictly(text):
    with pytest.raises(versions.InvalidVersionError, match="^product: "):
        product_version.parse(text)


def test_a_product_branch_is_the_major_or_the_minor_below_one():
    assert osv.PRODUCT.branch("9.0.73") == (9,)
    assert osv.PRODUCT.branch("0.4.2") == (0, 4)
    assert osv.rules_for(_E.PRODUCT) is osv.PRODUCT
    assert osv.rules_for(_E.NPM) is osv.ECOSYSTEMS[_E.NPM]
    assert osv.rules_for(_E.RPM) is None
    assert osv.rules_for(None) is None


# --- Stage 1 ------------------------------------------------------------------


def test_the_same_major_fix_wins_over_newer_lines():
    result = _classify(_facts())
    assert (result.state, result.reason) == (
        _S.PATCH_AVAILABLE,
        _R.SCANNER_FIX_AVAILABLE,
    )
    assert (result.fixed_version, result.upgrade_target) == ("9.0.99", None)
    assert (result.min_safe_version, result.upgrade_class) == (
        "9.0.99",
        _U.SAME_BRANCH,
    )
    assert result.describe() == (
        "lifecycle PATCH_AVAILABLE: "
        + _R.SCANNER_FIX_AVAILABLE.value
        + " (fix 9.0.99); scanner fixed versions 9.0.99, 10.1.35, 11.0.3,"
        " in place of: no lifecycle source for product-version findings;"
        " ceiling not computed: no registry is read for this ecosystem"
    )


@pytest.mark.parametrize(
    ("ecosystem", "installed", "fixes"),
    [
        (_E.GO, "v1.2.0", "v1.2.9"),
        (_E.CARGO, "1.2.0", "1.2.9"),
        (_E.PRODUCT, "9.0.73", "9.0.99"),
    ],
)
def test_a_same_line_fix_is_same_branch_without_any_registry(
    ecosystem, installed, fixes
):
    # No registry is read for these ecosystems, and the class still
    # reads the version numbers: the fix is on the installed release line.
    result = _classify(
        _facts(ecosystem=ecosystem, installed=installed, fixes=fixes)
    )
    assert result.state == _S.PATCH_AVAILABLE
    assert result.upgrade_ceiling is None
    assert result.upgrade_class == _U.SAME_BRANCH
    assert "ceiling not computed" in result.describe()


def test_a_later_line_fix_is_still_off_the_branch_without_a_registry():
    result = _classify(
        _facts(ecosystem=_E.GO, installed="v1.2.0", fixes="v2.0.1")
    )
    assert result.state == _S.MAJOR_UPGRADE_REQUIRED
    assert result.upgrade_class == _U.MAJOR_BREAKING


def test_only_a_cross_major_fix_is_a_major_upgrade():
    result = _classify(_facts(fixes="11.0.3; 10.1.35"))
    assert (result.state, result.reason) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.SCANNER_FIX_LATER_MAJOR,
    )
    assert (result.upgrade_target, result.fixed_version) == ("10.1.35", None)
    assert result.upgrade_class == _U.MAJOR_BREAKING


def test_fixes_at_or_below_the_installed_version_are_ignored():
    result = _classify(_facts(installed="9.0.99", fixes="9.0.99|9.0.12"))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_SOURCE_PRODUCT)


def test_unreadable_fixes_are_skipped_and_counted():
    result = _classify(_facts(fixes="9.0.x, 9.0.99-rc1, 9.0.99"))
    assert result.fixed_version == "9.0.99"
    assert "9.0.99 (2 unreadable skipped)," in (result.scanner_note or "")


def test_no_readable_fix_leaves_the_finding_unknown():
    result = _classify(_facts(fixes="latest, n/a"))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_SOURCE_PRODUCT)
    assert result.scanner_note is None


def test_an_unreadable_installed_version_is_never_compared():
    result = _classify(_facts(installed="9.0.73-ubuntu"))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_SOURCE_PRODUCT)


def test_only_the_first_sixteen_entries_are_read():
    many = ", ".join(f"9.0.{n}" for n in range(100, 120))
    result = _classify(_facts(fixes=many))
    assert result.fixed_version == "9.0.100"
    assert "(4 unreadable skipped)" in (result.scanner_note or "")


@pytest.mark.parametrize("fixes", [None, ""])
def test_without_scanner_fixes_nothing_changes(fixes):
    result = _classify(_facts(fixes=fixes))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_SOURCE_PRODUCT)


def test_a_language_package_with_no_osv_data_uses_the_scanner():
    result = _classify(
        _facts(ecosystem=_E.NPM, installed="4.17.20", fixes="4.17.21, 5.0.0")
    )
    assert (result.state, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "4.17.21",
    )
    assert result.scanner_note == (
        "scanner fixed versions 4.17.21, 5.0.0, in place of: "
        + _R.OSV_NOT_DOWNLOADED_NPM.value
    )


def test_registry_data_gives_the_scanner_fix_a_ceiling():
    published = ceiling.Published(("4.17.20", "4.17.21"), frozenset(), "reg-1")
    result = _classify(
        _facts(ecosystem=_E.NPM, installed="4.17.20", fixes="4.17.21"),
        lifecycle.Osv(published=published),
    )
    assert (result.upgrade_ceiling, result.upgrade_class) == (
        "4.17.21",
        _U.SAME_BRANCH,
    )


def test_a_final_release_is_chosen_over_a_pre_release():
    result = _classify(
        _facts(ecosystem=_E.NPM, installed="1.0.0", fixes="1.0.1-rc.1, 1.0.2")
    )
    assert result.fixed_version == "1.0.2"


def test_an_osv_decision_is_never_overridden():
    advisory = osv.Advisory(
        "GHSA-2099-aaaa-0182",
        (_CVE,),
        (osv.Range((("introduced", "2.0.0"), ("fixed", "2.0.5"))),),
        (),
    )
    result = _classify(
        _facts(ecosystem=_E.NPM, installed="1.0.0", fixes="1.0.1"),
        lifecycle.Osv((advisory,)),
    )
    assert (result.state, result.reason) == (
        _S.SCANNER_FALSE_POSITIVE,
        _R.OSV_NOT_IN_RANGE,
    )


def test_an_rpm_should_be_version_is_not_read():
    result = _classify(_facts(ecosystem=_E.RPM, installed="1.0-1.el9"))
    assert result.scanner_note is None
    assert result.state == _S.UNKNOWN


# --- the generic adapter ------------------------------------------------------


def _parse(fixed):
    csv = (
        "Host,CVE,Vendor,Product,Version,Fixed Versions\n"
        f"web-01.example.test,{_CVE},apache,tomcat,9.0.73,{fixed}\n"
    )
    return generic_csv.parse(io.BytesIO(csv.encode()), observed_at=_when())


def _when():
    return datetime.datetime(2099, 1, 15, tzinfo=datetime.timezone.utc)


def test_the_generic_column_is_stored_as_the_scanner_fix():
    (finding,) = _parse('"9.0.99 ;10.1.35| 11.0.3,"').findings
    assert finding.scanner_fixed_ver == "9.0.99, 10.1.35, 11.0.3"
    assert finding.package_ecosystem == _E.PRODUCT


def test_an_empty_generic_column_stores_nothing():
    (finding,) = _parse("").findings
    assert finding.scanner_fixed_ver is None


@pytest.mark.parametrize("fixed", ['"' + "9.0.1," * 100 + '"', '"9.0\x0b1"'])
def test_an_unusable_generic_column_is_refused(fixed):
    with pytest.raises(common.ScanParseError, match="fixed-version list"):
        _parse(fixed)
