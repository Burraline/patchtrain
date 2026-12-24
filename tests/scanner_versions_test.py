"""Version forms from real Trivy runs.

Composer `v` versions, RubyGems and npm fix requirements, Go
pseudo-versions, and reason words for `0.x` installs. Synthetic data only
(`CVE-2099-*`).
"""

import datetime

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.policy import osv

_S = enums.LifecycleState
_R = enums.LifecycleReason
_E = enums.PackageEcosystem
_CVE = "CVE-2099-0264"
_TODAY = datetime.date(2099, 2, 1)
_PSEUDO = "v0.0.0-20190404232315-eb5bcb51f2a3"


def _classify(ecosystem, installed, fixes=None, osv_data=None):
    facts = lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id=_CVE,
        package="lib",
        arch="",
        installed=installed,
        os=records.AssetOs(),
        advisory_id=_CVE,
        scanner_fixes=fixes,
    )
    return lifecycle.classify(
        facts, lifecycle.RedHat(), {}, _TODAY, osv_data=osv_data
    )


def _short(result):
    return (
        result.state,
        result.reason,
        result.fixed_version or result.upgrade_target,
    )


# --- Composer versions with a leading `v` --------------------------------


@pytest.mark.parametrize("fixes", ["v2.4.5", "2.4.5", "v2.4.5, v3.0.1"])
def test_a_leading_v_is_read_for_a_product(fixes):
    result = _classify(_E.PRODUCT, "v2.4.4", fixes)

    assert _short(result) == (
        _S.PATCH_AVAILABLE,
        _R.SCANNER_FIX_AVAILABLE,
        "2.4.5",
    )


@pytest.mark.parametrize("installed", ["version2", "v", "vv2.4.4", "v.2.4"])
def test_only_a_v_before_a_digit_is_dropped(installed):
    result = _classify(_E.PRODUCT, installed, "2.4.5")

    assert result.state == _S.UNKNOWN


# --- fixes written as requirements ---------------------------------------

_RAILS = "~> 6.1.7.9, ~> 7.0.8, >= 7.0.8.5, >= 7.1.3.4"


@pytest.mark.parametrize(
    ("installed", "expected"),
    [
        # Each line's highest: `~> 7.0.8, >= 7.0.8.5` is one fix, 7.0.8.5.
        ("7.0.2", (_S.PATCH_AVAILABLE, _R.SCANNER_FIX_AVAILABLE, "7.0.8.5")),
        ("6.1.0", (_S.PATCH_AVAILABLE, _R.SCANNER_FIX_AVAILABLE, "6.1.7.9")),
        (
            "5.0.0",
            (
                _S.MAJOR_UPGRADE_REQUIRED,
                _R.SCANNER_FIX_LATER_MAJOR,
                "6.1.7.9",
            ),
        ),
    ],
)
def test_rubygems_requirements_are_read_as_fixes(installed, expected):
    assert _short(_classify(_E.PRODUCT, installed, _RAILS)) == expected


def test_an_npm_requirement_is_read_as_a_fix():
    result = _classify(_E.NPM, "0.4.0", ">=0.5.1")

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.SCANNER_FIX_LATER_MINOR,
        "0.5.1",
    )


@pytest.mark.parametrize("fixes", ["> 1.2.5", "< 1.2.5", "^1.2.5", "~1.2.5"])
def test_other_operators_are_not_read(fixes):
    result = _classify(_E.PRODUCT, "1.2.0", fixes)

    assert result.state == _S.UNKNOWN


def test_plain_fixes_on_one_line_are_all_kept():
    result = _classify(_E.PRODUCT, "9.0.1", "9.0.5, 9.0.9")

    assert _short(result) == (
        _S.PATCH_AVAILABLE,
        _R.SCANNER_FIX_AVAILABLE,
        "9.0.5",
    )


# --- Go modules at an untagged pseudo-version ----------------------------


def _go_advisory(fixed):
    return lifecycle.Osv(
        (
            osv.Advisory(
                "GO-2099-0001",
                (_CVE,),
                (osv.Range((("introduced", "0"), ("fixed", fixed))),),
            ),
        ),
        None,
    )


def test_a_pseudo_version_moving_to_a_zero_x_tag_is_an_update():
    result = _classify(_E.GO, _PSEUDO, osv_data=_go_advisory("0.7.0"))

    assert _short(result) == (
        _S.PATCH_AVAILABLE,
        _R.OSV_FIX_AVAILABLE_BELOW_ONE,
        "v0.7.0",
    )


def test_a_pseudo_version_moving_to_v1_is_still_a_major_move():
    result = _classify(_E.GO, _PSEUDO, osv_data=_go_advisory("1.2.0"))

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_LATER_MINOR,
        "v1.2.0",
    )


def test_a_tagged_zero_x_install_keeps_its_minor_line():
    result = _classify(_E.GO, "v0.3.0", osv_data=_go_advisory("0.7.0"))

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_LATER_MINOR,
        "v0.7.0",
    )


def test_a_pseudo_version_from_the_scanner_alone_is_an_update():
    result = _classify(_E.GO, _PSEUDO, "v0.7.0")

    assert _short(result) == (
        _S.PATCH_AVAILABLE,
        _R.SCANNER_FIX_AVAILABLE_BELOW_ONE,
        "v0.7.0",
    )


# --- the reason's words follow the installed line ------------------------


@pytest.mark.parametrize(
    ("ecosystem", "installed", "expected"),
    [
        (_E.NPM, "0.4.0", True),
        (_E.NPM, "3.1.0", False),
        (_E.PYPI, "0.9", True),
        (_E.PYPI, "1!0.9", True),
        (_E.GO, _PSEUDO, True),
        (_E.PRODUCT, "v0.2.1", True),
        (_E.NPM, "not-a-version", False),
        (None, "0.4.0", False),
    ],
)
def test_below_one(ecosystem, installed, expected):
    assert osv.below_one(ecosystem, installed) is expected


def test_a_major_move_above_one_says_major_only():
    result = _classify(_E.NPM, "3.1.0", "5.0.2")

    assert result.reason == _R.SCANNER_FIX_LATER_MAJOR
    assert result.reason.value == (
        "the scanner lists a fix only on a later major release; no vendor or"
        " OSV data decided"
    )


# --- Packagist lists padded with each line's start -----------------------

_PADDED = (
    "5.1.0, 5.4.0, 3.0.0, 5.3.0, 6.2.0, 6.4.0, 7.1.7, 5.2.0, 5.4.46, 6.1.0,"
    " 6.4.14, 6.3.0, 7.1.0, 4.0.0, 5.0.0"
)


def test_line_starts_in_a_padded_list_are_skipped():
    result = _classify(_E.PRODUCT, "v4.0.0", _PADDED)

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.SCANNER_FIX_LATER_MAJOR,
        "5.4.46",
    )
    assert result.scanner_note.startswith(
        "scanner fixed versions 5.4.46, 6.4.14, 7.1.7 (12 release-line"
        " starts skipped)"
    )


def test_starts_are_skipped_before_the_list_is_cut():
    # 20 entries, the real fix for 5.4 is the 19th.
    fixes = ", ".join(
        [f"{n}.{m}.0" for n in (3, 4, 5, 6) for m in (0, 1, 2, 3)]
    )
    result = _classify(_E.PRODUCT, "v4.0.0", f"{fixes}, 4.9.0, 5.4.57, 6.4.50")

    assert result.upgrade_target == "5.4.57"


def test_a_padded_list_of_starts_only_decides_nothing():
    result = _classify(_E.PRODUCT, "v2.4.4", "2.0.0, 3.0.0, 3.26.0")

    assert result.state == _S.UNKNOWN


@pytest.mark.parametrize(
    ("installed", "fixes", "expected"),
    [
        ("1.6.4", "1.7.0", "1.7.0"),
        ("v6.0.2", "6.0.0, 6.2.5", "6.2.5"),
        ("v2.4.4", "2.5.0, 3.0.1", "2.5.0"),
    ],
)
def test_one_x_y_0_entry_is_still_a_fix(installed, fixes, expected):
    result = _classify(_E.PRODUCT, installed, fixes)

    assert (result.fixed_version or result.upgrade_target) == expected
