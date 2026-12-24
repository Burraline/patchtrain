"""Tests for the past-support Alpine target check (V4-D72).

Only synthetic packages, CVEs and dates are used; the support dates have
the shape of endoflife.date's lists.
"""

import datetime
import types

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.services import evaluate

_S = enums.LifecycleState
_R = enums.LifecycleReason
_TODAY = datetime.date(2099, 6, 1)
_CVE = "CVE-2099-0001"
# The input reader under test.
_alpine_fixes = evaluate._alpine_fixes  # pylint: disable=protected-access


def _day(text):
    return datetime.date.fromisoformat(text) if text else None


def _release(cycle, released, eol, extended=None):
    return records.ReleaseSupport(
        cycle, _day(released), None, _day(eol), _day(extended)
    )


# Alpine: 3.17 ended, 3.18 ends in under 12 months, 3.19 has 2 years.
_ALPINE = {
    r.cycle: r
    for r in (
        _release("3.17", "2097-01-01", "2099-01-01"),
        _release("3.18", "2098-01-01", "2100-01-01"),
        _release("3.19", "2099-01-01", "2101-06-01"),
        _release("3.20", "2099-12-01", "2102-06-01"),
    )
}
# Debian-like: 11 is past free support but in paid support; 12 has free
# support left.
_DEBIAN = {
    r.cycle: r
    for r in (
        _release("11", "2095-01-01", "2099-01-01", "2104-01-01"),
        _release("12", "2097-01-01", "2101-01-01", "2106-01-01"),
    )
}
# Ubuntu-like: the next release has years of paid support but under 12
# months of free support, so it is not the target.
_UBUNTU = {
    r.cycle: r
    for r in (
        _release("20.04", "2094-01-01", "2098-01-01", "2103-01-01"),
        _release("22.04", "2096-01-01", "2100-01-01", "2105-01-01"),
        _release("24.04", "2098-01-01", "2102-01-01", "2107-01-01"),
    )
}


@pytest.mark.parametrize(
    ("releases", "cycle", "expected"),
    [
        (_ALPINE, "3.17", lifecycle.OsSupport(True, True, "3.19")),
        (_ALPINE, "3.18", lifecycle.OsSupport(False, False, "3.19")),
        (_ALPINE, "3.19", lifecycle.OsSupport(False, False, None)),
        (_DEBIAN, "11", lifecycle.OsSupport(True, False, "12")),
        (_UBUNTU, "20.04", lifecycle.OsSupport(True, False, "24.04")),
    ],
)
def test_the_standing_and_target_of_a_release(releases, cycle, expected):
    assert lifecycle.os_support(releases, cycle, _TODAY) == expected


@pytest.mark.parametrize(
    ("releases", "cycle"),
    [
        (_ALPINE, "3.16"),
        ({"x": _release("x", "2090-01-01", "2091-01-01")}, "x"),
        ({"3.1": _release("3.1", "2090-01-01", None)}, "3.1"),
    ],
)
def test_a_release_with_no_usable_dates_has_no_standing(releases, cycle):
    assert lifecycle.os_support(releases, cycle, _TODAY) is None


def test_a_later_release_not_yet_out_is_never_the_target():
    releases = dict(_ALPINE)
    del releases["3.19"]
    # 3.20 is released after the run's date.
    found = lifecycle.os_support(releases, "3.17", _TODAY)
    assert found == lifecycle.OsSupport(True, True, None)


def _apk(installed="1.36.1-r0", branch="alpine-3.17"):
    return lifecycle.Facts(
        ecosystem=enums.PackageEcosystem.APK,
        cve_id=_CVE,
        package="busybox",
        arch="",
        installed=installed,
        os=records.AssetOs(branch=branch, operating_system="alpine 3.17.1"),
    )


def _classify(fixed=(), support=None, target_fixed=None):
    return lifecycle.classify(
        _apk(),
        lifecycle.RedHat(),
        {},
        _TODAY,
        alpine=lifecycle.Alpine(
            tuple(fixed), support=support, target_fixed=target_fixed
        ),
    )


_ENDED = lifecycle.OsSupport(True, True, "3.19")


@pytest.mark.parametrize(
    ("target_fixed", "state", "reason", "target"),
    [
        (
            ("1.36.1-r9",),
            _S.MAJOR_UPGRADE_REQUIRED,
            _R.UPGRADE_FIXED,
            "Alpine 3.19",
        ),
        (
            ("0",),
            _S.MAJOR_UPGRADE_REQUIRED,
            _R.UPGRADE_NOT_AFFECTED,
            ("Alpine 3.19"),
        ),
        (
            ("0", "1.36.1-r9"),
            _S.MAJOR_UPGRADE_REQUIRED,
            _R.UPGRADE_FIXED,
            ("Alpine 3.19"),
        ),
        ((), _S.UNKNOWN, _R.ALPINE_TARGET_NOT_LISTED, None),
        (None, _S.UNKNOWN, _R.ALPINE_TARGET_NOT_PUBLISHED, None),
    ],
)
def test_a_past_support_branch_with_no_fix_checks_the_target(
    target_fixed, state, reason, target
):
    result = _classify(support=_ENDED, target_fixed=target_fixed)
    assert (result.state, result.reason, result.upgrade_target) == (
        state,
        reason,
        target,
    )
    assert result.asset_eol_warning is True


def test_no_target_with_enough_support_is_unknown():
    result = _classify(support=lifecycle.OsSupport(True, True, None))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_TARGET)


def test_a_fix_in_the_installed_branch_wins_and_warns_of_its_end():
    result = _classify(
        fixed=("1.36.1-r2",), support=_ENDED, target_fixed=("1.36.1-r9",)
    )
    assert (result.state, result.reason, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        _R.ALPINE_FIX_AVAILABLE,
        "1.36.1-r2",
    )
    assert result.upgrade_target is None
    assert result.asset_eol_warning is True


def test_a_supported_branch_with_no_fix_is_unchanged():
    supported = lifecycle.OsSupport(False, False, "3.19")
    result = _classify(support=supported, target_fixed=("1.36.1-r9",))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.ALPINE_NOT_LISTED)
    assert result.asset_eol_warning is False


def test_without_support_dates_nothing_changes():
    result = _classify(target_fixed=("1.36.1-r9",))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.ALPINE_NOT_LISTED)
    assert result.asset_eol_warning is False


class _SecDb:
    """The two calls `_alpine_fixes` makes of an Alpine snapshot."""

    def __init__(self, fixes):
        self.found = fixes
        self.branches = {branch for branch, _ in fixes}

    def fixes(self, branch, package, cve_id):
        return self.found.get((branch, package), {}).get(cve_id, ())


def _feeds(secdb, dates=_ALPINE):
    support = {}
    if dates is not None:
        support[enums.FeedName.ENDOFLIFE_ALPINE] = (
            None,
            types.SimpleNamespace(releases=dates),
        )
    return types.SimpleNamespace(alpine=(None, secdb), os_support=support)


def test_the_target_fixes_are_read_from_the_target_branch():
    secdb = _SecDb(
        {
            ("v3.17", "busybox"): {},
            ("v3.19", "busybox"): {_CVE: ("1.36.1-r9",)},
        }
    )
    found = _alpine_fixes(_apk(), _feeds(secdb), _TODAY)
    assert found == lifecycle.Alpine(
        (), support=_ENDED, target_fixed=("1.36.1-r9",)
    )


def test_a_target_branch_not_in_the_snapshot_reads_as_none():
    secdb = _SecDb({("v3.17", "busybox"): {}})
    found = _alpine_fixes(_apk(), _feeds(secdb), _TODAY)
    assert found.support == _ENDED
    assert found.target_fixed is None


def test_no_support_dates_reads_no_target():
    secdb = _SecDb({("v3.17", "busybox"): {}, ("v3.19", "busybox"): {}})
    found = _alpine_fixes(_apk(), _feeds(secdb, None), _TODAY)
    assert found == lifecycle.Alpine(())
