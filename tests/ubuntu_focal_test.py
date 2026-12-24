"""Tests for Ubuntu 20.04 and the Ubuntu target check (V4-D71, V4-D72).

Only synthetic packages, CVEs and dates are used; the support dates have
the shape of endoflife.date's lists, and the statements that of Canonical's
OVAL data.
"""

import datetime
import logging
import types

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.services import evaluate
from patchtrain.services import feeds as feed_service

_S = enums.LifecycleState
_R = enums.LifecycleReason
_TODAY = datetime.date(2099, 6, 1)
_CVE = "CVE-2099-0002"
_FOCAL = enums.FeedName.UBUNTU_FOCAL
_JAMMY = enums.FeedName.UBUNTU_JAMMY
_NOBLE = enums.FeedName.UBUNTU_NOBLE
# The input readers under test.
_ubuntu_entry = evaluate._ubuntu_entry  # pylint: disable=protected-access
_release_key = evaluate._release_key  # pylint: disable=protected-access


def _day(text):
    return datetime.date.fromisoformat(text) if text else None


def _release(cycle, released, eol, extended=None):
    return records.ReleaseSupport(
        cycle, _day(released), None, _day(eol), _day(extended)
    )


# 20.04 is past free support and in Ubuntu Pro; 22.04 has under 12 months
# of free support left; 24.04 has years.
_DATES = {
    r.cycle: r
    for r in (
        _release("20.04", "2094-01-01", "2098-01-01", "2103-01-01"),
        _release("22.04", "2096-01-01", "2100-01-01", "2105-01-01"),
        _release("24.04", "2098-01-01", "2102-01-01", "2107-01-01"),
    )
}
_ENDED = lifecycle.OsSupport(True, False, "24.04")
_FREE = lifecycle.UbuntuStatement("2.2.9-1ubuntu0.9", False)
_PRO = lifecycle.UbuntuStatement("2.2.9-1ubuntu0.9+esm1", True)
_TARGET_FIX = lifecycle.UbuntuStatement("2.6.1-2ubuntu0.2", False)
_TARGET_OPEN = lifecycle.UbuntuStatement(None, False)


def _deb(installed="2.2.9-1ubuntu0.1", branch="ubuntu-20.04", package=None):
    return lifecycle.Facts(
        ecosystem=enums.PackageEcosystem.DEB,
        cve_id=_CVE,
        package=package or "libexpat1",
        arch="amd64",
        installed=installed,
        os=records.AssetOs(branch=branch, operating_system="ubuntu 20.04"),
    )


def _classify(statements=(), support=_ENDED, target=None, triage=None):
    return lifecycle.classify(
        _deb(),
        lifecycle.RedHat(),
        {},
        _TODAY,
        ubuntu=lifecycle.Ubuntu(
            tuple(statements),
            triage=triage,
            support=support,
            target_statements=target,
        ),
    )


def _outcome(result):
    return (result.state, result.reason, result.upgrade_target)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        (
            (_TARGET_FIX,),
            (_S.MAJOR_UPGRADE_REQUIRED, _R.UPGRADE_FIXED, "Ubuntu 24.04"),
        ),
        ((_TARGET_OPEN,), (_S.UPSTREAM_UNPATCHED, _R.TARGET_UNPATCHED, None)),
        # A fix only in the target's Ubuntu Pro is no free way out.
        (
            (lifecycle.UbuntuStatement("2.6.1-2ubuntu0.2+esm1", True),),
            (_S.UPSTREAM_UNPATCHED, _R.TARGET_UNPATCHED, None),
        ),
        ((), (_S.UNKNOWN, _R.UBUNTU_TARGET_NOT_LISTED, None)),
        (None, (_S.UNKNOWN, _R.UBUNTU_TARGET_NOT_READ, None)),
    ],
)
def test_an_open_entry_past_free_support_checks_the_target(target, expected):
    assert _outcome(_classify((_TARGET_OPEN,), target=target)) == expected


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        (
            (_TARGET_FIX,),
            (_S.MAJOR_UPGRADE_REQUIRED, _R.UPGRADE_FIXED, "Ubuntu 24.04"),
        ),
        ((), (_S.UNKNOWN, _R.UBUNTU_TARGET_NOT_LISTED, None)),
    ],
)
def test_a_binary_the_release_does_not_list_checks_the_target(target, expected):
    assert _outcome(_classify((), target=target)) == expected


def test_a_free_fix_in_the_release_wins():
    result = _classify((_FREE,), target=(_TARGET_FIX,))
    assert _outcome(result) == (
        _S.PATCH_AVAILABLE,
        _R.UBUNTU_FIX_AVAILABLE,
        None,
    )
    assert result.fixed_version == "2.2.9-1ubuntu0.9"
    # Ubuntu Pro runs to 2103, so the asset is still supported.
    assert result.asset_eol_warning is False


def test_a_pro_only_fix_is_patchable_and_names_the_free_way_out():
    result = _classify((_PRO,), target=(_TARGET_FIX,))
    assert _outcome(result) == (
        _S.PATCH_AVAILABLE,
        _R.UBUNTU_FIX_IN_PRO_ELSE_UPGRADE,
        "Ubuntu 24.04",
    )
    # The state, queue and SLA follow the Pro fix.
    assert result.fixed_version == "2.2.9-1ubuntu0.9+esm1"
    assert "(fix 2.2.9-1ubuntu0.9+esm1) (upgrade to Ubuntu 24.04)" in (
        result.describe()
    )


@pytest.mark.parametrize("target", [(_TARGET_OPEN,), (), None])
def test_a_pro_only_fix_with_no_free_way_out_keeps_its_reason(target):
    result = _classify((_PRO,), target=target)
    assert _outcome(result) == (_S.PATCH_AVAILABLE, _R.UBUNTU_FIX_IN_PRO, None)


def test_a_release_in_free_support_is_unchanged():
    supported = lifecycle.OsSupport(False, False, "24.04")
    open_entry = _classify(
        (_TARGET_OPEN,), support=supported, target=(_TARGET_FIX,)
    )
    assert _outcome(open_entry) == (
        _S.UPSTREAM_UNPATCHED,
        _R.UBUNTU_NO_FIX,
        None,
    )
    pro = _classify((_PRO,), support=supported, target=(_TARGET_FIX,))
    assert _outcome(pro) == (_S.PATCH_AVAILABLE, _R.UBUNTU_FIX_IN_PRO, None)
    missing = _classify((), support=supported, target=(_TARGET_FIX,))
    assert _outcome(missing) == (_S.UNKNOWN, _R.UBUNTU_NOT_LISTED, None)


def test_without_support_dates_nothing_changes():
    result = _classify((_TARGET_OPEN,), support=None, target=(_TARGET_FIX,))
    assert _outcome(result) == (_S.UPSTREAM_UNPATCHED, _R.UBUNTU_NO_FIX, None)
    assert result.asset_eol_warning is False


def test_no_target_with_enough_free_support_is_unknown():
    no_target = lifecycle.OsSupport(True, False, None)
    result = _classify((_TARGET_OPEN,), support=no_target)
    assert _outcome(result) == (_S.UNKNOWN, _R.NO_TARGET, None)


def test_under_investigation_still_comes_first():
    result = _classify(
        (_TARGET_OPEN,), target=(_TARGET_FIX,), triage="under_investigation"
    )
    assert _outcome(result) == (_S.UNKNOWN, _R.UBUNTU_NOT_TRIAGED, None)


def test_the_end_of_all_support_sets_the_warning():
    ended = lifecycle.OsSupport(True, True, "24.04")
    result = _classify((_FREE,), support=ended)
    assert result.asset_eol_warning is True


# --- the release's standing --------------------------------------------------


def test_free_support_ends_on_the_eol_day_itself_as_for_rhel():
    dates = {
        "20.04": _release("20.04", "2094-01-01", "2099-06-01", "2103-01-01")
    }
    assert lifecycle.os_support(dates, "20.04", _TODAY).free_ended is True
    day_before = _TODAY - datetime.timedelta(days=1)
    assert lifecycle.os_support(dates, "20.04", day_before).free_ended is False


def test_a_later_release_with_no_end_date_can_be_the_target():
    dates = {
        "20.04": _release("20.04", "2094-01-01", "2098-01-01"),
        "24.04": _release("24.04", "2098-01-01", None),
    }
    assert lifecycle.os_support(dates, "20.04", _TODAY).target == "24.04"


# --- reading the inputs ------------------------------------------------------


class _Oval:
    """The one call `_ubuntu_entry` makes of an Ubuntu snapshot."""

    def __init__(self, found):
        self.found = found

    def statements(self, package, cve_id):
        return self.found.get((package, cve_id), ())


def _feeds(ubuntu, dates=_DATES):
    support = {}
    if dates is not None:
        support[enums.FeedName.ENDOFLIFE_UBUNTU] = (
            None,
            types.SimpleNamespace(releases=dates),
        )
    return types.SimpleNamespace(
        ubuntu={feed: (None, oval) for feed, oval in ubuntu.items()},
        ubuntu_vex=None,
        os_support=support,
    )


def _statement(fixed, pro=False):
    return types.SimpleNamespace(fixed_version=fixed, needs_pro=pro)


def test_the_target_statements_are_read_from_the_target_release():
    feeds = _feeds(
        {
            _FOCAL: _Oval({("libexpat1", _CVE): (_statement(None),)}),
            _NOBLE: _Oval(
                {("libexpat1", _CVE): (_statement("2.6.1-2ubuntu0.2"),)}
            ),
        }
    )
    found = _ubuntu_entry(_deb(), feeds, _TODAY)
    assert found.statements == (_TARGET_OPEN,)
    assert found.support == _ENDED
    assert found.target_statements == (_TARGET_FIX,)


def test_a_target_release_not_downloaded_reads_as_none():
    feeds = _feeds({_FOCAL: _Oval({})})
    found = _ubuntu_entry(_deb(), feeds, _TODAY)
    assert found.support == _ENDED
    assert found.target_statements is None


def test_no_support_dates_reads_no_target():
    feeds = _feeds({_FOCAL: _Oval({}), _NOBLE: _Oval({})}, dates=None)
    found = _ubuntu_entry(_deb(), feeds, _TODAY)
    assert (found.support, found.target_statements) == (None, None)


def test_a_kernel_gets_no_target_check():
    kernel = _deb(
        package="linux-image-5.4.0-150-generic", installed="5.4.0-150.167"
    )
    feeds = _feeds({_FOCAL: _Oval({}), _NOBLE: _Oval({})})
    found = _ubuntu_entry(kernel, feeds, _TODAY)
    assert (found.support, found.target_statements) == (None, None)


def test_a_finding_reads_its_own_release_and_every_later_one():
    stored = [
        types.SimpleNamespace(
            finding=types.SimpleNamespace(
                package_ecosystem=enums.PackageEcosystem.DEB,
                package_name=name,
                asset_id=asset,
            )
        )
        for name, asset in (("zlib1g", "a"), ("curl", "b"), ("vim", "c"))
    ]
    asset_os = {
        "a": records.AssetOs(branch="ubuntu-20.04"),
        "b": records.AssetOs(branch="ubuntu-24.04"),
        "c": records.AssetOs(branch="ubuntu-18.04"),
    }
    assert evaluate.ubuntu_binaries(stored, asset_os) == {
        _FOCAL: {"zlib1g"},
        _JAMMY: {"zlib1g"},
        _NOBLE: {"zlib1g", "curl"},
    }
    assert sorted(["24.04", "20.04", "22.04"], key=_release_key) == [
        "20.04",
        "22.04",
        "24.04",
    ]


# --- a damaged stored list ---------------------------------------------------


def test_a_stored_support_list_that_no_longer_validates_is_left_out(
    monkeypatch, caplog
):
    held = types.SimpleNamespace(snapshot_id="endoflife_ubuntu-1")
    monkeypatch.setattr(
        feed_service.snapshots,
        "latest_snapshot",
        lambda _, feed: held
        if feed is enums.FeedName.ENDOFLIFE_UBUNTU
        else None,
    )
    monkeypatch.setattr(feed_service, "_read", lambda *_: b"{not json")
    with caplog.at_level(logging.WARNING):
        found = feed_service.load_os_support(
            None, None, {enums.FeedName.ENDOFLIFE_UBUNTU}
        )
    assert not found
    assert "endoflife_ubuntu: the stored list does not validate" in caplog.text
