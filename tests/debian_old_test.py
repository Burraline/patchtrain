"""Tests for Debian 9 to 11 from OSV's Debian file (V4-D70, V4-D72).

Only synthetic packages, CVEs and dates are used; the OSV records and the
support dates have the shape of the real files.
"""

import datetime
import json
import types

import pytest

import feed_fakes
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import debian as debian_feed
from patchtrain.feeds import debian_cve_list
from patchtrain.feeds import debian_osv
from patchtrain.feeds import errors
from patchtrain.policy import lifecycle
from patchtrain.services import evaluate

_S = enums.LifecycleState
_R = enums.LifecycleReason
_TODAY = datetime.date(2099, 6, 1)
_CVE = "CVE-2099-0011"
# The input reader under test.
_debian_entry = evaluate._debian_entry  # pylint: disable=protected-access


def _fixes(advisories, filler=debian_osv.MIN_ADVISORIES):
    zipped = feed_fakes.debian_osv_zip(advisories, filler=filler)
    return debian_osv.from_extract(debian_osv.extract(zipped))


# --- the file and its extract -------------------------------------------------


def test_the_fixes_of_each_old_release_are_kept_by_package_and_cve():
    found = _fixes(
        {
            "DSA-9100-1": {
                "upstream": [_CVE, "CVE-2099-0012", "not-a-cve"],
                "affected": [
                    ("Debian:11", "expat", "2.2.10-2+deb11u5"),
                    ("Debian:10", "expat", "2.2.6-2+deb10u4"),
                    ("Debian:12", "expat", "2.5.0-1+deb12u1"),
                ],
            },
            "DLA-9101-1": {
                "upstream": [_CVE],
                "affected": [("Debian:11", "expat", "2.2.10-2+deb11u6")],
            },
        }
    )
    assert found.fixes("expat", _CVE, 11) == (
        "2.2.10-2+deb11u5",
        "2.2.10-2+deb11u6",
    )
    assert found.fixes("expat", "CVE-2099-0012", 10) == ("2.2.6-2+deb10u4",)
    # Debian 12 is the tracker's, and is not kept.
    assert found.fixes("expat", _CVE, 12) == ()
    assert found.fixes("zlib", _CVE, 11) == ()
    assert found.majors == frozenset({9, 10, 11})
    assert found.advisories == 2 + debian_osv.MIN_ADVISORIES


def test_the_extract_is_the_same_for_the_same_file():
    zipped = feed_fakes.debian_osv_zip()
    assert debian_osv.extract(zipped) == debian_osv.extract(zipped)
    body = json.loads(debian_osv.extract(zipped))
    assert body["fixes"] == {"expat": {_CVE: {"11": ["2.2.10-2+deb11u9"]}}}


def test_records_that_are_not_dsa_or_dla_are_not_read():
    zipped = feed_fakes.debian_osv_zip(
        {
            "DEBIAN-CVE-2099-0011": {
                "upstream": [_CVE],
                "affected": [("Debian:11", "expat", "9.9-1")],
            }
        }
    )
    assert (
        debian_osv.from_extract(debian_osv.extract(zipped)).fixes(
            "expat", _CVE, 11
        )
        == ()
    )


def test_a_file_below_the_floor_is_refused():
    zipped = feed_fakes.debian_osv_zip(filler=debian_osv.MIN_ADVISORIES - 2)
    with pytest.raises(errors.FeedFormatError, match="too few"):
        debian_osv.extract(zipped)


@pytest.mark.parametrize(
    "affected",
    [
        [("Debian:11", "Not A Package", "1.0-1")],
        [("Debian:11", "expat", "1.0 1")],
        [("Debian:11", "expat", "x" * 200)],
    ],
)
def test_many_unreadable_records_refuse_the_file(affected):
    bad = {
        f"DSA-{100 + n}-1": {"upstream": [_CVE], "affected": affected}
        for n in range(200)
    }
    with pytest.raises(errors.FeedFormatError, match="cannot be read"):
        debian_osv.extract(feed_fakes.debian_osv_zip(bad))


def test_a_few_unreadable_records_are_skipped():
    bad = {
        "DSA-100-1": {
            "upstream": [_CVE],
            "affected": [("Debian:11", "Bad Name", "1.0-1")],
        }
    }
    found = _fixes(bad)
    assert found.advisories == debian_osv.MIN_ADVISORIES


def test_a_zip_entry_that_is_not_plain_json_refuses_the_file():
    with pytest.raises(errors.FeedFormatError):
        debian_osv.extract(b"not a zip")


@pytest.mark.parametrize(
    "stored",
    [
        b"{",
        b"[]",
        b'{"format": 99, "advisories": 1, "majors": [], "fixes": {}}',
        # Format 1 had no `elsewhere`; it is rebuilt from the stored zip.
        b'{"format": 1, "advisories": 1, "majors": [11], "fixes": {}}',
        b'{"format": 2, "advisories": 1, "majors": [11], "fixes": {"a": []},'
        b' "elsewhere": {}}',
        b'{"format": 2, "advisories": 1, "majors": [11],'
        b' "fixes": {"a": {"C": {"11": [1]}}}, "elsewhere": {}}',
        b'{"format": 2, "advisories": 1, "majors": [11], "fixes": {}}',
        b'{"format": 2, "advisories": 1, "majors": [11], "fixes": {},'
        b' "elsewhere": {"a": "CVE-2099-0011"}}',
    ],
)
def test_a_damaged_extract_is_refused(stored):
    with pytest.raises(errors.FeedFormatError):
        debian_osv.from_extract(stored)


# --- the lifecycle ------------------------------------------------------------


def _deb(installed="2.2.10-2+deb11u3", branch="debian-11"):
    return lifecycle.Facts(
        ecosystem=enums.PackageEcosystem.DEB,
        cve_id=_CVE,
        package="libexpat1",
        arch="amd64",
        installed=installed,
        os=records.AssetOs(branch=branch, operating_system="debian 11.7"),
        source="expat",
        source_version=installed,
    )


_ENDED = lifecycle.OsSupport(True, False, "12")


def _st(status, fixed=None):
    return lifecycle.DebianStatement(status, fixed)


def _classify(
    old_fixes=(),
    sid=None,
    support=_ENDED,
    target=None,
    covered=True,
    elsewhere=False,
    list_fixes=(),
    list_not_affected=False,
):
    return lifecycle.classify(
        _deb(),
        lifecycle.RedHat(),
        {},
        _TODAY,
        debian=lifecycle.Debian(
            old_fixes=old_fixes,
            sid=sid,
            fixed_elsewhere=elsewhere,
            list_fixes=list_fixes,
            list_not_affected=list_not_affected,
            support=support,
            target=target,
            target_covered=covered,
        ),
    )


def _outcome(result):
    return (
        result.state,
        result.reason,
        result.fixed_version,
        result.upgrade_target,
    )


@pytest.mark.parametrize(
    ("old_fixes", "expected"),
    [
        (
            ("2.2.10-2+deb11u5",),
            (
                _S.PATCH_AVAILABLE,
                _R.DEBIAN_FIX_AVAILABLE,
                "2.2.10-2+deb11u5",
                None,
            ),
        ),
        (
            ("2.2.10-2+deb11u1", "2.2.10-2+deb11u6"),
            (
                _S.PATCH_AVAILABLE,
                _R.DEBIAN_FIX_AVAILABLE,
                "2.2.10-2+deb11u6",
                None,
            ),
        ),
        (
            ("2.2.10-2+deb11u3",),
            (
                _S.SCANNER_FALSE_POSITIVE,
                _R.DEBIAN_FIXED_INSTALLED,
                "2.2.10-2+deb11u3",
                None,
            ),
        ),
    ],
)
def test_a_dsa_or_dla_fix_decides_and_the_target_is_not_read(
    old_fixes, expected
):
    result = _classify(old_fixes, target=_st("resolved", "2.5.0-1"))
    assert _outcome(result) == expected
    # The source package matched the tracker's name.
    assert result.via_source == "expat"


def test_an_unreadable_fix_is_unknown():
    result = _classify(("not a version!",))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.DEBIAN_UNUSABLE)


@pytest.mark.parametrize(
    ("sid", "expected"),
    [
        (
            _st("resolved", "0"),
            (_S.VENDOR_NOT_AFFECTED, _R.DEBIAN_SID_NOT_AFFECTED, None, None),
        ),
        (
            _st("resolved", "2.2.10-1"),
            (
                _S.SCANNER_FALSE_POSITIVE,
                _R.DEBIAN_SID_FIXED_INSTALLED,
                "2.2.10-1",
                None,
            ),
        ),
    ],
)
def test_with_no_fix_sid_decides_as_the_labels_do(sid, expected):
    assert _outcome(_classify(sid=sid, target=_st("open"))) == expected


def test_sid_never_affected_with_a_fix_elsewhere_is_unknown():
    # Systemd CVE-2019-3815 was only in a backport. sid says 0, a
    # DLA fixes Debian 8, and stretch's fix names no CVE in OSV.
    result = _classify(sid=_st("resolved", "0"), elsewhere=True)
    assert _outcome(result) == (_S.UNKNOWN, _R.DEBIAN_SID_BACKPORT, None, None)
    # A sid fix is not "never affected", and still decides.
    fixed = _classify(sid=_st("resolved", "2.2.10-1"), elsewhere=True)
    assert fixed.state == _S.SCANNER_FALSE_POSITIVE


def test_a_fix_on_any_release_is_known_to_the_extract():
    found = _fixes(
        {
            "DLA-9102-1": {
                "upstream": [_CVE],
                "affected": [("Debian:8", "expat", "2.1.0-6+deb8u9")],
            },
            "DSA-9103-1": {
                "upstream": ["CVE-2099-0013"],
                "affected": [("Debian:10", "expat", "2.2.6-2+deb10u5")],
            },
        }
    )
    assert [
        found.fixed_on_any_release(package, cve)
        for package, cve in (
            ("expat", _CVE),
            ("expat", "CVE-2099-0013"),
            ("expat", "CVE-2099-0014"),
            ("zlib", _CVE),
        )
    ] == [True, True, False, False]
    # Debian 8 is not kept as a fix of its own.
    assert found.fixes("expat", _CVE, 8) == ()


@pytest.mark.parametrize(
    ("target", "covered", "expected"),
    [
        (
            _st("resolved", "2.5.0-1+deb12u1"),
            True,
            (_S.MAJOR_UPGRADE_REQUIRED, _R.UPGRADE_FIXED, None, "Debian 12"),
        ),
        (
            _st("resolved", "0"),
            True,
            (
                _S.MAJOR_UPGRADE_REQUIRED,
                _R.UPGRADE_NOT_AFFECTED,
                None,
                "Debian 12",
            ),
        ),
        (
            _st("open"),
            True,
            (_S.UPSTREAM_UNPATCHED, _R.TARGET_UNPATCHED, None, None),
        ),
        (
            _st("undetermined"),
            True,
            (_S.UNKNOWN, _R.DEBIAN_TARGET_NOT_LISTED, None, None),
        ),
        (None, True, (_S.UNKNOWN, _R.DEBIAN_TARGET_NOT_LISTED, None, None)),
        (None, False, (_S.UNKNOWN, _R.DEBIAN_TARGET_NOT_COVERED, None, None)),
    ],
)
def test_with_no_answer_the_target_release_decides(target, covered, expected):
    # A sid fix above the installed version is not a fix for Debian 11.
    sid = _st("resolved", "2.6.0-1")
    assert (
        _outcome(_classify(sid=sid, target=target, covered=covered)) == expected
    )


def test_no_target_with_enough_support_is_unknown():
    result = _classify(support=lifecycle.OsSupport(True, False, None))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_TARGET)


@pytest.mark.parametrize(
    "support", [None, lifecycle.OsSupport(False, False, "12")]
)
def test_without_dates_or_in_free_support_nothing_is_guessed(support):
    result = _classify(support=support, target=_st("resolved", "2.5.0-1"))
    assert (result.state, result.reason) == (
        _S.UNKNOWN,
        _R.DEBIAN_OLD_NOT_LISTED,
    )


def test_the_end_of_paid_support_sets_the_warning():
    ended = lifecycle.OsSupport(True, True, "12")
    assert _classify(("2.2.10-2+deb11u5",), support=ended).asset_eol_warning
    assert not _classify(("2.2.10-2+deb11u5",)).asset_eol_warning


# --- reading the inputs -------------------------------------------------------


def _release(cycle, released, eol, extended=None):
    day = datetime.date.fromisoformat
    return records.ReleaseSupport(
        cycle,
        day(released),
        None,
        day(eol),
        day(extended) if extended else None,
    )


_DATES = {
    r.cycle: r
    for r in (
        _release("11", "2095-01-01", "2099-01-01", "2104-01-01"),
        _release("12", "2097-01-01", "2101-01-01", "2106-01-01"),
    )
}


class _Tracker:
    """The calls `_debian_entry` makes of a tracker snapshot."""

    def __init__(self, found, releases=("bookworm", "trixie", "sid")):
        self.found = found
        self.releases = frozenset(releases)

    def status(self, package, cve_id, release):
        return self.found.get((package, cve_id, release))


def _feeds(tracker, old=True, dates=_DATES):
    support = {}
    if dates is not None:
        support[enums.FeedName.ENDOFLIFE_DEBIAN] = (
            None,
            types.SimpleNamespace(releases=dates),
        )
    return types.SimpleNamespace(
        debian=(None, tracker),
        debian_old=(None, _fixes(None)) if old else None,
        debian_list=(None, debian_cve_list.DebianCveList(0, 0))
        if old
        else None,
        os_support=support,
    )


def test_debian_11_reads_osv_sid_and_the_target():
    tracker = _Tracker(
        {
            ("expat", _CVE, "sid"): debian_feed.Status(
                "resolved", "2.6.0-1", None
            ),
            ("expat", _CVE, "bookworm"): debian_feed.Status(
                "resolved", "2.5.0-1+deb12u2", None
            ),
        }
    )
    found = _debian_entry(_deb(), _feeds(tracker), _TODAY)
    assert found == lifecycle.Debian(
        old_fixes=("2.2.10-2+deb11u9",),
        sid=lifecycle.DebianStatement("resolved", "2.6.0-1"),
        fixed_elsewhere=True,  # the Debian 11 fix counts too
        list_fixes=(),
        support=_ENDED,
        target=lifecycle.DebianStatement("resolved", "2.5.0-1+deb12u2"),
        target_covered=True,
    )


def test_without_the_osv_file_debian_11_says_so():
    found = _debian_entry(_deb(), _feeds(_Tracker({}), old=False), _TODAY)
    assert found == lifecycle.Debian(missing=_R.DEBIAN_OLD_NOT_DOWNLOADED)


def test_without_dates_there_is_no_target():
    found = _debian_entry(_deb(), _feeds(_Tracker({}), dates=None), _TODAY)
    assert (found.support, found.target, found.target_covered) == (
        None,
        None,
        False,
    )


def test_debian_9_and_10_are_read_too_and_8_is_not():
    tracker = _Tracker({})
    nine = _debian_entry(_deb(branch="debian-9"), _feeds(tracker), _TODAY)
    assert nine.old_fixes == ()
    eight = _debian_entry(_deb(branch="debian-8"), _feeds(tracker), _TODAY)
    assert eight == lifecycle.Debian(missing=_R.DEBIAN_RELEASE_NOT_COVERED)


def test_a_release_the_tracker_covers_is_read_as_before():
    tracker = _Tracker(
        {("expat", _CVE, "bookworm"): debian_feed.Status("open", None, None)}
    )
    found = _debian_entry(_deb(branch="debian-12"), _feeds(tracker), _TODAY)
    assert found == lifecycle.Debian(lifecycle.DebianStatement("open"))
