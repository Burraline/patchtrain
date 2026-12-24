"""The tracker's CVE list as a Debian 9 to 11 fix source (V4-D76).

Every entry here is synthetic: invented packages and versions under
CVE-2099 IDs, in the list's form. No line of the real file is used.
"""

import datetime
import gzip

import pytest

import feed_fakes
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import debian_cve_list
from patchtrain.feeds import errors
from patchtrain.policy import lifecycle

_S = enums.LifecycleState
_R = enums.LifecycleReason
_CVE = "CVE-2099-0011"
_FEW = 3
_TODAY = datetime.date(2099, 1, 15)


@pytest.fixture(autouse=True)
def _small_floor(monkeypatch):
    monkeypatch.setattr(debian_cve_list, "MIN_ENTRIES", _FEW)


def _file(entries, filler=_FEW):
    return feed_fakes.debian_cve_list_file(entries, filler=filler)


# --- reading the file ---------------------------------------------------------


def test_a_fix_and_not_affected_are_read_per_release():
    found = debian_cve_list.parse(
        _file(
            {
                _CVE: [
                    "[bookworm] - synthlib 2.5.0-1+deb12u1",
                    "[bullseye] - synthlib 2.2.10-2+deb11u6",
                    "[buster] - synthlib <not-affected> (Vulnerable code not"
                    " present)",
                    "[stretch] - synthlib <no-dsa> (Minor issue)",
                    "- synthlib 2.6.0-1 (bug #1)",
                    "NOTE: https://example.test/1",
                ],
                "CVE-2099-0012": [
                    "[stretch] - fakecodec 1:1.2.8.dfsg-5+deb9u1",
                    "[buster] - fakecodec <ignored> (Minor issue)",
                    "[bullseye] - fakecodec <postponed> (Revisit)",
                ],
            }
        )
    )
    assert (found.entries, found.unreadable) == (2 + _FEW, 0)
    assert found.fixes("synthlib", _CVE, 11) == ("2.2.10-2+deb11u6",)
    assert found.fixes("synthlib", _CVE, 10) == ()
    assert found.not_affected("synthlib", _CVE, 10)
    assert not found.not_affected("synthlib", _CVE, 11)
    assert found.fixes("synthlib", _CVE, 9) == ()
    assert not found.not_affected("synthlib", _CVE, 9)
    assert found.fixes("fakecodec", "CVE-2099-0012", 9) == (
        "1:1.2.8.dfsg-5+deb9u1",
    )
    assert found.fixes("fakecodec", "CVE-2099-0012", 10) == ()
    assert found.fixes("fakecodec", "CVE-2099-0012", 11) == ()


def test_only_the_named_packages_are_kept():
    data = _file(
        {
            _CVE: [
                "[bullseye] - synthlib 2.2.10-2+deb11u6",
                "[bullseye] - fakecodec 1:1.2.11.dfsg-2+deb11u1",
            ]
        }
    )
    found = debian_cve_list.parse(data, {"fakecodec"})
    assert found.fixes("synthlib", _CVE, 11) == ()
    assert found.fixes("fakecodec", _CVE, 11) == ("1:1.2.11.dfsg-2+deb11u1",)


def test_lines_under_a_placeholder_heading_are_not_read():
    data = (
        b"CVE-2099-XXXX [synthetic]\n\t[bullseye] - synthlib 9.9-1\n"
        + _file({_CVE: ["[bullseye] - synthlib 2.2.10-2+deb11u6"]})
    )
    found = debian_cve_list.parse(data)
    assert found.fixes("synthlib", _CVE, 11) == ("2.2.10-2+deb11u6",)
    assert found.entries == 1 + _FEW


@pytest.mark.parametrize(
    "line",
    [
        "[bullseye] - synthlib",
        "[bullseye] - Expat 2.2.10-2",
        "[bullseye] - synthlib 2.2.10-2 trailing",
        "[bullseye] - synthlib <NOT-AFFECTED>",
        "[bullseye] - synthlib 2.2.10-2 (unclosed",
        "[bullseye] synthlib 2.2.10-2",
    ],
)
def test_a_release_line_that_does_not_match_is_counted_and_skipped(line):
    found = debian_cve_list.parse(
        _file(
            {
                _CVE: [line],
                "CVE-2099-0012": ["[bullseye] - synthlib 2.2.10-2+deb11u7"],
            }
        )
    )
    assert found.unreadable == 1
    assert found.fixes("synthlib", _CVE, 11) == ()
    assert not found.not_affected("synthlib", _CVE, 11)
    assert found.fixes("synthlib", "CVE-2099-0012", 11) == ("2.2.10-2+deb11u7",)


def test_a_long_line_is_skipped_and_a_long_heading_ends_its_entry():
    long_note = "NOTE: " + "x" * debian_cve_list.MAX_LINE_BYTES
    long_heading = "CVE-2099-0013 " + "y" * debian_cve_list.MAX_LINE_BYTES
    data = (
        f"{_CVE}\n\t{long_note}\n\t[bullseye] - synthlib 2.2.10-2+deb11u6\n"
        f"{long_heading}\n\t[bullseye] - synthlib 9.9-1\n"
    ).encode() + _file({})
    found = debian_cve_list.parse(data)
    assert found.unreadable == 2
    assert found.fixes("synthlib", _CVE, 11) == ("2.2.10-2+deb11u6",)
    assert found.fixes("synthlib", "CVE-2099-0013", 11) == ()


def test_too_many_unreadable_lines_refuse_the_file(monkeypatch):
    monkeypatch.setattr(debian_cve_list, "MAX_UNREADABLE", 2)
    bad = ["[bullseye] - synthlib"] * 3
    with pytest.raises(errors.FeedFormatError, match="too many lines"):
        debian_cve_list.parse(_file({_CVE: bad}))
    assert debian_cve_list.parse(_file({_CVE: bad[:2]})).unreadable == 2


def test_a_file_with_too_few_entries_is_refused():
    with pytest.raises(errors.FeedFormatError, match="too few CVE entries"):
        debian_cve_list.parse(_file({}, filler=_FEW - 1))


def test_the_stored_form_is_gzip_and_the_same_for_the_same_file():
    plain = _file({_CVE: ["[bullseye] - synthlib 2.2.10-2+deb11u6"]})
    stored = debian_cve_list.normalise(plain)
    assert stored == debian_cve_list.normalise(gzip.compress(plain))
    assert gzip.decompress(stored) == plain
    found = debian_cve_list.parse(stored)
    assert found.fixes("synthlib", _CVE, 11) == ("2.2.10-2+deb11u6",)


def test_bad_or_oversized_gzip_is_refused(monkeypatch):
    with pytest.raises(errors.FeedFormatError, match="not valid gzip"):
        debian_cve_list.parse(b"\x1f\x8bnot gzip")
    monkeypatch.setattr(debian_cve_list, "MAX_DOWNLOAD_BYTES", 1000)
    with pytest.raises(errors.FeedFormatError, match="larger than its limit"):
        debian_cve_list.normalise(gzip.compress(b"\n" * 1001))


# --- the order of the Debian 9 to 11 rule -------------------------------------


def _facts(installed="2.2.10-2+deb11u3"):
    return lifecycle.Facts(
        ecosystem=enums.PackageEcosystem.DEB,
        cve_id=_CVE,
        package="libsynth1",
        arch="amd64",
        installed=installed,
        os=records.AssetOs(branch="debian-11", operating_system="debian 11.7"),
        source="synthlib",
        source_version=installed,
    )


def _classify(installed="2.2.10-2+deb11u3", **debian):
    debian.setdefault("old_fixes", ())
    debian.setdefault("support", lifecycle.OsSupport(False, False, "12"))
    return lifecycle.classify(
        _facts(installed),
        lifecycle.RedHat(),
        {},
        _TODAY,
        debian=lifecycle.Debian(**debian),
    )


def _outcome(result):
    return (result.state, result.reason, result.fixed_version)


def test_a_list_fix_decides_when_osv_has_none():
    assert _outcome(_classify(list_fixes=("2.2.10-2+deb11u6",))) == (
        _S.PATCH_AVAILABLE,
        _R.DEBIAN_FIX_AVAILABLE,
        "2.2.10-2+deb11u6",
    )
    assert _outcome(
        _classify("2.2.10-2+deb11u6", list_fixes=("2.2.10-2+deb11u6",))
    ) == (
        _S.SCANNER_FALSE_POSITIVE,
        _R.DEBIAN_FIXED_INSTALLED,
        "2.2.10-2+deb11u6",
    )


def test_an_osv_fix_comes_before_the_list():
    result = _classify(
        old_fixes=("2.2.10-2+deb11u5",),
        list_fixes=("2.2.10-2+deb11u6",),
        list_not_affected=True,
    )
    assert _outcome(result) == (
        _S.PATCH_AVAILABLE,
        _R.DEBIAN_FIX_AVAILABLE,
        "2.2.10-2+deb11u5",
    )


def test_not_affected_in_the_list_comes_before_sid():
    result = _classify(
        list_fixes=(),
        list_not_affected=True,
        sid=lifecycle.DebianStatement("resolved", "0"),
        fixed_elsewhere=True,
    )
    assert _outcome(result) == (
        _S.VENDOR_NOT_AFFECTED,
        _R.DEBIAN_RELEASE_NOT_AFFECTED,
        None,
    )


def test_an_unreadable_list_version_decides_nothing():
    assert _outcome(_classify(list_fixes=("not a version!",)))[:2] == (
        _S.UNKNOWN,
        _R.DEBIAN_UNUSABLE,
    )


def test_with_nothing_in_the_list_sid_still_decides():
    result = _classify(
        list_fixes=(), sid=lifecycle.DebianStatement("resolved", "0")
    )
    assert _outcome(result)[:2] == (
        _S.VENDOR_NOT_AFFECTED,
        _R.DEBIAN_SID_NOT_AFFECTED,
    )


def test_without_the_list_the_answer_says_so():
    assert _outcome(_classify())[:2] == (
        _S.UNKNOWN,
        _R.DEBIAN_LIST_NOT_DOWNLOADED,
    )
    assert _outcome(_classify(list_fixes=()))[:2] == (
        _S.UNKNOWN,
        _R.DEBIAN_OLD_NOT_LISTED,
    )


# --- with no list stored, Debian 9 to 11 decide as before (V4-D76 default 2)


def test_without_the_list_an_osv_fix_still_decides():
    assert _outcome(_classify(old_fixes=("2.2.10-2+deb11u5",))) == (
        _S.PATCH_AVAILABLE,
        _R.DEBIAN_FIX_AVAILABLE,
        "2.2.10-2+deb11u5",
    )


def test_without_the_list_sid_not_affected_still_decides():
    result = _classify(sid=lifecycle.DebianStatement("resolved", "0"))
    assert _outcome(result) == (
        _S.VENDOR_NOT_AFFECTED,
        _R.DEBIAN_SID_NOT_AFFECTED,
        None,
    )


def test_without_the_list_a_sid_backport_is_still_held():
    result = _classify(
        sid=lifecycle.DebianStatement("resolved", "0"), fixed_elsewhere=True
    )
    assert _outcome(result) == (_S.UNKNOWN, _R.DEBIAN_SID_BACKPORT, None)


def test_without_the_list_a_sid_fix_below_installed_still_decides():
    result = _classify(sid=lifecycle.DebianStatement("resolved", "2.2.10-1"))
    assert _outcome(result) == (
        _S.SCANNER_FALSE_POSITIVE,
        _R.DEBIAN_SID_FIXED_INSTALLED,
        "2.2.10-1",
    )


def test_without_the_list_the_target_check_still_decides():
    result = _classify(
        support=lifecycle.OsSupport(True, False, "12"),
        target=lifecycle.DebianStatement("resolved", "2.5.0-1+deb12u2"),
        target_covered=True,
    )
    assert (result.state, result.reason, result.upgrade_target) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.UPGRADE_FIXED,
        "Debian 12",
    )
