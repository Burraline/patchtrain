"""Table tests for the Stage 1 lifecycle engine (policy/lifecycle.py)."""

import datetime

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.services import report as report_service

_S = enums.LifecycleState
_R = enums.LifecycleReason
_V = enums.VexStatus
_REM = enums.VexRemediation
_TODAY = datetime.date(2026, 11, 25)
_D = datetime.date


def _release(cycle, released, eol):
    return records.ReleaseSupport(
        cycle, released, None, eol, None
    )  # `support_end` and ELS are not read by Stage 1.


_RELEASES = {
    r.cycle: r
    for r in (
        _release("7", _D(2014, 6, 10), _D(2024, 6, 30)),
        _release("8", _D(2019, 5, 7), _D(2029, 5, 31)),
        _release("9", _D(2022, 5, 17), _D(2032, 5, 31)),
        _release("10", _D(2025, 5, 20), _D(2035, 5, 31)),
    )
}


def _entry(
    stream,
    name="openssl-libs",
    status=_V.FIXED,
    version="1.1.1k-9.el8_7",
    epoch="1",
    arch="x86_64",
    remediation=None,
):
    return records.VexPackageStatus(
        stream, name, status, epoch, version, arch, remediation, False
    )


def _component(product, status, remediation=None, name="openssl-libs"):
    """A product-level row: no version, no architecture."""
    return records.VexPackageStatus(
        product, name, status, None, None, None, remediation, False
    )


def _facts(
    installed="1.1.1k-5.el8_7",
    branch="rhel-8",
    approx=False,
    package="openssl-libs",
    arch="x86_64",
    cve="CVE-2099-1",
    ecosystem=enums.PackageEcosystem.RPM,
    os_text=None,
):
    return lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id=cve,
        package=package,
        arch=arch,
        installed=installed,
        os=records.AssetOs(branch, approx, os_text),
    )


def _run(entries, releases=None, **facts):
    return lifecycle.classify(
        _facts(**facts),
        lifecycle.RedHat(entries),
        _RELEASES if releases is None else releases,
        _TODAY,
    )


_FIX_87 = _entry("BaseOS-8.7.0.Z.MAIN")


# --- fix versions: PATCH_AVAILABLE and SCANNER_FALSE_POSITIVE ---------------


@pytest.mark.parametrize(
    "installed, state, fixed",
    [
        ("1.1.1k-5.el8_7", _S.PATCH_AVAILABLE, "1:1.1.1k-9.el8_7"),
        ("1.1.1k-9.el8_7", _S.SCANNER_FALSE_POSITIVE, "1:1.1.1k-9.el8_7"),
        ("1.1.1k-12.el8_9", _S.SCANNER_FALSE_POSITIVE, "1:1.1.1k-9.el8_7"),
        ("1.1.1g-12.el8_7", _S.PATCH_AVAILABLE, "1:1.1.1k-9.el8_7"),
    ],
)
def test_fix_version_decides_patch_or_false_positive(installed, state, fixed):
    result = _run([_FIX_87], installed=installed)
    assert (result.state, result.fixed_version) == (state, fixed)


def test_el8_and_el8_9_use_the_stream_at_or_above_the_installed_minor():
    streams = [
        _entry("BaseOS-8.7.0.Z.MAIN", version="1.1.1k-9.el8_7"),
        _entry("BaseOS-8.10.0.Z.MAIN", version="1.1.1k-12.el8_10"),
    ]
    # el8_8 looks for the lowest stream at or above 8: 8.10, fix 12.
    older = _run(streams, installed="1.1.1k-10.el8_8")
    assert (older.state, older.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "1:1.1.1k-12.el8_10",
    )
    # el8_6: the lowest stream at or above 6 is 8.7, fix 9, so 10 is fixed.
    below = _run(streams, installed="1.1.1k-10.el8_6")
    assert below.state == _S.SCANNER_FALSE_POSITIVE
    assert below.fixed_version.endswith("1.1.1k-9.el8_7")
    # el8_10 itself: 8.10 is at or above, fix 12.
    assert (
        _run(streams, installed="1.1.1k-11.el8_10").fixed_version
        == "1:1.1.1k-12.el8_10"
    )


def test_plain_el8_uses_the_highest_main_stream_for_fix_checks():
    streams = [
        _entry("BaseOS-8.7.0.Z.MAIN", version="1.1.1k-9.el8_7"),
        _entry("BaseOS-8.10.0.Z.MAIN", version="1.1.1k-12.el8_10"),
    ]
    result = _run(streams, installed="1.1.1k-10.el8")
    assert result.state == _S.PATCH_AVAILABLE
    assert result.fixed_version == "1:1.1.1k-12.el8_10"


def test_installed_minor_above_every_stream_uses_the_highest():
    result = _run([_FIX_87], installed="1.1.1k-3.el8_9")
    assert result.state == _S.PATCH_AVAILABLE
    assert result.fixed_version == "1:1.1.1k-9.el8_7"


def test_other_streams_are_ignored():
    eus = _entry("BaseOS-8.6.0.Z.EUS", version="99.el8_6")
    result = _run([eus, _FIX_87], installed="1.1.1k-10.el8_7")
    assert result.state == _S.SCANNER_FALSE_POSITIVE


@pytest.mark.parametrize(
    "stream", ["BaseOS-8.10.0.Z.EUS.EXTENSION", "BaseOS-8.10.0.Z.E4S"]
)
def test_eus_extension_and_e4s_are_still_ignored(stream):
    result = _run(
        [_entry(stream, version="1.1.1k-14.el8_10")],
        installed="1.1.1k-9.el8_4",
    )
    assert result.state == _S.UNKNOWN


def test_a_main_eus_stream_is_the_main_stream_of_its_minor():
    # Red Hat names RHEL 8.10's main stream BaseOS-8.10.0.Z.MAIN.EUS.
    fix = _entry("BaseOS-8.10.0.Z.MAIN.EUS", version="1.1.1k-14.el8_6")
    patched = _run([fix], installed="1.1.1k-9.el8_4")
    assert (patched.state, patched.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "1:1.1.1k-14.el8_6",
    )
    fixed = _run([fix], installed="1.1.1k-14.el8_6")
    assert fixed.state == _S.SCANNER_FALSE_POSITIVE


@pytest.mark.parametrize(
    "installed, state",
    [
        ("1.1.1k-9.el8_7", _S.SCANNER_FALSE_POSITIVE),  # epoch absent
        ("1:1.1.1k-9.el8_7", _S.SCANNER_FALSE_POSITIVE),  # epoch present
        ("0:1.1.1k-99.el8_7", _S.PATCH_AVAILABLE),  # lower epoch loses
        ("2:1.0-1.el8_7", _S.SCANNER_FALSE_POSITIVE),  # higher epoch wins
    ],
)
def test_epoch_present_or_absent(installed, state):
    assert _run([_FIX_87], installed=installed).state == state


def test_absent_epoch_assumes_the_fix_epoch():
    """Nessus omits the epoch, so a missing one must not read as 0."""
    zero = _entry("BaseOS-8.7.0.Z.MAIN", epoch="0", version="2.0-1.el8_7")
    assert _run([zero], installed="2.0-1.el8_7").state == (
        _S.SCANNER_FALSE_POSITIVE
    )
    assert _run([_FIX_87], installed="1.1.1k-9.el8_7").state == (
        _S.SCANNER_FALSE_POSITIVE
    )


def test_kernel_slots_are_judged_one_by_one():
    fix = _entry(
        "BaseOS-8.7.0.Z.MAIN", name="kernel-core", version="4.18.0-425.3.1.el8"
    )
    for installed, state in [
        ("4.18.0-372.9.1.el8", _S.PATCH_AVAILABLE),
        ("4.18.0-425.3.1.el8", _S.SCANNER_FALSE_POSITIVE),
        ("4.18.0-513.5.1.el8_9", _S.SCANNER_FALSE_POSITIVE),
    ]:
        assert (
            _run([fix], installed=installed, package="kernel-core").state
            == state
        )


def test_arch_and_source_rows_must_match():
    src = _entry("BaseOS-8.7.0.Z.MAIN", arch="src")
    wrong = _entry("BaseOS-8.7.0.Z.MAIN", arch="i686")
    assert _run([src, wrong]).reason == _R.NOT_LISTED
    assert _run([wrong, _FIX_87]).state == _S.PATCH_AVAILABLE
    assert _run([_FIX_87], arch="").state == _S.PATCH_AVAILABLE


# --- VENDOR_NOT_AFFECTED -----------------------------------------------------


def test_not_affected_needs_a_known_minor():
    entry = _entry(
        "BaseOS-8.7.0.Z.MAIN", status=_V.KNOWN_NOT_AFFECTED, version="1-1.el8"
    )
    known = _run([entry], installed="1.0-1.el8_7")
    assert (known.state, known.reason) == (
        _S.VENDOR_NOT_AFFECTED,
        _R.NOT_AFFECTED,
    )
    unknown = _run([entry], installed="1.0-1.el8")
    assert (unknown.state, unknown.reason) == (_S.UNKNOWN, _R.NO_MINOR)


def test_not_affected_in_a_later_stream_does_not_cover_an_older_minor():
    streams = [
        _entry("BaseOS-8.5.0.Z.MAIN", version="9.el8_5"),
        _entry(
            "BaseOS-8.9.0.Z.MAIN",
            status=_V.KNOWN_NOT_AFFECTED,
            version="1-1.el8_9",
        ),
    ]
    # No minor: the highest stream says not affected, but that is not enough.
    assert _run(streams, installed="1.0-1.el8").state == _S.UNKNOWN
    # el8_4 selects 8.5, which has a fix.
    assert _run(streams, installed="1.0-1.el8_4").state == _S.PATCH_AVAILABLE
    # el8_9 selects 8.9: not affected.
    assert (
        _run(streams, installed="1.0-1.el8_9").state == _S.VENDOR_NOT_AFFECTED
    )


@pytest.mark.parametrize(
    "stream, installed, state, reason",
    [
        # Only a lower stream says not affected: nothing at or above 8.9.
        (
            "AppStream-8.7.0.Z.MAIN",
            "1.0-1.el8_9",
            _S.UNKNOWN,
            _R.STREAM_BELOW_MINOR,
        ),
        # The same minor, and a higher stream, can confirm it.
        (
            "AppStream-8.9.0.Z.MAIN",
            "1.0-1.el8_9",
            _S.VENDOR_NOT_AFFECTED,
            _R.NOT_AFFECTED,
        ),
        (
            "AppStream-8.10.0.Z.MAIN",
            "1.0-1.el8_9",
            _S.VENDOR_NOT_AFFECTED,
            _R.NOT_AFFECTED,
        ),
        # No minor in the dist tag stays UNKNOWN.
        ("AppStream-8.7.0.Z.MAIN", "1.0-1.el8", _S.UNKNOWN, _R.NO_MINOR),
        # A product-level row covers the whole major release.
        (
            "red_hat_enterprise_linux_8",
            "1.0-1.el8_9",
            _S.VENDOR_NOT_AFFECTED,
            _R.NOT_AFFECTED,
        ),
    ],
)
def test_not_affected_needs_a_stream_at_or_above_the_installed_minor(
    stream, installed, state, reason
):
    if stream.startswith("red_hat"):
        entry = _component(stream, _V.KNOWN_NOT_AFFECTED)
    else:
        entry = _entry(stream, status=_V.KNOWN_NOT_AFFECTED, version="1-1.el8")
    result = _run([entry], installed=installed)
    assert (result.state, result.reason) == (state, reason)


def test_every_reason_survives_the_rationale_round_trip():
    """The report reads the reason back out of the rationale text."""
    for reason in _R:
        result = lifecycle.Result(_S.UNKNOWN, reason, fixed_version="1:1-1")
        row = records.ReportRow(
            None,
            None,
            1,
            "A",
            None,
            "a",
            "p",
            False,
            None,
            None,
            rationale=f"rule 1: x; {result.describe()}",
        )
        assert report_service.lifecycle_reason(row).startswith(reason.value)


def test_a_fix_beats_not_affected_in_the_same_stream():
    streams = [
        _entry(
            "AppStream-8.7.0.Z.MAIN", status=_V.KNOWN_NOT_AFFECTED, version="1"
        ),
        _FIX_87,
    ]
    assert _run(streams, installed="1.0-1.el8_7").state == _S.PATCH_AVAILABLE


# --- unknown, unusable, and missing input -------------------------------------


@pytest.mark.parametrize(
    "entry",
    [
        _entry("BaseOS-8.7.0.Z.MAIN", status=_V.UNDER_INVESTIGATION),
        _entry(
            "BaseOS-8.7.0.Z.MAIN",
            status=_V.KNOWN_AFFECTED,
            remediation=_REM.VENDOR_FIX,
        ),
        _entry("BaseOS-8.7.0.Z.MAIN", version=None, epoch=None),
        _entry("BaseOS-8.7.0.Z.MAIN", version=""),
    ],
)
def test_unrecognized_status_or_fix_is_unknown_never_a_guess(entry):
    result = _run([entry], installed="1.0-1.el8_7")
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.UNUSABLE_STATUS)


@pytest.mark.parametrize(
    "facts, reason",
    [
        ({"ecosystem": None}, _R.NOT_RPM),
        ({"package": None}, _R.NOT_RPM),
        ({"cve": None}, _R.NO_CVE),
        ({"branch": None}, _R.NO_OS_BRANCH),
        (
            {"branch": None, "os_text": "Example Appliance OS 1.0"},
            _R.OS_NOT_RECOGNISED,
        ),
        (
            {"branch": "debian-12", "os_text": "Debian 12"},
            _R.OS_NOT_RECOGNISED,
        ),
        ({"branch": None, "os_text": "  "}, _R.NO_OS_BRANCH),
        ({"installed": None}, _R.UNREADABLE_VERSION),
        ({"installed": ""}, _R.UNREADABLE_VERSION),
        ({"installed": "-"}, _R.UNREADABLE_VERSION),
    ],
)
def test_missing_input_is_unknown_with_a_reason(facts, reason):
    result = _run([_FIX_87], **facts)
    assert (result.state, result.reason) == (_S.UNKNOWN, reason)


@pytest.mark.parametrize(
    "missing",
    [_R.LOOKUP_OFF, _R.NO_RECORD, _R.NOT_FETCHED],
)
def test_no_vex_file_carries_the_caller_reason(missing):
    result = lifecycle.classify(
        _facts(), lifecycle.RedHat(missing=missing), _RELEASES, _TODAY
    )
    assert (result.state, result.reason) == (_S.UNKNOWN, missing)
    assert "lifecycle UNKNOWN: " + missing.value in result.describe()


def test_the_reason_text_the_report_shows():
    assert _R.LOOKUP_OFF.value == "Red Hat lookup not enabled"


def test_no_branch_ignores_every_red_hat_entry():
    """V1B-D9: with no OS branch the answer is UNKNOWN, whatever VEX says."""
    result = _run([_FIX_87], branch=None)
    assert (result.state, result.fixed_version) == (_S.UNKNOWN, None)


def test_package_not_in_the_file_is_unknown():
    other = _entry("BaseOS-8.7.0.Z.MAIN", name="curl")
    assert _run([other]).reason == _R.NOT_LISTED
    assert _run([]).reason == _R.NOT_LISTED


# --- no fix on this release: the target-major check --------------------------


def _wont_fix(major=8):
    return _component(
        f"red_hat_enterprise_linux_{major}",
        _V.KNOWN_AFFECTED,
        _REM.NO_FIX_PLANNED,
    )


def test_will_not_fix_with_a_fix_in_the_next_release_needs_an_upgrade():
    fixed_9 = _entry("AppStream-9.2.0.Z.MAIN", version="3.0.7-1.el9_2")
    result = _run([_wont_fix(), fixed_9])
    assert (result.state, result.upgrade_target) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        "RHEL 9",
    )
    assert result.reason == _R.UPGRADE_FIXED
    assert not result.unsupported_component_flag


def test_will_not_fix_with_not_affected_in_the_next_release():
    clean_9 = _component("red_hat_enterprise_linux_9", _V.KNOWN_NOT_AFFECTED)
    result = _run([_wont_fix(), clean_9])
    assert (result.state, result.reason) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.UPGRADE_NOT_AFFECTED,
    )


def test_target_uses_its_highest_main_stream():
    entries = [
        _wont_fix(),
        _entry("BaseOS-9.0.0.Z.MAIN", version="1-1.el9_0"),
        _entry(
            "BaseOS-9.4.0.Z.MAIN",
            status=_V.KNOWN_NOT_AFFECTED,
            version="1-1.el9_4",
        ),
    ]
    assert _run(entries).reason == _R.UPGRADE_NOT_AFFECTED


def test_will_not_fix_and_affected_in_the_next_release_is_unpatched():
    affected_9 = _component(
        "red_hat_enterprise_linux_9",
        _V.KNOWN_AFFECTED,
        _REM.NO_FIX_PLANNED,
    )
    result = _run([_wont_fix(), affected_9])
    assert (result.state, result.reason, result.upgrade_target) == (
        _S.UPSTREAM_UNPATCHED,
        _R.TARGET_UNPATCHED,
        None,
    )


def test_no_record_in_the_target_is_unknown_and_flags_the_component():
    result = _run([_wont_fix()])
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_TARGET_RECORD)
    assert result.unsupported_component_flag


def test_target_skips_a_release_with_under_12_months_left():
    soon = dict(_RELEASES)
    soon["9"] = _release("9", _D(2022, 5, 17), _D(2027, 11, 24))
    fixed_10 = _entry("BaseOS-10.0.0.Z.MAIN", version="1-1.el10")
    fixed_9 = _entry("BaseOS-9.0.0.Z.MAIN", version="1-1.el9")
    skipped = _run([_wont_fix(), fixed_9, fixed_10], releases=soon)
    assert (skipped.state, skipped.upgrade_target) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        "RHEL 10",
    )


def test_twelve_months_is_the_exact_boundary():
    fixed_9 = _entry("BaseOS-9.0.0.Z.MAIN", version="1-1.el9")
    edge = dict(_RELEASES)
    edge["9"] = _release("9", _D(2022, 5, 17), _D(2027, 11, 25))
    assert _run([_wont_fix(), fixed_9], releases=edge).upgrade_target == (
        "RHEL 9"
    )
    edge["9"] = _release("9", _D(2022, 5, 17), _D(2027, 11, 24))
    assert _run([_wont_fix(), fixed_9], releases=edge).state == _S.UNKNOWN


def test_leap_day_clamps_when_adding_months():
    assert lifecycle.add_months(_D(2028, 2, 29), 12) == _D(2029, 2, 28)
    assert lifecycle.add_months(_D(2026, 11, 25), 12) == _D(2027, 11, 25)
    assert lifecycle.add_months(_D(2026, 12, 31), 2) == _D(2027, 2, 28)


def test_no_supported_target_is_unknown_with_no_target():
    bare = {"8": _RELEASES["8"], "9": _release("9", _D(2022, 5, 17), None)}
    bare["9"] = _release("9", _D(2022, 5, 17), _D(2026, 12, 1))
    result = _run([_wont_fix()], releases=bare)
    assert (result.state, result.reason, result.upgrade_target) == (
        _S.UNKNOWN,
        _R.NO_TARGET,
        None,
    )


def test_an_unreleased_target_is_not_chosen():
    future = dict(_RELEASES)
    future["9"] = _release("9", _D(2099, 1, 1), _D(2109, 1, 1))
    future["10"] = _release("10", None, None)
    assert _run([_wont_fix()], releases=future).reason == _R.NO_TARGET


# --- affected with no fix, and end of life ---------------------------------


@pytest.mark.parametrize(
    "remediation",
    [_REM.WORKAROUND, _REM.MITIGATION, _REM.NONE_AVAILABLE, None],
)
def test_affected_without_a_fix_on_a_supported_release_is_unpatched(
    remediation,
):
    entry = _component("red_hat_enterprise_linux_8", _V.KNOWN_AFFECTED)
    entry = records.VexPackageStatus(
        entry.stream,
        entry.name,
        entry.status,
        None,
        None,
        None,
        remediation,
        False,
    )
    result = _run([entry])
    assert (result.state, result.reason) == (
        _S.UPSTREAM_UNPATCHED,
        _R.NO_FIX_YET,
    )
    assert not result.asset_eol_warning


def test_affected_on_an_end_of_life_release_gets_the_target_check():
    affected = _component("red_hat_enterprise_linux_7", _V.KNOWN_AFFECTED)
    fixed_8 = _entry("BaseOS-8.0.0.Z.MAIN", version="1-1.el8")
    result = _run([affected, fixed_8], branch="rhel-7", installed="1-1.el7")
    assert (result.state, result.upgrade_target) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        "RHEL 8",
    )
    assert result.asset_eol_warning


def test_a_patch_wins_over_end_of_life_and_still_warns():
    fixed = _entry("BaseOS-7.9.0.Z.MAIN", version="9.el7_9")
    result = _run([fixed], branch="rhel-7", installed="1.1.1k-1.el7_9")
    assert result.state == _S.PATCH_AVAILABLE
    assert result.asset_eol_warning


def test_eol_warning_follows_the_release_date():
    assert not _run([_FIX_87]).asset_eol_warning
    soon = {"8": _release("8", _D(2019, 5, 7), _D(2026, 11, 25))}
    assert _run([_FIX_87], releases=soon).asset_eol_warning
    tomorrow = {"8": _release("8", _D(2019, 5, 7), _D(2026, 11, 26))}
    assert not _run([_FIX_87], releases=tomorrow).asset_eol_warning
    assert not _run([_FIX_87], releases={}).asset_eol_warning


def test_eol_warning_is_kept_when_the_state_is_unknown():
    result = _run([], branch="rhel-7")
    assert result.state == _S.UNKNOWN and result.asset_eol_warning
    gated = _run([_FIX_87], branch="rhel-7", cve=None)
    assert gated.asset_eol_warning


# --- Rocky and Alma ----------------------------------------------------------


@pytest.mark.parametrize(
    "branch, tag",
    [("rocky-8", "rocky.0.1"), ("alma-8", "alma"), ("alma-8", "alma.1")],
)
def test_derivatives_compare_like_red_hat_and_are_flagged(branch, tag):
    behind = _run(
        [_FIX_87],
        branch=branch,
        approx=True,
        installed=f"1.1.1k-5.el8_7.{tag}",
    )
    assert behind.state == _S.PATCH_AVAILABLE
    assert behind.approximate and "approximation" in behind.describe()
    current = _run(
        [_FIX_87],
        branch=branch,
        approx=True,
        installed=f"1.1.1k-9.el8_7.{tag}",
    )
    assert current.state == _S.SCANNER_FALSE_POSITIVE


def test_derivative_minor_is_read_after_the_tag_is_stripped():
    entry = _entry(
        "BaseOS-8.7.0.Z.MAIN", status=_V.KNOWN_NOT_AFFECTED, version="1-1.el8"
    )
    result = _run(
        [entry], branch="rocky-8", approx=True, installed="1-1.el8_7.rocky.0.1"
    )
    assert result.state == _S.VENDOR_NOT_AFFECTED


def test_red_hat_hosts_are_not_flagged_as_approximate():
    assert not _run([_FIX_87]).approximate
    assert "approximation" not in _run([_FIX_87]).describe()


def test_dist_tag_of_another_major_gives_no_minor():
    entry = _entry(
        "BaseOS-8.7.0.Z.MAIN", status=_V.KNOWN_NOT_AFFECTED, version="1-1.el8"
    )
    assert _run([entry], installed="1.0-1.el9_7").state == _S.UNKNOWN


# --- remediation order (V1B-D7) -----------------------------------------------


def test_remediation_order_is_strongest_first():
    assert list(enums.VexRemediation) == [
        _REM.VENDOR_FIX,
        _REM.NO_FIX_PLANNED,
        _REM.WORKAROUND,
        _REM.MITIGATION,
        _REM.NONE_AVAILABLE,
    ]


# --- binary package matched through its source component (V1B-D30) -------

_EUS = "BaseOS-8.6.0.Z.EUS"


def _binary_row(stream=_EUS, version="1.1.1k-7.el8_6", epoch="1"):
    """A versioned binary row outside the MAIN streams, so it is no match."""
    return _entry(
        stream, status=_V.KNOWN_AFFECTED, version=version, epoch=epoch
    )


def _source_row(name="openssl", stream=_EUS, version="1.1.1k-7.el8_6"):
    return _entry(
        stream,
        name=name,
        status=_V.KNOWN_AFFECTED,
        version=version,
        epoch="1",
        arch="src",
    )


def _bare(major=8, name="openssl", remediation=_REM.NO_FIX_PLANNED):
    return _component(
        f"red_hat_enterprise_linux_{major}",
        _V.KNOWN_AFFECTED,
        remediation,
        name=name,
    )


def test_a_binary_matches_the_bare_source_row_through_the_src_row():
    fixed_9 = _entry("AppStream-9.2.0.Z.MAIN", version="3.0.7-1.el9_2")
    source_9 = _source_row(
        stream="AppStream-9.2.0.Z.MAIN", version="3.0.7-1.el9_2"
    )
    result = _run([_binary_row(), _source_row(), _bare(), fixed_9, source_9])
    assert (result.state, result.reason, result.upgrade_target) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.UPGRADE_FIXED,
        "RHEL 9",
    )
    assert result.via_source == "openssl"
    assert "matched through source component openssl" in result.describe()


def test_the_source_match_follows_the_status_of_the_bare_row():
    result = _run(
        [_binary_row(), _source_row(), _bare(remediation=_REM.WORKAROUND)]
    )
    assert (result.state, result.reason) == (
        _S.UPSTREAM_UNPATCHED,
        _R.NO_FIX_YET,
    )
    assert result.via_source == "openssl"


def test_not_affected_through_the_source_still_obeys_d8():
    clean = _component(
        "red_hat_enterprise_linux_8",
        _V.KNOWN_NOT_AFFECTED,
        name="openssl",
    )
    assert (
        _run(
            [_binary_row(), _source_row(), clean], installed="1.1.1k-5.el8"
        ).reason
        == _R.NO_MINOR
    )
    assert _run([_binary_row(), _source_row(), clean]).state == (
        _S.VENDOR_NOT_AFFECTED
    )


def test_two_sources_with_the_same_epoch_and_release_stay_unknown():
    result = _run(
        [
            _binary_row(),
            _source_row(),
            _source_row(name="openssl-fips"),
            _bare(),
            _bare(name="openssl-fips"),
        ]
    )
    assert (result.state, result.reason) == (
        _S.UNKNOWN,
        _R.SOURCE_AMBIGUOUS,
    )
    assert result.via_source is None


def test_sources_that_differ_between_streams_stay_unknown():
    other = "BaseOS-8.4.0.Z.EUS"
    result = _run(
        [
            _binary_row(),
            _source_row(),
            _binary_row(stream=other, version="1.1.1g-1.el8_4"),
            _source_row(
                name="openssl-fips", stream=other, version="1.1.1g-1.el8_4"
            ),
            _bare(),
        ]
    )
    assert result.reason == _R.SOURCE_AMBIGUOUS


def test_no_src_row_stays_unknown():
    result = _run([_binary_row(), _bare()])
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_SOURCE_MATCH)
    # A .src row with another epoch or release is not a match either.
    other = _source_row(version="1.1.1k-8.el8_6")
    assert _run([_binary_row(), other, _bare()]).reason == _R.NO_SOURCE_MATCH


def test_a_binary_with_no_versioned_row_is_just_not_listed():
    assert _run([_source_row(), _bare()]).reason == _R.NOT_LISTED


def test_a_matched_source_with_no_bare_row_is_not_listed():
    assert _run([_binary_row(), _source_row()]).reason == _R.NOT_LISTED


def test_a_binary_with_its_own_entry_never_uses_the_source_rows():
    own = _entry("BaseOS-8.7.0.Z.MAIN")
    result = _run([own, _binary_row(), _source_row(), _bare()])
    assert result.via_source is None
    assert result.state == _S.PATCH_AVAILABLE


def test_keep_entry_keeps_the_rows_the_source_match_needs():
    packages = frozenset({"openssl-libs"})
    assert lifecycle.keep_entry(_entry(_EUS), packages)
    assert lifecycle.keep_entry(_source_row(), packages)
    assert lifecycle.keep_entry(_bare(), packages)
    assert not lifecycle.keep_entry(_entry(_EUS, name="kernel"), packages)


# --- the assumed epoch shows in the reason (V1B-D30) ---------------------


def test_the_reason_says_when_the_epoch_was_assumed():
    fix = _entry("BaseOS-8.7.0.Z.MAIN", epoch="1", version="9-1.el8_7")
    assumed = _run([fix], installed="1.1.1k-5.el8_7")
    assert assumed.assumed_epoch == "1"
    assert "installed epoch not reported, assumed 1" in assumed.describe()
    given = _run([fix], installed="1:1.1.1k-5.el8_7")
    assert given.assumed_epoch is None
    assert "epoch" not in given.describe()


def test_a_binary_row_with_no_src_partner_blocks_the_whole_match():
    """A stream with no `.src` row at all makes the match unsafe."""
    clean = _component(
        "red_hat_enterprise_linux_8", _V.KNOWN_NOT_AFFECTED, name="other"
    )
    elsewhere = "BaseOS-8.4.0.Z.EUS"
    result = _run(
        [
            _binary_row(),
            _source_row(name="other"),
            _binary_row(stream=elsewhere, version="1.1.1g-1.el8_4"),
            clean,
        ]
    )
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.NO_SOURCE_MATCH)
    assert result.via_source is None
    # With no `.src` row at all, there is no match either.
    assert _run([_binary_row(), clean]).reason == _R.NO_SOURCE_MATCH


def test_one_unmatched_binary_row_among_matched_ones_is_unsafe():
    other_stream = "BaseOS-8.4.0.Z.EUS"
    result = _run(
        [
            _binary_row(),
            _source_row(),
            _binary_row(stream=other_stream, version="1.1.1g-1.el8_4"),
            _bare(),
        ]
    )
    assert result.reason == _R.NO_SOURCE_MATCH


def test_a_src_row_of_an_unrelated_component_is_not_taken_for_the_source():
    """The `.src` row has the right release but another name (V1B-D30)."""
    clean = _component(
        "red_hat_enterprise_linux_8", _V.KNOWN_NOT_AFFECTED, name="other"
    )
    one_stream = _run([_binary_row(), _source_row(name="other"), clean])
    assert (one_stream.state, one_stream.reason) == (
        _S.UNKNOWN,
        _R.NO_SOURCE_MATCH,
    )
    elsewhere = "BaseOS-8.4.0.Z.EUS"
    two_streams = _run(
        [
            _binary_row(),
            _source_row(name="other"),
            _binary_row(stream=elsewhere, version="1.1.1g-1.el8_4"),
            _source_row(
                name="other", stream=elsewhere, version="1.1.1g-1.el8_4"
            ),
            clean,
        ]
    )
    assert (two_streams.state, two_streams.reason) == (
        _S.UNKNOWN,
        _R.NO_SOURCE_MATCH,
    )
    assert two_streams.via_source is None


@pytest.mark.parametrize(
    "package, source, matches",
    [
        ("openssl-libs", "openssl", True),
        ("openssl-devel", "openssl", True),
        ("libcurl", "curl", False),  # Safe side: a false UNKNOWN.
        ("openssl2-libs", "openssl", False),
        ("opensslx", "openssl", False),
    ],
)
def test_the_binary_name_must_equal_or_extend_the_source_name(
    package, source, matches
):
    binary = _entry(
        _EUS,
        name=package,
        status=_V.KNOWN_AFFECTED,
        version="1.1.1k-7.el8_6",
        epoch="1",
    )
    result = _run(
        [binary, _source_row(name=source), _bare(name=source)],
        package=package,
    )
    assert (result.via_source == source) is matches
    if not matches:
        assert result.reason == _R.NO_SOURCE_MATCH


# --- a host below MAIN.EUS and plain MAIN prefers plain MAIN --------

_EUS_98 = _entry("BaseOS-9.8.0.Z.MAIN.EUS", version="3.0.7-24.el9_8")
_AFFECTED_99 = _entry(
    "BaseOS-9.9.0.Z.MAIN",
    status=_V.KNOWN_AFFECTED,
    version=None,
    epoch=None,
    arch=None,
)


def _rhel9(entries, installed):
    return _run(
        entries, installed=installed, branch="rhel-9", package="openssl-libs"
    )


def test_a_host_below_both_reads_the_plain_main_stream():
    # Owner, 2026-12-13 (prefer the standard stream): 9.8's fix ships only in
    # extended support once 9.9 is out, so a 9.4 host reads 9.9.
    result = _rhel9([_EUS_98, _AFFECTED_99], "3.0.7-18.el9_4")
    assert (result.state, result.fixed_version) == (
        _S.UPSTREAM_UNPATCHED,
        None,
    )


def test_a_host_on_the_main_eus_minor_keeps_its_stream():
    result = _rhel9([_EUS_98, _AFFECTED_99], "3.0.7-18.el9_8")
    assert (result.state, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "1:3.0.7-24.el9_8",
    )


def test_main_eus_is_kept_when_no_plain_main_is_above():
    # RHEL 8.10 has only BaseOS-8.10.0.Z.MAIN.EUS.
    fix = _entry("BaseOS-8.10.0.Z.MAIN.EUS", version="1.1.1k-14.el8_10")
    result = _run([fix], installed="1.1.1k-9.el8_4")
    assert (result.state, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "1:1.1.1k-14.el8_10",
    )
