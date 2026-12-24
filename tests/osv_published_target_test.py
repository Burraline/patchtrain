"""Tests for the published fix target (V4-D3 to V4-D5).

Synthetic advisories and registry lists only.
"""

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import ceiling
from patchtrain.policy import lifecycle
from patchtrain.policy import osv

_CVE = "CVE-2099-0001"
_E = enums.PackageEcosystem
_S = enums.LifecycleState
_R = enums.LifecycleReason
_U = enums.UpgradeClass
_TODAY = "2026-12-14"


def _advisory(*ranges):
    return osv.Advisory(
        "GHSA-2099-aaaa-0001",
        (_CVE,),
        tuple(osv.Range(tuple(events)) for events in ranges),
    )


def _classify(
    ecosystem, installed, advisory, versions=None, withdrawn=(), floors=None
):
    published = (
        ceiling.Published(tuple(versions), frozenset(withdrawn), "snap-1")
        if versions is not None
        else None
    )
    facts = lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id=_CVE,
        package="lib",
        arch="",
        installed=installed,
        os=records.AssetOs(),
        advisory_id=_CVE,
    )
    data = lifecycle.Osv(
        (advisory,),
        None,
        published=published,
        published_missing=(
            None if published is not None else ceiling.Missing.NOT_DOWNLOADED
        ),
        floors=floors,
    )
    return lifecycle.classify(
        facts, lifecycle.RedHat(), {}, _TODAY, osv_data=data
    )


def _short(result):
    return (
        result.state,
        result.reason,
        result.fixed_version or result.upgrade_target,
    )


# A fix sold only through paid support on 5.3, and an open one on 6.1.
_PAID_53 = _advisory(
    [("introduced", "0"), ("fixed", "5.3.42")],
    [("introduced", "6.0.0"), ("fixed", "6.1.14")],
)
_SPRING_VERSIONS = ["5.3.20", "5.3.39", "6.0.0", "6.1.13", "6.1.14", "6.2.0"]


def test_an_unpublished_fix_gives_the_first_published_unaffected_release():
    result = _classify(_E.MAVEN, "5.3.20", _PAID_53, _SPRING_VERSIONS)

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_PUBLISHED_LATER_MAJOR,
        "6.1.14",
    )
    assert result.evidence.endswith(
        ", advisory fix 5.3.42 is not in the registry snapshot"
    )
    assert result.min_safe_version == "6.1.14"


def test_without_a_registry_snapshot_the_advisory_fix_is_kept():
    result = _classify(_E.MAVEN, "5.3.20", _PAID_53)

    assert _short(result) == (
        _S.PATCH_AVAILABLE,
        _R.OSV_FIX_AVAILABLE,
        "5.3.42",
    )
    assert result.ceiling_note == (
        "ceiling not computed: registry data not downloaded"
    )


def test_a_published_advisory_fix_is_kept_even_when_withdrawn():
    # fsevents: the whole 1.x line is deprecated, the fix 1.2.11 with it.
    advisory = _advisory([("introduced", "1.0.0"), ("fixed", "1.2.11")])
    result = _classify(
        _E.NPM,
        "1.2.9",
        advisory,
        ["1.2.9", "1.2.11", "2.0.0"],
        withdrawn=["1.2.9", "1.2.11"],
    )

    assert _short(result) == (
        _S.PATCH_AVAILABLE,
        _R.OSV_FIX_AVAILABLE,
        "1.2.11",
    )
    # The owner, 2026-12-14: "There should be a path out of a deprecated
    # release line."
    assert result.upgrade_warnings == (
        "fix 1.2.11 is deprecated in the registry; first release that is"
        " not and also fixes this: 2.0.0",
    )
    assert result.ceiling_note.endswith(
        ", warning: fix 1.2.11 is deprecated in the registry; first release"
        " that is not and also fixes this: 2.0.0"
    )


def test_a_deprecated_fix_with_no_way_out_has_no_warning():
    advisory = _advisory([("introduced", "1.0.0"), ("fixed", "1.2.11")])
    result = _classify(
        _E.NPM,
        "1.2.9",
        advisory,
        ["1.2.9", "1.2.11"],
        withdrawn=["1.2.11"],
    )

    assert (result.fixed_version, result.upgrade_warnings) == ("1.2.11", ())


def test_a_fix_that_is_not_deprecated_has_no_way_out_warning():
    advisory = _advisory([("introduced", "1.0.0"), ("fixed", "1.2.11")])
    result = _classify(
        _E.NPM,
        "1.2.9",
        advisory,
        ["1.2.9", "1.2.11", "2.0.0"],
        withdrawn=["1.2.9"],
    )

    assert (result.fixed_version, result.upgrade_warnings) == ("1.2.11", ())


def test_a_line_the_advisory_skips_is_never_the_target():
    # The 3.0 to 3.2 lines are unsupported: the advisory skips them, so
    # 3.0.0 being outside every range does not make it safe.
    advisory = _advisory(
        [("introduced", "0"), ("fixed", "2.7.18")],
        [("introduced", "3.3.0"), ("fixed", "3.3.5")],
    )
    result = _classify(
        _E.MAVEN, "2.7.1", advisory, ["2.7.17", "3.0.0", "3.2.9", "3.3.5"]
    )

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_PUBLISHED_LATER_MAJOR,
        "3.3.5",
    )


def test_withdrawn_and_pre_releases_are_not_published_targets():
    advisory = _advisory([("introduced", "0"), ("fixed", "1.2.5")])
    result = _classify(
        _E.NPM,
        "1.0.0",
        advisory,
        ["1.0.0", "2.0.0-rc.1", "2.0.0", "2.0.1"],
        withdrawn=["2.0.0"],
    )

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_PUBLISHED_LATER_MAJOR,
        "2.0.1",
    )


def test_no_published_release_keeps_the_advisory_fix():
    result = _classify(_E.MAVEN, "5.3.20", _PAID_53, ["5.3.20", "5.3.39"])

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_NOT_PUBLISHED,
        "5.3.42",
    )
    assert result.upgrade_ceiling == "5.3.39"


_LAST_AFFECTED = _advisory([("introduced", "0"), ("last_affected", "5.3.39")])


def test_last_affected_targets_the_first_published_release_above_it():
    result = _classify(
        _E.MAVEN, "4.3.30", _LAST_AFFECTED, ["4.3.30", "5.3.39", "6.0.0"]
    )

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_PUBLISHED_LATER_MAJOR,
        "6.0.0",
    )


def test_last_affected_on_the_installed_line_is_a_patch():
    result = _classify(
        _E.MAVEN, "5.3.20", _LAST_AFFECTED, ["5.3.39", "5.3.40", "6.0.0"]
    )

    assert _short(result) == (
        _S.PATCH_AVAILABLE,
        _R.OSV_FIX_AVAILABLE,
        "5.3.40",
    )


@pytest.mark.parametrize(
    "versions", [None, ["4.3.30", "5.3.39"]], ids=["no-registry", "none-above"]
)
def test_last_affected_with_nothing_published_above_stays_unpatched(versions):
    result = _classify(_E.MAVEN, "4.3.30", _LAST_AFFECTED, versions)

    assert _short(result) == (_S.UPSTREAM_UNPATCHED, _R.OSV_NO_FIX, None)


def test_a_date_stamped_release_is_not_the_fix():
    # dom4j's 2004 snapshot only looks higher than 1.6.1.
    result = _classify(
        _E.MAVEN,
        "1.6.1",
        _advisory([("introduced", "0"), ("last_affected", "1.6.1")]),
        ["1.5", "1.6.1", "20040902.021138"],
    )

    assert _short(result) == (_S.UPSTREAM_UNPATCHED, _R.OSV_NO_FIX, None)


def test_an_open_ended_range_says_no_fixed_version_is_known():
    advisory = _advisory([("introduced", "3.0")])
    result = _classify(_E.MAVEN, "3.1", advisory, ["3.1", "4.0"])

    assert _short(result) == (
        _S.UPSTREAM_UNPATCHED,
        _R.OSV_NO_FIX_KNOWN,
        None,
    )
    assert _R.OSV_NO_FIX_KNOWN.value == (
        "OSV lists no fixed or last affected version for the range that"
        " holds the installed version: no fixed version is known"
    )


_DATED = _advisory([("introduced", "0"), ("fixed", "20260719")])


@pytest.mark.parametrize(
    "versions",
    [None, ["20231013", "20240205", "20250107", "20260719"]],
    ids=["no-registry", "registry"],
)
def test_date_numbered_releases_are_one_line(versions):
    result = _classify(_E.MAVEN, "20240205", _DATED, versions)

    assert _short(result) == (
        _S.PATCH_AVAILABLE,
        _R.OSV_FIX_AVAILABLE,
        "20260719",
    )
    if versions is not None:
        assert (result.upgrade_ceiling, result.upgrade_class) == (
            "20260719",
            _U.SAME_BRANCH,
        )


def test_a_package_with_dotted_releases_keeps_its_major_lines():
    result = _classify(
        _E.MAVEN, "20240205", _DATED, ["20240205", "20260719", "1.0"]
    )

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_LATER_MAJOR,
        "20260719",
    )


_GUAVA = _advisory([("introduced", "0"), ("fixed", "33.7.2-android")])


def test_the_installed_flavour_is_kept():
    result = _classify(
        _E.MAVEN,
        "30.1-jre",
        _GUAVA,
        ["30.1-jre", "32.0.0-jre", "33.7.2-android", "33.7.2-jre", "34.0-jre"],
    )

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_LATER_MAJOR,
        "33.7.2-jre",
    )
    assert result.evidence.endswith(
        ", advisory fix 33.7.2-android taken in the installed flavour"
    )


def test_a_plain_installed_version_moves_to_the_jre_build():
    # java-sec-code's guava 23.0 was sent to 33.7.2-android.
    result = _classify(
        _E.MAVEN,
        "23.0",
        _GUAVA,
        [
            "23.0",
            "23.0-android",
            "32.0.0-android",
            "33.7.2-android",
            "33.7.2-jre",
        ],
    )

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_LATER_MAJOR,
        "33.7.2-jre",
    )


def test_without_a_registry_the_flavour_is_not_guessed():
    result = _classify(_E.MAVEN, "30.1-jre", _GUAVA)

    assert _short(result) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_LATER_MAJOR,
        "33.7.2-android",
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("33.7.2-jre", "jre"),
        ("33.7.2-ANDROID", "android"),
        ("33.7.2", None),
        ("1.0-beta", None),
        ("jre", None),
    ],
)
def test_flavour(text, expected):
    assert osv.flavour(text) == expected


@pytest.mark.parametrize(
    ("installed", "others", "expected"),
    [
        ("20240205", ["20231013", "20260719"], True),
        ("20240205", [], True),
        ("v20240205", ["v20260719"], True),
        ("20240205", ["20260719", "1.0"], False),
        ("1.0", ["2"], False),
        ("20240205-1", ["20260719"], False),
    ],
)
def test_single_number_line(installed, others, expected):
    assert osv.single_number_line(installed, others) is expected


# --- the unpublished-fix note, and the feature-line skip --------------


def test_an_unpublished_fix_with_nothing_published_above_gets_the_note():
    # The advisory fixes 1.2.5, the registry stops at 1.2.0.
    advisory = _advisory([("introduced", "0"), ("fixed", "1.2.5")])

    found = osv.assess(
        _E.PYPI, "1.1.0", [advisory], ["1.0.0", "1.1.0", "1.2.0"]
    )

    assert found.outcome == osv.Outcome.FIX_SAME_MAJOR
    assert found.fix == "1.2.5"
    assert "advisory fix 1.2.5 is not in the registry snapshot" in (
        found.evidence
    )


def test_a_published_fix_has_no_unpublished_note():
    advisory = _advisory([("introduced", "0"), ("fixed", "1.2.5")])

    found = osv.assess(_E.PYPI, "1.1.0", [advisory], ["1.1.0", "1.2.5"])

    assert found.fix == "1.2.5"
    assert "not in the registry snapshot" not in found.evidence


def test_an_unpublished_fix_with_no_snapshot_has_no_note():
    advisory = _advisory([("introduced", "0"), ("fixed", "1.2.5")])

    found = osv.assess(_E.PYPI, "1.1.0", [advisory])

    assert "not in the registry snapshot" not in found.evidence


_GAP = _advisory(
    [("introduced", "2.0.0"), ("fixed", "2.2.0")],
    [("introduced", "2.4.0"), ("fixed", "2.5.3")],
)


@pytest.mark.parametrize("ecosystem", [_E.NPM, _E.PYPI, _E.CARGO])
def test_a_semver_minor_between_advisory_lines_is_a_target(ecosystem):
    # 2.3.1 is not affected, and npm or PyPI advisories do not
    # name feature lines, so it is not "unassessed".
    found = osv.assess(ecosystem, "2.1.0", [_GAP], ["2.1.0", "2.3.1", "3.0.0"])

    assert found.outcome == osv.Outcome.FIX_SAME_MAJOR
    assert found.fix == "2.3.1"


def test_a_maven_line_between_advisory_lines_stays_unassessed():
    # The Spring rule (owner, 2026-12-14) is unchanged for Maven.
    found = osv.assess(_E.MAVEN, "2.1.0", [_GAP], ["2.1.0", "2.3.1", "3.0.0"])

    assert found.fix == "3.0.0"


# --- runtime floors for a crate (V4-D18) ------------------------------


_CRATE = _advisory([("introduced", "0"), ("fixed", "1.0.5")])
_CRATE_FLOORS = ceiling.Published(
    ("1.0.0", "1.0.5"), frozenset(), "snap-9", {"1.0.5": "1.70"}
)


def test_a_crate_fix_that_needs_a_newer_rust_is_warned_about():
    plain = _classify(_E.CARGO, "1.0.0", _CRATE)
    warned = _classify(_E.CARGO, "1.0.0", _CRATE, floors=_CRATE_FLOORS)
    assert warned.upgrade_warnings == ("rust none -> 1.70",)
    assert "warning: rust none -> 1.70" in warned.ceiling_note
    # Nothing else moves: not the state, the fix, or the class (UE-D4).
    assert (warned.state, warned.reason, warned.fixed_version) == (
        plain.state,
        plain.reason,
        plain.fixed_version,
    )
    assert warned.upgrade_class == plain.upgrade_class
    assert warned.upgrade_ceiling is None  # Cargo has no ceiling.


def test_a_crate_with_no_floor_data_has_no_warning():
    assert _classify(_E.CARGO, "1.0.0", _CRATE).upgrade_warnings == ()


def test_unreadable_rust_versions_are_counted_in_the_note():
    floors = ceiling.Published(
        ("1.0.0", "1.0.5"), frozenset(), "snap-9", {"1.0.5": "junk"}
    )
    found = _classify(_E.CARGO, "1.0.0", _CRATE, floors=floors)
    assert found.upgrade_warnings == ()
    assert "1 runtime requirement unreadable" in found.ceiling_note


# --- gems (V4-D20) -----------------------------------------------------

_GEM = _advisory([("introduced", "0"), ("fixed", "7.0.8.5")])


def test_a_gem_fix_on_the_installed_major_is_a_patch():
    result = _classify(_E.RUBYGEMS, "7.0.8", _GEM)
    assert (result.state, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "7.0.8.5",
    )


def test_a_gem_fix_on_a_later_major_is_a_major_upgrade():
    advisory = _advisory([("introduced", "0"), ("fixed", "8.0.1")])
    result = _classify(_E.RUBYGEMS, "7.0.8", advisory)
    assert (result.state, result.upgrade_target) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        "8.0.1",
    )


def test_a_gem_pre_release_is_not_chosen_over_a_final_release():
    advisory = _advisory(
        [("introduced", "0"), ("fixed", "7.1.0.rc1")],
        [("introduced", "7.1.0.rc1"), ("fixed", "7.1.0")],
    )
    result = _classify(_E.RUBYGEMS, "7.0.8", advisory)
    # 7.1.0 is on the installed major (7), so it is a patch (V2B-D19 c).
    assert (result.state, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "7.1.0",
    )


def test_a_gem_that_is_the_fix_is_not_affected():
    assert _classify(_E.RUBYGEMS, "7.0.8.5", _GEM).state == (
        _S.SCANNER_FALSE_POSITIVE
    )


def test_a_gem_fix_that_needs_a_newer_ruby_is_warned_about():
    floors = ceiling.Published(
        ("7.0.8", "7.0.8.5"),
        frozenset(),
        "snap-r",
        {"7.0.8": ">= 2.7.0", "7.0.8.5": ">= 3.1.0"},
    )
    result = _classify(_E.RUBYGEMS, "7.0.8", _GEM, floors=floors)
    assert result.upgrade_warnings == ("ruby >= 2.7.0 -> >= 3.1.0",)
    assert result.upgrade_ceiling is None  # Gems have no ceiling.
