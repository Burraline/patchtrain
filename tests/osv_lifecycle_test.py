"""Stage 1 for PyPI, npm, Maven, Go and Cargo from OSV (V2B-D19).

Design 5.2: check the installed version is inside an affected range, then take
the lowest fix above it on its major branch, else the lowest on a later one.
Synthetic data only (`CVE-2099-*`, `GHSA-2099-*`, `example.test`).
"""

import datetime
import io
import json
import types
import zipfile

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import ceiling
from patchtrain.policy import evaluation
from patchtrain.policy import lifecycle
from patchtrain.policy import osv
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_TODAY = _NOW.date()
_S = enums.LifecycleState
_R = enums.LifecycleReason
_E = enums.PackageEcosystem
_O = osv.Outcome
_CVE = "CVE-2099-0001"
_MARKER = "SECRET-MARKER-7"


def _range(*events):
    return osv.Range(tuple(events))


def _advisory(
    *ranges, osv_id="GHSA-2099-aaaa-0001", aliases=(_CVE,), versions=()
):
    return osv.Advisory(osv_id, tuple(aliases), tuple(ranges), tuple(versions))


_SIMPLE = _advisory(_range(("introduced", "0"), ("fixed", "1.2.5")))
# Fixed on three branches, as advisories for maintained lines are written.
_BRANCHES = _advisory(
    _range(
        ("introduced", "0"),
        ("fixed", "1.2.5"),
        ("introduced", "2.0.0"),
        ("fixed", "2.3.1"),
        ("introduced", "3.0.0"),
        ("fixed", "3.0.2"),
    )
)


def _assess(installed, *advisories, ecosystem=_E.NPM):
    return osv.assess(ecosystem, installed, advisories)


# --- the range check and the fix choice --------------------------------------


@pytest.mark.parametrize(
    ("installed", "expected"),
    [
        ("1.0.0", (_O.FIX_SAME_MAJOR, "1.2.5")),
        ("1.2.4", (_O.FIX_SAME_MAJOR, "1.2.5")),
        ("1.2.5", (_O.NOT_IN_RANGE, None)),
        ("1.9.0", (_O.NOT_IN_RANGE, None)),
        ("2.0.0", (_O.FIX_SAME_MAJOR, "2.3.1")),
        ("2.3.0", (_O.FIX_SAME_MAJOR, "2.3.1")),
        ("2.3.1", (_O.NOT_IN_RANGE, None)),
        ("3.0.1", (_O.FIX_SAME_MAJOR, "3.0.2")),
        ("4.0.0", (_O.NOT_IN_RANGE, None)),
    ],
)
def test_each_branch_gets_its_own_fix(installed, expected):
    found = _assess(installed, _BRANCHES)
    assert (found.outcome, found.fix) == expected


def test_a_branch_with_no_fix_of_its_own_needs_the_next_major():
    advisory = _advisory(
        _range(("introduced", "0"), ("fixed", "1.2.5")),
        _range(("introduced", "2.0.0"), ("fixed", "3.1.0")),
    )
    found = _assess("2.4.0", advisory)
    assert (found.outcome, found.fix) == (_O.FIX_LATER_MAJOR, "3.1.0")


def test_the_lowest_fix_on_the_branch_is_chosen_whatever_the_file_order():
    advisory = _advisory(
        _range(("introduced", "1.5.0"), ("fixed", "1.6.0")),
        _range(("introduced", "0"), ("fixed", "1.3.0")),
    )
    assert _assess("1.1.0", advisory).fix == "1.3.0"


def test_a_fix_inside_another_range_of_the_advisory_is_skipped():
    # [0, 1.4.0) and [0, 1.3.0): 1.3.0 is still inside the first range.
    advisory = _advisory(
        _range(("introduced", "0"), ("fixed", "1.4.0")),
        _range(("introduced", "0"), ("fixed", "1.3.0")),
    )
    assert _assess("1.1.0", advisory).fix == "1.4.0"


def test_events_are_read_in_version_order_not_file_order():
    advisory = _advisory(_range(("fixed", "1.2.5"), ("introduced", "1.0.0")))
    assert _assess("0.9.0", advisory).outcome == _O.NOT_IN_RANGE
    assert _assess("1.1.0", advisory).fix == "1.2.5"


def test_a_version_below_introduced_is_not_affected():
    advisory = _advisory(_range(("introduced", "1.5.0"), ("fixed", "1.6.0")))
    found = _assess("1.4.9", advisory)
    assert found.outcome == _O.NOT_IN_RANGE
    assert found.evidence == "GHSA-2099-aaaa-0001"


def test_last_affected_includes_its_own_version_and_has_no_fix():
    advisory = _advisory(
        _range(("introduced", "0"), ("last_affected", "1.2.5"))
    )
    assert _assess("1.2.5", advisory).outcome == _O.NO_FIX
    assert _assess("1.2.6", advisory).outcome == _O.NOT_IN_RANGE


def test_a_limit_ends_the_range_but_is_not_a_fix():
    advisory = _advisory(_range(("introduced", "0"), ("limit", "2.0.0")))
    assert _assess("1.0.0", advisory).outcome == _O.NO_FIX
    assert _assess("2.0.0", advisory).outcome == _O.NOT_IN_RANGE


def test_an_open_range_has_no_fix_and_names_its_bounds():
    found = _assess("5.0.0", _advisory(_range(("introduced", "0"))))
    assert (found.outcome, found.fix) == (_O.NO_FIX, None)
    assert found.evidence == "GHSA-2099-aaaa-0001 (range: introduced 0)"


def test_a_range_that_opens_and_closes_at_one_version_holds_nothing():
    advisory = _advisory(_range(("introduced", "1.0.0"), ("fixed", "1.0.0")))
    assert _assess("1.0.0", advisory).outcome == _O.NOT_IN_RANGE


def test_listed_versions_are_affected_even_outside_any_range():
    advisory = _advisory(
        _range(("introduced", "2.0.0"), ("fixed", "2.0.1")),
        versions=("1.0.0", "not a version"),
    )
    found = _assess("1.0.0", advisory)
    assert found.outcome == _O.FIX_LATER_MAJOR
    assert found.fix == "2.0.1"
    assert found.evidence == "GHSA-2099-aaaa-0001 (range: listed as affected)"
    # An unreadable listed version is matched only by its text, and does
    # not make the advisory unusable.
    assert _assess("1.0.1", advisory).outcome == _O.NOT_IN_RANGE


def test_a_fix_another_advisory_says_is_affected_is_never_chosen():
    other = _advisory(
        _range(("introduced", "1.2.5"), ("fixed", "1.2.7")),
        osv_id="PYSEC-2099-1",
    )
    found = _assess("1.2.0", _SIMPLE, other)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "1.2.7")
    assert found.evidence == (
        "GHSA-2099-aaaa-0001, PYSEC-2099-1"
        " (range of GHSA-2099-aaaa-0001: introduced 0, fixed 1.2.5)"
    )


def test_no_unaffected_fix_above_the_installed_version_is_no_fix():
    other = _advisory(_range(("introduced", "1.2.5")), osv_id="GHSA-2099-bbbb")
    assert _assess("1.0.0", _SIMPLE, other).outcome == _O.NO_FIX


def test_either_advisory_holding_the_version_makes_it_affected():
    other = _advisory(
        _range(("introduced", "1.5.0"), ("fixed", "1.6.0")),
        osv_id="GHSA-2099-bbbb",
    )
    found = _assess("1.5.1", _SIMPLE, other)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "1.6.0")
    assert "range of GHSA-2099-bbbb: introduced 1.5.0, fixed 1.6.0" in (
        found.evidence
    )


def test_evidence_names_five_advisories_at_most():
    many = [
        _advisory(_range(("introduced", "0")), osv_id=f"GHSA-2099-{n}")
        for n in range(7)
    ]
    assert _assess("1.0.0", *many).evidence.startswith(
        "GHSA-2099-0, GHSA-2099-1, GHSA-2099-2, GHSA-2099-3, GHSA-2099-4"
        " and 2 more (range of GHSA-2099-0"
    )


# --- pre-releases, 0.x and each ecosystem's rules ----------------------------


def test_a_pre_release_of_the_fix_is_still_affected():
    assert _assess("1.2.5-rc.1", _SIMPLE).fix == "1.2.5"
    pypi = _assess("1.2.5rc1", _SIMPLE, ecosystem=_E.PYPI)
    assert (pypi.outcome, pypi.fix) == (_O.FIX_SAME_MAJOR, "1.2.5")


def test_a_pre_release_fix_is_a_fix():
    advisory = _advisory(_range(("introduced", "0"), ("fixed", "2.0.0-beta.2")))
    found = _assess("2.0.0-beta.1", advisory)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "2.0.0-beta.2")


# V2B-D19 (c), owner's answer 2026-12-04: below 1.0 each minor is a branch.
_NEXT_MINOR_ONLY = [(("introduced", "0"), ("fixed", "0.5.0"))]
# Fixed on two lines: 0.4.5 for 0.4, and 0.5.0 for 0.4.9 and later.
_TWO_LINES = [
    (("introduced", "0"), ("fixed", "0.4.5")),
    (("introduced", "0.4.9"), ("fixed", "0.5.0")),
]
_ZERO_ZERO = [(("introduced", "0"), ("fixed", "0.0.5"))]
# (ecosystem, installed, ranges, expected outcome and fix)
_ZERO_X = [
    # A fix only in the next 0.x minor needs an upgrade past the branch.
    (_E.PYPI, "0.4.2", _NEXT_MINOR_ONLY, (_O.FIX_LATER_MAJOR, "0.5.0")),
    (_E.NPM, "0.4.2", _NEXT_MINOR_ONLY, (_O.FIX_LATER_MAJOR, "0.5.0")),
    (_E.MAVEN, "0.4.2", _NEXT_MINOR_ONLY, (_O.FIX_LATER_MAJOR, "0.5.0")),
    (_E.GO, "v0.4.2", _NEXT_MINOR_ONLY, (_O.FIX_LATER_MAJOR, "v0.5.0")),
    (_E.CARGO, "0.4.2", _NEXT_MINOR_ONLY, (_O.FIX_LATER_MAJOR, "0.5.0")),
    # A fix in the same 0.x minor is a patch, with a later one listed too.
    (_E.PYPI, "0.4.2", _TWO_LINES, (_O.FIX_SAME_MAJOR, "0.4.5")),
    (_E.NPM, "0.4.2", _TWO_LINES, (_O.FIX_SAME_MAJOR, "0.4.5")),
    (_E.MAVEN, "0.4.2", _TWO_LINES, (_O.FIX_SAME_MAJOR, "0.4.5")),
    (_E.GO, "v0.4.2", _TWO_LINES, (_O.FIX_SAME_MAJOR, "v0.4.5")),
    (_E.CARGO, "0.4.2", _TWO_LINES, (_O.FIX_SAME_MAJOR, "0.4.5")),
    # 0.0.z stays one branch, as built.
    (_E.PYPI, "0.0.3", _ZERO_ZERO, (_O.FIX_SAME_MAJOR, "0.0.5")),
    (_E.NPM, "0.0.3", _ZERO_ZERO, (_O.FIX_SAME_MAJOR, "0.0.5")),
    (_E.MAVEN, "0.0.3", _ZERO_ZERO, (_O.FIX_SAME_MAJOR, "0.0.5")),
    (_E.GO, "v0.0.3", _ZERO_ZERO, (_O.FIX_SAME_MAJOR, "v0.0.5")),
    (_E.CARGO, "0.0.3", _ZERO_ZERO, (_O.FIX_SAME_MAJOR, "0.0.5")),
    # 0.x to 1.0 is a later branch; from 1.0 only the major number counts.
    (
        _E.NPM,
        "0.9.1",
        [(("introduced", "0"), ("fixed", "1.0.0"))],
        (_O.FIX_LATER_MAJOR, "1.0.0"),
    ),
    (
        _E.NPM,
        "1.4.0",
        [(("introduced", "0"), ("fixed", "1.5.0"))],
        (_O.FIX_SAME_MAJOR, "1.5.0"),
    ),
    # Short forms: PyPI `0.4`; Maven `0.4-beta` (a qualifier, not a minor).
    (
        _E.PYPI,
        "0.4",
        [(("introduced", "0"), ("fixed", "0.4.1"))],
        (_O.FIX_SAME_MAJOR, "0.4.1"),
    ),
    (
        _E.MAVEN,
        "0.4-beta",
        [(("introduced", "0"), ("fixed", "0.4"))],
        (_O.FIX_SAME_MAJOR, "0.4"),
    ),
    # A pre-release of the next 0.x minor is on that minor's branch.
    (
        _E.NPM,
        "0.4.2",
        [(("introduced", "0"), ("fixed", "0.5.0-rc.1"))],
        (_O.FIX_LATER_MAJOR, "0.5.0-rc.1"),
    ),
]


@pytest.mark.parametrize(
    ("ecosystem", "installed", "ranges", "expected"), _ZERO_X
)
def test_below_one_each_minor_is_its_own_branch(
    ecosystem, installed, ranges, expected
):
    advisory = _advisory(*(_range(*events) for events in ranges))
    found = _assess(installed, advisory, ecosystem=ecosystem)
    assert (found.outcome, found.fix) == expected


def test_stage1_maps_a_zero_x_minor_upgrade_to_major_upgrade_required():
    result = _classify(
        _facts(installed="0.4.2"),
        _advisory(_range(("introduced", "0"), ("fixed", "0.5.0"))),
    )
    assert (
        result.state,
        result.reason,
        result.fixed_version,
        result.upgrade_target,
    ) == (_S.MAJOR_UPGRADE_REQUIRED, _R.OSV_FIX_LATER_MINOR, None, "0.5.0")


def test_pypi_reads_pep_440_and_the_epoch_is_part_of_the_branch():
    advisory = _advisory(
        _range(("introduced", "0"), ("fixed", "1.0.post1"), ("fixed", "1!0.5"))
    )
    found = _assess("1.0", advisory, ecosystem=_E.PYPI)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "1.0.post1")
    only_epoch = _advisory(_range(("introduced", "0"), ("fixed", "1!0.5")))
    found = _assess("3.0", only_epoch, ecosystem=_E.PYPI)
    assert (found.outcome, found.fix) == (_O.FIX_LATER_MAJOR, "1!0.5")


def test_go_versions_gain_their_v():
    advisory = _advisory(_range(("introduced", "0"), ("fixed", "1.2.5")))
    found = _assess("v1.2.4", advisory, ecosystem=_E.GO)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "v1.2.5")
    assert _assess("1.2.4", advisory, ecosystem=_E.GO).fix == "v1.2.5"
    pseudo = "v0.0.0-20990101000000-abcdefabcdef"
    found = _assess(pseudo, advisory, ecosystem=_E.GO)
    assert (found.outcome, found.fix) == (_O.FIX_LATER_MAJOR, "v1.2.5")


def test_maven_reads_loose_versions():
    advisory = _advisory(
        _range(("introduced", "2.0-beta9"), ("fixed", "2.15.0")),
        _range(("introduced", "2.13.0"), ("fixed", "2.16.0")),
    )
    found = _assess("2.14.1", advisory, ecosystem=_E.MAVEN)
    # 2.15.0 is inside the second range, so the fix is 2.16.0.
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "2.16.0")
    # From 2.12.0 too: 2.15.0 would land in the second range.
    assert _assess("2.12.0", advisory, ecosystem=_E.MAVEN).fix == "2.16.0"
    assert _assess("2.0-alpha1", advisory, ecosystem=_E.MAVEN).outcome == (
        _O.NOT_IN_RANGE
    )
    assert _assess("2.0", advisory, ecosystem=_E.MAVEN).fix == "2.16.0"


def test_a_maven_version_with_no_leading_number_has_no_branch():
    advisory = _advisory(_range(("introduced", "0"), ("fixed", "zz")))
    assert _assess("aa", advisory, ecosystem=_E.MAVEN).outcome == _O.UNUSABLE


def test_cargo_is_strict_semver():
    found = _assess("1.0.0", _SIMPLE, ecosystem=_E.CARGO)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "1.2.5")
    assert not osv.readable(_E.CARGO, "v1.0.0")
    assert osv.readable(_E.NPM, "v1.0.0")


# --- untrusted versions ------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    ["1.2", "not-a-version", "1.2.3\n", "１.2.3", "1" * 300, _MARKER],
)
def test_an_unreadable_range_version_is_unusable_never_guessed(bad):
    advisory = _advisory(_range(("introduced", "0"), ("fixed", bad)))
    found = _assess("1.0.0", advisory)
    assert found == osv.Assessment(_O.UNUSABLE)


# --- an advisory with nothing to check ---------------------------------------


_GIT_ONLY = _advisory(osv_id="PYSEC-2099-9")  # its GIT range was dropped
_EMPTY_EVENTS = _advisory(_range(), osv_id="PYSEC-2099-8")


@pytest.mark.parametrize("advisory", [_GIT_ONLY, _EMPTY_EVENTS])
def test_an_advisory_with_nothing_to_check_is_never_not_affected(advisory):
    found = _assess("1.0.0", advisory)
    assert (found.outcome, found.fix) == (_O.NO_RANGE, None)
    assert found.evidence == advisory.osv_id


def test_a_range_that_misses_does_not_outweigh_an_advisory_with_none():
    # GHSA's range does not hold 1.9.0, but PYSEC gives nothing to check.
    found = _assess("1.9.0", _SIMPLE, _GIT_ONLY)
    assert found.outcome == _O.NO_RANGE
    assert found.evidence == "GHSA-2099-aaaa-0001, PYSEC-2099-9"


def test_a_range_that_holds_the_version_still_decides():
    found = _assess("1.0.0", _SIMPLE, _GIT_ONLY)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "1.2.5")


def test_listed_versions_alone_are_something_to_check():
    listed = _advisory(osv_id="PYSEC-2099-7", versions=("0.9.0",))
    assert _assess("1.0.0", listed).outcome == _O.NOT_IN_RANGE
    assert _assess("0.9.0", listed).outcome == _O.NO_FIX


def test_stage1_says_unknown_with_the_named_reason():
    result = _classify(_facts(installed="1.9.0"), _SIMPLE, _GIT_ONLY)
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.OSV_NO_RANGE)
    assert result.describe() == (
        "lifecycle UNKNOWN: OSV advisory gives no version range to check"
        " (only a commit range, a range with no introduced version, or"
        " none); OSV GHSA-2099-aaaa-0001, PYSEC-2099-9"
    )


# --- a range with no `introduced` event --------------------------------------


@pytest.mark.parametrize(
    "events",
    [
        (("fixed", "1.0.0"),),
        (("fixed", "2.0.0"),),
        (("last_affected", "2.0.0"),),
        (("limit", "2.0.0"),),
    ],
)
def test_a_range_with_no_introduced_event_is_nothing_to_check(events):
    advisory = _advisory(_range(*events), osv_id="PYSEC-2099-6")
    found = _assess("1.5.0", advisory)
    assert found == osv.Assessment(_O.NO_RANGE, evidence="PYSEC-2099-6")


def test_a_range_with_no_introduced_event_spoils_a_readable_miss():
    # The readable range misses 1.5.0, but the other range says something
    # (a fix at 2.0.0) that the check cannot place.
    advisory = _advisory(
        _range(("introduced", "3.0.0"), ("fixed", "3.1.0")),
        _range(("fixed", "2.0.0")),
        osv_id="PYSEC-2099-6",
    )
    assert _assess("1.5.0", advisory).outcome == _O.NO_RANGE


def test_a_range_with_no_introduced_event_does_not_hide_a_holding_one():
    advisory = _advisory(
        _range(("introduced", "0"), ("fixed", "1.6.0")),
        _range(("fixed", "2.0.0")),
        osv_id="PYSEC-2099-6",
    )
    found = _assess("1.5.0", advisory)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, "1.6.0")


def test_stage1_says_unknown_for_a_fixed_only_range():
    advisory = _advisory(_range(("fixed", "2.0.0")), osv_id="PYSEC-2099-6")
    result = _classify(_facts(installed="1.5.0"), advisory)
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.OSV_NO_RANGE)


def test_an_unreadable_version_in_another_matching_advisory_is_unusable():
    other = _advisory(
        _range(("introduced", "0"), ("fixed", "bogus")), osv_id="GHSA-2099-b"
    )
    assert _assess("1.0.0", _SIMPLE, other).outcome == _O.UNUSABLE


@pytest.mark.parametrize("bad", [None, "", "0", "1.2", "v", "1.0.0 ", _MARKER])
def test_an_unreadable_installed_version_is_not_readable(bad):
    assert not osv.readable(_E.NPM, bad)


def test_matching_reads_the_id_and_the_aliases_without_case():
    by_alias = _advisory(osv_id="GHSA-2099-aaaa-0001", aliases=(_CVE,))
    other = _advisory(osv_id="GHSA-2099-bbbb-0002", aliases=("CVE-2099-9",))
    assert osv.matching([by_alias, other], "cve-2099-0001") == [by_alias]
    assert osv.matching([by_alias, other], "GHSA-2099-BBBB-0002") == [other]
    assert osv.matching([by_alias, other], "CVE-2099-7") == []


# --- Stage 1 -----------------------------------------------------------------


def _facts(ecosystem=_E.NPM, installed="1.0.0", advisory=_CVE, package="lib"):
    return lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id=advisory if advisory and advisory.startswith("CVE") else None,
        package=package,
        arch="",
        installed=installed,
        os=records.AssetOs(),
        advisory_id=advisory,
    )


def _classify(facts, *advisories, missing=None, given=True):
    return lifecycle.classify(
        facts,
        lifecycle.RedHat(),
        {},
        _TODAY,
        osv_data=(lifecycle.Osv(tuple(advisories), missing) if given else None),
    )


def test_stage1_maps_each_outcome_to_its_state_and_reason():
    cases = {
        "1.0.0": (_S.PATCH_AVAILABLE, _R.OSV_FIX_AVAILABLE, "1.2.5", None),
        "1.2.5": (_S.SCANNER_FALSE_POSITIVE, _R.OSV_NOT_IN_RANGE, None, None),
        "2.1.0": (
            _S.MAJOR_UPGRADE_REQUIRED,
            _R.OSV_FIX_LATER_MAJOR,
            None,
            "3.0.0",
        ),
        # Open-ended: no fixed version is known (V4-D4).
        "4.0.0": (_S.UPSTREAM_UNPATCHED, _R.OSV_NO_FIX_KNOWN, None, None),
    }
    advisory = _advisory(
        _range(("introduced", "0"), ("fixed", "1.2.5")),
        _range(("introduced", "2.0.0"), ("fixed", "3.0.0")),
        _range(("introduced", "4.0.0")),
    )
    for installed, expected in cases.items():
        result = _classify(_facts(installed=installed), advisory)
        assert (
            result.state,
            result.reason,
            result.fixed_version,
            result.upgrade_target,
        ) == expected


def test_the_rationale_carries_the_evidence():
    result = _classify(_facts(), _SIMPLE)
    assert result.describe() == (
        "lifecycle PATCH_AVAILABLE: OSV fix on the same major release is"
        " newer than the installed version (fix"
        " 1.2.5); OSV GHSA-2099-aaaa-0001"
        " (range: introduced 0, fixed 1.2.5); ceiling not computed: registry"
        " data not downloaded"
    )
    later = _classify(
        _facts(installed="2.0.0"),
        _advisory(_range(("introduced", "0"), ("fixed", "3.0.0"))),
    )
    assert later.describe() == (
        "lifecycle MAJOR_UPGRADE_REQUIRED: OSV lists a fix only on a later"
        " major release (upgrade to 3.0.0); OSV"
        " GHSA-2099-aaaa-0001"
        " (range: introduced 0, fixed 3.0.0); ceiling not computed: registry"
        " data not downloaded"
    )


def test_a_ghsa_only_finding_is_matched_by_its_own_id():
    result = _classify(_facts(advisory="GHSA-2099-aaaa-0001"), _SIMPLE)
    assert result.state == _S.PATCH_AVAILABLE


def test_stage1_gates_and_missing_data_name_their_reason():
    assert _classify(_facts(advisory=None), _SIMPLE).reason == _R.NO_CVE
    assert (
        _classify(_facts(installed="junk"), _SIMPLE).reason
        == _R.UNREADABLE_VERSION
    )
    assert _classify(_facts(installed=None), _SIMPLE).reason == (
        _R.UNREADABLE_VERSION
    )
    assert _classify(_facts(advisory="CVE-2099-7"), _SIMPLE).reason == (
        _R.OSV_NOT_LISTED
    )
    assert _classify(_facts(package=None), _SIMPLE).reason == _R.OSV_NOT_LISTED
    assert _classify(_facts()).reason == _R.OSV_NOT_LISTED
    unusable = _classify(
        _facts(), _advisory(_range(("introduced", "0"), ("fixed", "x.y")))
    )
    assert (unusable.state, unusable.reason, unusable.evidence) == (
        _S.UNKNOWN,
        _R.OSV_UNUSABLE,
        None,
    )


@pytest.mark.parametrize("ecosystem", sorted(lifecycle.OSV_NOT_DOWNLOADED))
def test_each_ecosystem_not_downloaded_names_itself(ecosystem):
    result = _classify(
        _facts(ecosystem=ecosystem, installed="1.0.0"), given=False
    )
    assert result.state == _S.UNKNOWN
    assert result.reason == lifecycle.OSV_NOT_DOWNLOADED[ecosystem]
    name = {"cargo": "cargo"}.get(ecosystem.value, ecosystem.value)
    assert result.reason.value == (
        f"OSV data for {name} not downloaded (sync-feeds --osv {name})"
    )


def test_every_new_reason_has_distinct_text():
    values = [reason.value for reason in _R]
    assert len(values) == len(set(values))


# --- end to end: Trivy report, OSV snapshots, evaluate -----------------------


def _osv_zip(ecosystem, *records_):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for record in records_:
            osv_id = record["id"]
            archive.writestr(
                f"{osv_id}.json",
                json.dumps(
                    {
                        "modified": "2099-01-02T03:04:05Z",
                        **record,
                        "affected": [
                            {
                                "package": {
                                    "ecosystem": ecosystem,
                                    "name": name,
                                },
                                "ranges": [
                                    {
                                        "type": kind,
                                        "events": [{k: v} for k, v in events],
                                    }
                                ],
                            }
                            for name, kind, events in record["affected"]
                        ],
                    }
                ),
            )
    return buffer.getvalue()


_PYPI_ZIP = _osv_zip(
    "PyPI",
    {
        "id": "GHSA-2099-pypi-0001",
        "aliases": [_CVE],
        "affected": [
            ("PyYAML", "ECOSYSTEM", [("introduced", "0"), ("fixed", "5.4")]),
        ],
    },
    {
        "id": "PYSEC-2099-2",
        "aliases": ["CVE-2099-0002"],
        "affected": [
            (
                "example-web",
                "ECOSYSTEM",
                [("introduced", "0"), ("fixed", "2.0.1")],
            ),
        ],
    },
)
_NPM_ZIP = _osv_zip(
    "npm",
    {
        "id": "GHSA-2099-npm0-0003",
        "aliases": [],
        "affected": [
            (
                "example-parse",
                "SEMVER",
                [
                    ("introduced", "0"),
                    ("fixed", "1.4.2"),
                    ("introduced", "2.0.0"),
                    ("fixed", "2.1.0"),
                ],
            ),
        ],
    },
)


def _trivy(results):
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "registry.example.test/team/web:1",
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": "debian", "Name": "12.7"}},
            "Results": results,
        }
    ).encode()


def _vulnerability(advisory, name, installed):
    return {
        "VulnerabilityID": advisory,
        "PkgName": name,
        "InstalledVersion": installed,
        "Severity": "HIGH",
    }


_REPORT = _trivy(
    [
        {
            "Class": "lang-pkgs",
            "Type": "python-pkg",
            "Vulnerabilities": [
                _vulnerability(_CVE, "pyyaml", "5.3.1"),
                _vulnerability(
                    "CVE-2099-0002", "example_web", "2.0.1"
                ),  # Normalised to example-web.
            ],
        },
        {
            "Class": "lang-pkgs",
            "Type": "node-pkg",
            "Vulnerabilities": [
                _vulnerability("GHSA-2099-npm0-0003", "example-parse", "1.3.0"),
            ],
        },
        {
            "Class": "lang-pkgs",
            "Type": "gomod",
            "Vulnerabilities": [
                _vulnerability("CVE-2099-0004", "example.test/mod", "v1.0.0"),
            ],
        },
    ]
)


def _rows(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    return sorted(
        (row.package_key, row.lifecycle_state, row.rationale.split("; ")[-1])
        for row in result.rows
    )


def test_language_findings_online_then_offline(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "trivy.json"
    path.write_bytes(_REPORT)
    ingest_service.ingest_file(con, path, now=_T0)
    network = feed_fakes.Fetcher()
    network.overrides["osv-vulnerabilities/PyPI/all.zip"] = _PYPI_ZIP
    network.overrides["osv-vulnerabilities/npm/all.zip"] = _NPM_ZIP
    feed_service.sync_feeds(
        con,
        directory,
        now=_T0,
        fetcher=network,
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        osv_feeds=[enums.FeedName.OSV_PYPI, enums.FeedName.OSV_NPM],
    )
    online = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    states = {
        row.package_key: (row.lifecycle_state, row.rationale)
        for row in online.rows
    }
    assert states["pyyaml"][0] == _S.PATCH_AVAILABLE
    assert states["pyyaml"][1].endswith(
        "lifecycle PATCH_AVAILABLE: OSV fix on the same major release is"
        " newer than the installed version (fix 5.4);"
        " OSV GHSA-2099-pypi-0001"
        " (range: introduced 0, fixed 5.4); ceiling not computed: registry"
        " data not downloaded"
    )
    # One version per package (V4-D2).
    targets = {
        row.package_key: (
            row.installed_version,
            row.package_target,
            row.package_target_reason,
        )
        for row in online.rows
    }
    assert targets["pyyaml"] == (
        "5.3.1",
        "5.4",
        "clears its one open advisory (advisory fix; registry not checked)",
    )
    assert targets["example-web"][1:] == (None, None)
    assert states["example-web"][0] == _S.SCANNER_FALSE_POSITIVE
    assert states["example-parse"][0] == _S.PATCH_AVAILABLE
    assert "(fix 1.4.2)" in states["example-parse"][1]
    assert states["example.test/mod"][0] == _S.UNKNOWN
    assert states["example.test/mod"][1].endswith(
        _R.OSV_NOT_DOWNLOADED_GO.value
    )
    # The snapshots read are recorded with the run.
    osv_ids = [i for i in online.run.feed_snapshot_ids if i.startswith("osv_")]
    assert sorted(osv_ids) == [
        "osv_npm-20990115T000000Z",
        "osv_pypi-20990115T000000Z",
    ]
    # The fix is part of the grouping key.
    keys = {
        d.remediation_key
        for d in online.decisions
        if d.lifecycle_state == _S.PATCH_AVAILABLE
    }
    assert keys == {
        "unknown:application_dependency:pyyaml:5.4",
        "unknown:application_dependency:example-parse:1.4.2",
    }
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con,
        directory,
        now=_NOW,
        offline=True,
        fetcher=silent,
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
    )
    assert not silent.calls
    assert _rows(con, directory) == sorted(
        (
            row.package_key,
            row.lifecycle_state,
            row.rationale.split("; ")[-1],
        )
        for row in online.rows
    )
    con.close()


def test_a_git_only_advisory_from_the_snapshot_is_unknown(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "trivy.json"
    path.write_bytes(
        _trivy(
            [
                {
                    "Class": "lang-pkgs",
                    "Type": "python-pkg",
                    "Vulnerabilities": [
                        _vulnerability("CVE-2099-0005", "example-git", "1.0")
                    ],
                }
            ]
        )
    )
    ingest_service.ingest_file(con, path, now=_T0)
    network = feed_fakes.Fetcher()
    network.overrides["osv-vulnerabilities/PyPI/all.zip"] = _osv_zip(
        "PyPI",
        {
            "id": "PYSEC-2099-5",
            "aliases": ["CVE-2099-0005"],
            "affected": [
                (
                    "example-git",
                    "GIT",
                    [("introduced", "0"), ("fixed", "a" * 40)],
                )
            ],
        },
    )
    feed_service.sync_feeds(
        con,
        directory,
        now=_T0,
        fetcher=network,
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        osv_feeds=[enums.FeedName.OSV_PYPI],
    )
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    (row,) = result.rows
    assert row.lifecycle_state == _S.UNKNOWN
    assert row.rationale == (
        "rule 15: No EPSS, CVSS < 7.0 or none; action UNSCORED x UNKNOWN ->"
        " TRIAGE_REVIEW; lifecycle UNKNOWN: OSV advisory gives no version"
        " range to check (only a commit range, a range with no introduced"
        " version, or none); OSV PYSEC-2099-5"
    )
    con.close()


def test_without_osv_every_language_finding_says_not_downloaded(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "trivy.json"
    path.write_bytes(_REPORT)
    ingest_service.ingest_file(con, path, now=_T0)
    feed_service.sync_feeds(
        con,
        directory,
        now=_T0,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
    )
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    reasons = {row.package_key: row.rationale for row in result.rows}
    expected = {
        "example-parse": _R.OSV_NOT_DOWNLOADED_NPM,
        "example.test/mod": _R.OSV_NOT_DOWNLOADED_GO,
        "example-web": _R.OSV_NOT_DOWNLOADED_PYPI,
        "pyyaml": _R.OSV_NOT_DOWNLOADED_PYPI,
    }
    assert set(reasons) == set(expected)
    for package, reason in expected.items():
        assert reasons[package].endswith(f"lifecycle UNKNOWN: {reason.value}")
    assert not any(i.startswith("osv_") for i in result.run.feed_snapshot_ids)
    con.close()


@pytest.mark.parametrize(
    ("fixed", "target", "expected"),
    [
        ("0:1.1.1k-12.el8", None, "1.1.1k-12.el8"),
        ("1:2.36-9", None, "2.36-9"),
        ("2.36-9+deb12u6", None, "2.36-9+deb12u6"),
        ("3.3.5-r0", None, "3.3.5-r0"),
        ("1.2.5", None, "1.2.5"),
        (None, "3.0.0", "3.0.0"),
        (None, None, None),
    ],
)
def test_the_key_keeps_a_fix_that_has_no_epoch(fixed, target, expected):
    # A fix with no `epoch:` used to become empty, and the key said "none".
    result = lifecycle.Result(
        _S.PATCH_AVAILABLE,
        _R.OSV_FIX_AVAILABLE,
        fixed_version=fixed,
        upgrade_target=target,
    )
    assert evaluation._fix_target(result) == expected  # pylint: disable=protected-access


def test_a_finding_with_no_package_name_is_not_called_not_downloaded():
    # Its snapshot is not loaded (no name to look up), but that is not
    # "not downloaded": Stage 1 says no advisory is listed for it.
    feeds = types.SimpleNamespace(osv={}, registry={}, installed={})
    nameless = types.SimpleNamespace(
        package_ecosystem=_E.PYPI, package_name=None
    )
    found = evaluate_service._osv_advisories(  # pylint: disable=protected-access
        nameless, feeds
    )
    assert found == lifecycle.Osv()
    assert _classify(_facts(package=None), given=True).reason == (
        _R.OSV_NOT_LISTED
    )
    named = types.SimpleNamespace(
        package_ecosystem=_E.PYPI, package_name="x", asset_id="repo:x"
    )
    assert evaluate_service._osv_advisories(  # pylint: disable=protected-access
        named, feeds
    ) == lifecycle.Osv(
        missing=_R.OSV_NOT_DOWNLOADED_PYPI,
        published_missing=ceiling.Missing.NOT_DOWNLOADED,
    )


# --- a final release over a pre-release -------------------------------------

_PRE_RELEASES = [
    (_E.PYPI, "1.0", "1.1rc1", "1.1"),
    (_E.NPM, "1.0.0", "1.1.0-rc.1", "1.1.0"),
    (_E.CARGO, "1.0.0", "1.1.0-rc.1", "1.1.0"),
    (_E.GO, "v1.0.0", "v1.1.0-rc.1", "v1.1.0"),
    (_E.MAVEN, "1.0", "1.1-rc1", "1.1"),
]


@pytest.mark.parametrize(
    ("ecosystem", "installed", "pre", "final"), _PRE_RELEASES
)
def test_a_final_release_is_the_fix_over_a_pre_release(
    ecosystem, installed, pre, final
):
    advisory = _advisory(
        _range(("introduced", "0"), ("fixed", pre), ("fixed", final))
    )
    found = _assess(installed, advisory, ecosystem=ecosystem)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, final)


@pytest.mark.parametrize(
    ("ecosystem", "installed", "pre"),
    [(e, i, p) for e, i, p, _ in _PRE_RELEASES],
)
def test_a_pre_release_is_the_fix_when_no_final_release_is(
    ecosystem, installed, pre
):
    advisory = _advisory(_range(("introduced", "0"), ("fixed", pre)))
    found = _assess(installed, advisory, ecosystem=ecosystem)
    assert (found.outcome, found.fix) == (_O.FIX_SAME_MAJOR, pre)


def test_a_final_release_on_a_later_major_beats_a_pre_release_on_the_branch():
    advisory = _advisory(
        _range(("introduced", "0"), ("fixed", "1.1.0-rc.1"), ("fixed", "2.0.0"))
    )
    found = _assess("1.0.0", advisory)
    assert (found.outcome, found.fix) == (_O.FIX_LATER_MAJOR, "2.0.0")


@pytest.mark.parametrize(
    ("version", "branch"),
    [
        ("0.4-beta", (0, 4)),  # [0, 4, [beta]]: the minor is 4
        ("1.0-alpha", (1,)),  # [1, [alpha]]: a qualifier, not a minor
        ("0-1", None),  # Maven drops the leading 0: [[1]]
        ("0-beta", None),
        ("0-SNAPSHOT", None),
    ],
)
def test_the_maven_branch_of_a_qualifier_or_a_normalised_away_zero(
    version, branch
):
    assert osv._maven_branch(version) == branch  # pylint: disable=W0212


def test_a_maven_fix_with_no_branch_is_a_later_major_release():
    advisory = _advisory(_range(("introduced", "0"), ("fixed", "0-1")))
    found = _assess("0.0", advisory, ecosystem=_E.MAVEN)
    assert (found.outcome, found.fix) == (_O.FIX_LATER_MAJOR, "0-1")
