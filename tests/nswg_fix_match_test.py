"""Reading an NSWG-ECO ID by package and fixed version.

Trivy reports an old Node Security WG advisory as `NSWG-ECO-<n>`. When the
Working Group's record names no CVE, the finding is matched to the OSV
advisory of the same package that is fixed in the same version, and only
when that advisory holds the installed version. It is a match on the
package and its fix, not on an ID, and the evidence says so.
"""

import pytest

from patchtrain.domain import enums
from patchtrain.domain import nswg_fixes
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.policy import osv

_E = enums.PackageEcosystem
_S = enums.LifecycleState
_R = enums.LifecycleReason
_TODAY = "2026-12-16"


def _advisory(fixed="0.5.1", introduced="0", osv_id="GHSA-2099-nswg-0001"):
    return osv.Advisory(
        osv_id,
        ("CVE-2099-0408",),
        (osv.Range((("introduced", introduced), ("fixed", fixed))),),
    )


def test_the_table_has_the_example_of_270():
    assert nswg_fixes.NSWG_FIXES[408] == ("deep-extend", "0.5.1")


def test_the_table_holds_only_one_simple_fix_each():
    assert nswg_fixes.NSWG_FIXES
    for module, fixed in nswg_fixes.NSWG_FIXES.values():
        assert (
            module
            and fixed.count(".") == 2
            and fixed.replace(".", "").isdigit()
        )


def test_an_advisory_with_the_same_fix_that_holds_the_version_matches():
    other = _advisory(fixed="0.9.0", osv_id="GHSA-2099-other")
    found = osv.matching_fix(_E.NPM, [other, _advisory()], "0.4.2", "0.5.1")
    assert [a.osv_id for a in found] == ["GHSA-2099-nswg-0001"]


@pytest.mark.parametrize(
    ("installed", "fixed", "introduced"),
    [
        ("0.5.1", "0.5.1", "0"),  # already the fix: not held
        ("0.4.2", "0.5.2", "0"),  # another fix
        ("0.4.2", "0.5.1", "0.4.3"),  # the range starts above it
        ("not a version", "0.5.1", "0"),
    ],
)
def test_no_match_when_the_fix_differs_or_the_version_is_not_held(
    installed, fixed, introduced
):
    advisory = _advisory(fixed=fixed, introduced=introduced)
    assert not osv.matching_fix(_E.NPM, [advisory], installed, "0.5.1")


def _facts(package="deep-extend", installed="0.4.2", advisory="NSWG-ECO-408"):
    return lifecycle.Facts(
        ecosystem=_E.NPM,
        cve_id=None,
        package=package,
        arch="",
        installed=installed,
        os=records.AssetOs(),
        advisory_id=advisory,
    )


def _classify(facts, advisories):
    return lifecycle.classify(
        facts,
        lifecycle.RedHat(),
        {},
        _TODAY,
        osv_data=lifecycle.Osv(tuple(advisories)),
    )


def test_an_nswg_finding_is_decided_from_the_advisory_with_its_fix():
    result = _classify(_facts(), [_advisory()])
    # Below 1.0 a minor bump is a branch change (V2B-D19 c).
    assert (result.state, result.upgrade_target) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        "0.5.1",
    )
    assert "NSWG-ECO-408 matched by package and fixed version 0.5.1" in (
        result.evidence
    )


def test_it_gets_the_same_decision_as_the_cve_finding():
    by_cve = _classify(_facts(advisory="CVE-2099-0408"), [_advisory()])
    by_nswg = _classify(_facts(), [_advisory()])
    assert (by_nswg.state, by_nswg.reason, by_nswg.upgrade_target) == (
        by_cve.state,
        by_cve.reason,
        by_cve.upgrade_target,
    )


@pytest.mark.parametrize(
    "facts",
    [
        _facts(package="other-module"),  # not the module the record names
        _facts(advisory="NSWG-ECO-999999"),  # not in the table
        _facts(installed="0.5.1"),  # the advisory does not hold it
    ],
)
def test_an_nswg_finding_without_a_safe_match_stays_unknown(facts):
    result = _classify(facts, [_advisory()])
    assert (result.state, result.reason) == (
        _S.UNKNOWN,
        _R.NSWG_NOT_MATCHED,
    )


def test_an_nswg_id_outside_npm_is_never_matched_by_fix():
    facts = lifecycle.Facts(
        ecosystem=_E.PYPI,
        cve_id=None,
        package="deep-extend",
        arch="",
        installed="0.4.2",
        os=records.AssetOs(),
        advisory_id="NSWG-ECO-408",
    )
    assert _classify(facts, [_advisory()]).reason == _R.NSWG_NOT_MATCHED
