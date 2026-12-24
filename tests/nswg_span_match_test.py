"""Reading an NSWG-ECO finding by package, affected span and fix.

V4-D21 (c): a Node Security WG record with no CVE and no single fix is the
same advisory as an OSV advisory of the same package whose affected ranges
equal the record's `vulnerable_versions` and whose fixed versions equal its
`patched_versions` ranges, and only when the installed version is inside.
"""

import pytest

from patchtrain.domain import enums
from patchtrain.domain import nswg_spans
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.policy import osv

_E = enums.PackageEcosystem
_S = enums.LifecycleState
_R = enums.LifecycleReason
_TODAY = "2026-12-17"


def _advisory(*ranges, osv_id="GHSA-2099-span-0001", versions=()):
    return osv.Advisory(
        osv_id,
        ("CVE-2099-0270",),
        tuple(osv.Range(tuple(events)) for events in ranges),
        tuple(versions),
    )


def test_an_advisory_span_is_its_introduced_and_closing_events():
    span = osv.advisory_span(
        _E.NPM,
        _advisory(
            [("introduced", "0"), ("fixed", "1.0.2")],
            [("introduced", "2.0.0"), ("last_affected", "2.3.1")],
        ),
    )
    assert span == [
        (None, True, "1.0.2", False),
        ("2.0.0", True, "2.3.1", True),
    ]


def test_an_advisory_that_starts_at_zero_point_zero_starts_at_the_lowest():
    assert osv.advisory_span(_E.NPM, _advisory([("introduced", "0.0.0")])) == [
        (None, True, None, True)
    ]


def test_the_records_all_versions_idiom_matches_an_open_advisory():
    open_advisory = _advisory([("introduced", "0")])
    assert _match([open_advisory], "4.0.0", "<=99.999.99999", "<0.0.0") == [
        open_advisory
    ]


def test_an_open_ended_advisory_has_no_upper_end():
    assert osv.advisory_span(_E.NPM, _advisory([("introduced", "1.2.0")])) == [
        ("1.2.0", True, None, True)
    ]


@pytest.mark.parametrize(
    "advisory",
    [
        _advisory(versions=["1.0.0"]),
        _advisory(),
        _advisory([("introduced", "0"), ("fixed", "not a version")]),
    ],
)
def test_an_advisory_that_lists_versions_or_is_unreadable_has_no_span(
    advisory,
):
    assert osv.advisory_span(_E.NPM, advisory) is None


_UNPATCHED = _advisory([("introduced", "0"), ("last_affected", "1.0.1")])


def _match(advisories, installed, vulnerable, patched):
    return osv.matching_span(_E.NPM, advisories, installed, vulnerable, patched)


def test_an_unpatched_record_matches_the_advisory_with_the_same_span():
    assert _match([_UNPATCHED], "0.9.0", "<=1.0.1", "<0.0.0") == [_UNPATCHED]
    assert _match([_UNPATCHED], "1.0.1", "<= 1.0.1", "") == [_UNPATCHED]


@pytest.mark.parametrize(
    ("installed", "vulnerable", "patched"),
    [
        ("0.9.0", "<1.0.1", "<0.0.0"),  # the span ends elsewhere
        ("0.9.0", "<=1.0.2", "<0.0.0"),
        ("0.9.0", ">=0.5.0 <=1.0.1", "<0.0.0"),  # it starts elsewhere
        ("1.0.2", "<=1.0.1", "<0.0.0"),  # not inside the span
        ("0.9.0", "<=1.0.1", ">=1.0.2"),  # the record names a fix, OSV none
        ("0.9.0", "^1.0.0", "<0.0.0"),  # not read
        ("not a version", "<=1.0.1", "<0.0.0"),
    ],
)
def test_a_different_span_or_a_version_outside_it_does_not_match(
    installed, vulnerable, patched
):
    assert not _match([_UNPATCHED], installed, vulnerable, patched)


def test_a_patched_record_needs_the_same_fixes():
    advisory = _advisory(
        [("introduced", "0"), ("fixed", "1.5.0")],
        [("introduced", "2.0.0"), ("fixed", "2.2.0")],
    )
    vulnerable = "<1.5.0 || >=2.0.0 <2.2.0"
    assert _match([advisory], "1.0.0", vulnerable, ">=1.5.0 <2.0.0 || >=2.2.0")
    assert not _match([advisory], "1.0.0", vulnerable, ">=1.5.0")
    assert not _match([advisory], "1.0.0", vulnerable, "<0.0.0")


def test_only_the_advisories_with_the_span_are_returned():
    other = _advisory(
        [("introduced", "0"), ("fixed", "3.0.0")], osv_id="GHSA-2099-other"
    )
    assert _match([other, _UNPATCHED], "0.9.0", "<=1.0.1", "<0.0.0") == [
        _UNPATCHED
    ]


def test_the_table_holds_only_readable_ranges():
    assert nswg_spans.NSWG_SPANS
    for module, vulnerable, patched in nswg_spans.NSWG_SPANS.values():
        assert module and vulnerable and len(vulnerable) <= 200
        assert len(patched) <= 200


def _facts(package, installed, advisory):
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


def _an_unpatched_entry():
    for number, (module, vulnerable, patched) in sorted(
        nswg_spans.NSWG_SPANS.items()
    ):
        if (
            vulnerable.startswith("<=")
            and "99.999" not in vulnerable
            and patched in ("<0.0.0", "")
        ):
            return number, module, vulnerable[2:].strip()
    raise AssertionError("no unpatched record with an upper bound")


def test_an_nswg_finding_with_an_equal_span_is_decided_from_that_advisory():
    number, module, last = _an_unpatched_entry()
    advisory = _advisory([("introduced", "0"), ("last_affected", last)])
    result = _classify(
        _facts(module, "0.0.1", f"NSWG-ECO-{number}"), [advisory]
    )
    assert result.state == _S.UPSTREAM_UNPATCHED
    assert f"NSWG-ECO-{number} matched by package and affected range" in (
        result.evidence
    )


def test_an_nswg_finding_with_no_match_says_why_it_is_unknown():
    number, module, _ = _an_unpatched_entry()
    result = _classify(_facts(module, "0.0.1", f"NSWG-ECO-{number}"), [])
    assert (result.state, result.reason) == (
        _S.UNKNOWN,
        _R.NSWG_NOT_MATCHED,
    )
    assert "Node Security WG advisory" in result.reason.value
    assert "not decided from OSV" in result.reason.value


def test_an_nswg_id_not_in_either_table_is_unknown_with_the_same_reason():
    result = _classify(
        _facts("some-module", "1.0.0", "NSWG-ECO-999999"),
        [_advisory([("introduced", "0"), ("fixed", "2.0.0")])],
    )
    assert result.reason == _R.NSWG_NOT_MATCHED


def test_a_plain_osv_miss_keeps_its_own_reason():
    result = _classify(_facts("lib", "1.0.0", "GHSA-2099-none-0001"), [])
    assert result.reason == _R.OSV_NOT_LISTED
