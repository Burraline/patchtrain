"""GitHub's `last_known_affected_version_range` ends an open range (V4-D80).

GitHub writes the field in `database_specific` when a package stopped
holding the vulnerable code but never got a fix: the range is
`introduced` only, and the field says `< 1.3.0`. Without it, every later
version would look affected. Synthetic advisories only.
"""

import pytest

from patchtrain.domain import enums
from patchtrain.domain import osv_record
from patchtrain.domain import records
from patchtrain.policy import ceiling
from patchtrain.policy import lifecycle
from patchtrain.policy import osv

_ID = "GHSA-2099-aaaa-0040"
_CVE = "CVE-2099-0040"
_PKG = "example.test/otlp/trace"
_E = enums.PackageEcosystem
_S = enums.LifecycleState
_R = enums.LifecycleReason


def _document(events, known="< 1.3.0", extra=None):
    specific = {"source": "https://example.test/advisory.json"}
    if known is not None:
        specific["last_known_affected_version_range"] = known
    return {
        "id": _ID,
        "aliases": [_CVE],
        "modified": "2099-01-01T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "Go", "name": _PKG},
                "ranges": [
                    {"type": "SEMVER", "events": events},
                    *(extra or []),
                ],
                "database_specific": specific,
            }
        ],
    }


def _ranges(document):
    advisory = osv_record.read(document, "Go")
    assert advisory is not None
    return advisory.affected[0].ranges


def test_a_range_with_no_end_ends_at_the_known_end():
    found = _ranges(_document([{"introduced": "1.0.0-RC1"}]))

    assert found == (
        osv_record.Range(
            "SEMVER",
            (("introduced", "1.0.0-RC1"), ("limit", "1.3.0")),
            "< 1.3.0",
        ),
    )


def test_an_inclusive_known_end_is_a_last_affected_event():
    found = _ranges(_document([{"introduced": "0"}], known="<= 2.4.1"))

    assert found[0].events == (("introduced", "0"), ("last_affected", "2.4.1"))
    assert found[0].known_end == "<= 2.4.1"


@pytest.mark.parametrize(
    "end", [{"fixed": "1.5.0"}, {"last_affected": "1.5.0"}, {"limit": "1.5.0"}]
)
def test_a_range_with_its_own_end_is_never_shortened(end):
    events = [{"introduced": "1.0.0"}, end]

    found = _ranges(_document(events, known="< 1.1.0"))

    assert found == (
        osv_record.Range("SEMVER", (("introduced", "1.0.0"), *end.items())),
    )


def test_only_the_open_range_of_several_is_ended():
    found = _ranges(
        _document(
            [{"introduced": "2.0.0"}],
            extra=[
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "0.9.0"}],
                }
            ],
        )
    )

    assert [r.known_end for r in found] == ["< 1.3.0", ""]
    assert found[1].events == (("introduced", "0"), ("fixed", "0.9.0"))


@pytest.mark.parametrize(
    "known",
    [None, "", ">= 1.3.0", "< 1.3.0, >= 2.0.0", "1.3.0", "<", 13, ["< 1.3.0"]],
)
def test_a_missing_or_unreadable_field_changes_nothing(known):
    found = _ranges(_document([{"introduced": "1.0.0"}], known=known))

    assert found == (osv_record.Range("SEMVER", (("introduced", "1.0.0"),)),)


def _classify(installed, versions=None):
    advisory = osv_record.read(_document([{"introduced": "1.0.0-RC1"}]), "Go")
    assert advisory is not None
    data = lifecycle.Osv(
        tuple(
            osv.Advisory(
                advisory.osv_id,
                advisory.aliases,
                tuple(osv.Range(r.events, r.known_end) for r in a.ranges),
                a.versions,
            )
            for a in advisory.affected
        ),
        None,
        published=(
            ceiling.Published(tuple(versions), frozenset(), "snap-1")
            if versions is not None
            else None
        ),
        published_missing=(
            None if versions is not None else ceiling.Missing.NOT_DOWNLOADED
        ),
    )
    facts = lifecycle.Facts(
        ecosystem=_E.GO,
        cve_id=_CVE,
        package=_PKG,
        arch="",
        installed=installed,
        os=records.AssetOs(),
        advisory_id=_CVE,
    )
    return lifecycle.classify(
        facts, lifecycle.RedHat(), {}, "2099-01-02", osv_data=data
    )


def test_a_version_past_the_known_end_is_outside_the_range_and_says_why():
    result = _classify("v1.47.0")

    assert result.state == _S.SCANNER_FALSE_POSITIVE
    assert result.reason == _R.OSV_NOT_IN_RANGE
    assert result.evidence == f"{_ID} (last known affected < 1.3.0)"


def test_a_version_before_the_known_end_is_affected_with_no_advised_fix():
    result = _classify("v1.2.0")

    assert result.state == _S.UPSTREAM_UNPATCHED
    assert result.evidence == (
        f"{_ID} (range: introduced 1.0.0-RC1, last known affected < 1.3.0)"
    )


def test_the_first_published_release_past_the_known_end_is_the_way_out():
    result = _classify("v1.2.0", ["v1.2.0", "v1.2.1", "v1.3.0", "v1.4.0"])

    assert result.state == _S.PATCH_AVAILABLE
    assert result.min_safe_version == "v1.3.0"


def test_the_span_ends_before_the_known_end():
    advisory = osv.Advisory(
        _ID,
        (_CVE,),
        (osv.Range((("introduced", "1.0.0"), ("limit", "1.3.0")), "< 1.3.0"),),
    )

    assert osv.advisory_span(_E.GO, advisory) == [
        ("1.0.0", True, "1.3.0", False)
    ]


@pytest.mark.parametrize("end", ["1.0.0", "0.9.0", "not.a.version!"])
def test_an_end_that_is_unreadable_or_not_above_the_start_is_dropped(end):
    advisory = osv.Advisory(
        _ID,
        (_CVE,),
        (osv.Range((("introduced", "1.0.0"), ("limit", end)), f"< {end}"),),
    )

    assert osv.advisory_span(_E.GO, advisory) == [("1.0.0", True, None, True)]
    assessed = osv.assess(_E.GO, "v1.47.0", [advisory])
    assert assessed.outcome == osv.Outcome.NO_FIX
    assert assessed.evidence == f"{_ID} (range: introduced 1.0.0)"


def test_an_unreadable_end_after_introduced_zero_is_dropped():
    # Cargo reads three-part versions only; `0.3` is compared with `0`
    # without being parsed, so it must be checked on its own.
    advisory = osv.Advisory(
        _ID,
        (_CVE,),
        (osv.Range((("introduced", "0"), ("limit", "0.3")), "< 0.3"),),
    )

    assert osv.advisory_span(_E.CARGO, advisory) == [(None, True, None, True)]
    assessed = osv.assess(_E.CARGO, "0.4.0", [advisory])
    assert assessed.outcome == osv.Outcome.NO_FIX
    assert assessed.evidence == f"{_ID} (range: introduced 0)"
