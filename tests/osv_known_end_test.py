"""GitHub's `last_known_affected_version_range` ends an open range (V4-D80).

GitHub writes the field in `database_specific` when a package stopped
holding the vulnerable code but never got a fix: the range is
`introduced` only, and the field says `< 1.3.0`. Without it, every later
version would look affected. Synthetic advisories only.
"""

import dataclasses
import uuid

import pytest

from patchtrain.domain import enums
from patchtrain.domain import osv_record
from patchtrain.domain import records
from patchtrain.policy import ceiling
from patchtrain.policy import lifecycle
from patchtrain.policy import osv
from patchtrain.services import evaluate
from patchtrain.services import report as report_service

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


def _classify(
    installed,
    versions=None,
    *,
    document=None,
    ecosystem=_E.GO,
    name="Go",
    scanner_fixes=None,
):
    advisory = osv_record.read(
        document or _document([{"introduced": "1.0.0-RC1"}]), name
    )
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
        ecosystem=ecosystem,
        cve_id=_CVE,
        package=_PKG,
        arch="",
        installed=installed,
        os=records.AssetOs(),
        advisory_id=_CVE,
        scanner_fixes=scanner_fixes,
    )
    return lifecycle.classify(
        facts, lifecycle.RedHat(), {}, "2099-01-02", osv_data=data
    )


_PAST = (
    f"{_ID} (range: introduced 1.0.0-RC1, no fix; last known affected"
    " < 1.3.0)"
)


def test_a_version_past_the_known_end_stays_visible_as_likely_not_affected():
    result = _classify("v1.47.0")

    assert result.state == _S.UNKNOWN
    assert result.reason == _R.OSV_PAST_KNOWN_END
    assert result.evidence == _PAST


def test_past_the_known_end_the_scanners_fix_is_the_target_with_the_range():
    result = _classify("v1.47.0", scanner_fixes="1.48.0")

    assert result.state == _S.PATCH_AVAILABLE
    assert result.reason == _R.SCANNER_FIX_AVAILABLE
    assert result.fixed_version == "v1.48.0"
    assert result.evidence == _PAST
    assert result.scanner_note == (
        "scanner fixed versions v1.48.0, in place of: "
        + _R.OSV_PAST_KNOWN_END.value
    )


def test_a_wrong_known_end_never_hides_the_last_release():
    # Shaped like GHSA-ghq7-85hp-fh76: GitHub writes `< 10.0.3.503` for a
    # Jenkins plugin, the vendor says 10.0.3.503 and earlier are affected,
    # and no release fixes it. The last release must stay visible.
    document = {
        "id": _ID,
        "aliases": [_CVE],
        "modified": "2099-01-01T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "Maven", "name": "org.example:plugin"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}
                ],
                "database_specific": {
                    "last_known_affected_version_range": "< 10.0.3.503"
                },
            }
        ],
    }

    result = _classify(
        "10.0.3.503", document=document, ecosystem=_E.MAVEN, name="Maven"
    )

    assert result.state == _S.UNKNOWN
    assert result.reason == _R.OSV_PAST_KNOWN_END
    assert result.evidence == (
        f"{_ID} (range: introduced 0, no fix; last known affected"
        " < 10.0.3.503)"
    )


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


with_likely_unaffected = evaluate._with_likely_unaffected  # pylint: disable=protected-access


def _past_end_decision(rationale, **changes):
    decision = records.DecisionRecord(
        decision_id="d1",
        run_id="run-1",
        finding_id=uuid.UUID(int=1),
        evaluated_env=enums.Environment.UNKNOWN,
        evaluated_exposure=enums.Exposure.UNKNOWN,
        evaluated_owner="unknown",
        evaluated_kev=False,
        evaluated_epss=None,
        evaluated_cvss=None,
        decided_on_unknown_context=True,
        asset_eol_warning=False,
        lifecycle_state=_S.UNKNOWN,
        priority_tier=enums.PriorityTier.TRACK,
        priority_rule=11,
        primary_queue=enums.PrimaryQueue.TRIAGE_REVIEW,
        requires_compensating_control=False,
        remediation_key="k",
        rationale=rationale,
        evaluated_installed_version="v1.47.0",
    )
    return dataclasses.replace(decision, **changes)


def test_a_likely_unaffected_package_with_no_target_gives_why_in_the_plan():
    why = f"{_R.OSV_PAST_KNOWN_END.value}; OSV {_PAST}"

    (found,) = with_likely_unaffected(
        [_past_end_decision(f"rule 11 -> TRACK; {why}")]
    )

    assert found.package_target_reason == why


@pytest.mark.parametrize(
    "rationale, changes",
    [
        ("rule 11 -> TRACK; no fixed version is known", {}),
        (f"rule 11; {_R.OSV_PAST_KNOWN_END.value}", {"package_target": "v2"}),
        (
            f"rule 11; {_R.OSV_PAST_KNOWN_END.value}",
            {"package_target_reason": "set elsewhere"},
        ),
    ],
    ids=["other reason", "has a target", "has a reason"],
)
def test_other_decisions_keep_their_target_reason(rationale, changes):
    decision = _past_end_decision(rationale, **changes)

    assert with_likely_unaffected([decision]) == [decision]


def test_inside_the_known_end_later_versions_are_only_likely_not_affected():
    result = _classify("v1.2.0")

    assert result.reason == _R.OSV_NO_FIX_KNOWN_END
    assert result.reason.value == (
        "OSV lists no fixed version above the installed version; later"
        " versions are likely not affected, according to GitHub's last known"
        " affected version"
    )


@pytest.mark.parametrize(
    "evidence, expected",
    [
        (_PAST, (_ID, "< 1.3.0")),
        (
            "rule 11 -> TRACK; likely not affected: x; OSV GHSA-aaaa-bbbb-cccc,"
            " PYSEC-2099-1 (range of PYSEC-2099-1: introduced 0, no fix; last"
            " known affected <= 2.0)",
            ("PYSEC-2099-1", "<= 2.0"),
        ),
        (
            f"{_ID} (range: introduced 1.0.0-RC1, last known affected < 1.3.0)",
            None,
        ),
        ("installed version is outside every OSV affected range", None),
    ],
    ids=["one advisory", "several advisories", "inside the end", "other"],
)
def test_the_advisory_and_end_are_read_from_the_evidence(evidence, expected):
    assert osv.past_known_end(evidence) == expected


def _report_row(state, rationale):
    return records.ReportRow(
        finding_id=uuid.UUID(int=1),
        priority_tier=enums.PriorityTier.TRACK,
        priority_rule=11,
        advisory_id=_CVE,
        title=None,
        asset_id="a",
        package_key=_PKG,
        kev=False,
        epss=None,
        cvss=None,
        lifecycle_state=state,
        rationale=rationale,
    )


@pytest.mark.parametrize(
    "state, rationale, expected",
    [
        (
            _S.UNKNOWN,
            f"rule 11 -> TRACK; {_R.OSV_PAST_KNOWN_END.value}; OSV {_PAST}",
            {"advisory": _ID, "last_known_affected": "< 1.3.0"},
        ),
        (
            _S.PATCH_AVAILABLE,
            f"rule 11; x; OSV {_PAST}; scanner fixed versions v1.48.0, in"
            f" place of: {_R.OSV_PAST_KNOWN_END.value}",
            None,
        ),
        (_S.UNKNOWN, f"rule 11; {_R.OSV_NOT_LISTED.value}", None),
        (_S.UNKNOWN, f"rule 11; {_R.OSV_PAST_KNOWN_END.value}", None),
    ],
    ids=["past the end", "scanner fix is the target", "other", "no evidence"],
)
def test_the_report_marks_only_a_likely_not_affected_finding(
    state, rationale, expected
):
    row = _report_row(state, rationale)

    assert report_service.likely_not_affected(row) == expected


def test_a_version_listed_by_name_with_no_fix_is_not_called_the_last():
    document = _document([{"introduced": "9.0.0"}], known=None)
    document["affected"][0]["versions"] = ["v1.2.0"]

    result = _classify("v1.2.0", document=document)

    assert (result.state, result.reason) == (
        _S.UPSTREAM_UNPATCHED,
        _R.OSV_NO_FIX_LISTED,
    )
    assert result.reason.value == (
        "OSV lists the installed version as affected by name and gives no"
        " fixed version: no fixed version is known"
    )
