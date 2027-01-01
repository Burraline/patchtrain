"""A fix is kept beside a finding that is likely not affected (#74).

One package at one version with a fixable finding and one past GitHub's
last known affected version (V4-D80). Synthetic data only.
"""

import dataclasses
import datetime
import uuid

import plan_doc
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import upgrade_plan

_L = records.PackageLocation
_E = enums.PackageEcosystem
_S = enums.LifecycleState
_RUN = records.EvaluationRun(
    run_id="run-plan",
    started_at=datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC),
    rule_version="r1",
    fleet_rules_hash="none",
    included_scan_ids=("scan-1",),
    feed_snapshot_ids=("osv_go-1", "osv_pypi-1"),
)
_LIKELY = (
    enums.LifecycleReason.OSV_PAST_KNOWN_END.value
    + "; OSV GHSA-aaaa-bbbb-cccc (range: introduced 1.0.0, no fix; last"
    " known affected < 1.3.0)"
)
_OTLP = "go.opentelemetry.io/otel/exporters/otlp/otlptrace"
_PIP = "usr/lib/python3/site-packages/pip/_vendor/setuptools-70.3.0.dist-info"
_CASES = {
    "program": (
        _E.GO,
        _OTLP,
        "v1.47.0",
        "v1.48.0",
        (_L("usr/local/bin/trivy", "", "gobinary"),),
    ),
    "bundled": (
        _E.PYPI,
        "setuptools",
        "70.3.0",
        "78.1.1",
        (_L("Python", _PIP),),
    ),
    "own": (_E.PYPI, "requests", "2.31.0", "2.32.4", ()),
}


def _rows(case, likely_first):
    ecosystem, name, installed, target, places = _CASES[case]

    def row(advisory, fix, state, reason):
        return records.ReportRow(
            finding_id=uuid.uuid5(uuid.NAMESPACE_URL, advisory + name),
            priority_tier=enums.PriorityTier.ACT_SOON,
            priority_rule=6,
            advisory_id=advisory,
            title=None,
            asset_id="a",
            package_key=name,
            kev=False,
            epss=None,
            cvss=None,
            installed_version=installed,
            package_target=fix,
            package_target_reason=reason,
            package_ecosystem=ecosystem,
            locations=places,
            lifecycle_state=state,
            min_safe_version=fix,
        )

    rows = [
        row("CVE-2026-162186", None, _S.UNKNOWN, _LIKELY),
        row("CVE-2026-162188", target, _S.PATCH_AVAILABLE, None),
    ]
    return rows if likely_first else rows[::-1]


def _plan(case, likely_first):
    asset = dict(plan_doc.asset("a", "a"), type="container")
    plan = plan_doc.document(
        _RUN, [upgrade_plan.asset_plan(asset, _rows(case, likely_first))]
    )
    plan_doc.validate(plan)
    return plan


_ORDERS = pytest.mark.parametrize(
    "likely_first", [True, False], ids=["likely first", "fix first"]
)


@_ORDERS
@pytest.mark.parametrize("case", sorted(_CASES))
def test_the_package_keeps_its_target_and_names_the_other_finding(
    case, likely_first
):
    (package,) = _plan(case, likely_first)["assets"][0]["packages"]

    assert (package["target"], package["target_reason"]) == (
        _CASES[case][3],
        None,
    )
    assert package["not_cleared"] == [
        {"advisory": "CVE-2026-162186", "reason": _LIKELY}
    ]
    assert package["checks"]["advisories_cleared"] == 1


@_ORDERS
@pytest.mark.parametrize("case", ["program", "bundled"])
def test_the_owners_step_keeps_the_minimum_beside_the_note(case, likely_first):
    (step,) = _plan(case, likely_first)["assets"][0]["owner_steps"]
    _, name, installed, target, _ = _CASES[case]

    (member,) = step["packages"]
    assert (member["minimum"], member["reason"]) == (target, None)
    assert member["not_cleared"] == [
        {"advisory": "CVE-2026-162186", "reason": _LIKELY}
    ]
    assert f"`{name}` {target} or later" in step["step"]
    assert step["step"].endswith(
        f" Not cleared: CVE-2026-162186 of `{name}` {installed} ({_LIKELY})."
    )
    assert "No target for" not in step["step"]


@_ORDERS
def test_the_brief_says_what_the_target_clears_and_what_it_does_not(
    likely_first,
):
    lines = plan_doc.brief_body(_plan("program", likely_first)).splitlines()

    (line,) = [line for line in lines if line.startswith(f"- `{_OTLP}`")]
    assert line == (
        f"- `{_OTLP}` (go): v1.47.0 -> v1.48.0. Clears CVE-2026-162188."
        f" Not cleared: CVE-2026-162186, `{_LIKELY}`. Changed only through"
        " `usr/local/bin/trivy`. In `usr/local/bin/trivy`."
    )
    (owned,) = [line for line in lines if line.startswith("Change through")]
    assert (
        f"built with `{_OTLP}` v1.48.0 or later. Not cleared:"
        f" CVE-2026-162186 of `{_OTLP}` v1.47.0 ({_LIKELY}). Why:"
    ) in owned


@_ORDERS
def test_a_package_changed_alone_is_staged_at_its_target(likely_first):
    (asset,) = _plan("own", likely_first)["assets"]

    moved = [
        (step["package"], step["to"])
        for stage in asset["stages"]
        for step in stage["steps"]
    ]
    assert moved == [("requests", "2.32.4")]


def test_a_package_whose_only_finding_is_likely_keeps_its_reason():
    rows = _rows("program", likely_first=True)[:1]
    asset = dict(plan_doc.asset("a", "a"), type="container")
    plan = plan_doc.document(_RUN, [upgrade_plan.asset_plan(asset, rows)])

    (package,) = plan["assets"][0]["packages"]
    assert (package["target"], package["target_reason"]) == (None, _LIKELY)
    assert package["not_cleared"] == []


def test_two_versions_with_one_minimum_are_named_once_in_the_step():
    older = [
        dataclasses.replace(row, installed_version="v1.2.0")
        for row in _rows("program", likely_first=False)[:1]
    ]
    rows = _rows("program", likely_first=True) + older
    asset = dict(plan_doc.asset("a", "a"), type="container")
    plan = plan_doc.document(_RUN, [upgrade_plan.asset_plan(asset, rows)])

    (step,) = plan["assets"][0]["owner_steps"]
    assert step["step"].startswith(
        f"Get a release of `usr/local/bin/trivy` built with `{_OTLP}` v1.48.0"
        " or later. Not cleared:"
    )
