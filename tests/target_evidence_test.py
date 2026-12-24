"""Tests for what a package target has checked and what set it."""

# pylint: disable=missing-function-docstring

import dataclasses
import json
import plan_doc

from package_target_test import _advisory
from package_target_test import _decision
from package_target_test import _spring
from package_target_test import _train_data
from upgrade_plan_test import _RUN

from upgrade_plan_test import _row

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import osv
from patchtrain.policy import upgrade_plan
from patchtrain.services import evaluate
from patchtrain.store import runs

_E = enums.PackageEcosystem
_EVERY = ["5.3.39", "6.2.3", "6.2.19", "7.0.9"]


def _spring_like():
    """spring-web: 6.2.0 to 6.2.19 is affected, so 7.0.9 is the target."""
    return [
        [
            _advisory("GHSA-old", [("introduced", "0"), ("fixed", "5.3.40")]),
            _advisory(
                "GHSA-six",
                [("introduced", "5.0.0"), ("fixed", "5.3.40")],
                [("introduced", "6.2.0"), ("fixed", "7.0.9")],
                [("introduced", "7.0.0"), ("fixed", "7.0.9")],
            ),
        ]
    ]


def _plan(rows):
    return plan_doc.document(_RUN, [plan_doc.asset_plan("a", "app", rows)])


def test_the_advisory_that_holds_the_next_lower_release_is_named():
    found = osv.package_target(_E.MAVEN, "5.3.39", _spring_like(), [], _EVERY)

    assert found.version == "7.0.9"
    assert found.evidence == records.TargetEvidence(
        set_by=("GHSA-six",), registry_checked=True
    )


def test_a_floor_above_a_clean_release_is_named_as_the_floor():
    fixed = _advisory("GHSA-a", [("introduced", "0"), ("fixed", "1.1.0")])

    found = osv.package_target(
        _E.NPM, "1.0.0", [[fixed]], ["1.2.0"], ["1.0.0", "1.1.0", "1.2.0"]
    )

    assert found.version == "1.2.0"
    assert found.evidence.floor
    assert not found.evidence.set_by


def test_the_first_release_above_the_installed_one_has_no_setter():
    fixed = _advisory("GHSA-a", [("introduced", "0"), ("fixed", "1.0.1")])

    found = osv.package_target(
        _E.NPM, "1.0.0", [[fixed]], [], ["1.0.0", "1.0.1"]
    )

    assert found.evidence == records.TargetEvidence(registry_checked=True)


def test_without_a_registry_the_evidence_says_so():
    fixed = _advisory("GHSA-a", [("introduced", "0"), ("fixed", "1.0.1")])

    found = osv.package_target(_E.NPM, "1.0.0", [[fixed]], ["1.0.1"], None)

    assert found.version == "1.0.1"
    assert not found.evidence.registry_checked


def test_evidence_is_stored_and_read_back():
    evidence = records.TargetEvidence(
        set_by=("GHSA-a", "GHSA-b"),
        floor=True,
        registry_checked=True,
        own_target="1.2.3",
    )

    assert runs.evidence_from_json(runs.evidence_json(evidence)) == evidence
    assert runs.evidence_json(records.TargetEvidence()) is None
    assert runs.evidence_from_json(None) == records.TargetEvidence()


def test_evidence_stored_before_the_own_target_reads_as_unknown():
    # A run stored before OS-D15 wrote four values.
    assert runs.evidence_from_json('[["GHSA-a"], false, true, true]') == (
        records.TargetEvidence(("GHSA-a",), False, True, True, None)
    )


def test_evidence_follows_the_decision_of_a_package(monkeypatch):
    _train_data(
        monkeypatch,
        {"spring-core": "6.2.19"},
        {"spring-core": _EVERY},
    )
    stored = [_spring(1, "spring-core", "CVE-2099-0101")]
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "6.2.19"),
            evaluated_installed_version="5.3.21",
        )
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    assert found[0].target_evidence.registry_checked


def test_the_plan_states_what_was_checked_and_what_set_the_target():
    rows = [
        _row(
            advisory,
            "org.example:lib",
            _E.MAVEN,
            package_target="7.0.9",
            package_target_reason="clears all 2 open advisories (published)",
            target_evidence=records.TargetEvidence(
                set_by=("GHSA-six",), registry_checked=True
            ),
        )
        for advisory in ("CVE-2099-1", "CVE-2099-2")
    ]

    plan = _plan(rows)

    plan_doc.validate(plan)
    (item,) = plan["assets"][0]["packages"]
    assert item["checks"] == {
        "advisories_cleared": 2,
        "release": "published",
        "compatibility": "not validated",
    }
    assert item["set_by"] == {
        "advisories": ["GHSA-six"],
        "floor": False,
        "aligned": False,
    }
    text = upgrade_plan.brief(plan).text
    assert "Set by GHSA-six" in text
    assert "not validated against the application" in text.replace("\n", " ")
    json.dumps(plan)


def test_a_package_with_no_target_has_no_claims():
    plan = _plan([_row("CVE-2099-1", "org.example:lib", _E.MAVEN)])

    (item,) = plan["assets"][0]["packages"]
    assert item["checks"] == {
        "advisories_cleared": 0,
        "release": None,
        "compatibility": "not validated",
    }
    assert item["set_by"] is None
