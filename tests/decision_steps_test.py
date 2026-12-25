"""The steps behind a decision in report/1 (OS-D18). Synthetic rows only."""

import uuid

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import decision_steps

_S = enums.OwnerSource


def _row(**changes):
    base = {
        "finding_id": uuid.UUID(int=1),
        "priority_tier": enums.PriorityTier.ACT_SOON,
        "priority_rule": 6,
        "advisory_id": "CVE-2099-0001",
        "title": None,
        "asset_id": "fqdn:host-001.example.test",
        "package_key": "openssl",
        "kev": False,
        "epss": 0.2,
        "cvss": 7.5,
        "lifecycle_state": enums.LifecycleState.PATCH_AVAILABLE,
        "rationale": (
            "rule 6: x; action ACT_SOON x PATCH_AVAILABLE -> PATCH;"
            " lifecycle PATCH_AVAILABLE: fixed in a newer release"
        ),
        "primary_queue": enums.PrimaryQueue.PATCH,
        "remediation_domain": enums.RemediationDomain.OS_PACKAGE,
        "domain_evidence": "rpm package",
        "owner_source": _S.DOMAIN_OWNER,
    }
    return records.ReportRow(**(base | changes))


def test_the_steps_come_in_evaluation_order():
    got = decision_steps.steps(_row(), "ops", "fixed in a newer release", None)
    assert got == [
        {
            "step": "lifecycle",
            "result": "PATCH_AVAILABLE",
            "reason": "fixed in a newer release",
        },
        {"step": "domain", "result": "OS_PACKAGE", "reason": "rpm package"},
        {
            "step": "owner",
            "result": "ops",
            "reason": "the domain_owners entry for the finding's domain"
            " names it",
            "source": "domain_owner",
        },
        {
            "step": "priority",
            "result": "ACT_SOON",
            "reason": "rule 6: EPSS >= 0.10, internet/unknown",
        },
        {
            "step": "queue",
            "result": "PATCH",
            "reason": "ACT_SOON and PATCH_AVAILABLE give PATCH",
        },
    ]


def test_an_exception_adds_a_last_step_and_keeps_the_cells_queue():
    row = _row(
        rationale=(
            "rule 6: x; action ACT_SOON x PATCH_AVAILABLE -> PATCH;"
            " exception exc-1 (risk_accepted, finding) -> TRIAGE_REVIEW;"
            " lifecycle PATCH_AVAILABLE: y"
        ),
        primary_queue=enums.PrimaryQueue.TRIAGE_REVIEW,
        exception_id="exc-1",
        requires_compensating_control=True,
    )
    got = decision_steps.steps(row, "ops", "y", None)
    assert got[4] == {
        "step": "queue",
        "result": "PATCH",
        "reason": "ACT_SOON and PATCH_AVAILABLE give PATCH",
    }
    assert got[5] == {
        "step": "exception",
        "result": "exc-1",
        "reason": "exception exc-1 (risk_accepted, finding) -> TRIAGE_REVIEW",
    }


def test_a_cell_that_needs_a_control_says_so_in_the_queue_step():
    row = _row(requires_compensating_control=True)
    assert decision_steps.steps(row, "ops", "y", None)[4]["reason"] == (
        "ACT_SOON and PATCH_AVAILABLE give PATCH, with a compensating"
        " control until the fix lands"
    )


def test_a_held_tier_names_todays_rule():
    row = _row(hysteresis_held=True)
    assert decision_steps.steps(row, "ops", "y", 11)[3]["reason"] == (
        "rule 6: EPSS >= 0.10, internet/unknown; held at the prior tier,"
        " today's EPSS gives rule 11"
    )


@pytest.mark.parametrize(
    "source, reason",
    [
        (_S.ASSET_OVERRIDE, "an asset_overrides entry names it"),
        (
            _S.OWNERSHIP_RULE,
            "the first matching asset_ownership_rules entry names it",
        ),
        (
            _S.ECOSYSTEM_OWNER,
            "the ecosystem_owners entry for the package's ecosystem names it",
        ),
        (
            _S.TEAM_REGISTRY,
            "the owner's team does not accept the finding's domain, so the"
            " finding is unassigned",
        ),
        (_S.NONE, "no fleet rule names an owner"),
    ],
)
def test_the_owner_step_says_which_layer_chose_it(source, reason):
    got = decision_steps.steps(_row(owner_source=source), "o", "y", None)[2]
    assert got == {
        "step": "owner",
        "result": "o",
        "reason": reason,
        "source": source.value,
    }


def test_a_run_stored_before_the_source_has_null_reasons():
    row = _row(
        owner_source=None, domain_evidence="", rationale="", priority_rule=99
    )
    got = decision_steps.steps(row, "o", "", None)
    assert got[0]["reason"] is None and got[1]["reason"] is None
    assert got[2] == {
        "step": "owner",
        "result": "o",
        "reason": None,
        "source": None,
    }
    assert got[3]["reason"] == "rule 99"
    assert got[4]["result"] == "PATCH"
