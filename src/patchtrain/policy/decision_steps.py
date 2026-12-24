"""The steps behind one decision, in the order `evaluate` takes them (OS-D18).

`report/1` gives each finding a `steps` list built from what its decision
stored: the lifecycle state, the remediation domain, the owner and the layer
that chose it, the priority tier and rule, the queue, and the exception that
changed the outcome, if any. Each step has `step`, `result` (the value a
program reads) and `reason` (plain text, or None when the run stored none).
Pure functions; nothing here changes a decision.
"""

import re
from typing import Any

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import priority

_CELL = re.compile(r"action [A-Z_]+ x [A-Z_]+ -> ([A-Z_]+)")
_EXCEPTION = re.compile(r"(exception \S+ \([a-z_]+, [a-z_]+\) -> [A-Z_]+)")
_OWNER_REASONS = {
    enums.OwnerSource.ASSET_OVERRIDE: "an asset_overrides entry names it",
    enums.OwnerSource.OWNERSHIP_RULE: (
        "the first matching asset_ownership_rules entry names it"
    ),
    enums.OwnerSource.DOMAIN_OWNER: (
        "the domain_owners entry for the finding's domain names it"
    ),
    enums.OwnerSource.ECOSYSTEM_OWNER: (
        "the ecosystem_owners entry for the package's ecosystem names it"
    ),
    enums.OwnerSource.TEAM_REGISTRY: (
        "the owner's team does not accept the finding's domain, so the"
        " finding is unassigned"
    ),
    enums.OwnerSource.NONE: "no fleet rule names an owner",
}


def _step(name: str, result: object, reason: str | None) -> dict[str, Any]:
    return {"step": name, "result": result, "reason": reason or None}


def _rule_text(number: int) -> str:
    """`rule N: description`, or `rule N` for a number no longer listed."""
    try:
        return f"rule {number}: {priority.describe_rule(number)}"
    except ValueError:
        return f"rule {number}"


def _priority(row: records.ReportRow, held_rule: int | None) -> str:
    text = _rule_text(row.priority_rule)
    if row.hysteresis_held:
        today = f", today's EPSS gives rule {held_rule}" if held_rule else ""
        text += f"; held at the prior tier{today}"
    return text


def _queue(row: records.ReportRow) -> dict[str, Any]:
    """The queue the tier and lifecycle state give, before any exception."""
    found = _CELL.search(row.rationale)
    queue = found.group(1) if found else row.primary_queue.value
    reason = (
        f"{row.priority_tier.value} and {row.lifecycle_state.value} give"
        f" {queue}"
    )
    if row.requires_compensating_control and row.exception_id is None:
        reason += ", with a compensating control until the fix lands"
    return _step("queue", queue, reason)


def _owner(row: records.ReportRow, owner: str) -> dict[str, Any]:
    source = row.owner_source
    return _step(
        "owner", owner, _OWNER_REASONS.get(source) if source else None
    ) | {"source": source.value if source else None}


def steps(
    row: records.ReportRow,
    owner: str,
    lifecycle_reason: str,
    held_rule: int | None,
) -> list[dict[str, Any]]:
    """Lists the steps behind a finding's decision, in evaluation order.

    Args:
        row: The finding's report row.
        owner: The owner the report shows for it.
        lifecycle_reason: The lifecycle reason read from its rationale.
        held_rule: The rule today's EPSS gives a held finding, or None.

    Returns:
        `lifecycle`, `domain`, `owner`, `priority` and `queue`, then
        `exception` when an exception changed the outcome. The owner step
        also has `source`, the layer that chose the owner (None for a run
        stored before it was recorded).
    """
    listed = [
        _step("lifecycle", row.lifecycle_state.value, lifecycle_reason),
        _step("domain", row.remediation_domain.value, row.domain_evidence),
        _owner(row, owner),
        _step("priority", row.priority_tier.value, _priority(row, held_rule)),
        _queue(row),
    ]
    if row.exception_id is not None:
        found = _EXCEPTION.search(row.rationale)
        listed.append(
            _step(
                "exception",
                row.exception_id,
                found.group(1) if found else f"exception {row.exception_id}",
            )
        )
    return listed
