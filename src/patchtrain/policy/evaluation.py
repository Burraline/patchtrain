"""Builds a decision for one finding (Stages 1 to 4).

Stage 2 applies EPSS hysteresis against the prior decision. Pure: feed data,
identifiers, and the prior decision are passed in.
"""

import datetime
from collections.abc import Collection, Mapping, Sequence

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.policy import domain as remediation_domain
from patchtrain.policy import exceptions as stage4
from patchtrain.policy import lifecycle
from patchtrain.policy import matrix
from patchtrain.policy import priority
from patchtrain.policy import sla


def _fix(
    finding: records.FindingRecord,
    domain: enums.RemediationDomain,
    appliance_product: str | None,
    stage1: lifecycle.Result,
) -> str | None:
    """Returns the fix part of the key.

    Args:
        finding: The finding.
        domain: Its remediation domain.
        appliance_product: The asset's appliance product, or None.
        stage1: The Stage 1 result.

    Returns:
        The parent's fixed version (or None) when the parent is the action's
        component (spec v0.2e HI-D5), else `_fix_target`.
    """
    parent_is_component = finding.parent_component and not (
        domain == enums.RemediationDomain.APPLIANCE and appliance_product
    )
    if parent_is_component:
        return finding.parent_fixed_ver
    return _fix_target(stage1)


def _fix_target(stage1: lifecycle.Result) -> str | None:
    """Returns the fix (epoch dropped) or the upgrade target, for the key.

    Args:
        stage1: The Stage 1 result.

    Returns:
        The fixed version without its `epoch:` prefix when it has one (a
        Debian, Alpine or OSV fix often has none, and is kept whole), else
        the upgrade target, else None.
    """
    if stage1.fixed_version:
        head, colon, tail = stage1.fixed_version.partition(":")
        return tail if colon else head
    return stage1.upgrade_target


def _classify_priority(
    finding: records.FindingRecord,
    kev_ids: Collection[str],
    epss_scores: Mapping[str, float],
    context: fleet.FleetContext,
    prior: records.PriorTier | None,
    epss_margin: float,
) -> tuple[priority.Outcome, bool, float | None]:
    """Stage 2: the priority tier, with EPSS hysteresis against the prior.

    Args:
        finding: The finding.
        kev_ids: CVE IDs in the KEV catalog.
        epss_scores: EPSS probability by CVE ID.
        context: The asset's evaluated fleet context.
        prior: The previous decision's tier and rule, or None.
        epss_margin: The EPSS hysteresis margin.

    Returns:
        The priority outcome, whether the CVE is in KEV, and its EPSS score
        (None when the finding has no CVE or no score).
    """
    cve = finding.cve_id
    kev = cve is not None and cve in kev_ids
    epss = epss_scores.get(cve) if cve is not None else None
    result = priority.classify_with_hysteresis(
        priority.Context(
            kev=kev,
            epss=epss,
            cvss=finding.cvss_score,
            exposure=context.exposure,
            environment=context.environment,
        ),
        prior,
        epss_margin,
    )
    return result, kev, epss


def _exception_for(
    stored: records.StoredFinding,
    finding_root_id: str,
    context: fleet.FleetContext,
    exceptions: Sequence[records.ExceptionRecord],
    now: datetime.datetime,
) -> stage4.Override | None:
    """Stage 4: the active exception that applies to the finding, if any.

    Args:
        stored: The finding and its ID.
        finding_root_id: The finding's root after merges, as text.
        context: The asset's evaluated fleet context.
        exceptions: Every stored exception, in any state.
        now: The run time.

    Returns:
        The override, or None when no active exception applies.
    """
    finding = stored.finding
    return stage4.apply(
        stage4.Target(
            finding_root_id,
            finding.advisory_id,
            finding.package_name,
            context.owner,
            context.cluster,
            finding.package_ecosystem,
        ),
        exceptions,
        now,
    )


def _queue_and_sla(
    cell: matrix.Cell,
    window: sla.Window,
    override: stage4.Override | None,
) -> tuple[enums.PrimaryQueue, bool, int | None, datetime.datetime | None]:
    """Picks the queue, control flag and SLA: the override's or the cell's.

    Args:
        cell: The matrix cell for the tier and lifecycle state.
        window: The SLA window the clock gives the cell's hours.
        override: The Stage 4 override, or None.

    Returns:
        The queue, whether a compensating control is required, the SLA hours
        and the due date.
    """
    if override is not None:
        return (
            override.queue,
            override.requires_compensating_control,
            override.sla_hours,
            override.sla_due_at,
        )
    return (
        cell.queue,
        cell.requires_compensating_control,
        window.sla_hours,
        window.sla_due_at,
    )


def _rationale(
    result: priority.Outcome,
    stage1: lifecycle.Result,
    cell: matrix.Cell,
    override: stage4.Override | None,
) -> str:
    """Writes the decision's rationale text.

    Args:
        result: The priority outcome.
        stage1: The lifecycle result; its description comes last, because the
            report reads the reason from it.
        cell: The matrix cell, for the queue the tier and state give.
        override: The Stage 4 override, or None.

    Returns:
        The rationale.
    """
    note = f"; {override.note}" if override else ""
    held_note = (
        f" (held: today's EPSS gives rule {result.raw.rule},"
        f" {result.raw.tier.value})"
        if result.held
        else ""
    )
    return (
        f"rule {result.rule}: {priority.describe_rule(result.rule)}"
        f"{held_note};"
        f" action {result.tier.value} x {stage1.state.value}"
        f" -> {cell.queue.value}{note}; {stage1.describe()}"
    )


def _remediation_key(
    finding: records.FindingRecord,
    context: fleet.FleetContext,
    domain: remediation_domain.Result,
    appliance_product: str | None,
    stage1: lifecycle.Result,
) -> str:
    """Builds the finding's remediation key (`owner:domain:component:fix`).

    Args:
        finding: The finding.
        context: The asset's evaluated fleet context, for the owner.
        domain: The finding's remediation domain.
        appliance_product: The asset's `vendor/product`, or None.
        stage1: The lifecycle result, for the fix.

    Returns:
        The key.
    """
    return matrix.remediation_key(
        context.owner,
        domain.domain.value,
        remediation_domain.component(
            domain.domain,
            finding.package_name,
            finding.package_key,
            finding.advisory_id,
            appliance_product,
            finding.parent_component,
        ),
        _fix(finding, domain.domain, appliance_product, stage1),
    )


def decide(
    stored: records.StoredFinding,
    *,
    run_id: str,
    kev_ids: Collection[str],
    epss_scores: Mapping[str, float],
    context: fleet.FleetContext,
    stage1: lifecycle.Result,
    domain: remediation_domain.Result,
    clock: sla.Clock,
    finding_root_id: str,
    exceptions: Sequence[records.ExceptionRecord],
    prior: records.PriorTier | None,
    epss_margin: float,
    appliance_product: str | None = None,
    code: tuple[enums.SourceSeverity | None] | None = None,
) -> records.DecisionRecord:
    """Decides the lifecycle and priority of one finding.

    Args:
        stored: The finding and its ID.
        run_id: The run this decision belongs to.
        kev_ids: CVE IDs in the KEV catalog.
        epss_scores: EPSS probability by CVE ID.
        context: The asset's evaluated fleet context (`FleetContext()` for
            all unknown). Required, so a caller cannot forget it.
        stage1: The finding's lifecycle result (`lifecycle.classify`).
            Required for the same reason.
        domain: The finding's remediation domain (`domain.classify`), frozen
            on the decision; it changes no stage's result. Required too.
        clock: The run time, SLA baseline, and reopen time for Stage 3.
        finding_root_id: The finding's root after merges, as text, for
            finding-scoped exceptions.
        exceptions: Every stored exception, in any state; Stage 4 picks the
            active one that applies, at `clock.now`.
        prior: The previous decision's tier and rule for this finding (its
            merge chain), or None for a first evaluation or a reopen.
        epss_margin: The EPSS hysteresis margin (`policy.epss_hysteresis`).
        appliance_product: The asset's `vendor/product` from its CPEs, which
            names the component in the key of an appliance finding.
        code: For a code scanner's finding (SARIF), its level, as a
            one-tuple; Stage 2 then uses the code table (V4-D48). None for
            any other finding.

    Returns:
        The decision. Stage 4 changes only the queue, the compensating
        flag, and the SLA, and records `exception_id`.
    """
    finding = stored.finding
    if code is not None:
        result = priority.classify_code(finding.cvss_score, code[0])
        kev, epss = False, None
    else:
        result, kev, epss = _classify_priority(
            finding, kev_ids, epss_scores, context, prior, epss_margin
        )
    cell = matrix.lookup(result.tier, stage1.state)
    window = sla.advance(cell.sla_hours, clock)
    override = _exception_for(
        stored, finding_root_id, context, exceptions, clock.now
    )
    queue, control, hours, due = _queue_and_sla(cell, window, override)
    return records.DecisionRecord(
        decision_id=identity.decision_id(run_id, stored.finding_id),
        run_id=run_id,
        finding_id=stored.finding_id,
        evaluated_env=context.environment,
        evaluated_exposure=context.exposure,
        evaluated_owner=context.owner,
        owner_source=context.owner_source,
        evaluated_kev=kev,
        evaluated_epss=epss,
        evaluated_cvss=finding.cvss_score,
        decided_on_unknown_context=context.has_unknown,
        asset_eol_warning=stage1.asset_eol_warning,
        lifecycle_state=stage1.state,
        priority_tier=result.tier,
        priority_rule=result.rule,
        primary_queue=queue,
        requires_compensating_control=control,
        remediation_key=_remediation_key(
            finding, context, domain, appliance_product, stage1
        ),
        rationale=_rationale(result, stage1, cell, override),
        evaluated_installed_version=finding.installed_version,
        unsupported_component_flag=stage1.unsupported_component_flag,
        upgrade_target=stage1.upgrade_target,
        min_safe_version=stage1.min_safe_version,
        upgrade_ceiling=stage1.upgrade_ceiling,
        upgrade_class=stage1.upgrade_class,
        upgrade_warnings=stage1.upgrade_warnings,
        sla_hours=hours,
        sla_due_at=due,
        prior_sla_breached=window.prior_sla_breached,
        exception_id=override.exception_id if override else None,
        hysteresis_held=result.held,
        remediation_domain=domain.domain,
        domain_evidence=domain.evidence,
        evaluated_cluster=context.cluster,
    )
