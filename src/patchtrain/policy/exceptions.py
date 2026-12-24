"""Stage 4: scoped human exceptions (design section 5.5, V1B-D12, V1B-D25).

Pure: exceptions and the run time arrive as values. An exception changes the
queue, the compensating-control flag, and the SLA, and nothing else; the
lifecycle state and the priority tier are decided and stored before it.

Rules, all tables below:

* Active at the run time `now`: added by then (`created_at <= now`), not
  revoked, and not past its end (`expires_at > now`, so at exactly the
  expiry instant it is expired).
* A finding-scoped exception covers every finding with the same merge root;
  an owner-scoped one covers the advisory (and the package, when given) for
  the finding's frozen owner. A cluster-scoped one covers the advisory (and
  the package, when given) on assets whose cluster, the application name a
  source gave, equals its target exactly; an asset with no cluster is never
  matched (V2-D11).
* The most specific scope wins, then the latest `created_at`, then the ID.

shortcut: every active exception is tested against every finding, so the
cost is findings times exceptions. Index by advisory when a fleet has
thousands of exceptions.
"""

import dataclasses
import datetime
from collections.abc import Callable, Mapping, Sequence

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import identity
from patchtrain.domain import records

_S = enums.ScopeType
_T = enums.ExceptionType
_Q = enums.PrimaryQueue


@dataclasses.dataclass(frozen=True)
class Target:
    """What an exception is matched against.

    Attributes:
        finding_root_id: The finding's root after merges, as text.
        advisory_id: The finding's advisory.
        package_name: The finding's package, or None.
        owner: The frozen owner from the fleet context.
        cluster: The asset's cluster (its application name), or None.
        ecosystem: The finding's package ecosystem, or None. A PyPI name is
            compared in its PEP 503 form.
    """

    finding_root_id: str
    advisory_id: str
    package_name: str | None
    owner: str
    cluster: str | None = None
    ecosystem: enums.PackageEcosystem | None = None


@dataclasses.dataclass(frozen=True)
class Effect:
    """What an exception type does to the Stage 3 outcome.

    Attributes:
        queue: The queue the finding moves to.
        requires_compensating_control: The flag to set.
        due_at_expiry: True when `sla_due_at` becomes the exception's
            `expires_at` (the review date); False clears the SLA.
    """

    queue: enums.PrimaryQueue
    requires_compensating_control: bool
    due_at_expiry: bool


EFFECTS: Mapping[enums.ExceptionType, Effect] = {
    _T.RISK_ACCEPTED: Effect(_Q.SUPPRESSED, False, False),
    _T.FALSE_POSITIVE: Effect(_Q.SUPPRESSED, False, False),
    _T.COMPENSATING_CONTROL: Effect(_Q.COMPENSATING_CONTROL, True, True),
}
"""Design 5.5 Stage 4: one row per exception type."""


@dataclasses.dataclass(frozen=True)
class Override:
    """The Stage 4 result for one finding.

    Attributes:
        exception_id: The exception that applied.
        queue: The queue to use instead of the matrix's.
        requires_compensating_control: The flag to use.
        sla_hours: Always None: an exception ends the hours-based SLA.
        sla_due_at: The review date for a compensating control, else None.
        note: Text for the rationale: ID, type, and scope, never the reason.
    """

    exception_id: str
    queue: enums.PrimaryQueue
    requires_compensating_control: bool
    sla_hours: None
    sla_due_at: datetime.datetime | None
    note: str


def _package_ok(exc: records.ExceptionRecord, target: Target) -> bool:
    """Whether an exception's package narrowing fits the finding's package.

    A PyPI finding is keyed by the PEP 503 name (`werkzeug`), so an
    exception typed as `Werkzeug` or `Flask_Login` must still match it. The
    other ecosystems compare exactly: a Maven artifact `Foo_Bar` is not
    `foo-bar`.
    """
    if exc.package_name is None or exc.package_name == target.package_name:
        return True
    return (
        target.ecosystem == enums.PackageEcosystem.PYPI
        and target.package_name is not None
        and identity.pypi_name(exc.package_name)
        == identity.pypi_name(target.package_name)
    )


def _matches_finding(exc: records.ExceptionRecord, target: Target) -> bool:
    return (
        exc.finding_root_id is not None
        and exc.finding_root_id == target.finding_root_id
    )


def _matches_cluster(exc: records.ExceptionRecord, target: Target) -> bool:
    return (
        target.cluster is not None
        and exc.advisory_id == target.advisory_id
        and exc.scope_target == target.cluster
        and _package_ok(exc, target)
    )


def _matches_owner(exc: records.ExceptionRecord, target: Target) -> bool:
    """Matches an owner-scoped exception; never for an unowned finding.

    A row for owner `unknown` could only come from outside the CLI; it would
    suppress every finding that has no owner, so it matches nothing.
    """
    return (
        target.owner != fleet.UNKNOWN_OWNER
        and exc.scope_target != fleet.UNKNOWN_OWNER
        and exc.advisory_id == target.advisory_id
        and exc.scope_target == target.owner
        and _package_ok(exc, target)
    )


_MATCHERS: Mapping[
    enums.ScopeType, Callable[[records.ExceptionRecord, Target], bool]
] = {
    _S.FINDING: _matches_finding,
    _S.ADVISORY_CLUSTER: _matches_cluster,
    _S.ADVISORY_OWNER: _matches_owner,
}
_SPECIFICITY: Mapping[enums.ScopeType, int] = {
    _S.FINDING: 0,
    _S.ADVISORY_CLUSTER: 1,
    _S.ADVISORY_OWNER: 2,
}
"""Smaller is more specific (design 5.5)."""


def status(
    exc: records.ExceptionRecord, now: datetime.datetime
) -> enums.ExceptionStatus:
    """Says where an exception stands at `now`.

    Args:
        exc: The exception.
        now: The time to judge it at (the run's frozen time).

    Returns:
        `REVOKED` if revoked, else `FUTURE` before `created_at`, else
        `EXPIRED` from `expires_at` on (the instant itself counts as
        expired), else `ACTIVE`.
    """
    if exc.revoked_at is not None:
        return enums.ExceptionStatus.REVOKED
    if exc.created_at > now:
        return enums.ExceptionStatus.FUTURE
    if exc.expires_at is not None and exc.expires_at <= now:
        return enums.ExceptionStatus.EXPIRED
    return enums.ExceptionStatus.ACTIVE


def select(
    target: Target,
    exceptions: Sequence[records.ExceptionRecord],
    now: datetime.datetime,
) -> records.ExceptionRecord | None:
    """Picks the exception that applies to a finding, if any.

    Args:
        target: The finding's matching facts.
        exceptions: Every stored exception, in any state.
        now: The run's frozen time.

    Returns:
        The active matching exception of the most specific scope; among
        equals, the latest `created_at`, then the larger ID.
    """
    found = [
        e
        for e in exceptions
        if status(e, now) == enums.ExceptionStatus.ACTIVE
        and _MATCHERS[e.scope_type](e, target)
    ]
    if not found:
        return None
    found.sort(key=lambda e: e.exception_id, reverse=True)
    # `min` keeps the first of equals, so the larger ID wins a full tie.
    return min(
        found,
        key=lambda e: (_SPECIFICITY[e.scope_type], -e.created_at.timestamp()),
    )


def apply(
    target: Target,
    exceptions: Sequence[records.ExceptionRecord],
    now: datetime.datetime,
) -> Override | None:
    """Finds and applies the exception for a finding.

    Args:
        target: The finding's matching facts.
        exceptions: Every stored exception, in any state.
        now: The run's frozen time.

    Returns:
        The override, or None when no active exception applies.
    """
    exc = select(target, exceptions, now)
    if exc is None:
        return None
    effect = EFFECTS[exc.exception_type]
    return Override(
        exception_id=exc.exception_id,
        queue=effect.queue,
        requires_compensating_control=effect.requires_compensating_control,
        sla_hours=None,
        sla_due_at=exc.expires_at if effect.due_at_expiry else None,
        note=(
            f"exception {exc.exception_id} ({exc.exception_type.value},"
            f" {exc.scope_type.value}) -> {effect.queue.value}"
        ),
    )
