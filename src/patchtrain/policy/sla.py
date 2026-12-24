"""Stage 3 SLA clock (design section 5.5, anti-flapping SLA semantics).

Pure: the baseline decision and the run time arrive as values, so there is no
clock or database here. The rules, in order. "Kept" means the baseline's
`prior_sla_breached`, which only ever turns on while a finding stays open.

* No SLA this run (suppressed, deferred): no due date; the flag is kept.
* First evaluation, or a reopen no run has seen: due is now plus the hours;
  the flag starts False.
* The baseline has no due date (left `DEFER`, for example): due is now plus
  the hours; the flag is kept.
* Stricter SLA, existing date still ahead: the earlier of the two dates.
* Stricter SLA, existing date reached: a fresh window and the flag is True.
* Same or looser SLA: the existing date, and the flag is True once that date
  has passed.
"""

import dataclasses
import datetime

from patchtrain.domain import records


@dataclasses.dataclass(frozen=True)
class Clock:
    """What the SLA clock needs besides the matrix cell.

    Attributes:
        now: The run's frozen start time.
        baseline: The previous decision, or None for a first evaluation.
        reopened_at: When the finding last came back after being fixed, or
            None. A reopen restarts the clock once: only when the baseline
            was decided before it.
    """

    now: datetime.datetime
    baseline: records.SlaBaseline | None = None
    reopened_at: datetime.datetime | None = None


@dataclasses.dataclass(frozen=True)
class Window:
    """The clock for one decision.

    Attributes:
        sla_hours: SLA hours, or None.
        sla_due_at: Due date, or None.
        prior_sla_breached: True once a deadline has passed while open.
    """

    sla_hours: int | None
    sla_due_at: datetime.datetime | None
    prior_sla_breached: bool


def _reopened(clock: Clock, base: records.SlaBaseline) -> bool:
    """True for a reopen that no run has seen yet."""
    return clock.reopened_at is not None and base.decided_at < clock.reopened_at


def advance(hours: int | None, clock: Clock) -> Window:
    """Applies the clock rules to a new SLA.

    Args:
        hours: The SLA hours from the matrix, or None when no SLA applies.
        clock: The run time, baseline, and reopen time.

    Returns:
        The hours, due date, and breach flag to store.
    """
    now, base = clock.now, clock.baseline
    if base is None or _reopened(clock, base):
        due = None if hours is None else now + datetime.timedelta(hours=hours)
        return Window(hours, due, False)
    passed = base.sla_due_at is not None and base.sla_due_at < now
    breached = base.prior_sla_breached or passed
    if hours is None:
        return Window(None, None, breached)
    fresh = now + datetime.timedelta(hours=hours)
    existing = base.sla_due_at
    if existing is None or base.sla_hours is None:
        return Window(hours, fresh, breached)
    if hours < base.sla_hours:
        if existing > now:
            return Window(hours, min(existing, fresh), breached)
        return Window(hours, fresh, True)
    return Window(hours, existing, breached)
