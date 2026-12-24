"""Stage 3 base action matrix (design section 5.5).

Maps (priority tier, lifecycle state) to a queue, the compensating-control
flag, and the SLA in hours. The matrix is a table, so a change to a cell is a
change to data, and a test walks every cell. Pure: no I/O.
"""

import re
from typing import NamedTuple

from patchtrain.domain import enums

_Q = enums.PrimaryQueue
_S = enums.LifecycleState
_T = enums.PriorityTier


class Cell(NamedTuple):
    """One matrix cell.

    Attributes:
        queue: The queue the finding goes to.
        requires_compensating_control: True when a control is required.
        sla_hours: Hours to act, or None when no clock runs.
    """

    queue: enums.PrimaryQueue
    requires_compensating_control: bool
    sla_hours: int | None


_HOURS_2_DAYS = 48
_HOURS_7_DAYS = 168
_HOURS_14_DAYS = 336
_HOURS_30_DAYS = 720
_HOURS_90_DAYS = 2160

_SUPPRESSED = Cell(_Q.SUPPRESSED, False, None)
_DEFERRED = Cell(_Q.DEFERRED, False, None)

# Column order of the rows below. `VENDOR_NOT_AFFECTED` and
# `SCANNER_FALSE_POSITIVE` share the last column of the design table and are
# added in `MATRIX`.
_COLUMNS: tuple[enums.LifecycleState, ...] = (
    _S.PATCH_AVAILABLE,
    _S.MAJOR_UPGRADE_REQUIRED,
    _S.UPSTREAM_UNPATCHED,
    _S.UNKNOWN,
)
_SUPPRESSED_STATES = (_S.VENDOR_NOT_AFFECTED, _S.SCANNER_FALSE_POSITIVE)

_ROWS: dict[enums.PriorityTier, tuple[Cell, Cell, Cell, Cell]] = {
    _T.ACT_NOW: (
        Cell(_Q.PATCH, False, _HOURS_2_DAYS),
        Cell(_Q.MODERNIZATION, True, _HOURS_2_DAYS),
        Cell(_Q.COMPENSATING_CONTROL, True, _HOURS_2_DAYS),
        Cell(_Q.TRIAGE_REVIEW, False, _HOURS_2_DAYS),
    ),
    _T.ACT_SOON: (
        Cell(_Q.PATCH, False, _HOURS_14_DAYS),
        Cell(_Q.MODERNIZATION, True, _HOURS_14_DAYS),
        Cell(_Q.COMPENSATING_CONTROL, True, _HOURS_14_DAYS),
        Cell(_Q.TRIAGE_REVIEW, False, _HOURS_7_DAYS),
    ),
    _T.TRACK: (
        Cell(_Q.PATCH, False, _HOURS_90_DAYS),
        Cell(_Q.MODERNIZATION, False, _HOURS_90_DAYS),
        Cell(_Q.COMPENSATING_CONTROL, False, _HOURS_90_DAYS),
        Cell(_Q.TRIAGE_REVIEW, False, _HOURS_30_DAYS),
    ),
    _T.UNSCORED: (Cell(_Q.TRIAGE_REVIEW, False, _HOURS_7_DAYS),) * 4,
    _T.DEFER: (_DEFERRED,) * 4,
}

MATRIX: dict[tuple[enums.PriorityTier, enums.LifecycleState], Cell] = {
    **{
        (tier, state): cell
        for tier, row in _ROWS.items()
        for state, cell in zip(_COLUMNS, row)
    },
    **{
        (tier, state): _SUPPRESSED
        for tier in _ROWS
        for state in _SUPPRESSED_STATES
    },
}
"""The base action matrix, one cell for every tier and lifecycle state."""

_UNSAFE_KEY = re.compile(r"[^a-z0-9.+_:~-]+")


def lookup(tier: enums.PriorityTier, state: enums.LifecycleState) -> Cell:
    """Returns the matrix cell for a tier and a lifecycle state.

    Args:
        tier: The Stage 2 priority tier.
        state: The Stage 1 lifecycle state.

    Returns:
        The queue, compensating-control flag, and SLA hours.
    """
    return MATRIX[(tier, state)]


def remediation_key(
    owner: str,
    domain: str,
    component: str,
    fix: str | None,
) -> str:
    """Builds the grouping key `owner:domain:component:fix` (spec V2-D7).

    Findings that one person fixes with one action (for example the same
    package update on one team's hosts, or one vendor release of an
    appliance) share a key. Example:
    `sysadmin-ops:os_package:openssl:1.1.1k-12.el8`. Keys stored before
    v0.2a have three parts, `owner:package:fix`, and are never rewritten.

    Args:
        owner: The finding's owner from the fleet context.
        domain: The remediation domain's value, such as `os_package`.
        component: What is changed: a package name, `vendor/product`, or an
            appliance product (see `policy.domain.component`).
        fix: The fixed version or upgrade target, or None when none is known.

    Returns:
        The key, lower case, with anything outside letters, digits, and
        `.+_:~-` replaced by `-`, so scanner text cannot add separators.
    """
    parts = (owner, domain, component, fix or "none")
    return ":".join(
        _UNSAFE_KEY.sub("-", part.strip().lower().replace(":", "-"))
        for part in parts
    )
