"""Sort order for priority tiers, shared by every report.

`UNSCORED` sorts before `TRACK` because unscored findings carry a 7-day
review SLA, shorter than `TRACK`.
"""

from patchtrain.domain import enums
from patchtrain.domain import records

_ORDER: tuple[enums.PriorityTier, ...] = (
    enums.PriorityTier.ACT_NOW,
    enums.PriorityTier.ACT_SOON,
    enums.PriorityTier.UNSCORED,
    enums.PriorityTier.TRACK,
    enums.PriorityTier.DEFER,
)

TIER_RANK: dict[enums.PriorityTier, int] = {
    tier: rank for rank, tier in enumerate(_ORDER)
}


def tier_sort_key(tier: enums.PriorityTier) -> int:
    """Returns the sort key for `tier`; smaller means more urgent."""
    return TIER_RANK[tier]


def report_sort_key(
    row: records.ReportRow,
) -> tuple[int, float, float, str, str, str, str]:
    """Sort key for report rows.

    Order: tier rank, then SLA due date (earliest first, none last), then EPSS
    high to low (no score last), then advisory, asset, and package key, then
    finding ID. The finding ID makes the order total: two findings of one
    package that differ only in arch or slot still have one order, whatever
    order the rows were read in, so the parts of a paged report add up
    (OS-D37).

    Args:
        row: A report row.

    Returns:
        The key to sort by; smaller sorts first.
    """
    due = row.sla_due_at.timestamp() if row.sla_due_at else float("inf")
    epss = -row.epss if row.epss is not None else float("inf")
    return (
        tier_sort_key(row.priority_tier),
        due,
        epss,
        row.advisory_id,
        row.asset_id,
        row.package_key,
        str(row.finding_id),
    )
