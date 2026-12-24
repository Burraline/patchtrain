"""Reads the Coverage Review queue and records manual closes (design 4.2).

All SQL is parameterized. A manual close is an appended `finding_history` row
(decision 0013); nothing already recorded is changed.
"""

import datetime
import uuid

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.store import timeutil

_SECONDS_PER_DAY = 24 * 60 * 60


class FindingNotFoundError(LookupError):
    """No finding has this ID, or it has no history."""


class AlreadyFixedError(ValueError):
    """The finding's latest status is already `fixed`."""


# Latest history row per finding, and the time a scan last reported it.
_LATEST_SQL = """
WITH latest AS (
  SELECT finding_id, scan_id, status, reason, observed_at
  FROM (
    SELECT h.*, row_number() OVER (
             PARTITION BY h.finding_id
             ORDER BY h.observed_at DESC, h.scan_id DESC
           ) AS position
    FROM finding_history h
  )
  WHERE position = 1
)
"""

# Bandit's B608 reads `+` on SQL text as injection; these parts are constants.
_REVIEW_SQL = _LATEST_SQL + (
    ",\n"  # nosec B608
    """seen AS (
  SELECT finding_id, max(observed_at) AS last_observed
  FROM finding_history
  WHERE status IN ($open, $reopened)
  GROUP BY finding_id
)
SELECT f.finding_id, f.asset_id, f.advisory_id, f.title, l.status, l.reason,
       s.last_observed, s.last_observed <= $cutoff AS stale
FROM latest l
JOIN findings f ON f.finding_id = l.finding_id
JOIN seen s ON s.finding_id = l.finding_id
WHERE l.status <> $fixed
  AND f.finding_id NOT IN (SELECT finding_id FROM finding_merges)
  AND (l.status = $review OR s.last_observed <= $cutoff)
ORDER BY s.last_observed, f.asset_id, f.advisory_id, f.finding_id
"""
)

_ASSUMED_SQL = _LATEST_SQL + (
    "\n"  # nosec B608
    """SELECT f.finding_id, f.asset_id, f.advisory_id, f.title, l.scan_id,
       l.observed_at
FROM latest l
JOIN findings f ON f.finding_id = l.finding_id
JOIN finding_history h
  ON h.finding_id = l.finding_id AND h.scan_id = l.scan_id
 AND h.observed_at = l.observed_at
JOIN scans s ON s.scan_id = l.scan_id
WHERE l.status = $fixed AND h.actor IS NULL
  AND f.finding_id NOT IN (SELECT finding_id FROM finding_merges)
  AND s.coverage_assumed
  AND f.package_name IS NOT NULL
ORDER BY l.observed_at, f.asset_id, f.advisory_id, f.finding_id
"""
)


def review_items(
    con: duckdb.DuckDBPyConnection,
    *,
    now: datetime.datetime,
    stale_days: int,
) -> list[records.ReviewItem]:
    """Returns findings that are `needs_review` or stale, oldest first.

    A finding is stale when no scan has reported it for `stale_days` days.
    Fixed findings are never listed.

    Args:
        con: An open connection.
        now: The time staleness is measured against (time-zone aware).
        stale_days: The staleness limit in days.

    Returns:
        One item per finding to review.
    """
    cutoff = timeutil.to_db(now) - datetime.timedelta(days=stale_days)
    rows = con.execute(
        _REVIEW_SQL,
        {
            "open": enums.FindingStatus.OPEN.value,
            "reopened": enums.FindingStatus.REOPENED.value,
            "fixed": enums.FindingStatus.FIXED.value,
            "review": enums.FindingStatus.NEEDS_REVIEW.value,
            "cutoff": cutoff,
        },
    ).fetchall()
    return [
        records.ReviewItem(
            finding_id=row[0],
            asset_id=row[1],
            advisory_id=row[2],
            title=row[3],
            status=enums.FindingStatus(row[4]),
            reason=row[5],
            last_observed=timeutil.from_db(row[6]),
            days_unobserved=int(
                (timeutil.to_db(now) - row[6]).total_seconds()
                // _SECONDS_PER_DAY
            ),
            stale=bool(row[7]),
        )
        for row in rows
    ]


def assumed_closures(
    con: duckdb.DuckDBPyConnection,
) -> list[records.AssumedClosure]:
    """Returns package findings a scan closed on assumed credentials.

    Only findings that are still closed are listed. Manual closes are not.

    Args:
        con: An open connection.

    Returns:
        One item per such finding, oldest close first.
    """
    rows = con.execute(
        _ASSUMED_SQL, {"fixed": enums.FindingStatus.FIXED.value}
    ).fetchall()
    return [
        records.AssumedClosure(
            finding_id=row[0],
            asset_id=row[1],
            advisory_id=row[2],
            title=row[3],
            scan_id=row[4],
            closed_at=timeutil.from_db(row[5]),
        )
        for row in rows
    ]


def close_finding(
    con: duckdb.DuckDBPyConnection,
    finding_id: uuid.UUID,
    *,
    actor: str,
    reason: str,
    now: datetime.datetime,
) -> None:
    """Marks a finding `fixed` by hand.

    Args:
        con: An open connection.
        finding_id: The finding to close.
        actor: Who closes it.
        reason: Why.
        now: The time of the close (time-zone aware).

    The new row goes under the scan that last recorded the finding, with the
    version it had then, so evaluation and later scans see it as closed.

    Raises:
        FindingNotFoundError: The finding has no history.
        AlreadyFixedError: The finding is already fixed.
        duckdb.Error: Any database failure; nothing is written.
    """
    con.execute("BEGIN")
    try:
        row = con.execute(
            _LATEST_SQL + "SELECT l.scan_id, l.status,"  # nosec B608
            " h.installed_version, l.observed_at"
            " FROM latest l JOIN finding_history h"
            " ON h.finding_id = l.finding_id AND h.scan_id = l.scan_id"
            " AND h.observed_at = l.observed_at"
            " WHERE l.finding_id = ?",
            [str(finding_id)],
        ).fetchone()
        if row is None:
            raise FindingNotFoundError(str(finding_id))
        if row[1] == enums.FindingStatus.FIXED.value:
            raise AlreadyFixedError(str(finding_id))
        con.execute(
            "INSERT INTO finding_history (finding_id, scan_id, status,"
            " installed_version, observed_at, actor, reason)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                str(finding_id),
                row[0],
                enums.FindingStatus.FIXED.value,
                row[2],
                # Sorts after the row it follows, even on a clock tie or skew.
                max(
                    timeutil.to_db(now),
                    row[3] + datetime.timedelta(microseconds=1),
                ),
                actor,
                reason,
            ],
        )
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
