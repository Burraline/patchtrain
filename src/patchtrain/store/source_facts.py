"""What the source report said about findings (V2-D4, migration 0011).

One row per finding per scan in `finding_source_facts`. The comparison query
sets those facts against the latest run's priority, and returns counts only.
"""

import datetime
from typing import NamedTuple

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.store import bulk

LONG_SLA_DAYS = 60  # The default line: this many days or more counts as long.
MAX_LONG_SLA_DAYS = 3650  # The most days a source SLA can state (V2-D4).
TIERS = (
    enums.PriorityTier.ACT_NOW,
    enums.PriorityTier.ACT_SOON,
    enums.PriorityTier.TRACK,
    enums.PriorityTier.DEFER,
)
# V2B-D26 (a): two bands. A source Critical or High is urgent and matches
# ACT_NOW and ACT_SOON; a source Medium or Low matches TRACK and DEFER.
_URGENT_TIERS = frozenset(TIERS[:2])
_URGENT_SEVERITIES = (enums.SourceSeverity.CRITICAL, enums.SourceSeverity.HIGH)
_LOW_SEVERITIES = (enums.SourceSeverity.MEDIUM, enums.SourceSeverity.LOW)
_NO_FIX_STATUSES = (
    enums.SourceStatus.WILL_NOT_FIX,
    enums.SourceStatus.FIX_DEFERRED,
    enums.SourceStatus.END_OF_LIFE,
)


class TierCounts(NamedTuple):
    """How one priority tier compares with the source's own urgency.

    Attributes:
        findings: Findings the run put in this tier.
        cves: Distinct advisories among them.
        assets: Distinct assets among them.
        no_source_data: Findings the source said nothing usable about. They
            are in none of the three counts below, and are not zeros.
        medium_or_low: Findings the source rates medium or low.
        not_breached: Findings the source says are not past their SLA.
        long_sla: Findings with a source SLA of the long-SLA line or more.
        status_not_affected: Findings whose newest source status is
            `not_affected`.
        status_no_fix: Findings whose newest source status is `will_not_fix`,
            `fix_deferred` or `end_of_life`.
        urgent_at_source: Findings the source rates critical or high.
        sla_breached: Findings the source says are past their SLA.
        as_urgent: Findings in the same band as the source (V2B-D26 a):
            critical or high in ACT_NOW or ACT_SOON, medium or low in TRACK
            or DEFER.
        less_urgent: Findings this tier rates less urgent than the source:
            a source critical or high in TRACK or DEFER, or a breached
            source SLA in DEFER. Always 0 for ACT_NOW and ACT_SOON.
    """

    findings: int
    cves: int
    assets: int
    no_source_data: int
    medium_or_low: int
    not_breached: int
    long_sla: int
    status_not_affected: int = 0
    status_no_fix: int = 0
    urgent_at_source: int = 0
    sla_breached: int = 0
    as_urgent: int = 0
    less_urgent: int = 0


def insert(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    observed_at: datetime.datetime,
    rows: list[tuple[str, int, records.SourceFacts]],
) -> None:
    """Stores the facts one scan gave, inside the caller's transaction.

    Args:
        con: An open connection.
        scan_id: The scan the facts came from.
        observed_at: When the scan was ingested.
        rows: (finding ID, row number, facts) triples, the row number being
            the row's order among that finding's rows in this scan (0 for the
            first). An empty list inserts nothing.
    """
    bulk.insert_rows(
        con,
        "INSERT INTO finding_source_facts (finding_id, scan_id, row_number,"
        " severity, sla_days, sla_breached, observed_at, vendor_status)"
        " VALUES",
        [
            [
                finding_id,
                scan_id,
                row_number,
                facts.severity.value if facts.severity else None,
                facts.sla_days,
                facts.sla_breached,
                observed_at,
                facts.status.value if facts.status else None,
            ]
            for finding_id, row_number, facts in rows
        ],
    )


_COMPARISON_SQL = """
WITH rooted AS (
  -- Every stored row, filed under the finding it now counts for: a merged
  -- finding counts with the one it was merged into (V2-D18 g).
  SELECT r.root_finding_id AS finding_id, s.scan_id, s.observed_at,
         s.severity, s.sla_days, s.sla_breached, s.vendor_status,
         (s.severity IS NULL AND s.sla_days IS NULL
          AND s.sla_breached IS NULL) AS blank
  FROM finding_source_facts s
  JOIN finding_root r ON r.finding_id = s.finding_id
),
newest AS (
  -- The newest scan that said anything about the finding or what it was
  -- merged with. The tie-break is explicit: a later ID wins.
  SELECT finding_id, scan_id FROM (
    SELECT finding_id, scan_id,
           row_number() OVER (
             PARTITION BY finding_id ORDER BY observed_at DESC, scan_id DESC
           ) AS n
    FROM (SELECT DISTINCT finding_id, scan_id, observed_at FROM rooted)
  ) WHERE n = 1
),
judged AS (
  -- The least urgent reading of every row of that scan (V2-D18 c): a fact
  -- holds only if every row says it. A blank row beside a row with facts
  -- adds nothing (V2-D18 d), so it is neutral in the AND.
  SELECT r.finding_id,
         bool_or(NOT r.blank) AS has_facts,
         bool_and(r.blank OR coalesce(r.severity IN (?, ?), FALSE)) AS low,
         bool_and(r.blank OR coalesce(r.severity IN (?, ?), FALSE)) AS urgent,
         bool_and(
           r.blank OR coalesce(r.sla_breached IS TRUE, FALSE)
         ) AS breached,
         bool_and(
           r.blank OR coalesce(r.sla_breached IS FALSE, FALSE)
         ) AS not_breached,
         bool_and(r.blank OR coalesce(r.sla_days >= ?, FALSE)) AS long_sla,
         bool_and(coalesce(r.vendor_status = ?, FALSE)) AS not_affected,
         bool_and(coalesce(r.vendor_status IN (?, ?, ?), FALSE)) AS no_fix
  FROM rooted r
  JOIN newest n ON n.finding_id = r.finding_id AND n.scan_id = r.scan_id
  GROUP BY r.finding_id
),
picked AS (
  -- A decision is judged by the facts of the finding it now counts for, so
  -- a run evaluated before a merge reads the merged-away finding through
  -- its root, as a fresh run does.
  SELECT d.priority_tier AS tier, f.advisory_id, f.asset_id,
         coalesce(j.has_facts, FALSE) AS has_facts,
         coalesce(j.has_facts AND j.low, FALSE) AS low,
         coalesce(j.has_facts AND j.urgent, FALSE) AS urgent,
         coalesce(j.has_facts AND j.breached, FALSE) AS breached,
         coalesce(j.has_facts AND j.not_breached, FALSE) AS not_breached,
         coalesce(j.has_facts AND j.long_sla, FALSE) AS long_sla,
         coalesce(j.not_affected, FALSE) AS not_affected,
         coalesce(j.no_fix, FALSE) AS no_fix
  FROM decisions d
  JOIN findings f ON f.finding_id = d.finding_id
  LEFT JOIN finding_root fr ON fr.finding_id = d.finding_id
  LEFT JOIN judged j
    ON j.finding_id = coalesce(fr.root_finding_id, d.finding_id)
  WHERE d.run_id = ? AND d.priority_tier IN (?, ?, ?, ?)
)
SELECT tier,
       count(*),
       count(DISTINCT advisory_id),
       count(DISTINCT asset_id),
       count(*) FILTER (WHERE NOT has_facts),
       count(*) FILTER (WHERE low),
       count(*) FILTER (WHERE not_breached),
       count(*) FILTER (WHERE long_sla),
       count(*) FILTER (WHERE not_affected),
       count(*) FILTER (WHERE no_fix),
       count(*) FILTER (WHERE urgent),
       count(*) FILTER (WHERE breached),
       count(*) FILTER (WHERE urgent OR breached),
       count(*) FILTER (WHERE low AND NOT breached)
FROM picked GROUP BY tier
"""


def comparison(
    con: duckdb.DuckDBPyConnection,
    run_id: str,
    *,
    long_sla_days: int = LONG_SLA_DAYS,
) -> dict[enums.PriorityTier, TierCounts]:
    """Compares one run's findings in each tier with the source.

    Each finding is judged by the newest generic scan that contained it. If
    that scan said nothing usable about it (all three facts empty), the
    finding counts as "no source data", and older scans' facts do not count.
    A Nessus scan writes no row, so a finding last seen in one keeps the
    facts of the newest generic scan before it.

    Every row of that scan counts (V2-D18 c): a fact holds only when
    every row with facts says so, and a blank row beside one with facts
    adds nothing. A finding merged into another is judged with it (V2-D18
    g): the rows of both are filed under the root finding, the newest scan
    that contained either is used, and the stored rows are not rewritten.
    A decision is read through its root too, so a run evaluated before a
    merge judges the merged-away finding by the root's facts; it still
    counts both decisions, because the run holds both.

    Args:
        con: An open connection.
        run_id: The evaluation run.
        long_sla_days: A source SLA of this many days or more counts as long
            (default `LONG_SLA_DAYS`).

    Returns:
        Counts for ACT_NOW, ACT_SOON, TRACK and DEFER (V2B-D26 adds the
        last two). A tier with no findings has all zeros, which is a true
        zero: there were no findings to compare.
    """
    rows = con.execute(
        _COMPARISON_SQL,
        [
            *(severity.value for severity in _LOW_SEVERITIES),
            *(severity.value for severity in _URGENT_SEVERITIES),
            long_sla_days,
            enums.SourceStatus.NOT_AFFECTED.value,
            *(status.value for status in _NO_FIX_STATUSES),
            run_id,
            *(tier.value for tier in TIERS),
        ],
    ).fetchall()
    found = {
        enums.PriorityTier(row[0]): _counts(enums.PriorityTier(row[0]), row)
        for row in rows
    }
    return {
        tier: found.get(tier, TierCounts(0, 0, 0, 0, 0, 0, 0)) for tier in TIERS
    }


def _counts(tier: enums.PriorityTier, row: tuple[object, ...]) -> TierCounts:
    """Builds one tier's counts, placing it in its band (V2B-D26 a).

    In DEFER a finding past its source SLA is less urgent only, never as
    urgent too, so the two bands never add up to more than the findings
    (owner decision 2026-12-11).
    """
    values = [int(str(v)) for v in row[1:]]
    *stored, urgent_or_breached, low_not_breached = values
    counts = TierCounts(*stored)
    if tier in _URGENT_TIERS:
        return counts._replace(as_urgent=counts.urgent_at_source)
    if tier == enums.PriorityTier.DEFER:
        return counts._replace(
            as_urgent=low_not_breached, less_urgent=urgent_or_breached
        )
    return counts._replace(
        as_urgent=counts.medium_or_low, less_urgent=counts.urgent_at_source
    )


def code_levels(
    con: duckdb.DuckDBPyConnection,
) -> dict[tuple[str, str], enums.SourceSeverity]:
    """Returns the level of each finding in each SARIF log (V4-D48).

    A SARIF result's level is stored as the source's severity (`high` for
    `error`, `medium` for `warning`, `low` for `note`).

    Args:
        con: An open connection.

    Returns:
        The severity by (finding ID as text, scan ID), for SARIF scans
        only.
    """
    rows = con.execute(
        "SELECT CAST(s.finding_id AS VARCHAR), s.scan_id, s.severity"
        " FROM finding_source_facts s JOIN scans c ON c.scan_id = s.scan_id"
        " WHERE c.source_format = ? AND s.row_number = 0"
        " AND s.severity IS NOT NULL",
        [enums.SourceFormat.SARIF_JSON.value],
    ).fetchall()
    return {(row[0], row[1]): enums.SourceSeverity(row[2]) for row in rows}
