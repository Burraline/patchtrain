"""Holds findings a filtered Trivy report leaves out (V2B-D11 d).

A Trivy report counts as complete coverage of its artifact, so a finding a
later report no longer lists is closed as fixed. A report made with
`--severity HIGH,CRITICAL` or `--ignore-unfixed` leaves out a whole class
of findings, and closing them would be wrong. So, before a Trivy scan is
stored, the classes of the asset's outstanding findings (latest status
`open`, `reopened` or `needs_review`) are compared with the report:

* a source severity band (critical, high, medium, low) that outstanding
  findings have and the report has none of; and
* findings with no fixed version, where outstanding findings have some and
  the report has none

have vanished. An absent finding in a vanished class is written as
`needs_review` with a reason that names the class, never closed. Outstanding
rather than "the previous scan" is the owner's reading (2026-12-08): a
second filtered report in a row must not close what the first one held.
"""

import dataclasses
from collections.abc import Iterable
from collections.abc import Sequence
from typing import Final

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records

BANDS: Final = (
    enums.SourceSeverity.CRITICAL,
    enums.SourceSeverity.HIGH,
    enums.SourceSeverity.MEDIUM,
    enums.SourceSeverity.LOW,
)
"""The severity bands a filter can drop, most severe first."""
_BAND_VALUES: Final = frozenset(b.value for b in BANDS)

NO_FIX: Final = records.NO_FIX_CLASS
"""The class of findings with no fixed version (`--ignore-unfixed`)."""
UNKNOWN: Final = records.UNKNOWN_SEVERITY_CLASS
"""The class of findings with no source severity, held like a band
(owner, 2026-12-08: an `UNKNOWN` finding must not close under
`--severity HIGH,CRITICAL`)."""
_ORDER: Final = (*(b.value for b in BANDS), UNKNOWN, NO_FIX)

_REASON_PREFIX: Final = "the report lists no "
_REASON_SUFFIX: Final = " (was it filtered?)"


def reason(cls: str) -> str:
    """Returns the history reason for a finding held for one class.

    Args:
        cls: A band's value (`low`), `UNKNOWN` or `NO_FIX`.

    Returns:
        For example `the report lists no LOW findings (was it filtered?)`.
    """
    if cls == NO_FIX:
        what = "findings without a fix"
    elif cls == UNKNOWN:
        what = "findings of UNKNOWN severity"
    else:
        what = f"{cls.upper()} findings"
    return f"{_REASON_PREFIX}{what}{_REASON_SUFFIX}"


REASONS: Final = frozenset(reason(c) for c in _ORDER)
"""Every reason a held finding can have; `--complete` closes only these."""


@dataclasses.dataclass(frozen=True)
class Holds:
    """The findings a scan holds for review, and why.

    Attributes:
        reasons: For each held finding ID, the reason to store.
        classes: The vanished classes that held at least one finding, bands
            first (most severe first), then `UNKNOWN`, then `NO_FIX`.
    """

    reasons: dict[str, str] = dataclasses.field(default_factory=dict)
    classes: tuple[str, ...] = ()


# The latest status of each finding on the scan's assets, with the severity
# from its newest source facts and whether it has a fixed version. A merged
# finding is left out, as the absent-finding rule leaves it out.
_OUTSTANDING_SQL = """
WITH latest AS (
  SELECT h.finding_id, h.status,
         row_number() OVER (
           PARTITION BY h.finding_id
           ORDER BY h.observed_at DESC, h.scan_id DESC
         ) AS position
  FROM finding_history h
  JOIN findings f ON f.finding_id = h.finding_id
  WHERE f.asset_id IN (SELECT unnest($assets))
    AND f.finding_id NOT IN (SELECT finding_id FROM finding_merges)
),
facts AS (
  SELECT s.finding_id, s.severity,
         row_number() OVER (
           PARTITION BY s.finding_id
           ORDER BY s.observed_at DESC, s.scan_id DESC, s.row_number
         ) AS position
  FROM finding_source_facts s
  JOIN findings f ON f.finding_id = s.finding_id
  WHERE f.asset_id IN (SELECT unnest($assets))
)
SELECT CAST(l.finding_id AS VARCHAR), f.asset_id, s.severity,
       f.scanner_fixed_ver IS NULL
FROM latest l
JOIN findings f ON f.finding_id = l.finding_id
LEFT JOIN facts s ON s.finding_id = l.finding_id AND s.position = 1
WHERE l.position = 1 AND l.status IN ($open, $reopened, $review)
"""


def plan(
    con: duckdb.DuckDBPyConnection,
    parsed: records.ParsedScan,
    seen: Iterable[str],
) -> Holds:
    """Works out which absent findings a report holds for review.

    Call it before the scan's findings are written: it reads the stored
    fixed versions, which the scan then replaces.

    Args:
        con: An open connection, inside the scan's transaction.
        parsed: The report's assets and findings.
        seen: The IDs of the findings the report lists.

    Returns:
        The held findings and the classes that held them. Empty for an
        asset with no outstanding findings (its first scan).
    """
    rows = con.execute(
        _OUTSTANDING_SQL,
        {
            "assets": [a.asset_id for a in parsed.assets],
            "open": enums.FindingStatus.OPEN.value,
            "reopened": enums.FindingStatus.REOPENED.value,
            "review": enums.FindingStatus.NEEDS_REVIEW.value,
        },
    ).fetchall()
    present = _present_classes(parsed.findings)
    outstanding: dict[str, set[str]] = {}
    for _, asset_id, severity, no_fix in rows:
        outstanding.setdefault(asset_id, set()).update(
            _classes(severity, bool(no_fix))
        )
    vanished = {
        asset_id: classes - present.get(asset_id, set())
        for asset_id, classes in outstanding.items()
    }
    listed = set(seen)
    reasons: dict[str, str] = {}
    used: set[str] = set()
    for finding_id, asset_id, severity, no_fix in rows:
        if finding_id in listed:
            continue
        for cls in _classes(severity, bool(no_fix)):
            if cls in vanished[asset_id]:
                reasons[finding_id] = reason(cls)
                used.add(cls)
                break
    return Holds(reasons, tuple(c for c in _ORDER if c in used))


def _classes(severity: str | None, no_fix: bool) -> list[str]:
    """Returns a finding's classes, its band first.

    Args:
        severity: Its source severity, or None.
        no_fix: True when it has no fixed version.

    Returns:
        Its band (when it is one of the four), or `UNKNOWN` when it has no
        severity, then `NO_FIX` (when it has no fix). A severity outside the
        bands (`informational`) is no class.
    """
    classes: list[str] = []
    if severity is None:
        classes.append(UNKNOWN)
    elif severity in _BAND_VALUES:
        classes.append(severity)
    if no_fix:
        classes.append(NO_FIX)
    return classes


def _present_classes(
    findings: Sequence[records.FindingRecord],
) -> dict[str, set[str]]:
    """Returns the classes the report lists, by asset.

    Args:
        findings: The report's findings.

    Returns:
        For each asset, the bands of its findings' source severities (every
        row's), `UNKNOWN` when one has no severity, and `NO_FIX` when one
        has no fixed version.
    """
    present: dict[str, set[str]] = {}
    for finding in findings:
        classes = present.setdefault(finding.asset_id, set())
        for facts in (finding.source_facts, *finding.more_source_facts):
            if facts is None or facts.severity is None:
                classes.add(UNKNOWN)
            elif facts.severity in BANDS:
                classes.add(facts.severity.value)
        if finding.scanner_fixed_ver is None:
            classes.add(NO_FIX)
    return present


def apply(con: duckdb.DuckDBPyConnection, scan_id: str, holds: Holds) -> int:
    """Turns the scan's `fixed` rows for held findings into `needs_review`.

    Args:
        con: An open connection, inside the scan's transaction, after the
            scan's absent findings were written.
        scan_id: The scan.
        holds: What `plan` returned.

    Returns:
        How many findings were held.
    """
    held = 0
    by_reason: dict[str, list[str]] = {}
    for finding_id, why in holds.reasons.items():
        by_reason.setdefault(why, []).append(finding_id)
    for why, finding_ids in by_reason.items():
        row = con.execute(
            "UPDATE finding_history SET status = ?, reason = ?"
            " WHERE scan_id = ? AND status = ?"
            " AND finding_id IN (SELECT CAST(unnest(?) AS UUID))",
            [
                enums.FindingStatus.NEEDS_REVIEW.value,
                why,
                scan_id,
                enums.FindingStatus.FIXED.value,
                finding_ids,
            ],
        ).fetchone()
        held += int(row[0]) if row else 0
    return held


class NotNewestError(ValueError):
    """A later scan of the same artifact is stored."""


def complete(con: duckdb.DuckDBPyConnection, scan_id: str) -> int:
    """Closes the findings a stored scan held because a class vanished.

    `ingest --complete` on a file that is already stored says the report
    was not filtered after all (owner, 2026-12-08). The scan's held rows
    become `fixed`, as they would have been, but only while it is still
    the newest scan of each of its assets: a later scan has already
    decided those findings.

    Args:
        con: An open writable connection.
        scan_id: The stored scan.

    Returns:
        How many findings were closed.

    Raises:
        NotNewestError: A later scan of one of its assets is stored.
        duckdb.Error: Any database failure; the transaction is rolled back.
    """
    con.execute("BEGIN")
    try:
        later = con.execute(
            "SELECT count(*) FROM scan_asset_coverage c"
            " JOIN scans s ON s.scan_id = c.scan_id"
            " JOIN scans me ON me.scan_id = $scan"
            " WHERE c.asset_id IN (SELECT asset_id FROM scan_asset_coverage"
            "   WHERE scan_id = $scan)"
            "   AND c.scan_id <> $scan"
            "   AND (s.ingested_at > me.ingested_at"
            "     OR (s.ingested_at = me.ingested_at"
            "         AND s.scan_id > me.scan_id))",
            {"scan": scan_id},
        ).fetchone()
        if later and later[0]:
            raise NotNewestError(
                "a later scan of this artifact is stored, so --complete"
                " cannot change what this one held"
            )
        closed = con.execute(
            "UPDATE finding_history SET status = $fixed, reason = NULL"
            " WHERE scan_id = $scan AND status = $review"
            " AND reason IN (SELECT unnest($reasons))",
            {
                "fixed": enums.FindingStatus.FIXED.value,
                "review": enums.FindingStatus.NEEDS_REVIEW.value,
                "scan": scan_id,
                "reasons": sorted(REASONS),
            },
        ).fetchone()
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return int(closed[0]) if closed else 0
