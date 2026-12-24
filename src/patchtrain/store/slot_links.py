"""Joins one installed version stored in two slots (V2-D25).

A language package's `package_slot` is its version only when the report being
read lists more than one version of the package, so two scanners can store one
installed version on one asset twice: once with the slot `''` and once with
the version as its slot. Both findings get the same decision, but queues,
exports and SLA clocks count the package twice.

`relink` joins such a pair with a `finding_merges` row, as an asset merge
does (design 4.1), and changes no key. The merged-away finding leaves
evaluation and the coverage review, and its history, decisions and exceptions
stay with it. Which of the two survives is decided again after every scan,
because evaluation skips a merged-away finding and a finding whose latest
history row is `fixed`: a fixed survivor must never hide an open copy.

Only a pointer between two findings of one asset is touched here. A pointer
from a legacy asset's finding to a finding of its root asset belongs to the
asset merge and is left alone.
"""

import datetime
from collections.abc import Sequence

import duckdb

from patchtrain.domain import enums

# The ecosystems whose slot is "the version, when the report lists several"
# (Trivy, Grype, OSV-Scanner). A generic CSV `product` has its own rule and
# clock links (V2-D2), and an operating-system package's slot is a
# kernel stream, so neither is joined here.
_LANGUAGES = (
    enums.PackageEcosystem.PYPI.value,
    enums.PackageEcosystem.NPM.value,
    enums.PackageEcosystem.MAVEN.value,
    enums.PackageEcosystem.GO.value,
    enums.PackageEcosystem.CARGO.value,
    enums.PackageEcosystem.RUBYGEMS.value,
)

_DELETE_SAME_ASSET_POINTERS = """
DELETE FROM finding_merges WHERE finding_id IN (
  SELECT m.finding_id
  FROM finding_merges m
  JOIN findings a ON a.finding_id = m.finding_id
  JOIN findings b ON b.finding_id = m.merged_into_finding_id
  WHERE a.asset_id = b.asset_id
    AND a.asset_id IN (SELECT unnest(?))
)
"""

_PAIRS = """
WITH last_row AS (
  SELECT finding_id, status, observed_at
  FROM (
    SELECT h.finding_id, h.status, h.observed_at,
           row_number() OVER (
             PARTITION BY h.finding_id
             ORDER BY h.observed_at DESC, h.scan_id DESC
           ) AS position
    FROM finding_history h
    JOIN findings f ON f.finding_id = h.finding_id
    WHERE f.asset_id IN (SELECT unnest(?))
  )
  WHERE position = 1
),
elsewhere AS (
  SELECT m.finding_id
  FROM finding_merges m
  JOIN findings a ON a.finding_id = m.finding_id
  JOIN findings b ON b.finding_id = m.merged_into_finding_id
  WHERE a.asset_id <> b.asset_id
)
SELECT e.finding_id, v.finding_id,
       le.status <> ?, lv.status <> ?, le.observed_at, lv.observed_at
FROM findings e
JOIN findings v
  ON v.asset_id = e.asset_id AND v.advisory_id = e.advisory_id
 AND v.package_key = e.package_key AND v.arch = e.arch
 AND v.installed_version = e.installed_version
JOIN last_row le ON le.finding_id = e.finding_id
JOIN last_row lv ON lv.finding_id = v.finding_id
WHERE e.asset_id IN (SELECT unnest(?))
  AND e.package_slot = ''
  AND v.package_slot <> '' AND v.package_slot = v.installed_version
  AND e.package_ecosystem IN (SELECT unnest(?))
  AND v.package_ecosystem IN (SELECT unnest(?))
  AND e.finding_id NOT IN (SELECT finding_id FROM elsewhere)
  AND v.finding_id NOT IN (SELECT finding_id FROM elsewhere)
ORDER BY e.finding_id, v.finding_id
"""


def _survivor(
    empty: str,
    slotted: str,
    empty_open: bool,
    slotted_open: bool,
    empty_seen: datetime.datetime,
    slotted_seen: datetime.datetime,
) -> tuple[str, str] | None:
    """Picks the finding of a pair that stays, as (loser, survivor).

    The open member survives. When both are open, the one observed last
    does, and the slotted one when they were observed together. A pair that
    is closed on both sides gets no pointer.
    """
    if not empty_open and not slotted_open:
        return None
    if empty_open and not slotted_open:
        return slotted, empty
    if slotted_open and not empty_open:
        return empty, slotted
    if empty_seen > slotted_seen:
        return slotted, empty
    return empty, slotted


def unlink(con: duckdb.DuckDBPyConnection, asset_ids: Sequence[str]) -> None:
    """Deletes the pointers between two findings of one of the assets.

    A scan calls this before it closes the findings it no longer reports,
    because closing skips a merged-away finding: a finding hidden behind a
    pointer would never be closed by its own scanner. `relink` joins the
    pairs again afterwards.

    Args:
        con: An open connection inside a transaction.
        asset_ids: The assets the scan reported.
    """
    assets = sorted(set(asset_ids))
    if assets:
        con.execute(_DELETE_SAME_ASSET_POINTERS, [assets])


def relink(con: duckdb.DuckDBPyConnection, asset_ids: Sequence[str]) -> int:
    """Joins the two-slot pairs of some assets, and drops pointers that no
    longer apply.

    Runs after a scan's history rows are written, inside its transaction.
    Every pointer between two findings of one of the assets is deleted and the
    pairs that qualify now are joined again, so a changed installed version, a
    changed slot or a closed pair is picked up.

    Args:
        con: An open connection inside a transaction.
        asset_ids: The assets the scan reported.

    Returns:
        How many pointers the assets have after the step.
    """
    assets = sorted(set(asset_ids))
    if not assets:
        return 0
    unlink(con, assets)
    pairs = con.execute(
        _PAIRS,
        [
            assets,
            enums.FindingStatus.FIXED.value,
            enums.FindingStatus.FIXED.value,
            assets,
            list(_LANGUAGES),
            list(_LANGUAGES),
        ],
    ).fetchall()
    pointers = []
    for (
        empty,
        slotted,
        empty_open,
        slotted_open,
        empty_seen,
        slotted_seen,
    ) in pairs:
        chosen = _survivor(
            str(empty),
            str(slotted),
            bool(empty_open),
            bool(slotted_open),
            empty_seen,
            slotted_seen,
        )
        if chosen is None:
            continue
        loser, survivor = chosen
        # `chosen` holds IDs as text; the table wants UUIDs.
        pointers.append([loser, survivor])
    if pointers:
        con.executemany(
            "INSERT INTO finding_merges (finding_id, merged_into_finding_id)"
            " VALUES (CAST(? AS UUID), CAST(? AS UUID))",
            pointers,
        )
    return len(pointers)
