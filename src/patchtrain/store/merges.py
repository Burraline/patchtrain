"""Asset merges by pointer.

Design 4.1, V1B-D15 and V1B-D28, decisions 0003 and 0012.

Nothing is deleted or rewritten. A merge sets `assets.merged_into_asset_id` on
the legacy IP-only asset (a plain column that DuckDB can update on a referenced
row, as an early spike found) and inserts rows into `finding_merges` for legacy
findings whose natural key also exists on the surviving asset. Every function
here runs inside the caller's transaction, except `undo_asset_merge`.

The caller reports a merge by asset IDs only, and nothing here logs.
"""

import datetime
import enum
import ipaddress
from collections.abc import Callable, Iterable, Sequence

import duckdb

from patchtrain.domain import records
from patchtrain.domain import staleness
from patchtrain.store import bulk
from patchtrain.store import identities

_FQDN_PREFIX = "fqdn:"
_IP_PREFIX = "ip:"


def _pairs(assets: Iterable[records.AssetRecord]) -> list[tuple[str, str]]:
    """Returns (normalized IP, FQDN asset ID) for hosts a scan reports whole.

    Only a host whose ID is `fqdn:...` and that reports a valid IP counts.
    """
    found = set()
    for asset in assets:
        if not asset.asset_id.startswith(_FQDN_PREFIX):
            continue
        try:
            address = ipaddress.ip_address((asset.ip_address or "").strip())
        except ValueError:
            continue
        found.add((str(address), asset.asset_id))
    return sorted(found)


def record_aliases(
    con: duckdb.DuckDBPyConnection,
    assets: Iterable[records.AssetRecord],
    observed_at: datetime.datetime,
) -> list[tuple[str, str]]:
    """Records an alias row for each IP and FQDN a scan reports together.

    `first_seen_at` is kept and `last_seen_at` moves forward. The assets must
    already be stored.

    Args:
        con: An open connection inside a transaction.
        assets: The assets of the scan.
        observed_at: The scan time as stored (naive UTC).

    Returns:
        The (IP, FQDN asset ID) pairs recorded.
    """
    pairs = _pairs(assets)
    bulk.insert_rows(
        con,
        "INSERT INTO asset_aliases (alias_value, asset_id, first_seen_at,"
        " last_seen_at) VALUES",
        [[ip, asset_id, observed_at, observed_at] for ip, asset_id in pairs],
        "ON CONFLICT (alias_value, asset_id) DO UPDATE SET"
        " last_seen_at = greatest(asset_aliases.last_seen_at,"
        " excluded.last_seen_at)",
    )
    return pairs


class _Verdict(enum.Enum):
    """What to do with one candidate pair."""

    MERGE = "merge"
    DONE = "done"  # Already merged into this asset.
    NONE = "none"  # No IP-only asset to merge.
    SKIP = "skip"


def _count(con: duckdb.DuckDBPyConnection, sql: str, params: list[str]) -> int:
    """Runs a `SELECT count(*)` and returns the number."""
    row = con.execute(sql, params).fetchone()
    return int(row[0]) if row else 0


def _is_root(con: duckdb.DuckDBPyConnection, asset_id: str) -> bool:
    row = con.execute(
        "SELECT merged_into_asset_id FROM assets WHERE asset_id = ?",
        [asset_id],
    ).fetchone()
    return row is not None and row[0] is None


def _decide(
    con: duckdb.DuckDBPyConnection,
    ip: str,
    canonical: str,
    observed_at: datetime.datetime,
) -> _Verdict:
    """Decides one candidate pair.

    shortcut: this runs a few small queries per pair, which is fine for the
    handful of IP and FQDN pairs a scan reports. Batch them into set-based
    queries if a scan ever reports tens of thousands of pairs.
    """
    legacy = f"{_IP_PREFIX}{ip}"
    row = con.execute(
        "SELECT merged_into_asset_id FROM assets WHERE asset_id = ?", [legacy]
    ).fetchone()
    if row is None:
        return _Verdict.NONE
    if row[0] == canonical:
        return _Verdict.DONE
    if _count(
        con,
        "SELECT count(*) FROM asset_unmerges"
        " WHERE legacy_asset_id = ? AND canonical_asset_id = ?",
        [legacy, canonical],
    ):
        return _Verdict.SKIP  # Unmerged by hand: never again.
    # An alias on another asset blocks only while it is valid: seen with the
    # IP within the staleness limit of this scan (V1B-D28). The comparison is
    # the coverage review's: exactly the limit is already stale.
    cutoff = observed_at - datetime.timedelta(days=staleness.DEFAULT_STALE_DAYS)
    blocking_aliases = con.execute(
        "SELECT count(*) FROM asset_aliases"
        " WHERE alias_value = ? AND asset_id NOT IN (?, ?)"
        " AND last_seen_at > ?",
        [ip, legacy, canonical, cutoff],
    ).fetchone()
    blocked = blocking_aliases is not None and blocking_aliases[0] > 0
    inbound = _count(
        con,
        "SELECT count(*) FROM assets WHERE merged_into_asset_id = ?",
        [legacy],
    )
    # Never make a chain or a cycle: both ends must be roots, and nothing
    # may already point at the legacy asset.
    if row[0] is not None or blocked or inbound or not _is_root(con, canonical):
        return _Verdict.SKIP
    return _Verdict.MERGE


def merge_assets(
    con: duckdb.DuckDBPyConnection,
    pairs: Iterable[tuple[str, str]],
    observed_at: datetime.datetime,
) -> tuple[list[records.AssetMerge], int]:
    """Merges `ip:x` into `fqdn:h` for each pair that passes the V1B-D15 rule.

    A pair merges when the legacy `ip:x` asset exists, no valid alias row
    for `x` names any asset but `ip:x` and `fqdn:h` (valid: last seen with
    `x` less than `DEFAULT_STALE_DAYS` before the scan; the scan's own pairs
    are recorded first, so two FQDNs on one IP in one scan both skip), both
    assets are roots, nothing points at the legacy asset, and the pair was
    never unmerged by hand. A merge stores the scan time in
    `assets.merged_at`.

    Args:
        con: An open connection inside a transaction.
        pairs: (IP, FQDN asset ID) pairs from `record_aliases`.
        observed_at: The scan time as stored (naive UTC).

    Returns:
        The merges performed, and how many candidates were skipped. A pair
        that was merged earlier, or whose legacy asset does not exist, is
        neither.
    """
    merged: list[records.AssetMerge] = []
    skipped = 0
    for ip, canonical in sorted(set(pairs)):
        verdict = _decide(con, ip, canonical, observed_at)
        if verdict == _Verdict.SKIP:
            skipped += 1
        elif verdict == _Verdict.MERGE:
            legacy = f"{_IP_PREFIX}{ip}"
            con.execute(
                "UPDATE assets SET merged_into_asset_id = ?, merged_at = ?"
                " WHERE asset_id = ? AND merged_into_asset_id IS NULL",
                [canonical, observed_at, legacy],
            )
            merged.append(records.AssetMerge(legacy, canonical))
    return merged, skipped


def merge_findings(con: duckdb.DuckDBPyConnection, root_ids: list[str]) -> int:
    """Merges legacy findings into the same finding on their root asset.

    For each asset that points at one of `root_ids`, a finding whose natural
    key (advisory, package, arch, slot) also exists on the root gets a
    `finding_merges` row. A legacy finding with no match stays canonical and
    resolves through `asset_root`. One set-based statement.

    Args:
        con: An open connection inside a transaction.
        root_ids: Asset IDs the scan reported.

    Returns:
        How many finding merges were inserted.
    """
    rows = con.execute(
        "INSERT INTO finding_merges (finding_id, merged_into_finding_id)"
        " SELECT l.finding_id, c.finding_id"
        " FROM assets a"
        " JOIN findings l ON l.asset_id = a.asset_id"
        " JOIN findings c ON c.asset_id = a.merged_into_asset_id"
        "  AND c.advisory_id = l.advisory_id"
        "  AND c.package_key = l.package_key AND c.arch = l.arch"
        "  AND c.package_slot = l.package_slot"
        " WHERE a.merged_into_asset_id IN (SELECT unnest(?))"
        "  AND l.finding_id NOT IN (SELECT finding_id FROM finding_merges)"
        "  AND c.finding_id NOT IN (SELECT finding_id FROM finding_merges)"
        " RETURNING finding_id",
        [root_ids],
    ).fetchall()
    return len(rows)


def count_merged_findings(
    con: duckdb.DuckDBPyConnection, legacy_id: str
) -> int:
    """Returns how many findings of `legacy_id` are merged into others.

    Args:
        con: An open connection.
        legacy_id: The legacy asset.

    Returns:
        The number of `finding_merges` rows for that asset's findings.
    """
    row = con.execute(
        "SELECT count(*) FROM finding_merges m"
        " JOIN findings f ON f.finding_id = m.finding_id"
        " JOIN findings t ON t.finding_id = m.merged_into_finding_id"
        " WHERE f.asset_id = ? AND t.asset_id <> f.asset_id",
        [legacy_id],
    ).fetchone()
    return int(row[0]) if row else 0


class OutOfScopeError(ValueError):
    """Storing the scan would reach an asset its caller may not touch.

    The scan's own assets are checked before it is stored; this is the
    check after its merges, when an asset outside the scope would join one
    of the scan's assets (OS-D28). The message has a count only.

    Attributes:
        assets: How many assets outside the scope the scan reached.
    """

    def __init__(self, assets: int) -> None:
        noun, verb = ("asset", "is") if assets == 1 else ("assets", "are")
        super().__init__(
            f"{assets} stored {noun} outside --scope {verb} or would be"
            " merged with an asset of the file"
        )
        self.assets = assets


def check_scope(
    con: duckdb.DuckDBPyConnection,
    asset_ids: Sequence[str],
    allow: Callable[[str], bool] | None,
) -> None:
    """Refuses a scan whose merges reach an asset outside the scope.

    Every asset in the merge group of a scan's asset counts: one merged
    into it, the one it is merged into, and their own merges, whether the
    merge is older or this scan's.

    Args:
        con: An open connection: inside the scan's transaction, after the
            merges, or for a scan stored before.
        asset_ids: The scan's assets.
        allow: The scope check, or None.

    Raises:
        OutOfScopeError: An asset of a group is outside the scope.
    """
    if allow is None:
        return
    rows = con.execute(
        "SELECT DISTINCT b.asset_id FROM asset_root a"
        " JOIN asset_root b ON a.root_asset_id = b.root_asset_id"
        " WHERE a.asset_id IN (SELECT unnest(?))",
        [list(asset_ids)],
    ).fetchall()
    outside = sum(1 for (asset_id,) in rows if not allow(str(asset_id)))
    if outside:
        raise OutOfScopeError(outside)


def apply_scan(
    con: duckdb.DuckDBPyConnection,
    assets: Iterable[records.AssetRecord],
    observed_at: datetime.datetime,
    allow: Callable[[str], bool] | None = None,
) -> tuple[list[records.AssetMerge], int, int]:
    """Runs the whole merge step for one scan (after assets and findings).

    IP aliases merge first (V1B-D15), then assets that share a strong
    identity (ID-D4, `store.identities`).

    Args:
        con: An open connection inside a transaction.
        assets: The assets of the scan, already stored.
        observed_at: The scan time as stored (naive UTC).
        allow: Says whether an asset ID is in the caller's scope (`ingest
            --scope`, OS-D28), or None for no scope. After the merges, every
            asset in the merge group of one of the scan's assets must be
            allowed.

    Returns:
        The merges performed (with their finding counts), the skipped count
        (IP pairs and identity conflicts), and the assets left unmerged
        because their identity matched two or more stronger assets.

    Raises:
        OutOfScopeError: A merge group holds an asset outside `allow`. The
            caller's transaction must be rolled back.
    """
    asset_list = list(assets)
    pairs = record_aliases(con, asset_list, observed_at)
    merged, skipped = merge_assets(con, pairs, observed_at)
    identities.record(con, asset_list, observed_at)
    outcome = identities.merge(con, asset_list, observed_at)
    merged.extend(outcome.merges)
    check_scope(con, [a.asset_id for a in asset_list], allow)
    merge_findings(
        con,
        sorted(
            {a.asset_id for a in asset_list} | {m.canonical_id for m in merged}
        ),
    )
    return (
        [
            records.AssetMerge(
                m.legacy_id,
                m.canonical_id,
                count_merged_findings(con, m.legacy_id),
            )
            for m in merged
        ],
        skipped + outcome.conflicts,
        outcome.ambiguous,
    )


def undo_asset_merge(
    con: duckdb.DuckDBPyConnection,
    legacy_id: str,
    *,
    actor: str,
    reason: str,
    at: datetime.datetime,
) -> bool:
    """Reverses a merge: the legacy asset and its findings stand alone again.

    Clears the asset pointer and its `merged_at`, deletes the
    `finding_merges` rows of the legacy asset's findings, and appends an
    `asset_unmerges` row, all in one transaction. The alias rows stay (they
    are history). The appended row stops ingest from merging the same pair
    again. The `unmerge` command calls this (V1B-D33).

    Args:
        con: An open writable connection.
        legacy_id: The merged-away asset.
        actor: Who undoes it (checked by the caller).
        reason: Why (checked by the caller).
        at: When, as stored (naive UTC).

    Returns:
        True if the asset was merged and is now a root.
    """
    con.execute("BEGIN")
    try:
        row = con.execute(
            "SELECT merged_into_asset_id FROM assets WHERE asset_id = ?",
            [legacy_id],
        ).fetchone()
        if row is None or row[0] is None:
            con.execute("ROLLBACK")
            return False
        # Only the pointers to another asset's findings are the merge's. A
        # pointer between two findings of this asset joins one version stored
        # in two slots and has nothing to do with the merge.
        con.execute(
            "DELETE FROM finding_merges WHERE finding_id IN"
            " (SELECT f.finding_id FROM findings f"
            "  JOIN finding_merges m ON m.finding_id = f.finding_id"
            "  JOIN findings t ON t.finding_id = m.merged_into_finding_id"
            "  WHERE f.asset_id = ? AND t.asset_id <> f.asset_id)",
            [legacy_id],
        )
        con.execute(
            "INSERT INTO asset_unmerges VALUES (?, ?, ?, ?, ?)",
            [legacy_id, row[0], actor, reason, at],
        )
        con.execute(
            "UPDATE assets SET merged_into_asset_id = NULL, merged_at = NULL"
            " WHERE asset_id = ?",
            [legacy_id],
        )
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return True
