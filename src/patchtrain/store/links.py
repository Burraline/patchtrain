"""Links between assets that stay separate (spec v0.2e HI-D2, HI-D9).

A generic CSV row that names a host and a container image records that the
host runs the image. A link is never deleted, and nothing merges, closes or
takes an owner across one: the merge code never reads this table.
"""

import datetime
from collections.abc import Iterable

import duckdb

from patchtrain.domain import trace
from patchtrain.store import bulk

RUNS = "runs"
"""The relation of a host to an image it runs."""

DEPLOYED_FROM = "deployed_from"
"""The relation of a host or function (parent) to the repository (child)
it is deployed from (spec v0.4 V4-D58)."""

BUILT_FROM = "built_from"
"""The relation of an image (parent) to the repository (child) it is
built from (spec v0.4 V4-D54)."""

LIVE_DAYS = 30
"""A link not seen for this many days before its image was last seen is
not counted (HI-D9; the coverage review's staleness default)."""


def record(
    con: duckdb.DuckDBPyConnection,
    pairs: Iterable[tuple[str, str]],
    observed_at: datetime.datetime,
) -> None:
    """Records that each host runs each image, keeping `first_seen_at`.

    Args:
        con: An open connection inside a transaction; both assets of every
            pair are stored.
        pairs: `(host asset ID, image asset ID)` pairs from one scan.
        observed_at: The scan time as stored (naive UTC).
    """
    bulk.insert_rows(
        con,
        "INSERT INTO asset_links (parent_asset_id, child_asset_id, relation,"
        " first_seen_at, last_seen_at) VALUES",
        [
            [parent, child, RUNS, observed_at, observed_at]
            for parent, child in sorted(set(pairs))
        ],
        "ON CONFLICT (parent_asset_id, child_asset_id, relation) DO UPDATE"
        " SET last_seen_at = greatest(asset_links.last_seen_at,"
        " excluded.last_seen_at)",
    )


def hosts_running(
    con: duckdb.DuckDBPyConnection, asset_ids: Iterable[str]
) -> dict[str, int]:
    """Counts the hosts that run each image.

    A host counts once however many of its merged assets carry the link (it
    is counted by its root). A link last seen more than `LIVE_DAYS` before
    the image itself was last seen is left out.

    Args:
        con: An open connection.
        asset_ids: Image asset IDs; any other ID counts 0.

    Returns:
        The count for each ID that has at least one live link.
    """
    wanted = sorted(set(asset_ids))
    if not wanted:
        return {}
    rows = con.execute(
        "SELECT l.child_asset_id, count(DISTINCT r.root_asset_id)"
        " FROM asset_links l"
        " JOIN assets c ON c.asset_id = l.child_asset_id"
        " JOIN asset_root r ON r.asset_id = l.parent_asset_id"
        " WHERE l.relation = ? AND l.child_asset_id IN (SELECT unnest(?))"
        "   AND l.last_seen_at >= c.last_seen - to_days(?)"
        " GROUP BY l.child_asset_id",
        [RUNS, wanted, LIVE_DAYS],
    ).fetchall()
    return {str(child): int(count) for child, count in rows}


def record_sources(
    con: duckdb.DuckDBPyConnection,
    built: Iterable[tuple[str, str]],
    deployed: Iterable[tuple[str, str]],
    observed_at: datetime.datetime,
) -> tuple[int, int]:
    """Records which repositories images and hosts come from (V4-D54, V4-D58).

    A source never makes an asset: a pair whose repository is not stored
    makes no link.

    Args:
        con: An open connection inside a transaction.
        built: `(image asset ID, repository asset ID)` pairs from one scan.
        deployed: `(host asset ID, repository asset ID)` pairs.
        observed_at: The scan time as stored (naive UTC).

    Returns:
        How many pairs made a link, and how many did not.
    """
    pairs = [(a, r, BUILT_FROM) for a, r in sorted(set(built))] + [
        (a, r, DEPLOYED_FROM) for a, r in sorted(set(deployed))
    ]
    stored = {
        str(asset)
        for (asset,) in con.execute(
            "SELECT asset_id FROM assets WHERE asset_id IN (SELECT unnest(?))",
            [[repo for _, repo, _ in pairs]],
        ).fetchall()
    }
    made = [p for p in pairs if p[1] in stored]
    bulk.insert_rows(
        con,
        "INSERT INTO asset_links (parent_asset_id, child_asset_id, relation,"
        " first_seen_at, last_seen_at) VALUES",
        [[a, r, relation, observed_at, observed_at] for a, r, relation in made],
        "ON CONFLICT (parent_asset_id, child_asset_id, relation) DO UPDATE"
        " SET last_seen_at = greatest(asset_links.last_seen_at,"
        " excluded.last_seen_at)",
    )
    return len(made), len(pairs) - len(made)


def built_counts(
    con: duckdb.DuckDBPyConnection, asset_ids: Iterable[str]
) -> tuple[dict[str, int], dict[str, int]]:
    """Counts the images built from each repository, and the reverse.

    See `_counts` (V4-D55).
    """
    return _counts(con, asset_ids, BUILT_FROM)


def deployed_counts(
    con: duckdb.DuckDBPyConnection, asset_ids: Iterable[str]
) -> tuple[dict[str, int], dict[str, int]]:
    """Counts the hosts deployed from each repository, and the reverse.

    See `_counts` (V4-D58).
    """
    return _counts(con, asset_ids, DEPLOYED_FROM)


def _counts(
    con: duckdb.DuckDBPyConnection,
    asset_ids: Iterable[str],
    relation: str,
) -> tuple[dict[str, int], dict[str, int]]:
    """Counts the images built from each repository, and the reverse.

    A link last seen more than `LIVE_DAYS` before the asset it counts for
    was last seen is left out, as for `hosts_running` (V4-D55).

    Args:
        con: An open connection.
        asset_ids: Asset IDs of any kind.

    Returns:
        For each repository the count of images, and for each image the
        count of repositories; an ID with none is left out.
    """
    wanted = sorted(set(asset_ids))
    if not wanted:
        return {}, {}
    into = con.execute(
        "SELECT l.child_asset_id, count(DISTINCT l.parent_asset_id)"
        " FROM asset_links l JOIN assets c ON c.asset_id = l.child_asset_id"
        " WHERE l.relation = ? AND l.child_asset_id IN (SELECT unnest(?))"
        "   AND l.last_seen_at >= c.last_seen - to_days(?)"
        " GROUP BY l.child_asset_id",
        [relation, wanted, LIVE_DAYS],
    ).fetchall()
    came_from = con.execute(
        "SELECT l.parent_asset_id, count(DISTINCT l.child_asset_id)"
        " FROM asset_links l JOIN assets p ON p.asset_id = l.parent_asset_id"
        " WHERE l.relation = ? AND l.parent_asset_id IN (SELECT unnest(?))"
        "   AND l.last_seen_at >= p.last_seen - to_days(?)"
        " GROUP BY l.parent_asset_id",
        [relation, wanted, LIVE_DAYS],
    ).fetchall()
    return (
        {str(asset): int(n) for asset, n in into},
        {str(asset): int(n) for asset, n in came_from},
    )


def live_sources(
    con: duckdb.DuckDBPyConnection, asset_ids: Iterable[str]
) -> dict[str, trace.Linked]:
    """Lists the live images and hosts linked to each repository (V4-D59).

    A link not seen within `LIVE_DAYS` of the repository's own last scan is
    left out, as for the counts of V4-D55 and V4-D58.

    Args:
        con: An open connection.
        asset_ids: Asset IDs of any kind.

    Returns:
        Each repository with at least one live link, by ID.
    """
    wanted = sorted(set(asset_ids))
    if not wanted:
        return {}
    rows = con.execute(
        "SELECT l.child_asset_id, l.relation, l.parent_asset_id"
        " FROM asset_links l JOIN assets c ON c.asset_id = l.child_asset_id"
        " WHERE l.relation IN (?, ?)"
        "   AND l.child_asset_id IN (SELECT unnest(?))"
        "   AND l.last_seen_at >= c.last_seen - to_days(?)",
        [BUILT_FROM, DEPLOYED_FROM, wanted, LIVE_DAYS],
    ).fetchall()
    images: dict[str, set[str]] = {}
    hosts: dict[str, set[str]] = {}
    for repo, relation, parent in rows:
        target = images if relation == BUILT_FROM else hosts
        target.setdefault(str(repo), set()).add(str(parent))
    return {
        repo: trace.Linked(
            frozenset(images.get(repo, ())), frozenset(hosts.get(repo, ()))
        )
        for repo in sorted(images.keys() | hosts.keys())
    }
