"""Asset identities and merges by strong identity (spec v0.2d ID-D3 to ID-D8).

Every identity a scan reports for an asset is kept in `asset_identities`.
Two assets that share a strong identity (a scoped cloud instance, a
scanner's asset ID or an FQDN) name the same host, so the one whose asset ID
ranks lower points to the other, by the pointer merge of design 4.1. An
unscoped instance ID (no account or region) is matched only when exactly one
scoped asset has it (ID-D8). A short host name or an IP never matches on its
own. Every function here runs inside the caller's transaction, and nothing
here logs.
"""

import dataclasses
import datetime
from collections.abc import Iterable

import duckdb

from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.store import bulk

_K = identity.IdentityKind
_OWN_FORM = {
    _K.CLOUD: identity.CLOUD_PREFIX,
    _K.AGENT: identity.AGENT_PREFIX,
    _K.FQDN: "fqdn:",
}
"""A strong kind whose value is also an asset ID with this prefix, so an
asset stored before migration 0028 still matches by its own ID."""


_OTHER_SCOPE = {
    identity.RANK_SCOPED: identity.RANK_UNSCOPED,
    identity.RANK_UNSCOPED: identity.RANK_SCOPED,
}
"""An instance ID links a scoped cloud asset only to an unscoped one, and
the other way round (ID-D8)."""


@dataclasses.dataclass(frozen=True)
class Outcome:
    """What the identity step of one scan did.

    Attributes:
        merges: The assets merged (legacy, canonical), in order.
        conflicts: Assets of the scan that share a strong identity with an
            asset of the same rank (two instances with one FQDN), or whose
            merge was refused (a chain, or undone by hand); nothing merged.
        ambiguous: Assets of the scan that share an identity with two or
            more stronger assets, so nothing merged (ID-D8).
    """

    merges: tuple[records.AssetMerge, ...] = ()
    conflicts: int = 0
    ambiguous: int = 0


def record(
    con: duckdb.DuckDBPyConnection,
    assets: Iterable[records.AssetRecord],
    observed_at: datetime.datetime,
) -> None:
    """Records every identity the scan gave, keeping `first_seen_at`.

    Args:
        con: An open connection inside a transaction; the assets are stored.
        assets: The assets of the scan.
        observed_at: The scan time as stored (naive UTC).
    """
    rows = {
        (kind, value, asset.asset_id)
        for asset in assets
        if identity.rank(asset.asset_id) > 0
        for kind, value in asset.identities
    }
    bulk.insert_rows(
        con,
        "INSERT INTO asset_identities (kind, value, asset_id, first_seen_at,"
        " last_seen_at) VALUES",
        [[*row, observed_at, observed_at] for row in sorted(rows)],
        "ON CONFLICT (kind, value, asset_id) DO UPDATE SET"
        " last_seen_at = greatest(asset_identities.last_seen_at,"
        " excluded.last_seen_at)",
    )


def _root(con: duckdb.DuckDBPyConnection, asset_id: str) -> str | None:
    row = con.execute(
        "SELECT root_asset_id FROM asset_root WHERE asset_id = ?", [asset_id]
    ).fetchone()
    return None if row is None else str(row[0])


def _identities(
    con: duckdb.DuckDBPyConnection, root: str
) -> set[tuple[str, str]]:
    """The identities of every asset that resolves to `root`."""
    found = {
        (str(kind), str(value))
        for kind, value in con.execute(
            "SELECT i.kind, i.value FROM asset_identities i"
            " JOIN asset_root r ON r.asset_id = i.asset_id"
            " WHERE r.root_asset_id = ?",
            [root],
        ).fetchall()
    }
    found.update((k.value, v) for k, v in identity.identities(root))
    if root.startswith("fqdn:"):
        name = root.removeprefix("fqdn:")
        kind = _K.HOSTNAME if identity.is_shared_name(name) else _K.FQDN
        found.add((kind.value, name))
    return found


def _sharing(con: duckdb.DuckDBPyConnection, kind: str, value: str) -> set[str]:
    """The roots of every asset known by one identity."""
    own = _OWN_FORM.get(_K(kind))
    if _K(kind) == _K.FQDN and identity.is_shared_name(value):
        return set()
    rows = con.execute(
        "SELECT r.root_asset_id FROM asset_identities i"
        " JOIN asset_root r ON r.asset_id = i.asset_id"
        " WHERE i.kind = ? AND i.value = ?"
        " UNION SELECT r.root_asset_id FROM asset_root r WHERE r.asset_id = ?",
        [kind, value, f"{own}{value}" if own else ""],
    ).fetchall()
    return {str(row[0]) for row in rows}


def _links(con: duckdb.DuckDBPyConnection, root: str) -> set[str]:
    """Other roots that share a strong identity with `root`.

    An unscoped cloud asset also links to the scoped assets with its
    instance ID, and a scoped one to the unscoped asset of its instance.
    Two scoped assets with one instance ID are in different accounts or
    regions, so they never link by it.
    """
    linked: set[str] = set()
    mine = identity.rank(root)
    for kind, value in _identities(con, root):
        if _K(kind) in identity.STRONG_KINDS:
            linked |= _sharing(con, kind, value)
        elif _K(kind) == _K.INSTANCE and mine in _OTHER_SCOPE:
            linked |= {
                other
                for other in _sharing(con, kind, value)
                if identity.rank(other) == _OTHER_SCOPE[mine]
            }
    linked.discard(root)
    return {other for other in linked if identity.rank(other) > 0}


def _stronger(con: duckdb.DuckDBPyConnection, root: str) -> set[str]:
    """The linked roots that rank above `root`."""
    return {
        other
        for other in _links(con, root)
        if identity.rank(other) > identity.rank(root)
    }


def _may_merge(
    con: duckdb.DuckDBPyConnection, legacy: str, canonical: str
) -> bool:
    """Applies design 4.1's rules: no chain, and never after an unmerge."""
    undone = con.execute(
        "SELECT count(*) FROM asset_unmerges"
        " WHERE legacy_asset_id = ? AND canonical_asset_id = ?",
        [legacy, canonical],
    ).fetchone()
    inbound = con.execute(
        "SELECT count(*) FROM assets WHERE merged_into_asset_id = ?", [legacy]
    ).fetchone()
    return not (undone and undone[0]) and not (inbound and inbound[0])


def merge(
    con: duckdb.DuckDBPyConnection,
    assets: Iterable[records.AssetRecord],
    observed_at: datetime.datetime,
) -> Outcome:
    """Merges the scan's assets with stored assets of the same host (ID-D4).

    For each asset of the scan, by its root: when it links to exactly one
    stronger root, it points to that root; each weaker root that links only
    to it points to it. A link to two or more stronger roots merges nothing
    and is counted as ambiguous; a link to a root of the same rank merges
    nothing and is counted as a conflict, as is a merge that would make a
    chain or was undone by hand.

    shortcut: this runs a few small queries per asset, which is fine for
    hundreds of hosts. Batch them into set-based queries if a scan ever
    reports tens of thousands.

    Args:
        con: An open connection inside a transaction; identities recorded.
        assets: The assets of the scan.
        observed_at: The scan time as stored (naive UTC).

    Returns:
        The merges, conflicts and ambiguous assets.
    """
    merges: list[records.AssetMerge] = []
    conflicts = ambiguous = 0
    for asset_id in sorted({a.asset_id for a in assets}):
        root = _root(con, asset_id)
        if root is None or identity.rank(root) == 0:
            continue
        stronger = _stronger(con, root)
        if len(stronger) > 1:
            ambiguous += 1
            continue
        pairs = [(root, target) for target in stronger]
        if not stronger:
            pairs = [
                (other, root)
                for other in sorted(_links(con, root))
                if identity.rank(other) < identity.rank(root)
                and _stronger(con, other) == {root}
            ]
        if any(
            identity.rank(other) == identity.rank(root)
            for other in _links(con, root)
        ):
            conflicts += 1
        for legacy, canonical in pairs:
            if not _may_merge(con, legacy, canonical):
                conflicts += 1
                continue
            con.execute(
                "UPDATE assets SET merged_into_asset_id = ?, merged_at = ?"
                " WHERE asset_id = ? AND merged_into_asset_id IS NULL",
                [canonical, observed_at, legacy],
            )
            merges.append(records.AssetMerge(legacy, canonical))
    return Outcome(tuple(merges), conflicts, ambiguous)
