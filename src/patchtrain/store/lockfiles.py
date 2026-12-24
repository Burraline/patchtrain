"""Storage of an asset's lockfile graph (spec v0.4 V4-D10, V4-D32)."""

import datetime
from collections.abc import Collection, Mapping, Sequence

import duckdb

from patchtrain.store import bulk


def save(
    con: duckdb.DuckDBPyConnection,
    asset_id: str,
    files: Sequence[tuple[str, str, int, int]],
    relationships: Mapping[str, str],
    dev: Collection[str],
    pulled_by: Mapping[str, Collection[str]],
    now: datetime.datetime,
    *,
    documents: Mapping[str, Collection[str]] | None = None,
    labels: Mapping[str, str] | None = None,
) -> None:
    """Replaces an asset's lockfile graph with a new reading.

    Args:
        con: An open, writable connection.
        asset_id: The asset.
        files: Each file's SHA-256, kind, package count and skipped count.
        relationships: Package ID to its relationship.
        dev: The development-only package IDs.
        pulled_by: Package ID to the IDs that depend on it.
        now: When the files were read.
        documents: Each file's SHA-256 to the package IDs it lists, so a
            module (one file) can be told apart from another (V4-D36).
        labels: Each file's SHA-256 to its module label (V4-D51).
    """
    tables = (
        "lockfiles",
        "lockfile_packages",
        "lockfile_edges",
        "lockfile_documents",
    )
    for table in tables:
        con.execute(
            f"DELETE FROM {table} WHERE asset_id = ?",  # nosec B608
            [asset_id],
        )
    bulk.insert_rows(
        con,
        "INSERT INTO lockfiles (asset_id, file_sha256, kind, packages,"
        " skipped, recorded_at, label) VALUES",
        [[asset_id, sha, kind, count, skipped, now, (labels or {}).get(sha)]
         for sha, kind, count, skipped in files],  # fmt: skip
        "ON CONFLICT DO NOTHING",
    )
    bulk.insert_rows(
        con,
        "INSERT INTO lockfile_packages (asset_id, package_id, relationship,"
        " dev) VALUES",
        [
            [asset_id, package_id, relationship, package_id in dev]
            for package_id, relationship in sorted(relationships.items())
        ],
    )
    bulk.insert_rows(
        con,
        "INSERT INTO lockfile_documents (asset_id, file_sha256, package_id)"
        " VALUES",
        [
            [asset_id, sha, package_id]
            for sha, ids in sorted((documents or {}).items())
            for package_id in sorted(set(ids))
        ],
    )
    bulk.insert_rows(
        con,
        "INSERT INTO lockfile_edges (asset_id, parent_id, child_id) VALUES",
        [
            [asset_id, parent, child]
            for child, parents in sorted(pulled_by.items())
            for parent in sorted(parents)
        ],
    )


def load_documents(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, dict[str, frozenset[str]]]:
    """Reads which stored document lists each package, for every asset.

    Args:
        con: An open connection.

    Returns:
        Asset ID to package ID to the SHA-256 of each file that lists it.
        An asset stored before this was kept has no entry.
    """
    found: dict[str, dict[str, set[str]]] = {}
    for asset, sha, package_id in con.execute(
        "SELECT asset_id, file_sha256, package_id FROM lockfile_documents"
    ).fetchall():
        found.setdefault(asset, {}).setdefault(package_id, set()).add(sha)
    return {
        asset: {key: frozenset(value) for key, value in held.items()}
        for asset, held in found.items()
    }


def load_labels(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, dict[str, str]]:
    """Reads the module label of each stored document, for every asset.

    Args:
        con: An open connection.

    Returns:
        Asset ID to file SHA-256 to label. A document with no label
        (stored before V4-D51, or from a root folder) has no entry.
    """
    found: dict[str, dict[str, str]] = {}
    for asset, sha, label in con.execute(
        "SELECT asset_id, file_sha256, label FROM lockfiles"
        " WHERE label IS NOT NULL AND label <> ''"
    ).fetchall():
        found.setdefault(asset, {})[sha] = label
    return found


def load(
    con: duckdb.DuckDBPyConnection, asset_id: str
) -> tuple[dict[str, str], dict[str, set[str]]] | None:
    """Reads an asset's stored lockfile graph.

    Args:
        con: An open connection.
        asset_id: The asset.

    Returns:
        Package ID to relationship, and package ID to the IDs that depend
        on it; None when the asset has no lockfile.
    """
    if not con.execute(
        "SELECT 1 FROM lockfiles WHERE asset_id = ? LIMIT 1", [asset_id]
    ).fetchall():
        return None
    relationships = dict(
        con.execute(
            "SELECT package_id, relationship FROM lockfile_packages"
            " WHERE asset_id = ?",
            [asset_id],
        ).fetchall()
    )
    pulled_by: dict[str, set[str]] = {}
    for parent, child in con.execute(
        "SELECT parent_id, child_id FROM lockfile_edges WHERE asset_id = ?",
        [asset_id],
    ).fetchall():
        pulled_by.setdefault(child, set()).add(parent)
    return relationships, pulled_by


def graph_findings(
    con: duckdb.DuckDBPyConnection, asset_ids: Collection[str]
) -> list[tuple[str, str, str, str, str]]:
    """The npm, PyPI, Go and Maven findings of some assets, for parents.

    Args:
        con: An open connection.
        asset_ids: The assets.

    Returns:
        Each finding's ID, asset, ecosystem, package name and installed
        version.
    """
    if not asset_ids:
        return []
    return [
        (str(row[0]), row[1], row[2], row[3], row[4])
        for row in con.execute(
            "SELECT finding_id, asset_id, package_ecosystem, package_name,"
            " installed_version FROM findings"
            " WHERE package_ecosystem IN ('npm', 'pypi', 'go', 'maven')"
            " AND package_name IS NOT NULL AND installed_version IS NOT NULL"
            " AND list_contains(?, asset_id)",
            [sorted(asset_ids)],
        ).fetchall()
    ]


def dev_packages(con: duckdb.DuckDBPyConnection, asset_id: str) -> set[str]:
    """The package IDs an asset's lockfile marks development-only.

    Args:
        con: An open connection.
        asset_id: The asset.

    Returns:
        The IDs; empty when there is no lockfile or none is marked.
    """
    return {
        str(row[0])
        for row in con.execute(
            "SELECT package_id FROM lockfile_packages"
            " WHERE asset_id = ? AND dev",
            [asset_id],
        ).fetchall()
    }


def set_labels(
    con: duckdb.DuckDBPyConnection,
    labels: Sequence[tuple[str, str | None, bool | None, tuple[str, ...]]],
) -> None:
    """Writes what findings' packages are in their asset's lockfile.

    Args:
        con: An open, writable connection.
        labels: Each finding's ID, `direct` or `indirect` (or None),
            whether it is development-only (None when the lockfile does
            not list it), and its development-only direct parents.
    """
    if labels:
        con.executemany(
            "UPDATE findings SET dependency = ?, dev_only = ?,"
            " dev_parents = ? WHERE finding_id = ?",
            [
                [relationship, dev, " ".join(parents) or None, fid]
                for fid, relationship, dev, parents in labels
            ],
        )


def set_parents(
    con: duckdb.DuckDBPyConnection,
    found: Sequence[tuple[str, tuple[str, ...], tuple[str, ...]]],
) -> None:
    """Writes findings' direct parents and dependents from a lockfile.

    Args:
        con: An open, writable connection.
        found: Each finding's ID, direct parents and dependents.
    """
    if found:
        con.executemany(
            "UPDATE findings SET direct_parents = ?, dependents = ?"
            " WHERE finding_id = ?",
            [
                [" ".join(parents) or None, " ".join(dependents) or None, fid]
                for fid, parents, dependents in found
            ],
        )
