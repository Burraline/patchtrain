"""Tracing a repository's finding across links (V4-D59).

A repository linked to images (`built_from`) and hosts (`deployed_from`)
can say how many of them carry the same finding. The counts come from the
report's own rows, so they follow the findings the run holds. Nothing here
changes a tier, queue, owner, SLA, merge or closure on either side, and no
name leaves it. Pure functions.
"""

import collections
import dataclasses
from collections.abc import Mapping, Sequence

from patchtrain.domain import enums
from patchtrain.domain import records

_Key = tuple[enums.PackageEcosystem, str, str]


@dataclasses.dataclass(frozen=True)
class Linked:
    """The live links of one repository.

    Attributes:
        images: The images built from it.
        hosts: The hosts and functions deployed from it.
    """

    images: frozenset[str] = frozenset()
    hosts: frozenset[str] = frozenset()


def reach(
    rows: Sequence[records.ReportRow], linked: Mapping[str, Linked]
) -> list[records.ReportRow]:
    """Counts, for each row of a linked repository, the assets that share it.

    A linked asset is reached when it has a row for the same ecosystem,
    package and advisory at the same installed version, and counted as
    another version when it has one at a different version (V4-D59 (b)).
    An asset with the package at both counts once each way.

    Args:
        rows: The report rows of a run.
        linked: Each repository asset ID to its live links.

    Returns:
        The rows, in order, with the four counts set on a repository's
        package rows; every other row unchanged.
    """
    if not linked:
        return list(rows)
    index: dict[str, dict[_Key, set[str | None]]] = collections.defaultdict(
        lambda: collections.defaultdict(set)
    )
    for row in rows:
        key = _key(row)
        if key is not None:
            index[row.asset_id][key].add(row.installed_version)
    return [_counted(row, linked.get(row.asset_id), index) for row in rows]


def _key(row: records.ReportRow) -> _Key | None:
    """The package and advisory a row is about, or None without a package."""
    if row.package_ecosystem is None or not row.package_key:
        return None
    return row.package_ecosystem, row.package_key, row.advisory_id


def _counted(
    row: records.ReportRow,
    found: Linked | None,
    index: Mapping[str, Mapping[_Key, set[str | None]]],
) -> records.ReportRow:
    """The row with its four counts, when its repository has links."""
    key = _key(row)
    if found is None or key is None:
        return row
    same_images, other_images = _share(found.images, key, row, index)
    same_hosts, other_hosts = _share(found.hosts, key, row, index)
    return dataclasses.replace(
        row,
        reaches_images=same_images,
        reaches_hosts=same_hosts,
        other_version_images=other_images,
        other_version_hosts=other_hosts,
    )


def _share(
    assets: frozenset[str],
    key: _Key,
    row: records.ReportRow,
    index: Mapping[str, Mapping[_Key, set[str | None]]],
) -> tuple[int, int]:
    """How many assets carry the finding at the row's version, and another."""
    same = other = 0
    for asset in assets:
        versions = index.get(asset, {}).get(key, set())
        same += row.installed_version in versions
        other += bool(versions - {row.installed_version})
    return same, other
