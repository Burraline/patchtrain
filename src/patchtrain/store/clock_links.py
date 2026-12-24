"""SLA clock links between findings of one component (V2-D2).

A generic CSV tells versions of one product on one host apart with
`package_slot` (V2-D2, option A). The slot depends on what one scan reports,
so it can change between scans: upgrading one of two versions to the other
leaves one version with an empty slot, and a second version appearing gives
the first one a slot. Either way the same version turns up under a new
natural key, as a new finding with no SLA baseline.

The owner decided the clock must not restart (2026-11-27, confirmed
2026-12-11), through a separate link and not `finding_merges` (2026-12-06):
a merged-away finding leaves evaluation and the coverage review, and the
replaced finding must still reach `needs_review`. So ingest links the new
finding to the one it replaces, and `evaluate` reads the replaced finding's
baseline when the new one has none of its own. Only the clock carries over:
exceptions and priority history stay with their own finding.

A link is made only when exactly one stored product finding on the same
asset, advisory, component and architecture, with another slot, was last
seen at the new finding's version. A version never seen on the asset gets a
new clock, as before. Nessus and Trivy findings (any ecosystem other than
`product`) are never linked.
"""

import datetime
from collections.abc import Iterable, Mapping

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.store import bulk
from patchtrain.store import timeutil

REASON = "version slot changed"
MAX_CHAIN = 16
"""Links followed at most from one finding; a longer chain keeps its own
clock rather than walk on."""

_CANDIDATES_SQL = """
SELECT CAST(n.finding_id AS VARCHAR), CAST(o.finding_id AS VARCHAR)
FROM (SELECT unnest(?) AS finding_id) wanted
JOIN findings n ON n.finding_id = CAST(wanted.finding_id AS UUID)
JOIN findings o
  ON o.asset_id = n.asset_id
 AND o.advisory_id = n.advisory_id
 AND o.package_key = n.package_key
 AND o.arch = n.arch
 AND o.package_slot <> n.package_slot
 AND o.installed_version = n.installed_version
 AND o.finding_id <> n.finding_id
WHERE n.package_ecosystem = ? AND o.package_ecosystem = ?
"""


def link_new(
    con: duckdb.DuckDBPyConnection,
    new_finding_ids: Iterable[str],
    linked_at: datetime.datetime,
) -> int:
    """Links each new product finding to the finding whose clock it takes.

    Call after the scan's findings are written, with the IDs that did not
    exist before it.

    Args:
        con: An open connection, inside the ingest transaction.
        new_finding_ids: Findings this scan created, as text.
        linked_at: The scan time (time-zone aware).

    Returns:
        How many links were written.
    """
    wanted = sorted(set(new_finding_ids))
    if not wanted:
        return 0
    product = enums.PackageEcosystem.PRODUCT.value
    matches: dict[str, list[str]] = {}
    for new, old in con.execute(
        _CANDIDATES_SQL, [wanted, product, product]
    ).fetchall():
        matches.setdefault(str(new), []).append(str(old))
    rows = [
        [new, olds[0], timeutil.to_db(linked_at), REASON]
        for new, olds in sorted(matches.items())
        if len(olds) == 1
    ]
    bulk.insert_rows(
        con,
        "INSERT INTO finding_clock_baselines (finding_id,"
        " baseline_finding_id, linked_at, reason) VALUES",
        rows,
        "ON CONFLICT (finding_id) DO NOTHING",
    )
    return len(rows)


def links(con: duckdb.DuckDBPyConnection) -> dict[str, str]:
    """Reads every clock link.

    Args:
        con: An open connection.

    Returns:
        The replaced finding's ID by new finding ID, both as text.
    """
    return {
        str(new): str(old)
        for new, old in con.execute(
            "SELECT finding_id, baseline_finding_id"
            " FROM finding_clock_baselines"
        ).fetchall()
    }


def _through_merges(
    linked: Mapping[str, str], roots: Mapping[str, str]
) -> dict[str, str]:
    """Gives each linked finding's root the link too.

    A linked finding can be merged into another (`finding_merges`, after
    an asset merge) before any run decides it. The root is the one
    evaluated, so it takes the link, unless it has a link of its own.
    When several merged findings of one root are linked, the first by ID
    is used, so the result never depends on order.

    Args:
        linked: The links (`links`).
        roots: The root of each finding after merges.

    Returns:
        A new mapping: `linked` plus a link for each root that had none.
    """
    result = dict(linked)
    for new in sorted(linked):
        root = roots.get(new, new)
        if root != new and root not in result:
            result[root] = linked[new]
    return result


def carry_over(
    baselines: Mapping[str, records.SlaBaseline],
    linked: Mapping[str, str],
    roots: Mapping[str, str] | None = None,
) -> dict[str, records.SlaBaseline]:
    """Adds the carried-over baseline of each linked finding that has none.

    A finding with its own baseline keeps it. Otherwise the links are
    followed, at most `MAX_CHAIN` steps and never round a cycle, to the
    first finding that has one. A link of a finding merged into another
    also starts from that other finding (`_through_merges`).

    Args:
        baselines: The baseline by finding ID (`runs.baselines`); a merged
            finding has its chain's baseline there too.
        linked: The links (`links`).
        roots: The root of each finding after merges, or None for none.

    Returns:
        A new mapping: `baselines` plus the carried-over ones.
    """
    if roots:
        linked = _through_merges(linked, roots)
    result = dict(baselines)
    for start in linked:
        if start in baselines:
            continue
        seen = {start}
        current = start
        for _ in range(MAX_CHAIN):
            current = linked.get(current, "")
            if not current or current in seen:
                break
            seen.add(current)
            found = baselines.get(current)
            if found is not None:
                result[start] = found
                break
    return result
