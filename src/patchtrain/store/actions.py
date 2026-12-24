"""Counting the actions a run asks for (V2-D7).

An action is one `remediation_key`. Keys written before v0.2a have three
parts, newer ones four; both are read as text, so they coexist. Only counts
leave this module: no key, host name, or finding ID.
"""

from typing import NamedTuple

import duckdb

from patchtrain.domain import enums

# Domains whose findings with no known fix count one by one rather than
# sharing a key (owner decision 2026-11-26, V2-D7). A row stored before
# v0.2a has domain UNKNOWN, so it counts one by one too.
OWN_ACTION_DOMAINS = (
    enums.RemediationDomain.INSTALLED_SOFTWARE,
    enums.RemediationDomain.UNKNOWN,
)


class ActionCounts(NamedTuple):
    """The actions in one queue and domain.

    Attributes:
        queue: The primary queue.
        domain: The remediation domain.
        actions: Distinct keys, plus each finding with no known fix in a
            domain of `OWN_ACTION_DOMAINS`.
        findings: Findings in the group.
        act_now: Findings in the group at tier ACT_NOW.
        with_ceiling: Findings in the group with an upgrade ceiling
            (V2B-D7).
        still_vulnerable: Of those, the ones whose fix is past the ceiling.
        changes: The changes those actions make, counted at report time
            (V2-D24 (b), `policy.changes`).
    """

    queue: str
    domain: str
    actions: int
    findings: int
    act_now: int
    with_ceiling: int = 0
    still_vulnerable: int = 0
    changes: int = 0


_OWN = (
    "remediation_domain IN (SELECT unnest(?))"
    " AND str_split(remediation_key, ':')[-1] = 'none'"
)


def _query(
    con: duckdb.DuckDBPyConnection, run_id: str, group: str
) -> list[tuple[str, str, int, int, int, int, int]]:
    """Counts the actions of one run, grouped by `group` and the domain.

    Args:
        con: An open connection.
        run_id: The run to count.
        group: The column to group by first (trusted: a fixed name).

    Returns:
        The `ActionCounts` fields of each group, in order. A finding has a
        ceiling when one is stored with an upgrade class this version
        knows; a class it does not know reads as None in the report, so
        such a row is counted in neither column. It is still
        vulnerable when it has a ceiling and its upgrade class is a
        breaking one (the fix is off the installed branch, or past every
        release on it).
    """
    own = [d.value for d in OWN_ACTION_DOMAINS]
    return con.execute(
        f"SELECT {group}, remediation_domain,"  # nosec B608
        f" count(DISTINCT remediation_key) FILTER (WHERE NOT ({_OWN}))"
        f" + count(*) FILTER (WHERE {_OWN}),"
        " count(*),"
        " count(*) FILTER (WHERE priority_tier = ?),"
        " count(*) FILTER (WHERE upgrade_ceiling IS NOT NULL"
        "  AND upgrade_class IN (SELECT unnest(?))),"
        " count(*) FILTER (WHERE upgrade_ceiling IS NOT NULL"
        "  AND upgrade_class IN (SELECT unnest(?)))"
        " FROM decisions WHERE run_id = ?"
        f" GROUP BY {group}, remediation_domain"
        f" ORDER BY {group}, remediation_domain",
        [
            own,
            own,
            enums.PriorityTier.ACT_NOW.value,
            [known.value for known in enums.UpgradeClass],
            [
                enums.UpgradeClass.MAJOR_BREAKING.value,
                enums.UpgradeClass.POTENTIALLY_BREAKING.value,
            ],
            run_id,
        ],
    ).fetchall()


def change_rows(
    con: duckdb.DuckDBPyConnection, run_id: str
) -> list[
    tuple[str, str, str, str, str, bool, str | None, str | None, str | None]
]:
    """Reads what the change rules need about each decision of a run.

    Args:
        con: An open connection.
        run_id: The run to read.

    Returns:
        Per decision: queue, domain, finding ID, asset ID, remediation key,
        whether it counts as its own action, package name, source package
        and application name (V2-D24 (b)).
    """
    own = [d.value for d in OWN_ACTION_DOMAINS]
    return con.execute(
        "SELECT d.primary_queue, d.remediation_domain,"  # nosec B608
        " CAST(d.finding_id AS VARCHAR), f.asset_id, d.remediation_key,"
        f" coalesce({_OWN}, false),"
        " f.package_name, f.source_component, d.evaluated_cluster"
        " FROM decisions d JOIN findings f ON f.finding_id = d.finding_id"
        " WHERE d.run_id = ?",
        [own, run_id],
    ).fetchall()


def counts(con: duckdb.DuckDBPyConnection, run_id: str) -> list[ActionCounts]:
    """Counts the actions of one run per queue and domain.

    Args:
        con: An open connection.
        run_id: The run to count.

    Returns:
        One row per queue and domain that has a finding, ordered by queue
        then domain. A key whose last part is `none` has no known fix.
        `changes` is filled in by the report (`services.report`).
    """
    return [ActionCounts(*row) for row in _query(con, run_id, "primary_queue")]


def counts_by_owner(
    con: duckdb.DuckDBPyConnection, run_id: str
) -> list[ActionCounts]:
    """Counts the actions of one run per owner and domain.

    Args:
        con: An open connection.
        run_id: The run to count.

    Returns:
        One row per owner and domain that has a finding, ordered by owner
        then domain, counted as `counts` does. The `queue` field holds the
        owner.
    """
    return [
        ActionCounts(*row) for row in _query(con, run_id, "evaluated_owner")
    ]
