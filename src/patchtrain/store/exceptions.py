"""Reads and writes human exceptions (design 4.3, 5.5).

All SQL is parameterized. A revocation is an appended row in
`exception_revocations` (migration 0008); nothing already recorded changes.
"""

import datetime

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.store import timeutil

_SELECT_SQL = """
SELECT e.exception_id, e.scope_type, e.finding_id,
       CAST(r.root_finding_id AS VARCHAR), e.advisory_id, e.package_name,
       e.scope_target, e.exception_type, e.approved_by, e.reason,
       e.created_at, e.expires_at, coalesce(v.revoked_at, e.revoked_at)
FROM exceptions e
LEFT JOIN finding_root r ON r.finding_id = e.finding_id
LEFT JOIN exception_revocations v ON v.exception_id = e.exception_id
"""


def _record(row: tuple[object, ...]) -> records.ExceptionRecord:
    def when(value: object) -> datetime.datetime | None:
        if isinstance(value, datetime.datetime):
            return timeutil.from_db(value)
        return None

    created = when(row[10])
    if created is None:  # The column is NOT NULL; this keeps the types honest.
        raise ValueError("exception has no creation time")
    return records.ExceptionRecord(
        exception_id=str(row[0]),
        scope_type=enums.ScopeType(row[1]),
        finding_id=row[2],  # type: ignore[arg-type]
        finding_root_id=str(row[3]) if row[3] else None,
        advisory_id=row[4],  # type: ignore[arg-type]
        package_name=row[5],  # type: ignore[arg-type]
        scope_target=row[6],  # type: ignore[arg-type]
        exception_type=enums.ExceptionType(row[7]),
        approved_by=str(row[8]),
        reason=str(row[9]),
        created_at=created,
        expires_at=when(row[11]),
        revoked_at=when(row[12]),
    )


def all_exceptions(
    con: duckdb.DuckDBPyConnection,
) -> list[records.ExceptionRecord]:
    """Reads every exception, in any state, oldest first.

    Args:
        con: An open connection (read-only is enough).

    Returns:
        The exceptions with their merge roots and revocation times.
    """
    rows = con.execute(
        _SELECT_SQL + " ORDER BY e.created_at, e.exception_id"
    ).fetchall()
    return [_record(row) for row in rows]


def get(
    con: duckdb.DuckDBPyConnection, exception_id: str
) -> records.ExceptionRecord | None:
    """Reads one exception.

    Args:
        con: An open connection.
        exception_id: The exception's ID.

    Returns:
        The exception, or None if there is none with that ID.
    """
    row = con.execute(
        _SELECT_SQL + " WHERE e.exception_id = ?", [exception_id]
    ).fetchone()
    return _record(row) if row else None


def finding_exists(con: duckdb.DuckDBPyConnection, finding_id: str) -> bool:
    """Says whether a finding with this ID is stored.

    Args:
        con: An open connection.
        finding_id: The finding's UUID, as text.

    Returns:
        True if a finding has that ID.
    """
    return (
        con.execute(
            "SELECT 1 FROM findings WHERE finding_id = ?", [finding_id]
        ).fetchone()
        is not None
    )


def finding_roots(con: duckdb.DuckDBPyConnection) -> dict[str, str]:
    """Maps every finding ID to its root after merges, both as text.

    Args:
        con: An open connection.

    Returns:
        One entry per finding. One set-based query, never one per finding.
    """
    rows = con.execute(
        "SELECT CAST(finding_id AS VARCHAR),"
        " CAST(root_finding_id AS VARCHAR) FROM finding_root"
    ).fetchall()
    return {row[0]: row[1] for row in rows}


def insert(
    con: duckdb.DuckDBPyConnection, exc: records.ExceptionRecord
) -> None:
    """Stores a new exception.

    Args:
        con: An open connection.
        exc: The exception to store.

    Raises:
        duckdb.Error: The row breaks a table constraint; nothing is stored.
    """
    con.execute(
        "INSERT INTO exceptions (exception_id, scope_type, finding_id,"
        " advisory_id, package_name, scope_target, exception_type,"
        " approved_by, reason, created_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            exc.exception_id,
            exc.scope_type.value,
            str(exc.finding_id) if exc.finding_id else None,
            exc.advisory_id,
            exc.package_name,
            exc.scope_target,
            exc.exception_type.value,
            exc.approved_by,
            exc.reason,
            timeutil.to_db(exc.created_at),
            timeutil.to_db(exc.expires_at) if exc.expires_at else None,
        ],
    )


def revoke(
    con: duckdb.DuckDBPyConnection,
    exception_id: str,
    *,
    revoked_at: datetime.datetime,
    revoked_by: str,
    reason: str,
) -> None:
    """Records a revocation.

    Args:
        con: An open connection.
        exception_id: The exception to revoke.
        revoked_at: When it was revoked.
        revoked_by: Who revoked it (audit text).
        reason: Why.

    Raises:
        duckdb.Error: It is already revoked; nothing is stored.
    """
    con.execute(
        "INSERT INTO exception_revocations"
        " (exception_id, revoked_at, revoked_by, reason) VALUES (?, ?, ?, ?)",
        [exception_id, timeutil.to_db(revoked_at), revoked_by, reason],
    )
