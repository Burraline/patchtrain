"""Stored user-supplied VEX files (spec v0.4 V4-D41 to V4-D45)."""

import dataclasses
import datetime
from collections.abc import Sequence

import duckdb

from patchtrain.domain import records
from patchtrain.store import bulk


@dataclasses.dataclass(frozen=True)
class Saved:
    """What storing a VEX file did.

    Attributes:
        outcome: `added`, `replaced`, `unchanged` (the same file again) or
            `older` (a stored version of the document is newer, so this one
            is not kept).
        replaced_sha256: The SHA-256 of the file it replaced, or None.
    """

    outcome: str
    replaced_sha256: str | None = None


def save(
    con: duckdb.DuckDBPyConnection,
    document: records.UserVexFile,
    file_sha256: str,
    now: datetime.datetime,
) -> Saved:
    """Stores a VEX file, replacing an older version of the document.

    Args:
        con: An open, writable connection.
        document: The parsed file.
        file_sha256: The file's SHA-256.
        now: The ingest time.

    Returns:
        What was done.
    """
    row = con.execute(
        "SELECT file_sha256, issued_at FROM vex_documents"
        " WHERE document_id = ?",
        [document.document_id],
    ).fetchone()
    if row is not None and row[0] == file_sha256:
        return Saved("unchanged")
    if row is not None and row[1] > document.issued_at:
        return Saved("older")
    con.execute("BEGIN")
    try:
        con.execute(
            "DELETE FROM vex_statements WHERE document_id = ?",
            [document.document_id],
        )
        con.execute(
            "DELETE FROM vex_documents WHERE document_id = ?",
            [document.document_id],
        )
        con.execute(
            "INSERT INTO vex_documents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                document.document_id,
                document.kind,
                file_sha256,
                document.author,
                document.issued_at,
                len(document.statements),
                document.refused,
                document.unmatched,
                now,
            ],
        )
        bulk.insert_rows(
            con,
            "INSERT INTO vex_statements (document_id, advisory_id, purl_type,"
            " name, version, status, justification, impact, issued_at)"
            " VALUES",
            [
                [
                    document.document_id,
                    s.advisory_id,
                    s.purl_type,
                    s.name,
                    s.version,
                    s.status,
                    s.justification,
                    s.impact,
                    s.issued_at,
                ]
                for s in document.statements
            ],
        )
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return Saved("replaced" if row else "added", row[0] if row else None)


def statements(
    con: duckdb.DuckDBPyConnection,
) -> list[tuple[str, str, records.UserVexStatement]]:
    """Every stored statement, with its document's author and file hash.

    Args:
        con: An open connection.

    Returns:
        (author, file SHA-256, statement), in document and file order.
    """
    rows = con.execute(
        "SELECT d.author, d.file_sha256, s.advisory_id, s.purl_type, s.name,"
        " s.version, s.status, s.justification, s.impact, s.issued_at"
        " FROM vex_statements s JOIN vex_documents d USING (document_id)"
        " ORDER BY d.document_id"
    ).fetchall()
    return [
        (
            row[0],
            row[1],
            records.UserVexStatement(
                row[2],
                row[3],
                row[4],
                row[5],
                row[6],
                row[7],
                row[8],
                row[9].astimezone(datetime.UTC),
            ),
        )
        for row in rows
    ]


def hashes(con: duckdb.DuckDBPyConnection) -> Sequence[str]:
    """The SHA-256 of every stored VEX file, sorted, for the run record.

    Args:
        con: An open connection.

    Returns:
        The hashes.
    """
    return [
        str(row[0])
        for row in con.execute(
            "SELECT file_sha256 FROM vex_documents ORDER BY file_sha256"
        ).fetchall()
    ]
