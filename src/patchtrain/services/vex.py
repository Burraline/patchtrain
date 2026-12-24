"""User-supplied VEX files through `ingest` (spec v0.4 V4-D41 to V4-D45).

The owner asked for no new command (2026-12-21), so `ingest FILE` reads a
VEX document as well as a scan: `looks_like_vex` decides which, and
`ingest_vex` stores the statements for the whole fleet.
"""

import dataclasses
import datetime
import hashlib
import os
import pathlib
from typing import Final

import duckdb

from patchtrain.ingest import vex as vex_reader
from patchtrain.services import errors
from patchtrain.store import vex as vex_store

_SNIFF_BYTES: Final = 64 * 1024
_HINTS: Final = (b"openvex.dev/ns", b'"csaf_vex"')


@dataclasses.dataclass(frozen=True)
class VexIngest:
    """What `ingest` did with a VEX file.

    Attributes:
        kind: `openvex` or `csaf_vex`.
        document_id: The document's ID.
        author: Its author or publisher.
        outcome: `added`, `replaced`, `unchanged` or `older`.
        statements: Statements kept (one per advisory and package).
        refused: `not_affected` statements with no justification.
        unmatched: Products with no supported package URL.
    """

    kind: str
    document_id: str
    author: str
    outcome: str
    statements: int
    refused: int
    unmatched: int


def looks_like_vex(path: str | os.PathLike[str]) -> bool:
    """Whether a file is an OpenVEX or CSAF VEX document.

    The first 64 KiB are searched for the format's marker; a file that
    has one, is within the size cap and decodes to a VEX document is VEX.
    Anything else is left to the scan adapters.

    Args:
        path: The file given to `ingest`.

    Returns:
        True for a VEX document.
    """
    file_path = pathlib.Path(path)
    try:
        with file_path.open("rb") as handle:
            head = handle.read(_SNIFF_BYTES)
            if not any(hint in head for hint in _HINTS):
                return False
            data = head + handle.read(vex_reader.MAX_BYTES + 1 - len(head))
    except OSError:
        return False
    if len(data) > vex_reader.MAX_BYTES:
        return False
    try:
        return vex_reader.kind(vex_reader.load(data)) is not None
    except vex_reader.VexError:
        return False


def ingest_vex(
    con: duckdb.DuckDBPyConnection,
    path: str | os.PathLike[str],
    *,
    now: datetime.datetime,
) -> VexIngest:
    """Reads a VEX file and stores its statements for the whole fleet.

    Args:
        con: An open, writable connection.
        path: The file.
        now: The ingest time.

    Returns:
        What was stored.

    Raises:
        UserError: The file cannot be read or is not a usable VEX
            document. The message names the file, never its content.
    """
    file_path = pathlib.Path(path)
    try:
        with file_path.open("rb") as handle:
            data = handle.read(vex_reader.MAX_BYTES + 1)
        document = vex_reader.parse(data)
    except vex_reader.VexError as error:
        raise errors.UserError(
            f"{file_path.name}: {error}", code="FILE_INVALID"
        ) from error
    except OSError as error:
        raise errors.UserError(
            f"{file_path.name}: cannot be read", code="FILE_UNREADABLE"
        ) from error
    saved = vex_store.save(con, document, hashlib.sha256(data).hexdigest(), now)
    return VexIngest(
        document.kind,
        document.document_id,
        document.author,
        saved.outcome,
        len(document.statements),
        document.refused,
        document.unmatched,
    )
