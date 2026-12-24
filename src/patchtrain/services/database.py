"""Opening the database for use cases."""

import contextlib
import os
from collections.abc import Iterator

import duckdb

from patchtrain.services import errors
from patchtrain.store import db
from patchtrain.store import snapshots


@contextlib.contextmanager
def connection(
    path: str | os.PathLike[str], *, readonly: bool = False
) -> Iterator[duckdb.DuckDBPyConnection]:
    """Opens the database and closes it afterward.

    Args:
        path: Database file.
        readonly: Open an existing database without write access, for dry
            runs and reports.

    Yields:
        An open connection with the schema up to date.

    Raises:
        UserError: The file cannot be opened or its schema is old, or a
            stored snapshot row is not valid (the error names its ID only).
    """
    try:
        con = db.connect_readonly(path) if readonly else db.connect(path)
    except db.OldDatabaseError as error:
        raise errors.UserError(
            f"{os.fspath(path)} was made by an older Patchtrain, before its"
            " schema was started afresh, and cannot be opened. Start a new"
            " database (another --db path) and ingest the scans again;"
            " nothing in this file was changed",
            code="DATABASE_TOO_OLD",
        ) from error
    except db.SchemaOutOfDateError as error:
        raise errors.UserError(
            "database schema is out of date; run init-db",
            code="DATABASE_OUT_OF_DATE",
        ) from error
    except db.DatabaseUnavailableError as error:
        raise errors.UserError(
            f"cannot open the database {os.fspath(path)} (missing or in use)",
            code="DATABASE_UNAVAILABLE",
        ) from error
    try:
        yield con
    except snapshots.InvalidSnapshotError as error:
        raise errors.UserError(
            f"{error}; edit or delete the row by hand",
            code="DATABASE_ROW_INVALID",
        ) from error
    finally:
        con.close()
