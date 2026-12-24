"""DuckDB connection and schema migrations.

Migrations are numbered SQL files in the `migrations` directory, named
`NNNN_description.sql`. Each is applied once, in order, inside a transaction.
Applied migrations are never edited; schema changes add a new file.

`0001_initial_schema.sql` is the whole schema as one file (owner decision
MV-D2, 2026-12-23); it replaced a chain of 50 migrations. A database made by
that chain has no `schema_generation` table and is refused, never migrated:
its versions 1 to 50 would make later files look applied.

A step that SQL cannot do is a Python step listed in `_STEPS` (decision
0024). It runs in version order with the SQL files and records itself.
"""

import dataclasses
import os
import pathlib
import re
import shutil
import time
from collections.abc import Callable
from importlib import resources

import duckdb

BACKUP_RETENTION = 5
_BACKUP_MODE = 0o600
_MIGRATION_NAME = re.compile(r"^(\d{4})_(\w+)\.sql$")


# Runs a Python step on the open database file and returns the connection
# to use afterwards: (connection, path, version, description).
Step = Callable[
    [duckdb.DuckDBPyConnection, pathlib.Path, int, str],
    duckdb.DuckDBPyConnection,
]


@dataclasses.dataclass(frozen=True)
class Migration:
    """One schema migration: a SQL file, or a Python step.

    Attributes:
        version: The migration number.
        description: What it does, as recorded.
        sql: The SQL to run; empty for a Python step.
        step: The Python step, or None for a SQL file.
    """

    version: int
    description: str
    sql: str
    step: Step | None = None


_STEPS: tuple[Migration, ...] = ()


def load_migrations() -> list[Migration]:
    """Returns every packaged migration, ordered by version."""
    directory = resources.files("patchtrain.store").joinpath("migrations")
    migrations = []
    for entry in directory.iterdir():
        match = _MIGRATION_NAME.match(entry.name)
        if match is None:
            continue
        migrations.append(
            Migration(
                version=int(match.group(1)),
                description=match.group(2).replace("_", " "),
                sql=entry.read_text(encoding="utf-8"),
            )
        )
    migrations.extend(_STEPS)
    return sorted(migrations, key=lambda m: m.version)


def _backup(path: pathlib.Path) -> None:
    """Copies the database file aside and prunes old backups."""
    stamp = time.strftime("%Y%m%dT%H%M%S")
    backup = path.with_name(f"{path.name}.bak.{stamp}")
    shutil.copy2(path, backup)
    os.chmod(backup, _BACKUP_MODE)
    backups = sorted(path.parent.glob(f"{path.name}.bak.*"))
    for old in backups[:-BACKUP_RETENTION]:
        old.unlink()


class OldDatabaseError(Exception):
    """The database was made by the migration chain before MV-D2."""


def _applied_versions(con: duckdb.DuckDBPyConnection) -> set[int]:
    """Returns the migration versions already applied to `con`.

    Raises:
        OldDatabaseError: Migrations were applied but the database has no
            `schema_generation` table, so the old chain made it.
    """
    tables = {
        row[0]
        for row in con.execute(
            "SELECT table_name FROM information_schema.tables"
        ).fetchall()
    }
    if "schema_migrations" not in tables:
        return set()
    if "schema_generation" not in tables:
        raise OldDatabaseError("the database was made by an older Patchtrain")
    rows = con.execute("SELECT version FROM schema_migrations").fetchall()
    return {row[0] for row in rows}


def _apply(con: duckdb.DuckDBPyConnection, migration: Migration) -> None:
    """Applies one migration atomically and records it."""
    con.execute("BEGIN")
    try:
        con.execute(migration.sql)
        con.execute(
            "INSERT INTO schema_migrations VALUES (?, ?, now())",
            [migration.version, migration.description],
        )
        con.execute("COMMIT")
    except duckdb.Error:
        con.execute("ROLLBACK")
        raise


class DatabaseUnavailableError(Exception):
    """The database file is missing, locked, or unreadable."""


def connect(path: str | os.PathLike[str]) -> duckdb.DuckDBPyConnection:
    """Opens the database and applies any pending migrations.

    A backup (mode 0600, newest 5 kept) is taken before migrating an existing
    database.

    Args:
        path: Database file path. Created if missing.

    Returns:
        An open connection with the schema up to date.

    Raises:
        DatabaseUnavailableError: The file cannot be opened.
        OldDatabaseError: The old migration chain made the database; it is
            closed unchanged.
    """
    db_path = pathlib.Path(path)
    existed = db_path.exists()
    try:
        con = duckdb.connect(str(db_path))
    except duckdb.IOException as error:
        raise DatabaseUnavailableError("cannot open the database") from error
    try:
        applied = _applied_versions(con)
    except OldDatabaseError:
        con.close()
        raise
    pending = [m for m in load_migrations() if m.version not in applied]
    if pending and existed and applied:
        con.close()
        _backup(db_path)
        con = duckdb.connect(str(db_path))
    for migration in pending:
        if migration.step is None:
            _apply(con, migration)
        else:
            try:
                con = migration.step(
                    con, db_path, migration.version, migration.description
                )
            except (OSError, duckdb.IOException) as error:
                raise DatabaseUnavailableError(
                    "cannot replace the database file"
                ) from error
    if not existed:
        os.chmod(db_path, _BACKUP_MODE)
    return con


class SchemaOutOfDateError(Exception):
    """The database needs migrations that a read-only open cannot apply."""


def connect_readonly(
    path: str | os.PathLike[str],
) -> duckdb.DuckDBPyConnection:
    """Opens an existing database read-only, for dry runs and reports.

    Args:
        path: The database file.

    Returns:
        The read-only connection; the caller closes it.

    Raises:
        SchemaOutOfDateError: Migrations are pending; open it normally once.
        DatabaseUnavailableError: The file does not exist or is in use.
        OldDatabaseError: The old migration chain made the database.
    """
    try:
        con = duckdb.connect(str(pathlib.Path(path)), read_only=True)
    except duckdb.IOException as error:
        raise DatabaseUnavailableError("cannot open the database") from error
    try:
        applied = _applied_versions(con)
    except OldDatabaseError:
        con.close()
        raise
    if any(m.version not in applied for m in load_migrations()):
        con.close()
        raise SchemaOutOfDateError("database schema is out of date")
    return con
