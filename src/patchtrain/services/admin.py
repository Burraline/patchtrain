"""Database administration use cases."""

import os

from patchtrain.services import database


def init_database(path: str | os.PathLike[str]) -> int:
    """Creates the database or applies pending migrations.

    Args:
        path: Database file path.

    Returns:
        The number of migrations recorded as applied.

    Raises:
        UserError: The database cannot be opened.
    """
    with database.connection(path) as con:
        row = con.execute("SELECT count(*) FROM schema_migrations").fetchone()
        return int(row[0]) if row else 0
