"""The outcome of each feed's latest download attempt (OS-D27)."""

import dataclasses
import datetime
from collections.abc import Mapping

import duckdb

from patchtrain.domain import enums
from patchtrain.store import timeutil


@dataclasses.dataclass(frozen=True)
class Attempt:
    """One feed's latest download attempt.

    Attributes:
        feed: The feed.
        attempted_at: When the sync that tried it ran.
        outcome: `ok` or `failed`.
        error_code: The error code of a failure, else None.
    """

    feed: enums.FeedName
    attempted_at: datetime.datetime
    outcome: str
    error_code: str | None


def record(
    con: duckdb.DuckDBPyConnection,
    outcomes: Mapping[enums.FeedName, tuple[str, str | None]],
    attempted_at: datetime.datetime,
) -> None:
    """Stores the outcome of each feed one sync tried, replacing older ones.

    Args:
        con: An open, writable connection.
        outcomes: Each feed tried, with its outcome and error code.
        attempted_at: When the sync ran.
    """
    for feed, (outcome, code) in outcomes.items():
        con.execute(
            "INSERT OR REPLACE INTO feed_attempts"
            " (feed_name, attempted_at, outcome, error_code)"
            " VALUES (?, ?, ?, ?)",
            [feed.value, timeutil.to_db(attempted_at), outcome, code],
        )


def latest(con: duckdb.DuckDBPyConnection) -> dict[enums.FeedName, Attempt]:
    """Reads each feed's latest attempt.

    Args:
        con: An open connection (read-only is enough).

    Returns:
        The attempts by feed. A name that is no longer a feed is left out.
    """
    known = {feed.value: feed for feed in enums.FeedName}
    found = {}
    for name, at, outcome, code in con.execute(
        "SELECT feed_name, attempted_at, outcome, error_code"
        " FROM feed_attempts"
    ).fetchall():
        if name in known:
            found[known[name]] = Attempt(
                known[name], timeutil.from_db(at), outcome, code
            )
    return found
