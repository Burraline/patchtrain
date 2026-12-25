"""The `feeds/1` document: each feed's stored copy and last attempt (OS-D26).

`sync-feeds --format json` prints it after a sync, and `sync-feeds --list`
prints it without downloading anything, so the server's feeds page can show
how old each copy is and whether the last download failed (OS-D27).
"""

import dataclasses
import datetime
from typing import Any, Final

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.services import output
from patchtrain.services import report
from patchtrain.store import feed_attempts
from patchtrain.store import snapshots

SCHEMA: Final = "feeds/1"
NOT_TRIED: Final = "not_tried"


@dataclasses.dataclass(frozen=True)
class FeedEntry:
    """One feed's state.

    Attributes:
        feed: The feed.
        snapshot: Its newest stored copy, or None.
        attempt: Its latest download attempt, or None when no sync stored
            since this was added has tried it.
        in_last_sync: Whether the latest sync that tried any feed tried it.
    """

    feed: enums.FeedName
    snapshot: records.SnapshotRecord | None
    attempt: feed_attempts.Attempt | None
    in_last_sync: bool


def build(con: duckdb.DuckDBPyConnection) -> list[FeedEntry]:
    """Reads every feed's newest copy and latest attempt.

    Args:
        con: An open connection (read-only is enough).

    Returns:
        One entry per feed, in feed order.
    """
    attempts = feed_attempts.latest(con)
    last = max((a.attempted_at for a in attempts.values()), default=None)
    return [
        FeedEntry(
            feed,
            snapshots.latest_snapshot(con, feed),
            attempts.get(feed),
            feed in attempts and attempts[feed].attempted_at == last,
        )
        for feed in enums.FeedName
    ]


def _age_hours(fetched_at: datetime.datetime, now: datetime.datetime) -> float:
    """Hours since a copy was fetched, to one decimal, never below zero."""
    return max(0.0, round((now - fetched_at).total_seconds() / 3600, 1))


def _json(entry: FeedEntry, now: datetime.datetime) -> dict[str, Any]:
    """One feed as `feeds/1` writes it."""
    copy = entry.snapshot
    attempt = entry.attempt
    return {
        "feed": entry.feed.value,
        "in_last_sync": entry.in_last_sync,
        "latest_snapshot": None
        if copy is None
        else {
            "snapshot_id": copy.snapshot_id,
            "fetched_at": output.utc(copy.fetched_at),
            "age_hours": _age_hours(copy.fetched_at, now),
        },
        "last_attempt": {
            "outcome": attempt.outcome if attempt else NOT_TRIED,
            "error_code": attempt.error_code if attempt else None,
            "attempted_at": output.utc(attempt.attempted_at)
            if attempt
            else None,
        },
    }


def render_json(entries: list[FeedEntry], now: datetime.datetime) -> str:
    """Writes the `feeds/1` document.

    Args:
        entries: The result of `build`.
        now: The generation time, from which ages are counted.

    Returns:
        The JSON text.
    """
    last = max(
        (e.attempt.attempted_at for e in entries if e.attempt), default=None
    )
    return report.run_document(
        SCHEMA,
        None,
        {
            "last_sync_at": output.utc(last) if last else None,
            "feeds": [_json(entry, now) for entry in entries],
        },
        now=now,
    )


def render_table(entries: list[FeedEntry], now: datetime.datetime) -> str:
    """Writes the feeds as a table: one line each.

    Args:
        entries: The result of `build`.
        now: The time ages are counted from.

    Returns:
        The table text, without a final newline.
    """
    lines = [
        "FEED                     NEWEST COPY            AGE (H)  LAST TRY"
    ]
    for entry in entries:
        copy = entry.snapshot
        newest = output.utc(copy.fetched_at) if copy else "none"
        age = f"{_age_hours(copy.fetched_at, now):.1f}" if copy else "-"
        attempt = entry.attempt
        tried = NOT_TRIED
        if attempt is not None:
            tried = attempt.outcome
            if attempt.error_code:
                tried += f" ({attempt.error_code})"
            if not entry.in_last_sync:
                tried += ", earlier sync"
        lines.append(f"{entry.feed.value:<24} {newest:<22} {age:>7}  {tried}")
    return "\n".join(lines)
