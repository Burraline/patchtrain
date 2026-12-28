"""Removes old feed snapshots on request (V2B-D25).

Snapshots are kept so a run can be reproduced, and OSV adds a full copy on
every sync that sees new data. `snapshots prune --keep N` keeps the newest
N snapshots of each feed, and every snapshot a stored evaluation run names,
and removes the rest. With `--keep-runs M` only the newest M runs keep
theirs (OS-D35): an older run keeps its results, and only re-running it
with its exact feed data is lost. Nothing is removed unless the command
is run, and the command prints what it removed: counts and snapshot IDs,
never file content.
"""

import dataclasses
import pathlib

import duckdb

from patchtrain.domain import enums, records, text
from patchtrain.services import errors
from patchtrain.services import feeds as feed_service
from patchtrain.store import snapshots

DEFAULT_KEEP = 3  # The owner's decision of 2026-12-11 (V2B-D25).
MAX_KEEP = 1000


@dataclasses.dataclass(frozen=True)
class FeedPrune:
    """What pruning does to one feed.

    Attributes:
        feed: The feed.
        kept: How many snapshots stay.
        kept_for_runs: Of those, how many stay only because a stored run
            names them (they are older than the newest `keep`).
        removed: The removed snapshots' IDs, oldest first.
        freed_bytes: Bytes of snapshot files and their extracts deleted, or
            estimated on a dry run.
    """

    feed: enums.FeedName
    kept: int
    kept_for_runs: int
    removed: tuple[str, ...]
    freed_bytes: int


@dataclasses.dataclass(frozen=True)
class PruneResult:
    """The outcome of a prune.

    Attributes:
        keep: The `--keep` value used.
        dry_run: Nothing was deleted.
        feeds: One entry for each feed with any snapshot, in feed order.
        missing_files: Removed rows whose file was already gone, or was
            left alone (not a regular file, or in a linked folder).
        redhat_files: Red Hat mirror files deleted because no remaining
            manifest lists them.
        keep_runs: The `--keep-runs` value used, or None when every
            stored run keeps its snapshots.
    """

    keep: int
    dry_run: bool
    feeds: tuple[FeedPrune, ...]
    missing_files: int
    redhat_files: int
    keep_runs: int | None = None

    @property
    def removed(self) -> int:
        """How many snapshots were removed in all."""
        return sum(len(feed.removed) for feed in self.feeds)


def _plan(
    feed: list[records.SnapshotRecord], keep: int, named: set[str]
) -> tuple[list[records.SnapshotRecord], int]:
    """Splits one feed's snapshots into those to remove and a count kept.

    Args:
        feed: The feed's snapshots, oldest first.
        keep: How many of the newest to keep.
        named: Snapshot IDs that a stored run names.

    Returns:
        The snapshots to remove (oldest first), and how many older
        snapshots stay because a run names them.
    """
    older = feed[: max(len(feed) - keep, 0)]
    remove = [s for s in older if s.snapshot_id not in named]
    return remove, len(older) - len(remove)


def prune(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    keep: int,
    *,
    dry_run: bool = False,
    keep_runs: int | None = None,
) -> PruneResult:
    """Removes every snapshot that is neither recent nor named by a run.

    Rows are deleted first, in one transaction, and the files after, so a
    row never names a file that is gone. Red Hat mirror files that no
    remaining manifest lists are then deleted, as `sync-feeds` does.

    Args:
        con: An open, writable connection.
        directory: The snapshot directory of the database.
        keep: How many of the newest snapshots of each feed to keep, 1 to
            `MAX_KEEP`. The newest is always kept, so `--offline` still works.
        dry_run: Report what would be removed, and remove nothing.
        keep_runs: Keep only what the newest this many runs name, 1 to
            `MAX_KEEP`; None keeps what every stored run names.

    Returns:
        What was kept and removed, feed by feed.

    Raises:
        UserError: `keep` or `keep_runs` is outside 1 to `MAX_KEEP`.
    """
    if not 1 <= keep <= MAX_KEEP:
        raise errors.UsageError(f"--keep must be between 1 and {MAX_KEEP}")
    if keep_runs is not None and not 1 <= keep_runs <= MAX_KEEP:
        raise errors.UsageError(f"--keep-runs must be between 1 and {MAX_KEEP}")
    named = snapshots.snapshot_ids_named_by_runs(con, keep_runs)
    planned = []
    for feed_name in enums.FeedName:
        feed = snapshots.all_snapshots(con, feed_name)
        if feed:
            remove, for_runs = _plan(feed, keep, named)
            planned.append((feed_name, feed, remove, for_runs))
    if not dry_run:
        snapshots.delete_rows(
            con,
            [s.snapshot_id for _, _, remove, _ in planned for s in remove],
        )
    feeds = []
    missing = 0
    for feed_name, feed, remove, for_runs in planned:
        freed = 0
        for snapshot in remove:
            if dry_run:
                size = snapshots.snapshot_file_size(directory, snapshot)
                if size is None:
                    missing += 1
                else:
                    freed += size
                # Its extract, if it has one, goes with it.
                freed += snapshots.extract_file_size(directory, snapshot) or 0
            else:
                size = snapshots.remove_snapshot_file(directory, snapshot)
                if size is None:
                    missing += 1
                else:
                    freed += size
                # Its extract, if it has one, goes with it.
                freed += snapshots.remove_extract_file(directory, snapshot) or 0
        feeds.append(
            FeedPrune(
                feed=feed_name,
                kept=len(feed) - len(remove),
                kept_for_runs=for_runs,
                removed=tuple(s.snapshot_id for s in remove),
                freed_bytes=freed,
            )
        )
    redhat_removed = any(
        feed.feed == enums.FeedName.REDHAT_CSAF and feed.removed
        for feed in feeds
    )
    redhat_files = (
        feed_service.remove_orphaned_redhat_files(con, directory)
        if redhat_removed and not dry_run
        else 0
    )
    return PruneResult(
        keep=keep,
        dry_run=dry_run,
        feeds=tuple(feeds),
        missing_files=missing,
        redhat_files=redhat_files,
        keep_runs=keep_runs,
    )


def _size(count: int) -> str:
    """Writes a byte count in MB with one decimal, or in bytes below 1 MB."""
    if count < 1_000_000:
        return f"{count} bytes"
    return f"{count / 1_000_000:.1f} MB"


def render(result: PruneResult) -> str:
    """Writes the prune result for people: counts and snapshot IDs only.

    Args:
        result: The result of `prune`.

    Returns:
        The text, one line for each feed and a total.
    """
    verb = "would remove" if result.dry_run else "removed"
    lines = []
    for feed in result.feeds:
        line = f"{feed.feed.value}: kept {feed.kept}"
        if feed.kept_for_runs:
            line += f" ({feed.kept_for_runs} named by a stored run)"
        if feed.removed:
            line += f", {verb} {len(feed.removed)}: " + ", ".join(feed.removed)
            line += f" ({_size(feed.freed_bytes)})"
        lines.append(line)
    freed = sum(feed.freed_bytes for feed in result.feeds)
    done = "would be removed" if result.dry_run else "removed"
    total = text.plural(result.removed, "snapshot") + f" {done}"
    total += f", {_size(freed)} freed"
    kept = f"kept the newest {result.keep} of each feed"
    if result.keep_runs == 1:
        kept += " and what the newest run names"
    elif result.keep_runs is not None:
        kept += f" and what the newest {result.keep_runs} runs name"
    lines.append(f"{total} ({kept}).")
    if result.redhat_files:
        files = text.plural(result.redhat_files, "Red Hat mirror file")
        lines.append(f"{files} that no remaining manifest lists also removed.")
    if result.missing_files:
        gone = text.plural(result.missing_files, "removed snapshot")
        lines.append(
            f"{gone} had no file to delete (already missing, or left alone"
            " in a linked folder)."
        )
    return "\n".join(lines)
