"""The `change/1` document: what a command that changes data did (OS-D24).

`close`, `unmerge`, `exception add`, `exception revoke` and `snapshots
prune` print it with `--format json`, so a script or the server can show
the change without reading the database again. It names records by kind
and ID only, and the audit text a person typed (actor and reason), never
scanned content beyond the IDs.
"""

import datetime
import enum
from collections.abc import Mapping, Sequence
from typing import Any, Final, NamedTuple

from patchtrain.services import output
from patchtrain.services import report
from patchtrain.services import snapshot_prune

SCHEMA: Final = "change/1"


class Action(enum.StrEnum):
    """The change a `change/1` document records."""

    CLOSE = "close"
    UNMERGE = "unmerge"
    EXCEPTION_ADD = "exception_add"
    EXCEPTION_REVOKE = "exception_revoke"
    SNAPSHOTS_PRUNE = "snapshots_prune"


class Kind(enum.StrEnum):
    """The kind of record a change touched."""

    FINDING = "finding"
    ASSET = "asset"
    EXCEPTION = "exception"
    FEED_SNAPSHOT = "feed_snapshot"


class Changed(NamedTuple):
    """One record a change touched.

    Attributes:
        kind: What it is.
        record_id: Its ID.
    """

    kind: Kind
    record_id: str


def document(
    action: Action,
    changed: Sequence[Changed],
    *,
    actor: str | None,
    reason: str | None,
    now: datetime.datetime,
    dry_run: bool = False,
    extra: Mapping[str, Any] | None = None,
) -> str:
    """Writes the `change/1` document of one change.

    Args:
        action: What was done.
        changed: Each record changed, or that a dry run would change.
        actor: Who did it, as stored (audit text, not authentication), or
            None when the command records no actor.
        reason: Why, as stored, or None when the command records none.
        now: The time of the change, also the generation time.
        dry_run: Nothing was changed.
        extra: The action's own fields: `exception` for an exception
            change, `unmerge` for an unmerge, `prune` for a prune.

    Returns:
        The JSON text.
    """
    when = now.replace(microsecond=0)
    body = {
        "action": action.value,
        "dry_run": dry_run,
        "changed": [
            {"kind": item.kind.value, "id": item.record_id} for item in changed
        ],
        "actor": actor,
        "reason": reason,
        "changed_at": output.utc(when),
    } | dict(extra or {})
    return report.run_document(SCHEMA, None, body, now=when)


def prune_document(
    result: snapshot_prune.PruneResult, now: datetime.datetime
) -> str:
    """The `change/1` document of `snapshots prune` (OS-D24, OS-D25).

    Args:
        result: What the prune removed, or would remove on a dry run.
        now: The time of the prune.

    Returns:
        The JSON text. A prune records no actor or reason, so both are
        null.
    """
    return document(
        Action.SNAPSHOTS_PRUNE,
        [
            Changed(Kind.FEED_SNAPSHOT, snapshot_id)
            for feed in result.feeds
            for snapshot_id in feed.removed
        ],
        actor=None,
        reason=None,
        now=now,
        dry_run=result.dry_run,
        extra={
            "prune": {
                "keep": result.keep,
                "keep_runs": result.keep_runs,
                "feeds": [
                    {
                        "feed": feed.feed.value,
                        "kept": feed.kept,
                        "kept_for_runs": feed.kept_for_runs,
                        "removed": len(feed.removed),
                        "freed_bytes": feed.freed_bytes,
                    }
                    for feed in result.feeds
                ],
                "missing_files": result.missing_files,
                "redhat_files": result.redhat_files,
            }
        },
    )
