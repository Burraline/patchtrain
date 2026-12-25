"""Asset merge use cases: undo a merge by hand (V1B-D33, design 4.1)."""

import dataclasses
import datetime

import duckdb

from patchtrain.services import errors
from patchtrain.services import exceptions as exception_service
from patchtrain.services import report
from patchtrain.store import merges
from patchtrain.store import timeutil

_ID_WIDTH = 60


@dataclasses.dataclass(frozen=True)
class UndoneMerge:
    """What an undo reversed. Asset IDs and a count only, no finding content.

    Attributes:
        legacy_id: The asset that stands alone again.
        canonical_id: The asset it had been merged into.
        findings_unmerged: How many of its findings were merged into others.
        actor: Who undid it, as stored.
        reason: Why, as stored.
    """

    legacy_id: str
    canonical_id: str
    findings_unmerged: int
    actor: str
    reason: str


def undo_merge(
    con: duckdb.DuckDBPyConnection,
    legacy_id: str,
    *,
    actor: str,
    reason: str,
    now: datetime.datetime,
) -> UndoneMerge:
    """Undoes the merge of one legacy asset and records who, why and when.

    The record (`asset_unmerges`) also stops ingest from merging the same
    pair again.

    Args:
        con: An open writable connection.
        legacy_id: The merged-away asset ID, for example `ip:192.0.2.30`.
        actor: Who undoes it.
        reason: Why.
        now: The time to record (aware or naive UTC).

    Returns:
        The asset IDs, the number of finding merges removed, and the actor
        and reason stored.

    Raises:
        UserError: The actor or reason is blank, too long or not plain
            text, or the asset is not merged.
    """
    if not actor.strip() or not reason.strip():
        raise errors.UsageError("an unmerge needs an actor and a reason")
    who = exception_service.check_text(
        actor,
        "--actor (default: the current user name)",
        exception_service.NAME_MAX,
    )
    why = exception_service.check_text(
        reason, "a reason", exception_service.TEXT_MAX
    )
    # shortcut: the pointer and the count are read before the transaction
    # `undo_asset_merge` opens. DuckDB has one writer, so nothing changes in
    # between; move the reads inside it if a second writer is ever allowed.
    row = con.execute(
        "SELECT merged_into_asset_id FROM assets WHERE asset_id = ?",
        [legacy_id],
    ).fetchone()
    findings = merges.count_merged_findings(con, legacy_id)
    if (
        row is None
        or row[0] is None
        or not merges.undo_asset_merge(
            con, legacy_id, actor=who, reason=why, at=timeutil.to_db(now)
        )
    ):
        shown = report.clean_text(legacy_id, _ID_WIDTH)
        raise errors.UserError(
            f"{shown} is not a merged asset", code="ASSET_NOT_MERGED"
        )
    return UndoneMerge(legacy_id, str(row[0]), findings, who, why)
