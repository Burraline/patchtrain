"""Coverage Review use cases (design 4.2): the review queue and manual close."""

import dataclasses
import datetime
import uuid
from collections.abc import Mapping
from typing import Any, NamedTuple

import duckdb

from patchtrain.domain import records
from patchtrain.domain import staleness
from patchtrain.domain import text as text_util
from patchtrain.services import errors
from patchtrain.services import exceptions as exception_service
from patchtrain.services import output
from patchtrain.services import report
from patchtrain.services import run_documents
from patchtrain.store import review

DEFAULT_STALE_DAYS = staleness.DEFAULT_STALE_DAYS
MAX_STALE_DAYS = 36_500  # About 100 years; a larger value overflows dates.
_TITLE_WIDTH = 44
_ASSET_WIDTH = 36
_REASON_WIDTH = 46


@dataclasses.dataclass(frozen=True)
class CoverageReview:
    """The Coverage Review report.

    Attributes:
        items: Findings that are `needs_review` or stale, oldest first.
        assumed_closures: Package findings closed on assumed credentials.
        stale_days: The staleness limit used.
        generated_at: The time staleness was measured against.
        assets: The asset object of each asset named, by asset ID, from
            the latest run that holds it.
    """

    items: list[records.ReviewItem]
    assumed_closures: list[records.AssumedClosure]
    stale_days: int
    generated_at: datetime.datetime
    assets: Mapping[str, dict[str, Any]] = dataclasses.field(
        default_factory=dict
    )


def coverage_review(
    con: duckdb.DuckDBPyConnection,
    *,
    now: datetime.datetime,
    stale_days: int = DEFAULT_STALE_DAYS,
) -> CoverageReview:
    """Builds the Coverage Review report.

    Args:
        con: An open connection (read-only is enough).
        now: The time staleness is measured against.
        stale_days: Findings no scan has reported for this many days are
            stale.

    Returns:
        The findings to review and the closures made on assumed coverage.

    Raises:
        UserError: `stale_days` is below 1 or above `MAX_STALE_DAYS`.
    """
    if not 1 <= stale_days <= MAX_STALE_DAYS:
        raise errors.UsageError(
            f"stale days must be between 1 and {MAX_STALE_DAYS}"
        )
    items = review.review_items(con, now=now, stale_days=stale_days)
    closures = review.assumed_closures(con)
    named = {i.asset_id for i in items} | {c.asset_id for c in closures}
    return CoverageReview(
        items=items,
        assumed_closures=closures,
        stale_days=stale_days,
        generated_at=now,
        assets=run_documents.asset_objects(con, named),
    )


class Closed(NamedTuple):
    """A finding closed by hand.

    Attributes:
        finding_id: The finding.
        actor: Who closed it, as stored.
        reason: Why, as stored.
    """

    finding_id: uuid.UUID
    actor: str
    reason: str


def close_finding(
    con: duckdb.DuckDBPyConnection,
    finding_id: str,
    *,
    actor: str,
    reason: str,
    now: datetime.datetime,
) -> Closed:
    """Closes a finding by hand and records who did it and why.

    Args:
        con: An open connection.
        finding_id: The finding's UUID, as text.
        actor: Who is closing it.
        reason: Why it is closed.
        now: The time of the close.

    Returns:
        The finding ID and the actor and reason stored.

    Raises:
        UserError: The ID is not a finding ID, the finding is unknown or
            already fixed, the actor or reason is blank, or the actor is
            not plain text of at most 100 characters (checked as unmerge
            checks it).
    """
    if not actor.strip() or not reason.strip():
        raise errors.UsageError("a close needs an actor and a reason")
    actor = exception_service.check_text(
        actor,
        "--actor (default: the current user name)",
        exception_service.NAME_MAX,
    )
    try:
        parsed = uuid.UUID(finding_id)
    except ValueError as error:
        raise errors.UsageError(
            f"{finding_id!r} is not a finding ID"
        ) from error
    closed = Closed(parsed, actor.strip(), reason.strip())
    try:
        review.close_finding(
            con, parsed, actor=closed.actor, reason=closed.reason, now=now
        )
    except review.FindingNotFoundError as error:
        raise errors.UserError(
            f"no finding {parsed}", code="FINDING_NOT_FOUND"
        ) from error
    except review.AlreadyFixedError as error:
        raise errors.UserError(
            f"finding {parsed} is already fixed", code="FINDING_ALREADY_FIXED"
        ) from error
    return closed


def _table(data: CoverageReview) -> str:
    header = (
        "FINDING",
        "STATUS",
        "STALE",
        "DAYS",
        "ADVISORY",
        "ASSET",
        "REASON",
        "TITLE",
    )
    body = [
        (
            str(item.finding_id),
            item.status.value,
            "yes" if item.stale else "no",
            str(item.days_unobserved),
            report.clean_text(item.advisory_id, report.ADVISORY_WIDTH),
            report.clean_middle(item.asset_id, _ASSET_WIDTH),
            report.clean_text(item.reason or "-", _REASON_WIDTH),
            report.clean_text(item.title, _TITLE_WIDTH),
        )
        for item in data.items
    ]
    widths = [
        max(len(header[i]), *(len(line[i]) for line in body), 0)
        for i in range(len(header))
    ]
    lines = [
        "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(line)).rstrip()
        for line in [header, *body]
    ]
    count = len(data.items)
    verb = "needs" if count == 1 else "need"
    findings = text_util.plural(count, "finding")
    days = text_util.plural(data.stale_days, "day")
    lines += [
        "",
        f"{findings} {verb} review. Stale: not observed for {days} or more.",
    ]
    if data.assumed_closures:
        lines += ["", "Closed on assumed credentialed coverage:"]
        lines += [
            f"  {c.finding_id}  {c.scan_id}  "
            f"{report.clean_text(c.advisory_id, report.ADVISORY_WIDTH)}  "
            f"{report.clean_middle(c.asset_id, _ASSET_WIDTH)}"
            for c in data.assumed_closures
        ]
    return "\n".join(lines)


def _json(data: CoverageReview) -> str:
    def asset(asset_id: str) -> dict[str, Any]:
        return run_documents.asset_or_unknown(data.assets, asset_id)

    document = {
        "stale_days": data.stale_days,
        "needs_review": [
            {
                "finding_id": str(i.finding_id),
                "status": i.status.value,
                "stale": i.stale,
                "days_unobserved": i.days_unobserved,
                "last_observed_at": output.utc(i.last_observed),
                "advisory": i.advisory_id,
                "asset": asset(i.asset_id),
                "reason": i.reason,
                "title": i.title,
            }
            for i in data.items
        ],
        "assumed_closures": [
            {
                "finding_id": str(c.finding_id),
                "scan_id": c.scan_id,
                "closed_at": output.utc(c.closed_at),
                "advisory": c.advisory_id,
                "asset": asset(c.asset_id),
                "title": c.title,
            }
            for c in data.assumed_closures
        ],
    }
    return report.run_document(
        "coverage-review/1", None, document, now=data.generated_at
    )


def render(data: CoverageReview, report_format: report.ReportFormat) -> str:
    """Renders the Coverage Review report as text.

    Args:
        data: The report from `coverage_review`.
        report_format: Table or JSON.

    Returns:
        The report text.
    """
    if report_format == report.ReportFormat.JSON:
        return _json(data)
    return _table(data)
