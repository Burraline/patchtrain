"""Exception use cases: add, revoke, list.

Spec rows V1B-D12, V1B-D13, V1B-D17 and V1B-D25.

Everything the CLI passes in is untrusted text. It is checked here, before
anything is stored, and error messages never repeat it.
"""

import dataclasses
import datetime
import re
import uuid
from typing import Any, NamedTuple

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.policy import exceptions as policy
from patchtrain.services import errors
from patchtrain.services import output
from patchtrain.services import report
from patchtrain.store import exceptions as store

MAX_DAYS = 180
"""Longest an exception may last (design 4.3 `CHECK`)."""

TEXT_MAX = 500
NAME_MAX = 100
_CLUSTER_MAX = 128  # The same limit ingest puts on an application name.
_NESSUS_ID = re.compile(r"^NESSUS-\d{1,10}$")
# `:`, `/` and `@` for a Maven `group:artifact`, a scoped npm name and a Go
# module path; 214 is npm's longest name (OS-D33, owner 2026-12-26).
_PACKAGE = re.compile(r"^[A-Za-z0-9._+\-:/@]{1,214}$")
_REASON_WIDTH = 40
_NAME_WIDTH = 24


_Scope = tuple[uuid.UUID | None, str | None, str | None, str | None]
"""Finding ID, advisory ID, package, and scope target of a new exception."""


def check_text(value: str, what: str, limit: int) -> str:
    """Checks one piece of audit text a person typed.

    Args:
        value: The text as typed.
        what: Its name in the error message, such as `--reason`.
        limit: The most characters it may have after stripping.

    Returns:
        The stripped text.

    Raises:
        UserError: It is blank, longer than `limit`, or has a character
            `report.CONTROL` matches. The message does not echo it.
    """
    text = value.strip()
    if not text:
        raise errors.UsageError(f"{what} is required")
    if len(text) > limit or report.CONTROL.search(text):
        raise errors.UsageError(
            f"{what} must be plain text of at most {limit} characters"
        )
    return text


def parse_expiry(value: str) -> datetime.datetime:
    """Reads an expiry as `YYYY-MM-DD` (00:00 UTC) or an ISO date and time.

    Args:
        value: The text from the command line.

    Returns:
        A time-zone-aware time. A time with no offset is read as UTC.

    Raises:
        UserError: The text is not a date or an ISO date and time.
    """
    try:
        parsed = datetime.datetime.fromisoformat(value.strip())
    except ValueError as error:
        raise errors.UsageError(
            "expiry must be YYYY-MM-DD or an ISO date and time"
        ) from error
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def _advisory(value: str | None) -> str:
    advisory = (value or "").strip().upper()
    if not (
        identity.CVE_ID.fullmatch(advisory) or _NESSUS_ID.fullmatch(advisory)
    ):
        raise errors.UsageError(
            "an advisory-scoped exception needs --advisory (a CVE ID or"
            " NESSUS-<plugin ID>)"
        )
    return advisory


def _finding_scope(con: duckdb.DuckDBPyConnection, target: str) -> _Scope:
    try:
        finding_id = uuid.UUID(target.strip())
    except ValueError as error:
        raise errors.UsageError(
            "a finding-scoped exception needs a finding ID (a UUID)"
        ) from error
    if not store.finding_exists(con, str(finding_id)):
        raise errors.UserError(
            "no finding has that ID", code="FINDING_NOT_FOUND"
        )
    return finding_id, None, None, None


def _package(package: str | None) -> str | None:
    if package is None:
        return None
    pkg = package.strip()
    if not _PACKAGE.fullmatch(pkg):
        raise errors.UsageError("the package name is not valid")
    return pkg


def _owner_scope(
    target: str, advisory: str | None, package: str | None
) -> _Scope:
    owner = check_text(target, "the owner", NAME_MAX)
    if owner.lower() == fleet.UNKNOWN_OWNER:
        raise errors.UsageError(
            "an exception for owner 'unknown' would cover every asset with"
            " no owner; give the finding scope, or set an owner in the"
            " fleet rules first"
        )
    return None, _advisory(advisory), _package(package), owner


def _cluster_scope(
    target: str, advisory: str | None, package: str | None
) -> _Scope:
    # The name is compared exactly with `assets.cluster`, which holds the
    # application name a source gave, so it is kept as typed.
    cluster = check_text(target, "the application name", _CLUSTER_MAX)
    return None, _advisory(advisory), _package(package), cluster


def add_exception(
    con: duckdb.DuckDBPyConnection,
    *,
    scope: enums.ScopeType,
    target: str,
    exception_type: enums.ExceptionType,
    reason: str,
    approved_by: str,
    expires: str | None,
    advisory: str | None = None,
    package: str | None = None,
    now: datetime.datetime,
) -> records.ExceptionRecord:
    """Checks and stores a new exception.

    Args:
        con: An open, writable connection.
        scope: `finding`, `advisory_owner`, or `advisory_cluster`.
        target: The finding ID for `finding`, the owner for `advisory_owner`
            (matched against the frozen owner), or the application name for
            `advisory_cluster` (matched exactly against the asset's cluster).
        exception_type: What the exception does.
        reason: Why, in plain text. Required.
        approved_by: Who approved it. Audit text, not authentication.
        expires: Expiry as `YYYY-MM-DD` or ISO date and time. Required except
            for `false_positive`; at most 180 days from `now`.
        advisory: The CVE or `NESSUS-<id>`, for `advisory_owner` and
            `advisory_cluster`.
        package: Optional package narrowing, for the same two scopes.
        now: The time of the change.

    Returns:
        The stored exception.

    Raises:
        UserError: Any input is missing or invalid, or an identical
            exception is already in force (`EXCEPTION_ALREADY_ACTIVE`).
    """
    if scope == enums.ScopeType.FINDING and (advisory or package):
        raise errors.UsageError(
            "--advisory and --package are for the advisory_owner and"
            " advisory_cluster scopes"
        )
    reason_text = check_text(reason, "a reason", TEXT_MAX)
    approver = check_text(approved_by, "approved-by", NAME_MAX)
    end = None
    if expires is not None:
        end = parse_expiry(expires)
        if end <= now:
            raise errors.UsageError("the expiry must be in the future")
        if end > now + datetime.timedelta(days=MAX_DAYS):
            raise errors.UsageError(
                f"the expiry is at most {MAX_DAYS} days away"
            )
    elif exception_type != enums.ExceptionType.FALSE_POSITIVE:
        raise errors.UsageError(
            "an expiry is required (only a false_positive may have none)"
        )
    if scope == enums.ScopeType.FINDING:
        finding_id, advisory_id, pkg, owner = _finding_scope(con, target)
    elif scope == enums.ScopeType.ADVISORY_CLUSTER:
        finding_id, advisory_id, pkg, owner = _cluster_scope(
            target, advisory, package
        )
    else:
        finding_id, advisory_id, pkg, owner = _owner_scope(
            target, advisory, package
        )
    exc = records.ExceptionRecord(
        exception_id=f"exc-{uuid.uuid4().hex[:12]}",
        scope_type=scope,
        finding_id=finding_id,
        finding_root_id=None,
        advisory_id=advisory_id,
        package_name=pkg,
        scope_target=owner,
        exception_type=exception_type,
        approved_by=approver,
        reason=reason_text,
        created_at=now,
        expires_at=end,
    )
    _refuse_duplicate(con, exc, now)
    store.insert(con, exc)
    return exc


def _same_decision(
    a: records.ExceptionRecord, b: records.ExceptionRecord
) -> bool:
    """Whether two exceptions match on every field the policy matches on.

    Those are scope, target, advisory, package and type. Package names
    compare exactly, since an exception carries no ecosystem (OS-D34).
    """
    return (
        a.scope_type,
        a.finding_id,
        a.scope_target,
        a.advisory_id,
        a.package_name,
        a.exception_type,
    ) == (
        b.scope_type,
        b.finding_id,
        b.scope_target,
        b.advisory_id,
        b.package_name,
        b.exception_type,
    )


def _refuse_duplicate(
    con: duckdb.DuckDBPyConnection,
    new: records.ExceptionRecord,
    now: datetime.datetime,
) -> None:
    """Refuses an exception identical to one not yet revoked or expired.

    A different reason, approver or expiry does not make a new decision; to
    change one, revoke the old exception and add the new (owner, 2026-12-26).
    """
    gone = (enums.ExceptionStatus.EXPIRED, enums.ExceptionStatus.REVOKED)
    for old in store.all_exceptions(con):
        if _same_decision(old, new) and policy.status(old, now) not in gone:
            raise errors.UserError(
                f"{old.exception_id} is already in force with the same scope,"
                " target, advisory, package and type; revoke it first to"
                " change its reason, approver or expiry",
                code="EXCEPTION_ALREADY_ACTIVE",
            )


class Revoked(NamedTuple):
    """A revoked exception and the audit text stored with the revoke.

    Attributes:
        exception: The exception, with its `revoked_at` set.
        revoked_by: Who revoked it, as stored.
        reason: Why, as stored.
    """

    exception: records.ExceptionRecord
    revoked_by: str
    reason: str


def revoke_exception(
    con: duckdb.DuckDBPyConnection,
    exception_id: str,
    *,
    revoked_by: str,
    reason: str,
    now: datetime.datetime,
) -> Revoked:
    """Revokes an exception; it stops applying at the next evaluate.

    Args:
        con: An open, writable connection.
        exception_id: The exception's ID.
        revoked_by: Who revokes it. Audit text, not authentication.
        reason: Why. Required.
        now: The time of the change.

    Returns:
        The exception as revoked, and the name and reason stored.

    Raises:
        UserError: No such exception, it is already revoked, or the reason
            or name is blank or not plain text.
    """
    reason_text = check_text(reason, "a reason", TEXT_MAX)
    who = check_text(revoked_by, "revoked-by", NAME_MAX)
    exc = store.get(con, exception_id.strip())
    if exc is None:
        raise errors.UserError(
            "no exception has that ID", code="EXCEPTION_NOT_FOUND"
        )
    if exc.revoked_at is not None:
        raise errors.UserError(
            "that exception is already revoked",
            code="EXCEPTION_ALREADY_REVOKED",
        )
    store.revoke(
        con,
        exc.exception_id,
        revoked_at=now,
        revoked_by=who,
        reason=reason_text,
    )
    return Revoked(dataclasses.replace(exc, revoked_at=now), who, reason_text)


def list_exceptions(
    con: duckdb.DuckDBPyConnection, *, now: datetime.datetime
) -> list[tuple[records.ExceptionRecord, enums.ExceptionStatus]]:
    """Lists every exception, active and past, with its status at `now`.

    Args:
        con: An open connection (read-only is enough).
        now: The time the status is judged at.

    Returns:
        Each exception with its status, oldest first.
    """
    return [(e, policy.status(e, now)) for e in store.all_exceptions(con)]


def status_at(
    e: records.ExceptionRecord, now: datetime.datetime
) -> enums.ExceptionStatus:
    """An exception's status at a time.

    Args:
        e: The exception.
        now: The time.

    Returns:
        Active, future, expired or revoked.
    """
    return policy.status(e, now)


def entry(
    e: records.ExceptionRecord, state: enums.ExceptionStatus
) -> dict[str, Any]:
    """One exception as `exceptions/1` and `change/1` write it.

    Args:
        e: The exception.
        state: Its status at the time of the document.

    Returns:
        The JSON object.
    """
    return {
        "exception_id": e.exception_id,
        "status": state.value,
        "type": e.exception_type.value,
        "scope": e.scope_type.value,
        "finding_id": str(e.finding_id) if e.finding_id else None,
        "advisory": e.advisory_id,
        "package": e.package_name,
        "target": e.scope_target,
        "approved_by": e.approved_by,
        "reason": e.reason,
        "created_at": output.utc(e.created_at),
        "expires_at": output.utc(e.expires_at) if e.expires_at else None,
        "revoked_at": output.utc(e.revoked_at) if e.revoked_at else None,
    }


def render_list(
    rows: list[tuple[records.ExceptionRecord, enums.ExceptionStatus]],
    output_format: report.ReportFormat,
    now: datetime.datetime | None = None,
) -> str:
    """Renders the list as a table or JSON.

    Args:
        rows: The result of `list_exceptions`.
        output_format: Table or JSON.
        now: When `exceptions/1` is generated; the current time when None.

    Returns:
        The text to print. Free text is cleaned of control characters.
    """
    if output_format == report.ReportFormat.JSON:
        return report.run_document(
            "exceptions/1",
            None,
            {"exceptions": [entry(e, state) for e, state in rows]},
            now=now,
        )
    header = (
        "ID",
        "STATUS",
        "TYPE",
        "SCOPE",
        "TARGET",
        "ADVISORY",
        "PACKAGE",
        "EXPIRES",
        "APPROVED BY",
        "REASON",
    )
    body = [
        (
            e.exception_id,
            state.value,
            e.exception_type.value,
            e.scope_type.value,
            report.clean_text(
                str(e.finding_id) if e.finding_id else e.scope_target,
                _NAME_WIDTH + 12,
            ),
            report.clean_text(e.advisory_id or "-", report.ADVISORY_WIDTH),
            report.clean_text(e.package_name or "-", report.PACKAGE_WIDTH),
            e.expires_at.strftime("%Y-%m-%d %H:%MZ") if e.expires_at else "-",
            report.clean_text(e.approved_by, _NAME_WIDTH),
            report.clean_text(e.reason, _REASON_WIDTH),
        )
        for e, state in rows
    ]
    widths = [
        max(len(header[i]), *(len(line[i]) for line in body), 0)
        for i in range(len(header))
    ]
    lines = [
        "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(line)).rstrip()
        for line in [header, *body]
    ]
    return "\n".join(lines)
