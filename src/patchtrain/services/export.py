"""Sanitized CSV export of one queue (V1B-D17, V1B-D29; design section 5.5).

"Sanitized" means safe to open in a spreadsheet, not redacted: no column and
no row is dropped. Every text cell is stripped of control and bidirectional
characters (the same rule as the report), and a cell that a spreadsheet
could read as a formula gets a leading single quote. The file is written
with mode 0600, atomically, and never over an existing file unless `force`.

Nothing here logs or prints a cell.
"""

import csv
import dataclasses
import io
import os
import pathlib
import stat
import tempfile
from collections.abc import Iterable

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.domain import teams as team_types
from patchtrain.services import errors
from patchtrain.services import report

FILE_MODE = 0o600
"""Permissions of the written file (engineering standards section 9)."""

# Characters a spreadsheet may read as the start of a formula: the ones the
# design names, and the full-width forms of `= + - @` (V1B-D29).
FORMULA_TRIGGERS = frozenset("=+-@\t\r" "＝＋－＠")

COLUMNS: tuple[str, ...] = (
    "finding_id",
    "tier",
    "rule",
    "advisory",
    "package",
    "asset",
    "lifecycle",
    "lifecycle_reason",
    "queue",
    "requires_compensating_control",
    "sla_due",
    "exception",
    "kev",
    "epss",
    "cvss",
    "title",
    "installed_version",
    "min_safe_version",
    "upgrade_ceiling",
    "upgrade_class",
    "package_target",
    "package_target_reason",
    "upgrade_warnings",
    "direct_parents",
    "dependency",
    "dev_only",
    "dev_parents",
)
"""The columns, in this order, for every export. The ones after `title`
were added later (V4-D2), always at
the end, so a reader of the older columns still finds them where they
were; `dependency`, `dev_only` and `dev_parents` came from the
lockfile (V4-D32 default 4). `upgrade_warnings` joins a
finding's warnings with `; `."""


@dataclasses.dataclass(frozen=True)
class ExportResult:
    """What an export wrote.

    Attributes:
        path: The file written.
        rows: Findings written (the header is not counted).
    """

    path: pathlib.Path
    rows: int


def neutralize(text: str) -> str:
    """Makes one text cell safe for a spreadsheet.

    Args:
        text: A cell value, possibly from a scanner.

    Returns:
        The text with control and bidirectional characters replaced by `?`
        and, if it could start a formula, a leading single quote. The
        formula test looks at the first character and at the first one
        after any leading blanks, control, and invisible characters, and any
        tab or carriage return among them, so leading blanks cannot hide a
        trigger.
    """
    lead = []
    for char in text:
        if not (report.CONTROL.match(char) or char.isspace()):
            lead.append(char)
            break
        lead.append(char)
    needs_quote = any(char in FORMULA_TRIGGERS for char in lead)
    cleaned = report.CONTROL.sub("?", text)
    return f"'{cleaned}" if needs_quote else cleaned


def _in_queue(row: records.ReportRow, queue: enums.PrimaryQueue | None) -> bool:
    """The queue view of design 5.5, or every queue when `queue` is None.

    The compensating-control view also holds findings that require a control
    while sitting in another queue.
    """
    if queue is None:
        return True
    if queue == enums.PrimaryQueue.COMPENSATING_CONTROL:
        return row.primary_queue == queue or row.requires_compensating_control
    return row.primary_queue == queue


def _cells(row: records.ReportRow) -> list[str]:
    def number(value: float | None, places: int) -> str:
        return "" if value is None else f"{value:.{places}f}"

    return [
        neutralize(value)
        for value in (
            str(row.finding_id),
            row.priority_tier.value,
            str(row.priority_rule),
            row.advisory_id,
            row.package_key,
            row.asset_id,
            row.lifecycle_state.value,
            report.lifecycle_reason(row),
            row.primary_queue.value,
            "yes" if row.requires_compensating_control else "no",
            "" if row.sla_due_at is None else row.sla_due_at.isoformat(),
            row.exception_id or "",
            "yes" if row.kev else "no",
            number(row.epss, 4),
            number(row.cvss, 1),
            row.title or "",
            row.installed_version or "",
            row.min_safe_version or "",
            row.upgrade_ceiling or "",
            row.upgrade_class.value if row.upgrade_class else "",
            row.package_target or "",
            row.package_target_reason or "",
            "; ".join(row.upgrade_warnings),
            "; ".join(row.direct_parents),
            row.dependency or "",
            "" if row.dev_only is None else str(row.dev_only).lower(),
            "; ".join(row.dev_parents),
        )
    ]


def render(
    rows: Iterable[records.ReportRow],
    queue: enums.PrimaryQueue | None,
    owner: str | None = None,
) -> str:
    """Builds the CSV text for one queue, or for one owner.

    Args:
        rows: Report rows, already in report order.
        queue: The queue (or, for `COMPENSATING_CONTROL`, the view), or None
            for every queue.
        owner: Only findings frozen with this owner, or None for any.

    Returns:
        RFC 4180 text: a header, then one line per finding in the queue,
        with CRLF line ends and quoting only where needed.
    """
    sink = io.StringIO(newline="")
    writer = csv.writer(sink, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for row in rows:
        if _in_queue(row, queue) and (owner is None or row.owner == owner):
            writer.writerow(_cells(row))
    return sink.getvalue()


def check_target(path: pathlib.Path, force: bool) -> None:
    """Refuses a path the export may not write.

    Args:
        path: The destination.
        force: Allow an existing regular file.

    Raises:
        UserError: The folder is missing, the path is a link or not a
            regular file, or it exists and `force` is not set.
    """
    if not path.parent.is_dir():
        raise errors.UserError(
            "the output folder does not exist", code="PATH_REFUSED"
        )
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise errors.UserError(
            "the output path is a symbolic link", code="PATH_REFUSED"
        )
    if not stat.S_ISREG(info.st_mode):
        raise errors.UserError(
            "the output path is not a regular file", code="PATH_REFUSED"
        )
    if not force:
        raise errors.UserError(
            "the output file already exists; use --force to replace it",
            code="FILE_EXISTS",
        )


def write_atomically(path: pathlib.Path, text: str, *, force: bool) -> None:
    """Writes `text` to `path` with mode 0600, all or nothing.

    The data goes to a new file in the same folder, created with mode 0600
    before any byte is written, and is then moved into place. Without
    `force` the move fails if the path appeared meanwhile.

    Args:
        path: The destination.
        text: The content (UTF-8).
        force: Replace an existing regular file.

    Raises:
        UserError: The path is not allowed, or the file cannot be written.
    """
    check_target(path, force)
    handle, temp_name = tempfile.mkstemp(
        prefix=".export-", suffix=".tmp", dir=path.parent
    )
    temp = pathlib.Path(temp_name)
    try:
        os.fchmod(handle, FILE_MODE)
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if force:
            os.replace(temp, path)
        else:
            # shortcut: a hard link is the move that never overwrites, so a
            # file system without hard links fails here with "cannot write
            # the output file"; `--force` (os.replace) works there. An
            # O_EXCL copy would cover it if one is ever needed (V1B-D29).
            os.link(temp, path)  # Fails if `path` exists: never overwrites.
            temp.unlink()
    except FileExistsError as error:
        temp.unlink(missing_ok=True)
        raise errors.UserError(
            "the output file already exists; use --force to replace it",
            code="FILE_EXISTS",
        ) from error
    except OSError as error:
        temp.unlink(missing_ok=True)
        raise errors.UserError(
            "cannot write the output file", code="FILE_UNWRITABLE"
        ) from error


def export_queue(
    con: duckdb.DuckDBPyConnection,
    queue: enums.PrimaryQueue | None,
    path: pathlib.Path,
    *,
    force: bool = False,
    owner: str | None = None,
) -> ExportResult:
    """Writes one queue, or one owner's findings, of the latest run as CSV.

    Args:
        con: An open connection (read-only is enough).
        queue: The queue to export; `COMPENSATING_CONTROL` is the view that
            also holds findings requiring a compensating control. None means
            every queue, which only makes sense with an `owner`.
        path: The file to write.
        force: Replace an existing regular file.
        owner: Only the findings frozen with this owner (a team,
            `unassigned` or `unknown`), or None for any (V2-D10).

    Returns:
        The file and the number of findings written.

    Raises:
        UserError: No run is stored, or the path is not allowed.
    """
    data = report.stored_report(con)
    check_target(path, force)
    text = render(data.rows, queue, owner)
    write_atomically(path, text, force=force)
    count = sum(
        1
        for row in data.rows
        if _in_queue(row, queue) and (owner is None or row.owner == owner)
    )
    return ExportResult(path, count)


def team_output_path(
    team: team_types.Team, queue: enums.PrimaryQueue | None
) -> pathlib.Path:
    """Names the file of a team's export in its configured folder.

    The folder must already exist, and neither it nor any folder above it
    as written may be a symbolic link (owner 2026-12-06), as the
    file rules of the export (V1B-D29) apply to it too. The file name is
    built from the team name, which the loader limited to a safe pattern.

    Args:
        team: A registered team.
        queue: The queue exported, or None for every queue.

    Returns:
        `<output_dir>/<team>-<queue or all>.csv`.

    Raises:
        UserError: The team has no `output_dir`, or it is not an existing
            folder, or it or a folder above it is a symbolic link.
    """
    if team.output_dir is None:
        raise errors.UserError(
            "the team has no output_dir in teams.yaml; give --output",
            code="TEAM_HAS_NO_FOLDER",
        )
    folder = pathlib.Path(team.output_dir)
    try:
        info = os.lstat(folder)
    except OSError as error:
        raise errors.UserError(
            "the team's output folder does not exist", code="PATH_REFUSED"
        ) from error
    if stat.S_ISLNK(info.st_mode):
        raise errors.UserError(
            "the team's output folder is a symbolic link", code="PATH_REFUSED"
        )
    if not stat.S_ISDIR(info.st_mode):
        raise errors.UserError(
            "the team's output folder is not a folder", code="PATH_REFUSED"
        )
    for parent in folder.parents:
        if parent != pathlib.Path(parent.anchor) and parent.is_symlink():
            raise errors.UserError(
                "a folder above the team's output folder is a symbolic link",
                code="PATH_REFUSED",
            )
    label = queue.value.lower() if queue else "all"
    return folder / f"{team.name}-{label}.csv"


def owner_target(
    owner: str,
    registered: team_types.Teams | None,
    output: pathlib.Path | None,
    queue: enums.PrimaryQueue | None,
) -> pathlib.Path:
    """Checks `--owner` and says which file an owner's export is written to.

    Args:
        owner: The `--owner` text.
        registered: The registered teams, or None when no `--teams` file was
            given (the owner is then only a filter).
        output: The `--output` path, if given; it always wins.
        queue: The queue exported, or None for every queue.

    Returns:
        The file to write: `output`, else the team's `output_dir` file.

    Raises:
        UserError: The owner is blank, long, or not plain text; or it names
            no registered team (and is not `unassigned` or `unknown`); or
            there is no `output` and no usable `output_dir`. Messages never
            repeat the owner text.
    """
    text = owner.strip()
    if not text or len(text) > 128 or report.CONTROL.search(text):
        raise errors.UsageError(
            "--owner must be plain text of at most 128 characters"
        )
    team = registered.get(text) if registered else None
    if (
        registered is not None
        and team is None
        and text.lower() not in team_types.RESERVED_NAMES
    ):
        raise errors.UserError(
            "no registered team has that name", code="TEAM_NOT_FOUND"
        )
    if output is not None:
        return output
    if team is None:
        raise errors.UsageError("give --output (no team folder is configured)")
    return team_output_path(team, queue)
