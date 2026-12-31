"""Command line entry point. Calls only the services layer."""

import contextlib
import contextvars
import dataclasses
import datetime
import enum
import getpass
import json
import os
import pathlib
import re
import sys
import time
import traceback
from collections.abc import Mapping, Sequence
from typing import Any

import typer
import typer.core

# Typer 0.29 bundles its own Click; these two parts have no public name.
from typer._click import exceptions as click_exceptions
from typer._click import globals as click_globals

import patchtrain
from patchtrain.domain import domains as domain_types
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.domain import text as domain_text
from patchtrain.services import admin
from patchtrain.services import asset_list
from patchtrain.services import changes
from patchtrain.services import context_coverage
from patchtrain.services import coverage_review as review_service
from patchtrain.services import database
from patchtrain.services import domains as domains_service
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import exceptions as exception_service
from patchtrain.services import export as export_service
from patchtrain.services import feed_list
from patchtrain.services import feed_progress
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules as fleet_rules_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import ingest_scope
from patchtrain.services import merges as merge_service
from patchtrain.services import output as output_standard
from patchtrain.services import plan as plan_service
from patchtrain.services import report as report_service
from patchtrain.services import run_documents
from patchtrain.services import snapshot_prune
from patchtrain.services import teams as teams_service
from patchtrain.services import triage
from patchtrain.services import vex as vex_service

DEFAULT_DB = "patchtrain.duckdb"
_MB = 1024 * 1024
_FORMAT_HELP = (
    "Output format. json prints the document of the JSON output guide on"
    " standard output and the text on standard error."
)
_COMPLETE_HELP = (
    "Trivy reports only: this report is unfiltered, so a finding it no"
    " longer lists closes even when it lists none of that finding's"
    " severity, or none without a fix. Given for a file already ingested,"
    " closes the findings that scan held for review."
)

app = typer.Typer(
    help="Patchtrain: context-driven vulnerability triage and routing.",
    no_args_is_help=True,
)


@dataclasses.dataclass(frozen=True)
class _Settings:
    """Options shared by every command.

    Attributes:
        db: The database file.
    """

    db: pathlib.Path


@app.callback()
def main(
    ctx: typer.Context,
    db: pathlib.Path | None = typer.Option(
        None,
        "--db",
        envvar="PATCHTRAIN_DB",
        help=f"Database file. Default: {DEFAULT_DB} in the working folder.",
    ),
) -> None:
    """Shared options."""
    for line in old_name_warnings(os.environ, db is not None, pathlib.Path()):
        typer.echo(line, err=True)
    ctx.obj = _Settings(pathlib.Path(DEFAULT_DB) if db is None else db)


_OLD_VARIABLE = re.compile(r"SHISAGATE_[A-Z0-9_]+")
_OLD_DB = "shisagate.duckdb"


def old_name_warnings(
    environ: Mapping[str, str], db_given: bool, folder: pathlib.Path
) -> list[str]:
    """Warnings for settings left from the project's earlier name.

    The old names are not read (decision 0031). These lines only say so,
    on standard error, and never show a variable's value.

    Args:
        environ: The environment variables.
        db_given: Whether `--db` or `PATCHTRAIN_DB` named the database.
        folder: The working folder, where the default database lives.

    Returns:
        One line for each `SHISAGATE_` variable that is set, in name
        order, then one for an old default database when the new one is
        missing and no database was named.
    """
    lines = [
        f"warning: {name} is set but is no longer read; rename it to"
        f" PATCHTRAIN_{name.removeprefix("SHISAGATE_")}"
        for name in sorted(environ)
        if _OLD_VARIABLE.fullmatch(name)
    ]
    if (
        not db_given
        and (folder / _OLD_DB).exists()
        and not (folder / DEFAULT_DB).exists()
    ):
        lines.append(
            f"warning: {_OLD_DB} is here but {DEFAULT_DB} is not; rename"
            f" {_OLD_DB} and the files beside it to {DEFAULT_DB}, or pass"
            f" --db {_OLD_DB}"
        )
    return lines


_USAGE_DOCUMENT = "error/1"
_DOCUMENTS = {
    "report": "report/1",
    "actions": "actions/1",
    "teams": "teams/1",
    "priority-vs-source": "priority-vs-source/1",
    "exception list": "exceptions/1",
    "coverage-review": "coverage-review/1",
    "context-coverage": "context-coverage/1",
    "context-coverage --assets": asset_list.SCHEMA,
    "plan": "upgrade-plan/3",
    "ingest": run_documents.INGEST,
    "evaluate": run_documents.EVALUATION,
    "run": run_documents.EVALUATION,
    "close": changes.SCHEMA,
    "unmerge": changes.SCHEMA,
    "exception add": changes.SCHEMA,
    "exception revoke": changes.SCHEMA,
    "snapshots prune": changes.SCHEMA,
    "sync-feeds": feed_list.SCHEMA,
}
"""The document each command with `--format json` gives (OS-D13)."""


def _takes_value(
    command: typer.core.TyperCommand | typer.core.TyperGroup, name: str
) -> bool:
    """Whether an option of the command reads the next argument as its value.

    Args:
        command: The command the option belongs to.
        name: The option as typed, such as `--reason`.

    Returns:
        True for an option that is neither a flag nor a count.
    """
    for param in command.params:
        if isinstance(param, typer.core.TyperOption) and name in (
            *param.opts,
            *param.secondary_opts,
        ):
            return not (param.is_flag or param.count)
    return False


def asks_json(command: Any, args: Sequence[str]) -> bool:
    """Whether a command line asks for JSON, read before parsing (OS-D7).

    Args:
        command: The root command.
        args: The arguments after the program name.

    Returns:
        True when the last `--format` before any `--` has the value
        `json`. A `--format` that is another option's value does not
        count. Applies to a command that has no `--format` as well.
    """
    chosen = None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            break
        if isinstance(command, typer.core.TyperGroup) and (
            arg in command.commands
        ):
            command = command.commands[arg]
            index += 1
            continue
        name, equals, value = arg.partition("=")
        if name == "--format":
            if equals:
                chosen = value
            elif index + 1 < len(args):
                chosen = args[index + 1]
                index += 1
        elif not equals and _takes_value(command, name):
            index += 1
        index += 1
    return chosen == report_service.ReportFormat.JSON.value


_DOCUMENT_STREAM: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "document_stream", default=None
)
"""Standard output while `_text_to_stderr` sends the text to standard error."""


@contextlib.contextmanager
def _text_to_stderr(as_json: bool) -> Any:
    """Sends what a command prints to standard error when JSON is asked for.

    With `--format json`, standard output holds the document only (OS-D8).
    `_print_document` still writes to standard output.

    Args:
        as_json: Whether the command line asked for JSON.

    Yields:
        Nothing.
    """
    if not as_json:
        yield
        return
    token = _DOCUMENT_STREAM.set(sys.stdout)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            yield
    finally:
        _DOCUMENT_STREAM.reset(token)


def _print_document(document: Any) -> None:
    """Prints a JSON document to standard output (OS-D8).

    Args:
        document: The document.
    """
    typer.echo(json.dumps(document, indent=2), file=_DOCUMENT_STREAM.get())


def _print_error(
    schema: str, code: str, message: str, hint: str | None
) -> None:
    """Prints the error document to standard output (OS-D5)."""
    _print_document(
        output_standard.error_document(
            schema, output_standard.Notice(code, message), hint
        )
    )


def _usage_hint(
    error: click_exceptions.UsageError,
    command: Any,
    args: Sequence[str],
) -> str:
    """Formats the help hint for a `UsageError`."""
    if error.ctx is not None and error.ctx.command_path:
        return f"see {error.ctx.command_path} --help"

    parts = ["patchtrain"]
    current = command
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            break
        if (
            isinstance(current, typer.core.TyperGroup)
            and arg in current.commands
        ):
            parts.append(arg)
            current = current.commands[arg]
            index += 1
            continue
        name, equals, _ = arg.partition("=")
        if not equals and _takes_value(current, name):
            index += 2
            continue
        index += 1

    return f"see {" ".join(parts)} --help"


def run(argv: Sequence[str] | None = None) -> None:
    """Runs the command line; this is the `patchtrain` entry point.

    A wrong command line exits 2, and an unexpected failure exits 1 with
    its traceback on standard error. When the command line asks for JSON,
    standard output also holds the error document (OS-D5, OS-D7).

    Args:
        argv: The arguments after the program name; `sys.argv` when None.

    Raises:
        SystemExit: Always, with the exit code.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    command = typer.main.get_command(app)
    try:
        code = command.main(args, prog_name="patchtrain", standalone_mode=False)
    except click_exceptions.UsageError as error:
        if asks_json(command, args):
            _print_error(
                _USAGE_DOCUMENT,
                errors.USAGE_ERROR,
                error.format_message(),
                _usage_hint(error, command, args),
            )
        error.show()
        sys.exit(2)
    except typer.Abort:
        typer.echo("Aborted!", err=True)
        sys.exit(1)
    except Exception:  # pylint: disable=broad-exception-caught
        if asks_json(command, args):
            _print_error(
                _USAGE_DOCUMENT,
                errors.INTERNAL_ERROR,
                "an unexpected error stopped the command",
                "the traceback is on standard error",
            )
        traceback.print_exc()
        sys.exit(1)
    sys.exit(code if isinstance(code, int) else 0)


def _settings(ctx: typer.Context) -> _Settings:
    """Returns the shared options of a command that opens the database.

    Args:
        ctx: The command's context.

    Returns:
        The options.
    """
    settings = ctx.obj
    assert isinstance(settings, _Settings)
    return settings


def _registry_exclusions(
    ctx: typer.Context,
    db_path: pathlib.Path,
    given: pathlib.Path | None,
    send_names: bool,
) -> tuple[str, ...] | None:
    """Finds the registry exclusion list, creating a template on first use.

    Args:
        ctx: The command's context, to tell a list typed on the command line
            from one set by `PATCHTRAIN_REGISTRY_EXCLUDE`.
        db_path: The database file; the default list sits next to it.
        given: A list named with `--registry-exclude`, or None.
        send_names: True if registry lookups are on and not offline.

    Returns:
        The rules, or None when lookups are off. A list created on this run
        is empty, so this run sends every name (owner, 2026-11-29).

    Raises:
        UserError: The list cannot be read or is invalid. A list typed with
            `--registry-exclude` is checked even when lookups are off or the
            run is offline (owner, 2026-12-25), so a bad one is found before
            any run sends names. One set only in the environment is not, so
            it never fails an unrelated sync, and the default list is left
            alone.
    """
    if not send_names:
        source = ctx.get_parameter_source("registry_exclude")
        if given is not None and source is not None:
            if source.name == "COMMANDLINE":
                feed_service.load_registry_exclusions(given)
        return None
    if given is not None:
        return feed_service.load_registry_exclusions(given)
    default = feed_service.default_exclusion_path(db_path)
    if feed_service.create_exclusion_template(default):
        typer.echo(
            "Created the registry exclusion list, still empty, so this run"
            " sends every package name it asks a registry about."
            " List your internal and private packages in it to keep them"
            f" off the wire in later runs: {default}",
            err=True,
        )
        return ()
    return feed_service.load_registry_exclusions(default)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _fail(error: errors.UserError) -> typer.Exit:
    """Prints a user error and returns the exit to raise.

    The text goes to standard error. With `--format json`, standard output
    also holds the error document (OS-D5): `error/1` for a wrong command
    line, else the document the command gives.

    Args:
        error: The error.

    Returns:
        Exit 2 for a `UsageError`, else exit 1 (OS-D7).
    """
    usage = isinstance(error, errors.UsageError)
    ctx = click_globals.get_current_context(silent=True)
    hint = error.hint
    if usage and not hint:
        command_path = (
            ctx.command_path
            if ctx is not None and ctx.command_path
            else "patchtrain"
        )
        hint = f"see {command_path} --help"
    if ctx is not None and (
        report_service.ReportFormat.JSON in ctx.params.values()
        # plan writes JSON to standard output when it has no --output.
        or (ctx.command.name == "plan" and ctx.params.get("output") is None)
    ):
        name = ctx.command_path.partition(" ")[2]
        if name == "context-coverage" and ctx.params.get("assets"):
            name = "context-coverage --assets"
        schema = (
            _USAGE_DOCUMENT if usage else _DOCUMENTS.get(name, _USAGE_DOCUMENT)
        )
        _print_error(schema, error.code, str(error), hint)
    typer.echo(f"error: {error}", err=True)
    if hint:
        typer.echo(f"hint: {hint}", err=True)
    return typer.Exit(code=2 if usage else 1)


@app.command()
def version() -> None:
    """Prints the version."""
    typer.echo(patchtrain.__version__)


@app.command("init-db")
def init_db(ctx: typer.Context) -> None:
    """Creates the database or applies pending migrations."""
    path = _settings(ctx).db
    try:
        count = admin.init_database(path)
    except errors.UserError as error:
        raise _fail(error) from error
    typer.echo(f"{path}: {count} migration(s) applied")


_MAX_MERGE_LINES = 20
_MERGE_ID_WIDTH = 60
_UNMERGE_TEXT_WIDTH = 200


def _echo_merges(history: records.HistorySummary) -> None:
    """Prints the asset merges a scan performed (V1B-D15 and V1B-D28).

    Counts always. IDs only for merges performed, capped at 20 lines and
    cleaned of control characters; skipped merges are a count only.
    """
    if history.ambiguous_instances:
        ambiguous = domain_text.plural(history.ambiguous_instances, "asset")
        typer.echo(
            f"{ambiguous} with"
            " an instance ID but no account and region matched more than one"
            " asset, so none was merged; map cloud_account_id and"
            " cloud_region to tell them apart."
        )
    if not history.merges and not history.merges_skipped:
        return
    by_ip = [m for m in history.merges if m.legacy_id.startswith("ip:")]
    shared = [m for m in history.merges if not m.legacy_id.startswith("ip:")]
    if by_ip or history.merges_skipped:
        assets = domain_text.plural(len(by_ip), "IP-only asset")
        findings = domain_text.plural(
            sum(m.findings_merged for m in by_ip), "finding"
        )
        typer.echo(
            f"Merged {assets} into FQDN assets ({findings}); "
            f"skipped {history.merges_skipped}."
        )
    if shared:
        assets = domain_text.plural(len(shared), "asset")
        findings = domain_text.plural(
            sum(m.findings_merged for m in shared), "finding"
        )
        typer.echo(
            f"Merged {assets} into an asset with the same instance ID,"
            f" scanner ID or FQDN ({findings})."
        )
    for merge in history.merges[:_MAX_MERGE_LINES]:
        legacy = report_service.clean_text(merge.legacy_id, _MERGE_ID_WIDTH)
        canonical = report_service.clean_text(
            merge.canonical_id, _MERGE_ID_WIDTH
        )
        typer.echo(f"  {legacy} -> {canonical}")
    if len(history.merges) > _MAX_MERGE_LINES:
        typer.echo(f"  and {len(history.merges) - _MAX_MERGE_LINES} more")


class _Scanner(str, enum.Enum):
    """The values of `ingest --scanner`."""

    AUTO = "auto"
    NESSUS = "nessus"
    TRIVY = "trivy"
    GRYPE = "grype"
    OSV_SCANNER = "osv-scanner"
    SARIF = "sarif"
    GENERIC = "generic"


_SCOPE_HELP = (
    "What the file may be about: host:NAME (or host:*.DOMAIN for any name"
    " under it), cidr:NETWORK, image:REPOSITORY (any tag) or repo:ID."
    " Repeat for several. A file naming any other asset is refused whole"
    " and nothing is stored. A VEX file is refused."
)


@app.command()
def ingest(
    ctx: typer.Context,
    file: pathlib.Path = typer.Argument(
        ...,
        help="A .nessus file, a Nessus .csv, a Trivy, Grype or OSV-Scanner"
        " JSON report, a SARIF 2.1.0 log from a code scanner, or a generic"
        " CSV.",
    ),
    max_size_mb: int = typer.Option(250, help="Largest file accepted, in MB."),
    assume_credentialed: bool = typer.Option(
        False,
        "--assume-credentialed",
        help="Treat assets with unknown credentialed results as credentialed, "
        "so absent package findings close. Use only for trusted exports.",
    ),
    scanner: _Scanner = typer.Option(
        _Scanner.AUTO,
        "--scanner",
        help="Which adapter reads the file. auto looks at the content: a "
        "Nessus export is read as Nessus, a Trivy JSON report as Trivy, "
        "a Grype or OSV-Scanner JSON report by that tool, anything else as "
        "a generic CSV through a column mapping.",
    ),
    mapping: pathlib.Path | None = typer.Option(
        None,
        "--mapping",
        help="Column mapping file for the generic adapter (giving one "
        "chooses it). Default: the packaged mapping.",
    ),
    complete: bool = typer.Option(
        False,
        "--complete",
        help=_COMPLETE_HELP,
    ),
    build_file: list[pathlib.Path] | None = typer.Option(
        None,
        "--build-file",
        help="The project's pom.xml, build.gradle(.kts) or Dockerfile, read"
        " for the Java level and JDK vendor the app runs on, and stored on"
        " the scan's one repository or image. Repeat for several files."
        " Read only: nothing is run or fetched.",
    ),
    lockfile: list[str] | None = typer.Option(
        None,
        "--lockfile",
        help="The project's lockfile: package-lock.json or"
        " npm-shrinkwrap.json (version 2 or 3), uv.lock, poetry.lock (with"
        " pyproject.toml for its direct requirements), go.mod, or a CycloneDX"
        " JSON SBOM (bom.json or *.cdx.json, its graph only). Stored on"
        " the scan's one repository or image, it names each npm, PyPI, Go"
        " and Maven finding's direct parents, over the scan's own graph, in"
        " this scan and later ones. Repeat for several files. The module"
        " of each file is its folder's name, or for a *.cdx.json SBOM its"
        " file name; NAME=FILE sets it by hand. Read only: nothing is run"
        " or fetched.",
    ),
    asset: str | None = typer.Option(
        None,
        "--asset",
        help="For a SARIF log that names no repository: the repository it"
        " is about, as a URL or an absolute path. One the log names wins.",
    ),
    artifact_path: str | None = typer.Option(
        None,
        "--artifact-path",
        help="For a Trivy repository or filesystem report whose artifact"
        " name is a relative path (such as `.`): the folder's full path,"
        " checked like an artifact name and recorded on the scan.",
    ),
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help=_FORMAT_HELP
    ),
    scope_values: list[str] | None = typer.Option(
        None, "--scope", help=_SCOPE_HELP
    ),
) -> None:
    """Reads a scanner report, SARIF log or VEX file, and stores it."""
    path = _settings(ctx).db
    as_json = report_format == report_service.ReportFormat.JSON
    with _text_to_stderr(as_json):
        scope = _scope(scope_values)
        if vex_service.looks_like_vex(file):
            done = _ingest_vex(
                path,
                file,
                bool(build_file or lockfile or mapping or complete)
                or artifact_path is not None
                or scanner != _Scanner.AUTO,
                scope is not None,
            )
            body, warnings = _vex_document(done)
        else:
            scan = (scanner, mapping, complete, build_file, lockfile)
            options = (max_size_mb, assume_credentialed, *scan)
            body, warnings = _ingest_scan(
                path, file, options, asset, artifact_path, as_json, scope
            )
    if as_json:
        _print_ingest(body, warnings)


def _print_ingest(
    body: dict[str, Any], warnings: list[output_standard.Notice]
) -> None:
    """Prints the `ingest/1` document on standard output.

    Args:
        body: The document's body.
        warnings: Its warnings.
    """
    _print_document(
        run_documents.document(
            run_documents.INGEST, None, body, warnings, _now()
        )
    )


def _scope(values: list[str] | None) -> ingest_scope.Scope | None:
    """Reads `ingest --scope` (OS-D28).

    Args:
        values: The values given, or None.

    Returns:
        The scope, or None when none was given.

    Raises:
        typer.BadParameter: A value is malformed (exit code 2).
    """
    try:
        return ingest_scope.parse(values or [])
    except ValueError as error:
        raise typer.BadParameter(str(error), param_hint="'--scope'") from error


def _vex_document(
    done: vex_service.VexIngest,
) -> tuple[dict[str, Any], list[output_standard.Notice]]:
    """The `ingest/1` body and warnings of a VEX file."""
    return run_documents.vex_body(done), run_documents.vex_warnings(done)


def _ingest_scan(
    path: pathlib.Path,
    file: pathlib.Path,
    options: tuple[Any, ...],
    asset: str | None,
    artifact_path: str | None,
    as_json: bool,
    scope: ingest_scope.Scope | None = None,
) -> tuple[dict[str, Any], list[output_standard.Notice]]:
    """Ingests a scan file for `ingest` and reads its `ingest/1` body.

    Args:
        path: The database file.
        file: The scan file.
        options: `--max-size-mb`, `--assume-credentialed`, `--scanner`,
            `--mapping`, `--complete`, `--build-file` and `--lockfile`.
        asset: `--asset`, or None.
        artifact_path: `--artifact-path`, or None.
        as_json: Whether to read the body.
        scope: What the file may be about (`--scope`), or None.

    Returns:
        The body (empty without `as_json`) and the warnings.

    Raises:
        typer.Exit: The ingest failed with an error the user can act on.
    """
    size, credentialed, scanner, mapping, complete, builds, locks = options
    result = _ingest_and_report(
        path,
        file,
        size,
        credentialed,
        scanner,
        mapping,
        complete,
        tuple(builds or ()),
        tuple(locks or ()),
        asset,
        artifact_path,
        scope,
    )
    body = _ingest_body(path, result) if as_json else {}
    return body, run_documents.ingest_warnings(result)


def _ingest_body(
    path: pathlib.Path, result: ingest_service.IngestResult
) -> dict[str, Any]:
    """Reads the body of `ingest/1` once the scan is stored.

    Args:
        path: The database file.
        result: The ingest result.

    Returns:
        The body.

    Raises:
        typer.Exit: The database cannot be opened.
    """
    try:
        with database.connection(path, readonly=True) as con:
            return run_documents.ingest_body(con, result)
    except errors.UserError as error:
        raise _fail(error) from error


def _ingest_vex(
    path: pathlib.Path,
    file: pathlib.Path,
    scan_options: bool,
    scoped: bool = False,
) -> vex_service.VexIngest:
    """Stores a VEX file given to `ingest` (V4-D42).

    Args:
        path: The database file.
        file: The VEX file.
        scan_options: Whether an option that only a scan takes was given.
        scoped: Whether `--scope` was given, which a VEX file never takes
            (OS-D29).

    Returns:
        What was done with the file.

    Raises:
        typer.Exit: An option only a scan takes, or `--scope`, was given,
            or the file cannot be stored.
    """
    if scoped:
        raise _fail(
            errors.UserError(
                f"{file.name} is a VEX document, which applies to every"
                " asset, so it cannot be given with --scope",
                code="OUT_OF_SCOPE",
            )
        )
    if scan_options:
        raise _fail(
            errors.UserError(
                f"{file.name} is a VEX document: --scanner, --mapping,"
                " --complete, --build-file, --lockfile and --artifact-path"
                " apply to scans only",
                code="OPTION_NOT_APPLICABLE",
            )
        )
    try:
        with database.connection(path) as con:
            done = vex_service.ingest_vex(con, file, now=_now())
    except errors.UserError as error:
        raise _fail(error) from error
    label = "OpenVEX" if done.kind == "openvex" else "CSAF VEX"
    if done.outcome == "unchanged":
        typer.echo(f"Already stored {label} {done.document_id}: nothing to do.")
        return done
    if done.outcome == "older":
        typer.echo(
            f"Not stored: a newer version of {label} {done.document_id} is"
            " already stored."
        )
        return done
    verb = "Replaced" if done.outcome == "replaced" else "Stored"
    typer.echo(
        f"{verb} {label} {done.document_id} by {done.author}:"
        f" {done.statements} statements for the whole fleet; evaluate"
        " applies them."
    )
    if done.refused:
        typer.echo(
            f"Warning: {done.refused} not_affected statements were left out:"
            " they give no justification or impact statement (V4-D44).",
            err=True,
        )
    if done.unmatched:
        typer.echo(
            f"Note: {done.unmatched} products have no package URL of a"
            " language package (npm, Maven, PyPI, Go, Cargo, RubyGems) and"
            " match no finding.",
            err=True,
        )
    return done


def _ingest(
    path: pathlib.Path,
    file: pathlib.Path,
    max_size_mb: int,
    assume_credentialed: bool,
    scanner: _Scanner,
    mapping: pathlib.Path | None,
    complete: bool,
    build_files: tuple[pathlib.Path, ...] = (),
    lockfiles: tuple[str, ...] = (),
    asset: str | None = None,
    artifact_path: str | None = None,
    scope: ingest_scope.Scope | None = None,
) -> ingest_service.IngestResult:
    """Ingests one file into the database.

    Args:
        path: The database file.
        file: The scan export to read.
        max_size_mb: The largest file accepted, in MB.
        assume_credentialed: Treat unknown coverage as credentialed.
        scanner: Which adapter reads the file.
        mapping: A column mapping for the generic adapter, or None.
        complete: A Trivy report is unfiltered (`--complete`).
        build_files: The project's build files (`--build-file`).
        lockfiles: The project's lockfiles (`--lockfile`).
        asset: The repository of a SARIF log (`--asset`), or None.
        artifact_path: The full path for a Trivy report
            (`--artifact-path`), or None.
        scope: What the file may be about (`--scope`), or None.

    Returns:
        What was stored, or an already-ingested result.

    Raises:
        typer.Exit: The ingest failed with an error the user can act on.
    """
    try:
        java = (
            ingest_service.read_build_files(build_files)
            if build_files
            else None
        )
        locks = ingest_service.read_lockfiles(lockfiles)
        with database.connection(path) as con:
            result = ingest_service.ingest_file(
                con,
                file,
                now=_now(),
                max_bytes=max_size_mb * _MB,
                assume_credentialed=assume_credentialed,
                scanner=scanner.value,
                mapping_path=mapping,
                complete=complete,
                java=java,
                lockfiles=locks,
                asset=asset,
                artifact_path=artifact_path,
                scope=scope,
            )
    except errors.UserError as error:
        raise _fail(error) from error
    if java is not None:
        typer.echo(_java_read(java), err=True)
    if result.lockfile_matched is not None:
        named, total = result.lockfile_matched
        typer.echo(
            f"Lockfile: lists {named} of the asset's {total} npm, PyPI, Go"
            " and Maven findings, and names their parents.",
            err=True,
        )
    return result


def _java_read(java: records.JavaRuntime) -> str:
    """Says what the build files gave (V4-D29, V4-D30).

    Args:
        java: The reading.

    Returns:
        For example `Build files: java 8 (pom), vendor temurin (dockerfile).`
    """
    level = (
        f"java {java.level} ({java.level_from.value})"
        if java.level and java.level_from
        else "no single Java level"
    )
    vendor = (
        f"vendor {java.vendor.value} ({java.vendor_from.value})"
        if java.vendor and java.vendor_from
        else "no vendor named"
    )
    return f"Build files: {level}, {vendor}."


def _echo_already_ingested(
    result: ingest_service.IngestResult, complete: bool
) -> None:
    """Prints the result for a file whose scan is already stored.

    Args:
        result: The ingest result.
        complete: `--complete` was given.
    """
    label = result.adapter_label
    if complete:
        findings = domain_text.plural(result.completed, "finding")
        typer.echo(
            f"Already ingested {result.scan_id}: --complete closed"
            f" {findings} it held for review."
        )
    else:
        typer.echo(f"Already ingested {result.scan_id}: nothing to do.")
    typer.echo(f"Read with the {label} adapter ({result.how}).")
    if result.note:
        typer.echo(f"Notice: {result.note}.", err=True)
    return


def _echo_ingested(result: ingest_service.IngestResult) -> None:
    """Prints the headline of a stored scan and the adapter used.

    Args:
        result: The ingest result.
    """
    label = result.adapter_label
    noun = "item" if result.skipped_informational == 1 else "items"
    reports = (
        enums.SourceFormat.TRIVY_JSON,
        enums.SourceFormat.GRYPE_JSON,
        enums.SourceFormat.OSV_SCANNER_JSON,
        enums.SourceFormat.SARIF_JSON,
    )
    no_informational = (enums.SourceFormat.GENERIC_CSV, *reports)
    informational = (
        ""
        if result.source_format in no_informational
        else f", {result.skipped_informational} informational {noun} skipped"
    )
    assets = (
        domain_text.plural(result.assets, "artifact")
        if result.source_format in reports
        # Images a host row names are counted on their own line (v0.2e).
        else f"{result.assets - result.linked_images} hosts"
    )
    typer.echo(
        f"Ingested {result.scan_id} ({result.filename}): "
        f"{assets}, {result.findings} findings{informational}."
    )
    typer.echo(f"Read with the {label} adapter ({result.how}).")
    if result.note:
        typer.echo(f"Notice: {result.note}.", err=True)


def _echo_refused(result: ingest_service.IngestResult) -> None:
    """Prints how many rows were refused and what a row needs.

    Args:
        result: The ingest result.
    """
    if result.refused_rows and result.source_format == (
        enums.SourceFormat.TRIVY_JSON
    ):
        noun = (
            "vulnerability" if result.refused_rows == 1 else "vulnerabilities"
        )
        typer.echo(
            f"{result.refused_rows} {noun} refused: each needs a"
            " VulnerabilityID, a PkgName, an InstalledVersion and a Severity,"
            " and a readable FixedVersion."
        )
    elif result.refused_rows and result.source_format == (
        enums.SourceFormat.GRYPE_JSON
    ):
        matches = f"{result.refused_rows} match" + (
            "" if result.refused_rows == 1 else "es"
        )
        typer.echo(
            f"{matches} refused: each needs a vulnerability ID, a package"
            " name and version, a severity, and readable fix versions."
        )
    elif result.refused_rows and result.source_format == (
        enums.SourceFormat.SARIF_JSON
    ):
        results = domain_text.plural(result.refused_rows, "result")
        typer.echo(
            f"{results} refused: each needs a readable rule ID, level,"
            " security-severity and fingerprints."
        )
    elif result.refused_rows and result.source_format == (
        enums.SourceFormat.OSV_SCANNER_JSON
    ):
        typer.echo(
            f"{result.refused_rows} refused: each package needs a name, a"
            " version and an ecosystem, and each group readable IDs."
        )
    elif result.refused_rows:
        rows = "row" if result.refused_rows == 1 else "rows"
        typer.echo(
            f"{result.refused_rows} {rows} refused: a row needs a product or "
            "a source finding ID, and a CVE or a source finding ID."
        )


def _echo_notes(result: ingest_service.IngestResult) -> None:
    """Prints the counts and notices that follow the headline.

    Args:
        result: The ingest result.
    """
    if result.digest_only_images:
        typer.echo(
            "The image was given by digest only, so it is stored with the tag"
            " @ and the first 12 digits of its digest; a later scan of the"
            " same digest is the same asset."
        )
    if result.skipped_results and result.source_format == (
        enums.SourceFormat.GRYPE_JSON
    ):
        matches = f"{result.skipped_results} match" + (
            "" if result.skipped_results == 1 else "es"
        )
        typer.echo(
            f"{matches} skipped: binary matches (a runtime found by its"
            " file) have no package ecosystem and are not read."
        )
    elif result.skipped_results and result.source_format == (
        enums.SourceFormat.SARIF_JSON
    ):
        results = domain_text.plural(result.skipped_results, "result")
        typer.echo(
            f"{results} skipped: only security results are read (a rule with"
            " a security-severity or a security tag), and not suppressed ones."
        )
    elif result.skipped_results:
        results = domain_text.plural(result.skipped_results, "result")
        typer.echo(
            f"{results} skipped: only operating-system and language packages"
            " are read (not secrets, configuration or licences)."
        )
    if result.unmapped_findings:
        findings = domain_text.plural(result.unmapped_findings, "finding")
        typer.echo(
            f"{findings} in a package type with no known ecosystem, kept as"
            " products (no lifecycle data)."
        )
    if result.graphless_results:
        results = domain_text.plural(result.graphless_results, "result")
        typer.echo(
            f"{results} with no dependency graph: run Trivy with"
            " --list-all-pkgs to name each transitive package's direct"
            " parent."
        )
    if result.unreadable_graphs:
        results = domain_text.plural(result.unreadable_graphs, "result")
        typer.echo(
            f"{results} with a dependency graph that could not be read (a"
            " package relationship this tool does not know), so no direct"
            " parent is named."
        )
    if result.suffix_hosts:
        hosts = "host" if result.suffix_hosts == 1 else "hosts"
        typer.echo(
            f"{result.suffix_hosts} short {hosts} given the mapping's "
            "domain suffix (short names are taken to be unique)."
        )
    if result.unscoped_instances:
        unscoped = domain_text.plural(result.unscoped_instances, "instance ID")
        typer.echo(
            f"{unscoped}"
            " with no account and region; mapped by instance ID alone"
            " (ID-D8)."
        )
    if result.os_conflicts:
        hosts = domain_text.plural(result.os_conflicts, "host")
        typer.echo(
            f"{hosts} had more than one OS in the file; none was kept"
            " (DI-D5)."
        )
    if result.image_links:
        images = domain_text.plural(result.linked_images, "container image")
        hosts = domain_text.plural(result.image_links, "host-image link")
        typer.echo(
            f"{images} named by host rows; their findings are the images'"
            f" ({hosts}, HI-D2)."
        )
    _echo_sources(result)
    for asset, stored, typed in result.history.case_spellings:
        typer.echo(
            f"Warning: {asset} was scanned as {stored} and {typed}. The"
            " asset ID is lower-case, so they are one asset; if they are"
            " two checkouts, their findings are merged (V4-D52)."
        )
    if result.application_conflicts:
        assets = "asset" if result.application_conflicts == 1 else "assets"
        typer.echo(
            f"{result.application_conflicts} {assets} had more than one "
            "application name; the first was kept."
        )


def _echo_sources(result: ingest_service.IngestResult) -> None:
    """Says what the repository sources of a scan did (V4-D54, V4-D58).

    Args:
        result: The ingest result.
    """
    history = result.history
    if history.built_from_linked:
        made = domain_text.plural(history.built_from_linked, "repository link")
        typer.echo(
            f"{made} made from image source labels or the source_repository"
            " column."
        )
    unused = history.built_from_unlinked + result.ignored_sources
    if unused:
        refs = domain_text.plural(unused, "source repository reference")
        typer.echo(
            f"{refs} not used: not an https URL of a repository, or that"
            " repository is not stored (V4-D54, V4-D58)."
        )


def _echo_history(result: ingest_service.IngestResult) -> None:
    """Prints what the scan changed since the last one.

    Args:
        result: The ingest result.
    """
    history = result.history
    if history.fixed or history.reopened or history.needs_review:
        typer.echo(
            f"Since the last scan: {history.fixed} fixed, "
            f"{history.reopened} reopened, "
            f"{history.needs_review} need review."
        )
    if history.held_filtered:
        typer.echo(_filtered_notice(history))
    _echo_merges(history)


def _ingest_and_report(
    path: pathlib.Path,
    file: pathlib.Path,
    max_size_mb: int,
    assume_credentialed: bool,
    scanner: _Scanner,
    mapping: pathlib.Path | None,
    complete: bool = False,
    build_files: tuple[pathlib.Path, ...] = (),
    lockfiles: tuple[str, ...] = (),
    asset: str | None = None,
    artifact_path: str | None = None,
    scope: ingest_scope.Scope | None = None,
) -> ingest_service.IngestResult:
    """Ingests one file and prints what was stored (`ingest` and `run`).

    Args:
        path: The database file.
        file: The scan export to read.
        max_size_mb: The largest file accepted, in MB.
        assume_credentialed: Treat unknown coverage as credentialed.
        scanner: Which adapter reads the file.
        mapping: A column mapping for the generic adapter, or None.
        complete: A Trivy report is unfiltered (`--complete`).
        build_files: The project's build files (`--build-file`).
        lockfiles: The project's lockfiles (`--lockfile`).
        asset: The repository of a SARIF log (`--asset`), or None.
        artifact_path: The full path for a Trivy report
            (`--artifact-path`), or None.
        scope: What the file may be about (`--scope`), or None.

    Returns:
        The ingest result.

    Raises:
        typer.Exit: The ingest failed with an error the user can act on.
    """
    result = _ingest(
        path,
        file,
        max_size_mb,
        assume_credentialed,
        scanner,
        mapping,
        complete,
        build_files,
        lockfiles,
        asset,
        artifact_path,
        scope,
    )
    if result.already_ingested:
        _echo_already_ingested(result, complete)
        return result
    _echo_ingested(result)
    _echo_refused(result)
    _echo_notes(result)
    _echo_history(result)
    return result


def _filtered_notice(history: records.HistorySummary) -> str:
    """Says how many findings a Trivy report held, and of which class.

    Args:
        history: What the scan wrote, with at least one finding held.

    Returns:
        For example `12 findings closed; 8 held for review because this
        report lists no LOW findings (was it filtered? re-ingest with
        --complete if not).` Counts and severity words only.
    """
    no_fix = records.NO_FIX_CLASS
    unknown = records.UNKNOWN_SEVERITY_CLASS
    bands = [
        c.upper()
        for c in history.filtered_classes
        if c not in (no_fix, unknown)
    ]
    either = " or ".join(bands)
    parts = [f"no {either} findings"] if bands else []
    if unknown in history.filtered_classes:
        parts.append("no findings of UNKNOWN severity")
    if no_fix in history.filtered_classes:
        parts.append("no findings without a fix")
    closed = domain_text.plural(history.fixed, "finding")
    missing = " and ".join(parts)
    return (
        f"{closed} closed; {history.held_filtered} held for review because"
        f" this report lists {missing} (was it filtered?"
        " re-ingest with --complete if not)."
    )


@app.command("coverage-review")
def coverage_review(
    ctx: typer.Context,
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help="Output format."
    ),
    stale_days: int = typer.Option(
        review_service.DEFAULT_STALE_DAYS,
        help="Flag findings no scan has reported for this many days.",
    ),
) -> None:
    """Lists findings that need review or are stale."""
    try:
        with database.connection(_settings(ctx).db, readonly=True) as con:
            data = review_service.coverage_review(
                con, now=_now(), stale_days=stale_days
            )
    except errors.UserError as error:
        raise _fail(error) from error
    typer.echo(review_service.render(data, report_format))


def _current_user() -> str:
    """The OS user name, or a user error when there is none (containers)."""
    try:
        return getpass.getuser()
    except (KeyError, OSError, ImportError) as error:
        raise errors.UserError(
            "cannot tell which user this is; pass --actor", code="ACTOR_UNKNOWN"
        ) from error


@app.command()
def close(
    ctx: typer.Context,
    finding_id: str = typer.Argument(..., help="The finding ID."),
    reason: str = typer.Option(..., "--reason", help="Why it is closed."),
    actor: str = typer.Option(
        "", "--actor", help="Who is closing it. Default: the current user."
    ),
    output_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE,
        "--format",
        help="table (text) or json (change/1).",
    ),
) -> None:
    """Closes a finding by hand and records who and why."""
    now = _now()
    try:
        with database.connection(_settings(ctx).db) as con:
            closed = review_service.close_finding(
                con,
                finding_id,
                actor=actor or _current_user(),
                reason=reason,
                now=now,
            )
    except errors.UserError as error:
        raise _fail(error) from error
    if output_format == report_service.ReportFormat.JSON:
        typer.echo(
            changes.document(
                changes.Action.CLOSE,
                [changes.Changed(changes.Kind.FINDING, str(closed.finding_id))],
                actor=closed.actor,
                reason=closed.reason,
                now=now,
            )
        )
        return
    typer.echo(f"Closed {finding_id}.")


@app.command()
def unmerge(
    ctx: typer.Context,
    legacy_id: str = typer.Argument(
        ..., help="The merged-away asset ID, for example ip:192.0.2.30."
    ),
    reason: str = typer.Option(..., "--reason", help="Why. Required."),
    actor: str = typer.Option(
        "", "--actor", help="Who undoes it. Default: the current user."
    ),
    output_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE,
        "--format",
        help="table (text) or json (change/1).",
    ),
) -> None:
    """Undoes one asset merge. The asset and its findings stand alone again."""
    now = _now()
    try:
        who = actor or _current_user()
        with database.connection(_settings(ctx).db) as con:
            undone = merge_service.undo_merge(
                con, legacy_id, actor=who, reason=reason, now=now
            )
    except errors.UserError as error:
        raise _fail(error) from error
    if output_format == report_service.ReportFormat.JSON:
        typer.echo(_unmerge_document(undone, now))
        return
    legacy = report_service.clean_text(undone.legacy_id, _MERGE_ID_WIDTH)
    canonical = report_service.clean_text(undone.canonical_id, _MERGE_ID_WIDTH)
    findings = domain_text.plural(undone.findings_unmerged, "finding")
    typer.echo(f"Unmerged {legacy} from {canonical} ({findings}).")
    typer.echo(
        f"Actor: {report_service.clean_text(who, _UNMERGE_TEXT_WIDTH)}. "
        f"Reason: {report_service.clean_text(reason, _UNMERGE_TEXT_WIDTH)}."
    )
    typer.echo("Run evaluate again: the report shows the change after it.")


def _unmerge_document(
    undone: merge_service.UndoneMerge, now: datetime.datetime
) -> str:
    """The `change/1` document of an unmerge (OS-D24).

    Args:
        undone: What the unmerge reversed.
        now: The time of the unmerge.

    Returns:
        The JSON text.
    """
    return changes.document(
        changes.Action.UNMERGE,
        [changes.Changed(changes.Kind.ASSET, undone.legacy_id)],
        actor=undone.actor,
        reason=undone.reason,
        now=now,
        extra={
            "unmerge": {
                "asset_id": undone.legacy_id,
                "merged_into": undone.canonical_id,
                "findings_unmerged": undone.findings_unmerged,
            }
        },
    )


exception_app = typer.Typer(
    help="Adds, revokes, and lists human exceptions.",
    no_args_is_help=True,
)
app.add_typer(exception_app, name="exception")


@exception_app.command("add")
def exception_add(
    ctx: typer.Context,
    scope: enums.ScopeType = typer.Argument(
        ..., help="finding, advisory_owner, or advisory_cluster."
    ),
    target: str = typer.Argument(
        ...,
        help="The finding ID, the owner for advisory_owner, or the "
        "application name for advisory_cluster.",
    ),
    exception_type: enums.ExceptionType = typer.Argument(
        ..., help="risk_accepted, false_positive, or compensating_control."
    ),
    reason: str = typer.Option(..., "--reason", help="Why. Required."),
    approved_by: str = typer.Option(
        "",
        "--approved-by",
        help="Who approved it (audit text, not authentication). Default:"
        " the current user.",
    ),
    expires: str | None = typer.Option(
        None,
        "--expires",
        help="YYYY-MM-DD (00:00 UTC) or an ISO date and time; at most 180"
        " days away. Required except for false_positive.",
    ),
    advisory: str | None = typer.Option(
        None,
        "--advisory",
        help="CVE ID or NESSUS-<id>, for advisory_owner or advisory_cluster.",
    ),
    package: str | None = typer.Option(
        None,
        "--package",
        help="Narrow an advisory_owner or advisory_cluster exception to a "
        "package.",
    ),
    output_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE,
        "--format",
        help="table (text) or json (change/1).",
    ),
) -> None:
    """Adds an exception. It applies at the next evaluate."""
    now = _now()
    try:
        with database.connection(_settings(ctx).db) as con:
            exc = exception_service.add_exception(
                con,
                scope=scope,
                target=target,
                exception_type=exception_type,
                reason=reason,
                approved_by=approved_by or _current_user(),
                expires=expires,
                advisory=advisory,
                package=package,
                now=now,
            )
    except errors.UserError as error:
        raise _fail(error) from error
    if output_format == report_service.ReportFormat.JSON:
        typer.echo(
            _exception_document(
                changes.Action.EXCEPTION_ADD,
                exc,
                exc.approved_by,
                exc.reason,
                now,
            )
        )
        return
    expiry = exc.expires_at.isoformat() if exc.expires_at else "never"
    typer.echo(f"Added {exc.exception_id} (expires {expiry}).")


@exception_app.command("revoke")
def exception_revoke(
    ctx: typer.Context,
    exception_id: str = typer.Argument(..., help="The exception ID."),
    reason: str = typer.Option(..., "--reason", help="Why. Required."),
    revoked_by: str = typer.Option(
        "",
        "--revoked-by",
        help="Who revokes it (audit text). Default: the current user.",
    ),
    output_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE,
        "--format",
        help="table (text) or json (change/1).",
    ),
) -> None:
    """Revokes an exception. It stops applying at the next evaluate."""
    now = _now()
    try:
        with database.connection(_settings(ctx).db) as con:
            revoked = exception_service.revoke_exception(
                con,
                exception_id,
                revoked_by=revoked_by or _current_user(),
                reason=reason,
                now=now,
            )
    except errors.UserError as error:
        raise _fail(error) from error
    if output_format == report_service.ReportFormat.JSON:
        typer.echo(
            _exception_document(
                changes.Action.EXCEPTION_REVOKE,
                revoked.exception,
                revoked.revoked_by,
                revoked.reason,
                now,
            )
        )
        return
    typer.echo("Revoked.")


def _exception_document(
    action: changes.Action,
    exc: records.ExceptionRecord,
    actor: str,
    reason: str,
    now: datetime.datetime,
) -> str:
    """The `change/1` document of an exception add or revoke (OS-D24).

    Args:
        action: Add or revoke.
        exc: The exception, as it is after the change.
        actor: Who approved or revoked it, as stored.
        reason: Why, as stored (for a revoke, the revoke's reason).
        now: The time of the change, at which its status is judged.

    Returns:
        The JSON text, with the exception as `exceptions/1` writes it.
    """
    return changes.document(
        action,
        [changes.Changed(changes.Kind.EXCEPTION, exc.exception_id)],
        actor=actor,
        reason=reason,
        now=now,
        extra={
            "exception": exception_service.entry(
                exc, exception_service.status_at(exc, now)
            )
        },
    )


@exception_app.command("list")
def exception_list(
    ctx: typer.Context,
    output_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help="Output format."
    ),
) -> None:
    """Lists every exception, active and past."""
    try:
        with database.connection(_settings(ctx).db, readonly=True) as con:
            rows = exception_service.list_exceptions(con, now=_now())
    except errors.UserError as error:
        raise _fail(error) from error
    typer.echo(exception_service.render_list(rows, output_format, _now()))


@app.command()
def export(
    ctx: typer.Context,
    queue: enums.PrimaryQueue | None = typer.Option(
        None,
        "--queue",
        help="Queue to export. COMPENSATING_CONTROL is the view that also"
        " holds findings that require a control. Required without --owner.",
    ),
    output: pathlib.Path | None = typer.Option(
        None,
        "--output",
        help="CSV file to write (mode 0600). Required unless the team has an"
        " output_dir in teams.yaml.",
    ),
    force: bool = typer.Option(
        False, "--force", help="Replace an existing file."
    ),
    owner: str | None = typer.Option(
        None,
        "--owner",
        help="Only this owner's findings: a team, unassigned or unknown."
        " With --queue, one queue of them; without, every queue.",
    ),
    teams: pathlib.Path | None = typer.Option(
        None,
        "--teams",
        envvar="PATCHTRAIN_TEAMS",
        help="teams.yaml: checks --owner names a team and gives its"
        " output_dir.",
    ),
    domains: pathlib.Path | None = typer.Option(
        None,
        "--domains",
        envvar="PATCHTRAIN_DOMAINS",
        help="domains.yaml adding remediation domains and the rules that "
        "place findings in them (after the shipped ones).",
    ),
) -> None:
    """Writes one queue, or one team's findings, as spreadsheet-safe CSV."""
    settings = _settings(ctx)  # An old database comes before a usage error.
    if owner is None and (queue is None or output is None):
        raise typer.BadParameter("--queue and --output are required")
    try:
        target = output
        if owner is not None:
            target = export_service.owner_target(
                owner,
                teams_service.load(teams, _table(_load_domains(domains))).teams
                if teams
                else None,
                output,
                queue,
            )
        assert target is not None
        with database.connection(settings.db, readonly=True) as con:
            result = export_service.export_queue(
                con, queue, target, force=force, owner=owner
            )
    except errors.UserError as error:
        raise _fail(error) from error
    noun = "finding" if result.rows == 1 else "findings"
    typer.echo(f"Wrote {result.rows} {noun} to {result.path}.")


def _padded(value: str) -> bool:
    """Says whether a file name typed on the command line looks mistyped.

    Args:
        value: The typed value.

    Returns:
        True when it starts or ends with whitespace, or has a character
        that does not print (such as a zero-width space).
    """
    return value != value.strip() or not value.isprintable()


def _echo_feed_results(results: list[feed_service.FeedSyncResult]) -> None:
    """Prints one line per stored feed.

    Args:
        results: What `sync_feeds` stored, in feed order.
    """
    for result in results:
        state = "changed" if result.changed else "unchanged"
        if result.not_fetched:
            state = "unchanged (today's scores are stored; not fetched again)"
        typer.echo(
            f"{result.feed.value}: {result.snapshot.snapshot_id}, "
            f"{result.record_count} records, {state}"
        )


def _download_notices(
    osv_feeds: Sequence[enums.FeedName],
    amazon_linux: bool,
    distributions: tuple[bool, bool, bool],
    ubuntu_vex: bool,
) -> None:
    """Says on standard error what a sync will download, before it starts.

    Args:
        osv_feeds: The OSV feeds asked for.
        amazon_linux: Amazon Linux advisories are downloaded.
        distributions: The Debian tracker, Alpine SecDB and Ubuntu's OVAL
            data are downloaded, in that order.
        ubuntu_vex: Ubuntu's VEX archive is downloaded.
    """
    if osv_feeds:
        typer.echo(feed_service.osv_notice(osv_feeds), err=True)
    if amazon_linux:
        typer.echo(
            "Downloading Amazon Linux advisories (AL2 and AL2023). No package"
            " or CVE of yours is sent.",
            err=True,
        )
    distros = [
        name
        for name, wanted in zip(
            (
                "the Debian Security Tracker",
                "Alpine SecDB",
                "Ubuntu's OVAL data",
            ),
            distributions,
        )
        if wanted
    ]
    if distros:
        named = " and ".join(
            [", ".join(distros[:-1]), distros[-1]]
            if len(distros) > 1
            else distros
        )
        typer.echo(
            f"Downloading {named}. No package or CVE of yours is sent.",
            err=True,
        )
    if ubuntu_vex:
        typer.echo(
            "Downloading Ubuntu's VEX archive (about 89 MB) and reading it,"
            " which takes about 6 minutes. No package or CVE of yours is"
            " sent.",
            err=True,
        )


def _list_feeds(path: pathlib.Path, report_format: Any) -> None:
    """Prints each feed's stored copy and last download (`--list`, OS-D26).

    Args:
        path: The database.
        report_format: Table or JSON (`feeds/1`).

    Raises:
        typer.Exit: The database cannot be read.
    """
    now = _now()
    try:
        with database.connection(path, readonly=True) as con:
            entries = feed_list.build(con)
    except errors.UserError as error:
        raise _fail(error) from error
    if report_format == report_service.ReportFormat.JSON:
        typer.echo(feed_list.render_json(entries, now))
    else:
        typer.echo(feed_list.render_table(entries, now))


_OPERATING_SYSTEM_HELP = (
    "Read only these OS families: rhel (Rocky and Alma follow it),"
    " amazon-linux, debian, alpine, ubuntu. Repeat the option, or give a"
    " comma-separated list. Default: every family. sync-feeds downloads only"
    " the families selected (a --no-* option still turns one off), and"
    ' evaluate gives a finding of another family lifecycle UNKNOWN, "OS'
    ' family not enabled".'
)


def _operating_systems(
    values: list[str] | None,
) -> frozenset[enums.OperatingSystem] | None:
    """Reads `--operating-system`, stopping the command on a bad name.

    Args:
        values: The option's values.

    Returns:
        The families selected, or None for every family.

    Raises:
        typer.Exit: A name is not a known family.
    """
    try:
        return feed_service.parse_operating_systems(values)
    except errors.UserError as error:
        raise _fail(error) from error


@app.command("sync-feeds")
def sync_feeds(
    ctx: typer.Context,
    offline: bool = typer.Option(
        False, "--offline", help="Use stored snapshots; no network."
    ),
    redhat_mirror: bool = typer.Option(
        False,
        "--redhat-mirror",
        envvar="PATCHTRAIN_REDHAT_MIRROR",
        help=(
            "Mirror Red Hat's VEX data: one bulk download, then every file"
            " Red Hat lists as changed. No CVE ID of yours is sent."
        ),
    ),
    osv_ecosystems: str | None = typer.Option(
        None,
        "--osv",
        envvar="PATCHTRAIN_OSV",
        help=(
            "The OSV ecosystems to download, comma separated: pypi, npm,"
            " maven, go, crates.io, rubygems, and debian (the fixes of Debian"
            " 9 to 11, downloaded only while Debian is on). All seven by"
            " default (about 296 MB for the six language ecosystems and 95 MB"
            " for Debian the first time; later syncs download only changed"
            " files); `none` or --no-osv downloads none. The same files go to"
            " every user, so no package or CVE of yours is sent."
        ),
    ),
    no_osv: bool = typer.Option(
        False,
        "--no-osv",
        help=(
            "Download no OSV data (the same as --osv none). Wins over --osv"
            " and PATCHTRAIN_OSV."
        ),
    ),
    amazon_linux: bool = typer.Option(
        True,
        "--amazon-linux/--no-amazon-linux",
        envvar="PATCHTRAIN_AMAZON_LINUX",
        help=(
            "Download Amazon's security advisories for Amazon Linux 2 and"
            " 2023 (two bulk files, on by default). No package or CVE of"
            " yours is sent."
        ),
    ),
    debian_tracker: bool = typer.Option(
        True,
        "--debian/--no-debian",
        envvar="PATCHTRAIN_DEBIAN",
        help=(
            "Download the Debian Security Tracker data (one bulk file, about"
            " 16 MB packed, on by default). No package or CVE of yours is"
            " sent."
        ),
    ),
    alpine_secdb: bool = typer.Option(
        True,
        "--alpine/--no-alpine",
        envvar="PATCHTRAIN_ALPINE",
        help=(
            "Download Alpine SecDB for every Alpine release (small bulk"
            " files, on by default). No package or CVE of yours is sent."
        ),
    ),
    ubuntu_oval: bool = typer.Option(
        True,
        "--ubuntu/--no-ubuntu",
        envvar="PATCHTRAIN_UBUNTU",
        help=(
            "Download Canonical's OVAL data for each Ubuntu release read"
            " (20.04, 22.04, 24.04; 10 to 14 MB packed each, on by default)."
            " No package or CVE of yours is sent."
        ),
    ),
    ubuntu_vex: bool = typer.Option(
        False,
        "--ubuntu-vex/--no-ubuntu-vex",
        envvar="PATCHTRAIN_UBUNTU_VEX",
        help=(
            "Download Canonical's VEX archive (one file, about 89 MB packed"
            " and 32 GB unpacked, off by default) to tell an Ubuntu CVE that"
            " Canonical has not yet evaluated from one that needs a fix. It"
            " is read once, which takes about 6 minutes. No package or CVE of"
            " yours is sent."
        ),
    ),
    registry: bool = typer.Option(
        True,
        "--registry/--no-registry",
        envvar="PATCHTRAIN_REGISTRY",
        help=(
            "Ask npm, PyPI, Maven Central, crates.io, the Go proxy and RubyGems"
            " which versions of your packages are published, for the upgrade"
            " ceiling and the runtime warnings. On by default. This"
            " SENDS the names of the packages in your findings to"
            " registry.npmjs.org, pypi.org, repo1.maven.org, index.crates.io,"
            " proxy.golang.org and rubygems.org, and no host, image,"
            " repository or CVE. Go, Maven and PyPI parents also name"
            " published versions; for a PyPI parent they start at the"
            " first of your major.minor line, so pypi.org can tell the line."
            " Names on your exclusion list are never sent. The first run"
            " creates that list next to the database, empty, and SENDS every"
            " name that run; list your internal and private packages in it"
            " to keep them off the wire from the next run."
        ),
    ),
    registry_exclude: pathlib.Path | None = typer.Option(
        None,
        "--registry-exclude",
        envvar="PATCHTRAIN_REGISTRY_EXCLUDE",
        help=(
            "A text file, one rule per line, of internal or private package"
            " names that are never sent. A rule matches every name that"
            " starts with it, ignoring case (for example @acme/ or"
            " com.acme.). Default: <database>.registry-exclude.txt, which"
            " is created on the first run."
        ),
    ),
    maven_lines: int = typer.Option(
        feed_service.MAVEN_LINES,
        "--maven-lines",
        min=1,
        max=feed_service.MAX_MAVEN_LINES,
        help="With --registry: how many of each Maven package's newest"
        " version lines get their Java level read. Raise it for old installs.",
    ),
    ca_bundle_text: str | None = typer.Option(
        None,
        "--ca-bundle",
        envvar="PATCHTRAIN_CA_BUNDLE",
        help="A CA bundle file to trust instead of the operating system's"
        " certificate store (for a proxy whose CA is not installed there)."
        " Certificates are always verified. An empty --ca-bundle is"
        " refused; an empty PATCHTRAIN_CA_BUNDLE is ignored.",
    ),
    operating_systems: list[str] | None = typer.Option(
        None,
        "--operating-system",
        envvar="PATCHTRAIN_OPERATING_SYSTEMS",
        help=_OPERATING_SYSTEM_HELP,
    ),
    list_only: bool = typer.Option(
        False,
        "--list",
        help="List each feed's newest stored copy and last download; download"
        " nothing.",
    ),
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE,
        "--format",
        help="table (text) or json (feeds/1).",
    ),
) -> None:
    """Downloads and snapshots the feeds that evaluate reads.

    Red Hat is contacted only with --redhat-mirror. Without it the Red Hat
    snapshot is the previous one, or empty if there is none. Amazon Linux
    advisories are downloaded unless --no-amazon-linux is given; then the
    Amazon snapshots are the previous ones, and none is needed. The Debian
    Security Tracker, Alpine SecDB and Ubuntu's OVAL data are downloaded the
    same way unless --no-debian, --no-alpine or --no-ubuntu is given. With
    --ubuntu-vex, Canonical's VEX archive is downloaded too. Package
    registries are asked for the published versions of the packages in your
    findings unless --no-registry is given; that sends their names (never
    those on your exclusion list) and prints how many first. With
    --operating-system, only the families named are downloaded.
    """
    path = _settings(ctx).db
    if list_only:
        _list_feeds(path, report_format)
        return
    as_json = report_format == report_service.ReportFormat.JSON
    ctx.with_resource(_text_to_stderr(as_json))
    selected = _operating_systems(operating_systems)
    if selected is not None:
        # The selection first, then each --no-* option (V2B-D27).
        if redhat_mirror and enums.OperatingSystem.RHEL not in selected:
            typer.echo(
                "--redhat-mirror is ignored: rhel is not selected.", err=True
            )
        redhat_mirror = redhat_mirror and enums.OperatingSystem.RHEL in selected
        amazon_linux = (
            amazon_linux and enums.OperatingSystem.AMAZON_LINUX in selected
        )
        debian_tracker = (
            debian_tracker and enums.OperatingSystem.DEBIAN in selected
        )
        alpine_secdb = alpine_secdb and enums.OperatingSystem.ALPINE in selected
        ubuntu_oval = ubuntu_oval and enums.OperatingSystem.UBUNTU in selected
        ubuntu_vex = ubuntu_vex and enums.OperatingSystem.UBUNTU in selected
    blank = ca_bundle_text is not None and not ca_bundle_text.strip()
    source = ctx.get_parameter_source("ca_bundle_text")
    typed = source is not None and source.name == "COMMANDLINE"
    if blank and typed:
        raise _fail(
            errors.UsageError(
                "--ca-bundle is empty; give a CA bundle file, or leave the"
                " option out to use PATCHTRAIN_CA_BUNDLE or the system store"
            )
        )
    if typed and ca_bundle_text and not blank and _padded(ca_bundle_text):
        raise _fail(
            errors.UsageError(
                "--ca-bundle starts or ends with a space, or has a"
                " character that does not print; check the file name"
            )
        )
    ca_bundle = (
        None if blank or not ca_bundle_text else pathlib.Path(ca_bundle_text)
    )
    if redhat_mirror and not offline:
        typer.echo(
            "Mirroring Red Hat VEX data (bulk download, then every changed"
            " file). No CVE ID of your findings is sent.",
            err=True,
        )
    try:
        osv_feeds = (
            [] if no_osv else feed_service.parse_osv_names(osv_ecosystems)
        )
    except errors.UserError as error:
        raise _fail(error) from error
    if not offline:
        _download_notices(
            osv_feeds,
            amazon_linux,
            (debian_tracker, alpine_secdb, ubuntu_oval),
            ubuntu_vex,
        )
    started = time.monotonic()
    progress = feed_progress.ProgressWriter(
        sys.stderr, terminal=sys.stderr.isatty()
    )

    def warn(message: str) -> None:
        progress.finish()
        typer.echo(_warning_line(message), err=True)

    try:
        send_names = registry and not offline
        exclude = _registry_exclusions(ctx, path, registry_exclude, send_names)
        send_names = send_names and exclude is not None
        plan = None
        with database.connection(path) as con:
            if send_names and exclude is not None:
                plan = feed_service.registry_plan(
                    con,
                    feed_service.snapshot_directory(path),
                    _now(),
                    exclude,
                    maven_lines,
                )
                _echo_registry_plan(plan)
            with feed_service.recording_attempts(con, _now()):
                results = feed_service.sync_feeds(
                    con,
                    feed_service.snapshot_directory(path),
                    now=_now(),
                    offline=offline,
                    redhat_mirror_enabled=redhat_mirror,
                    progress=progress,
                    amazon_enabled=amazon_linux,
                    debian_enabled=debian_tracker,
                    alpine_enabled=alpine_secdb,
                    ubuntu_enabled=ubuntu_oval,
                    ubuntu_vex_enabled=ubuntu_vex,
                    registry_enabled=send_names,
                    registry_exclude=exclude,
                    planned_registry=plan,
                    warn=warn,
                    osv_feeds=osv_feeds,
                    **feed_service.bundle_fetchers(ca_bundle),
                )
    except feed_service.PartialSyncError as error:
        # The other feeds are stored: say so before the failure.
        progress.finish()
        _echo_feed_results(error.results)
        raise _fail(error) from error
    except errors.UserError as error:
        progress.finish()
        raise _fail(error) from error
    _echo_feed_results(results)
    typer.echo(f"Finished in {time.monotonic() - started:.1f} s.", err=True)
    if as_json:
        with database.connection(path, readonly=True) as con:
            entries = feed_list.build(con)
        _print_document(json.loads(feed_list.render_json(entries, _now())))


def _echo_registry_plan(plan: feed_service.RegistryPlan) -> None:
    """Says what a registry sync will send, to whom, before anything is sent.

    Args:
        plan: The plan the sync then follows.
    """
    typer.echo(
        plan.notice()
        if plan.total
        else "No package names to look up in the registries.",
        err=True,
    )
    for count, why in (
        (plan.excluded, "on your exclusion list"),
        (plan.refused, "not a valid package name"),
    ):
        if count:
            verb = "name is" if count == 1 else "names are"
            typer.echo(f"{count} {verb} {why} and not sent.", err=True)


snapshots_app = typer.Typer(
    help="Manages stored feed snapshots.", no_args_is_help=True
)
app.add_typer(snapshots_app, name="snapshots")


@snapshots_app.command("prune")
def snapshots_prune(
    ctx: typer.Context,
    keep: int = typer.Option(
        snapshot_prune.DEFAULT_KEEP,
        "--keep",
        help=(
            "Keep the newest N snapshots of each feed, 1 to"
            f" {snapshot_prune.MAX_KEEP}. Snapshots a stored run names are"
            " always kept."
        ),
    ),
    keep_runs: int | None = typer.Option(
        None,
        "--keep-runs",
        help=(
            "Keep only the snapshots the newest N stored runs name, 1 to"
            f" {snapshot_prune.MAX_KEEP}. An older run keeps its results;"
            " only re-running it with its exact feed data is lost. Default:"
            " every stored run keeps its snapshots."
        ),
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show what would be removed; remove nothing."
    ),
    output_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE,
        "--format",
        help="table (text) or json (change/1).",
    ),
) -> None:
    """Removes old feed snapshots, keeping the newest and any a run names."""
    path = _settings(ctx).db
    try:
        with database.connection(path) as con:
            result = snapshot_prune.prune(
                con,
                feed_service.snapshot_directory(path),
                keep,
                dry_run=dry_run,
                keep_runs=keep_runs,
            )
    except errors.UserError as error:
        raise _fail(error) from error
    if output_format == report_service.ReportFormat.JSON:
        typer.echo(changes.prune_document(result, _now()))
        return
    typer.echo(snapshot_prune.render(result))


@app.command()
def evaluate(
    ctx: typer.Context,
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Compute everything, write nothing."
    ),
    fleet_rules: pathlib.Path | None = typer.Option(
        None,
        "--fleet-rules",
        envvar="PATCHTRAIN_FLEET_RULES",
        help="fleet_rules.yaml giving assets their context.",
    ),
    teams: pathlib.Path | None = typer.Option(
        None,
        "--teams",
        envvar="PATCHTRAIN_TEAMS",
        help="teams.yaml registering the owners and the domains they accept.",
    ),
    domains: pathlib.Path | None = typer.Option(
        None,
        "--domains",
        envvar="PATCHTRAIN_DOMAINS",
        help="domains.yaml adding remediation domains and the rules that "
        "place findings in them (after the shipped ones).",
    ),
    operating_systems: list[str] | None = typer.Option(
        None,
        "--operating-system",
        envvar="PATCHTRAIN_OPERATING_SYSTEMS",
        help=_OPERATING_SYSTEM_HELP,
    ),
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help=_FORMAT_HELP
    ),
) -> None:
    """Prioritizes the stored findings using the feed snapshots."""
    as_json = report_format == report_service.ReportFormat.JSON
    with _text_to_stderr(as_json):
        document = _evaluate_and_report(
            _settings(ctx).db,
            dry_run,
            fleet_rules,
            teams,
            domains,
            _operating_systems(operating_systems),
            as_json=as_json,
        )
    if document is not None:
        _print_document(document)


def _load_domains(
    path: pathlib.Path | None,
) -> domains_service.LoadedDomains | None:
    """Reads a `domains.yaml` once, before the files that name its domains.

    Args:
        path: The file, or None for the shipped domains.

    Returns:
        The loaded table, or None when there is no file.

    Raises:
        errors.UserError: The file cannot be read or is invalid.
    """
    return domains_service.load(path) if path else None


def _table(
    loaded: domains_service.LoadedDomains | None,
) -> domain_types.DomainTable:
    """Returns the table to use: the file's, else the shipped one."""
    return loaded.table if loaded else domain_types.DEFAULT


def _evaluate_and_report(
    path: pathlib.Path,
    dry_run: bool,
    fleet_rules: pathlib.Path | None,
    teams: pathlib.Path | None,
    domains: pathlib.Path | None = None,
    operating_systems: frozenset[enums.OperatingSystem] | None = None,
    as_json: bool = False,
) -> dict[str, Any] | None:
    """Evaluates the stored findings and prints the run (`evaluate`, `run`).

    Args:
        path: The database file.
        dry_run: Compute everything and write nothing.
        fleet_rules: A fleet rules file, or None.
        teams: A teams file, or None.
        domains: A domains file, or None for the shipped domains.
        operating_systems: The OS families to read, or None for every
            family (`--operating-system`, V2B-D27).
        as_json: Also build the `evaluation/1` document.

    Returns:
        The `evaluation/1` document with `as_json`, else None.

    Raises:
        typer.Exit: The evaluation failed with an error the user can act on.
    """
    document = None
    try:
        # Read the rules first and once: a bad file stops the run before
        # anything is saved, and the report uses the same rules.
        loaded_domains = _load_domains(domains)
        table = _table(loaded_domains)
        loaded = (
            fleet_rules_service.load(fleet_rules, table)
            if fleet_rules
            else None
        )
        loaded_teams = teams_service.load(teams, table) if teams else None
        with database.connection(path, readonly=dry_run) as con:
            previous = run_documents.latest_run_id(con)
            result = evaluate_service.evaluate(
                con,
                feed_service.snapshot_directory(path),
                now=_now(),
                dry_run=dry_run,
                loaded_rules=loaded,
                loaded_teams=loaded_teams,
                loaded_domains=loaded_domains,
                operating_systems=operating_systems,
            )
            coverage = context_coverage.build(
                con, loaded.rules if loaded else None, table
            )
            if as_json:
                document = run_documents.document(
                    run_documents.EVALUATION,
                    run_documents.run_object(result),
                    run_documents.evaluation_body(con, result, previous),
                    run_documents.evaluation_warnings(result),
                    _now(),
                )
    except errors.UserError as error:
        raise _fail(error) from error
    counts = report_service.tier_counts(result.rows)
    summary = ", ".join(f"{t.value} {n}" for t, n in counts.items())
    if not result.rows:
        summary = "Every stored finding is fixed; the run holds no decisions."
    typer.echo(
        f"Run {result.run.run_id}: {len(result.rows)} findings. {summary}"
    )
    for team, domain, count in result.owner_mismatches:
        noun = "finding" if count == 1 else "findings"
        typer.echo(
            f"Warning: {count} {noun} "
            f"kept with team {team}, which does not accept {domain} (an owner "
            "chosen in asset_overrides is not reassigned).",
            err=True,
        )
    typer.echo("")
    typer.echo(
        context_coverage.render(coverage, report_service.ReportFormat.TABLE)
    )
    if dry_run:
        typer.echo("Dry run: nothing was written.")
    return document


@app.command("run")
def run_command(
    ctx: typer.Context,
    file: pathlib.Path = typer.Argument(
        ...,
        help="A .nessus file, a Nessus .csv, a Trivy, Grype or OSV-Scanner"
        " JSON report, a SARIF 2.1.0 log from a code scanner, or a generic"
        " CSV.",
    ),
    max_size_mb: int = typer.Option(250, help="Largest file accepted, in MB."),
    assume_credentialed: bool = typer.Option(
        False,
        "--assume-credentialed",
        help="Treat assets with unknown credentialed results as credentialed, "
        "so absent package findings close. Use only for trusted exports.",
    ),
    scanner: _Scanner = typer.Option(
        _Scanner.AUTO,
        "--scanner",
        help="Which adapter reads the file (see ingest).",
    ),
    mapping: pathlib.Path | None = typer.Option(
        None,
        "--mapping",
        help="Column mapping file for the generic adapter (see ingest).",
    ),
    complete: bool = typer.Option(
        False,
        "--complete",
        help=_COMPLETE_HELP,
    ),
    fleet_rules: pathlib.Path | None = typer.Option(
        None,
        "--fleet-rules",
        envvar="PATCHTRAIN_FLEET_RULES",
        help="fleet_rules.yaml giving assets their context.",
    ),
    teams: pathlib.Path | None = typer.Option(
        None,
        "--teams",
        envvar="PATCHTRAIN_TEAMS",
        help="teams.yaml registering the owners and the domains they accept.",
    ),
    domains: pathlib.Path | None = typer.Option(
        None,
        "--domains",
        envvar="PATCHTRAIN_DOMAINS",
        help="domains.yaml adding remediation domains and the rules that "
        "place findings in them (after the shipped ones).",
    ),
    operating_systems: list[str] | None = typer.Option(
        None,
        "--operating-system",
        envvar="PATCHTRAIN_OPERATING_SYSTEMS",
        help=_OPERATING_SYSTEM_HELP,
    ),
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help=_FORMAT_HELP
    ),
) -> None:
    """Ingests a scan file, then evaluates: ingest and evaluate in one step."""
    path = _settings(ctx).db
    selected = _operating_systems(operating_systems)
    as_json = report_format == report_service.ReportFormat.JSON
    with _text_to_stderr(as_json):
        result = _ingest_and_report(
            path,
            file,
            max_size_mb,
            assume_credentialed,
            scanner,
            mapping,
            complete,
        )
        ingested = _ingest_body(path, result) if as_json else {}
        typer.echo("")
        document = _evaluate_and_report(
            path, False, fleet_rules, teams, domains, selected, as_json=as_json
        )
    if document is not None:
        warnings = [
            dataclasses.asdict(w) for w in run_documents.ingest_warnings(result)
        ]
        document["warnings"] = warnings + document["warnings"]
        _print_document(document | {"ingest": ingested})


@app.command("context-coverage")
def context_coverage_command(
    ctx: typer.Context,
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help="Output format."
    ),
    fleet_rules: pathlib.Path | None = typer.Option(
        None,
        "--fleet-rules",
        envvar="PATCHTRAIN_FLEET_RULES",
        help="fleet_rules.yaml to measure. Without it, everything is unknown.",
    ),
    domains: pathlib.Path | None = typer.Option(
        None,
        "--domains",
        envvar="PATCHTRAIN_DOMAINS",
        help="domains.yaml adding remediation domains and the rules that "
        "place findings in them (after the shipped ones).",
    ),
    assets: bool = typer.Option(
        False,
        "--assets",
        help="List every asset with its context, what set it, its open"
        " findings by tier and its last scan. Names hosts: sensitive.",
    ),
) -> None:
    """Shows how much of the fleet the fleet rules give a context to."""
    try:
        table = _table(_load_domains(domains))
        loaded = (
            fleet_rules_service.load(fleet_rules, table)
            if fleet_rules
            else None
        )
        rules = loaded.rules if loaded else None
        with database.connection(_settings(ctx).db, readonly=True) as con:
            if assets:
                listed = asset_list.build(
                    con, rules, loaded.file_hash if loaded else None
                )
            else:
                data = context_coverage.build(con, rules, table)
    except errors.UserError as error:
        raise _fail(error) from error
    if assets:
        typer.echo(asset_list.render(listed, report_format))
    else:
        typer.echo(context_coverage.render(data, report_format))


@app.command("plan")
def plan_command(
    ctx: typer.Context,
    asset: list[str] = typer.Option(
        [],
        "--asset",
        help="Plan only this asset: its ID from the report JSON (`asset`),"
        " or its name when one asset has it. Repeatable. Without it the"
        " plan covers every asset of the latest run.",
    ),
    output: pathlib.Path | None = typer.Option(
        None,
        "--output",
        help="Plan file to write (mode 0600). Without it the plan goes to"
        " standard output.",
    ),
    emit: list[plan_service.Emit] = typer.Option(
        [],
        "--emit",
        help="Also write the plan for a tool, next to --output: openrewrite"
        " (Maven recipe YAML, one recipe per asset), renovate"
        " (packageRules JSON) or brief (plain text). Repeatable.",
    ),
    force: bool = typer.Option(
        False, "--force", help="Replace existing files."
    ),
    evaluate_first: bool = typer.Option(
        False,
        "--evaluate",
        help="Run evaluate first, without asking, when there is no run yet"
        " or scans were ingested after the newest one. In a terminal plan"
        " asks instead.",
    ),
    fleet_rules: pathlib.Path | None = typer.Option(
        None,
        "--fleet-rules",
        envvar="PATCHTRAIN_FLEET_RULES",
        help="For that evaluation: as evaluate --fleet-rules.",
    ),
    teams: pathlib.Path | None = typer.Option(
        None,
        "--teams",
        envvar="PATCHTRAIN_TEAMS",
        help="For that evaluation: as evaluate --teams.",
    ),
    domains: pathlib.Path | None = typer.Option(
        None,
        "--domains",
        envvar="PATCHTRAIN_DOMAINS",
        help="For that evaluation: as evaluate --domains.",
    ),
    operating_systems: list[str] | None = typer.Option(
        None,
        "--operating-system",
        envvar="PATCHTRAIN_OPERATING_SYSTEMS",
        help="For that evaluation: as evaluate --operating-system.",
    ),
    accept_suggestions: bool = typer.Option(
        False,
        "--accept-suggestions",
        help="Accept every Patchtrain suggestion for a retired project with"
        " no successor, for this run: each goes into the plan's replacement"
        " stage. Without it, in a terminal plan asks per project (yes, no,"
        " or your own alternative). Outside a terminal nothing is accepted"
        " and plan says which suggestions were left. Fleet rules"
        " retired_alternatives decide first.",
    ),
) -> None:
    """Writes the upgrade plan as JSON (schema upgrade-plan/3)."""
    settings = _settings(ctx)
    if emit and output is None:
        raise typer.BadParameter("--emit needs --output")
    if _should_evaluate(settings.db, evaluate_first):
        _evaluate_and_report(
            settings.db,
            False,
            fleet_rules,
            teams,
            domains,
            _operating_systems(operating_systems),
        )
    try:
        with database.connection(settings.db, readonly=True) as con:
            plan = plan_service.build(con, asset, _now())
        plan = plan_service.with_warnings(
            plan_service.accept_suggestions(
                plan, _suggestion_answers(plan, accept_suggestions)
            )
        )
        for line in plan_service.unaccepted_warnings(plan):
            typer.echo(line, err=True)
        for line in plan_service.gap_warnings(plan):
            typer.echo(line, err=True)
        if output is None:
            typer.echo(plan_service.render(plan), nl=False)
            return
        written = plan_service.write(plan, output, emit, force=force)
    except errors.UserError as error:
        raise _fail(error) from error
    _report_written(written)


def _suggestion_answers(
    plan: dict[str, Any], accept_all: bool
) -> dict[str, plan_service.Answer]:
    """The person's answers on retired projects' suggestions (V4-D50).

    `--accept-suggestions` accepts them all. In a terminal each project is
    asked: yes, no, or the person's own alternative. Without either,
    nothing is accepted.

    Args:
        plan: An `upgrade-plan/3` document.
        accept_all: `--accept-suggestions` was given.

    Returns:
        The answers by the project's group.
    """
    open_ones = plan_service.open_suggestions(plan)
    if accept_all:
        return {
            e["key"]: plan_service.Answer("--accept-suggestions")
            for e in open_ones
        }
    if not open_ones or not _interactive():
        return {}
    answers: dict[str, plan_service.Answer] = {}
    for entry in open_ones:
        names = ", ".join(entry["packages"])
        who, text = entry["who"], entry["text"]
        typer.echo(f"{names} has no fix. {who}: {text}", err=True)
        if typer.confirm("Accept this for the plan?", default=False, err=True):
            answers[entry["key"]] = plan_service.Answer("the prompt")
            continue
        own = typer.prompt(
            "Your own alternative (blank to leave it)",
            default="",
            show_default=False,
            err=True,
        )
        typed = plan_service.own_alternative(own)
        if typed:
            answers[entry["key"]] = plan_service.Answer("the prompt", typed)
        elif own.strip():
            typer.echo(
                "Not used: an alternative is 1 to 200 printable ASCII"
                " characters.",
                err=True,
            )
    return answers


def _should_evaluate(path: pathlib.Path, asked: bool) -> bool:
    """Whether plan runs evaluate first.

    With no run, or scans ingested after the newest one, `--evaluate`
    runs it; in a terminal plan asks. Declining, or no terminal, plans
    from the newest run with a warning, and with no run at all `build`
    then stops with the hint.

    Args:
        path: The database file.
        asked: `--evaluate` was given.

    Returns:
        True to evaluate before planning.

    Raises:
        typer.Exit: The database cannot be read.
    """
    try:
        with database.connection(path, readonly=True) as con:
            reason = plan_service.stale(con)
    except errors.UserError as error:
        raise _fail(error) from error
    if reason is None:
        return False
    if asked:
        typer.echo(f"Plan: {reason}; running evaluate first.", err=True)
        return True
    if _interactive():
        if typer.confirm(
            f"Plan: {reason}. Run evaluate now?", default=False, err=True
        ):
            return True
    if reason != "no evaluation run yet":
        typer.echo(
            f"Warning: {reason}; the plan does not include them. Run"
            " evaluate, or plan --evaluate.",
            err=True,
        )
    return False


def _warning_line(message: str) -> str:
    """A warning for standard error, with its prefix once.

    Args:
        message: A feed warning. Most already start with `warning: `.

    Returns:
        The message, starting with `warning: ` exactly once.
    """
    prefix = "warning: "
    return message if message.startswith(prefix) else prefix + message


def _interactive() -> bool:
    """Whether a person is at the terminal to answer a question.

    Returns:
        True when standard input and standard error are both terminals.
    """
    return sys.stdin.isatty() and sys.stderr.isatty()


def _report_written(written: Sequence[plan_service.Written]) -> None:
    """Says what `plan --output` wrote.

    Args:
        written: `plan_service.write`'s result.
    """
    for item in written:
        noun = "package" if item.count == 1 else "packages"
        name = "the plan" if item.emit is None else item.emit.value
        if item.count or item.emit is None:
            typer.echo(f"Wrote {name} ({item.count} {noun}) to {item.path}.")
        elif item.skipped or item.differing:
            typer.echo(f"{name}: every target was left out; no file written.")
        else:
            typer.echo(f"{name}: no package has a target; no file written.")
        if item.skipped:
            typer.echo(
                f"Warning: {name} left out {item.skipped} of the targets:"
                f" {item.skipped_reason}.",
                err=True,
            )
        if item.differing:
            typer.echo(
                f"Warning: {name} left out {item.differing} packages whose"
                " targets differ across the assets; plan them one asset at a"
                " time (--asset).",
                err=True,
            )


@app.command("teams")
def teams_command(
    ctx: typer.Context,
    teams: pathlib.Path = typer.Option(
        ...,
        "--teams",
        envvar="PATCHTRAIN_TEAMS",
        help="teams.yaml to report on.",
    ),
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help="Output format."
    ),
    domains: pathlib.Path | None = typer.Option(
        None,
        "--domains",
        envvar="PATCHTRAIN_DOMAINS",
        help="domains.yaml adding remediation domains and the rules that "
        "place findings in them (after the shipped ones).",
    ),
) -> None:
    """Counts the latest run's actions per registered team and domain."""
    settings = _settings(ctx)  # An old database comes before a bad file.
    try:
        loaded = teams_service.load(teams, _table(_load_domains(domains)))
        with database.connection(settings.db, readonly=True) as con:
            data = teams_service.report_teams(con, loaded)
    except errors.UserError as error:
        raise _fail(error) from error
    typer.echo(
        teams_service.render(
            data, report_format == report_service.ReportFormat.JSON, _now()
        )
    )


@app.command("priority-vs-source")
def priority_vs_source(
    ctx: typer.Context,
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help="Output format."
    ),
    long_sla_days: int = typer.Option(
        report_service.DEFAULT_LONG_SLA_DAYS,
        "--long-sla-days",
        min=1,
        max=report_service.MAX_LONG_SLA_DAYS,
        help=(
            "A source SLA of this many days or more counts as long"
            " (1 to 3650; default 60)."
        ),
    ),
) -> None:
    """Counts urgent findings the source report rates low or not yet due."""
    try:
        with database.connection(_settings(ctx).db, readonly=True) as con:
            data = report_service.source_comparison(
                con, long_sla_days=long_sla_days
            )
    except errors.UserError as error:
        raise _fail(error) from error
    typer.echo(
        report_service.render_source_comparison(data, report_format, _now())
    )


@app.command()
def actions(
    ctx: typer.Context,
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help="Output format."
    ),
) -> None:
    """Counts the actions the latest run asks for, per queue and domain."""
    try:
        with database.connection(_settings(ctx).db, readonly=True) as con:
            data = report_service.actions_report(con)
    except errors.UserError as error:
        raise _fail(error) from error
    typer.echo(report_service.render_actions(data, report_format, _now()))


@app.command()
def report(
    ctx: typer.Context,
    report_format: report_service.ReportFormat = typer.Option(
        report_service.ReportFormat.TABLE, "--format", help="Output format."
    ),
    tier: enums.PriorityTier | None = typer.Option(
        None, help="Only show this tier."
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Evaluate in memory and report that, without storing a run.",
    ),
    limit: int | None = typer.Option(
        None,
        min=1,
        max=report_service.MAX_PAGE_LIMIT,
        help="JSON only: print at most this many findings, one part of the"
        " report; page.next_after gives the next part's --after.",
    ),
    after: str | None = typer.Option(
        None,
        metavar="FINDING_ID",
        help="With --limit: start after this finding, the last of the"
        " part before.",
    ),
) -> None:
    """Prints the prioritized report for the latest run."""
    page = _report_page(report_format, dry_run, limit, after)
    path = _settings(ctx).db
    try:
        with database.connection(path, readonly=True) as con:
            if dry_run:
                data = report_service.dry_run_report(
                    con, feed_service.snapshot_directory(path), now=_now()
                )
            else:
                data = report_service.stored_report(con)
        text = report_service.render(data, report_format, tier, _now(), page)
    except errors.UserError as error:
        raise _fail(error) from error
    typer.echo(text)


def _report_page(
    report_format: report_service.ReportFormat,
    dry_run: bool,
    limit: int | None,
    after: str | None,
) -> report_service.Page | None:
    """The part `report` asked for, or None for the whole report (OS-D37)."""
    if limit is None and after is None:
        return None
    if limit is None:
        problem = "--after needs --limit"
    elif report_format != report_service.ReportFormat.JSON:
        problem = "--limit and --after apply to --format json only"
    elif dry_run:
        problem = (
            "--limit and --after read the stored run; a dry run evaluates"
            " again on each call, so its parts would not add up"
        )
    else:
        return report_service.Page(limit, after)
    raise _fail(errors.UserError(problem, code="OPTION_NOT_APPLICABLE"))


@app.command()
def priority(
    kev: bool = typer.Option(False, help="CVE is in CISA KEV."),
    epss: float | None = typer.Option(None, help="EPSS score, 0 to 1."),
    cvss: float | None = typer.Option(None, help="CVSS base score."),
    exposure: enums.Exposure = typer.Option(
        enums.Exposure.UNKNOWN, help="Asset exposure."
    ),
    environment: enums.Environment = typer.Option(
        enums.Environment.UNKNOWN, help="Asset environment."
    ),
) -> None:
    """Shows the priority tier and rule for one hypothetical finding."""
    result = triage.what_if_priority(kev, epss, cvss, exposure, environment)
    typer.echo(f"{result.tier.value} (rule {result.rule})")
