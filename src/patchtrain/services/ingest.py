"""Ingest use case: read a scan file and store it."""

import dataclasses
import datetime
import functools
import hashlib
import os
import pathlib
import re
from collections.abc import Callable, Sequence

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import build_files
from patchtrain.ingest import common
from patchtrain.ingest import generic_csv
from patchtrain.ingest import grype
from patchtrain.ingest import lock_python_go
from patchtrain.ingest import lockfiles as lockfile_reader
from patchtrain.ingest import nessus_csv
from patchtrain.ingest import nessus_xml
from patchtrain.ingest import osv_scanner
from patchtrain.ingest import sarif
from patchtrain.ingest import scanners
from patchtrain.ingest import trivy
from patchtrain.ingest import trivy_graph
from patchtrain.services import errors, ingest_scope
from patchtrain.store import filtered
from patchtrain.store import lockfiles as lockfile_store
from patchtrain.store import merges
from patchtrain.store import repository

_CHUNK = 1024 * 1024
_SCAN_ID_HEX = 12


@dataclasses.dataclass(frozen=True)
class IngestResult:
    """What ingesting a file did.

    Attributes:
        scan_id: The scan's ID (derived from the file contents).
        filename: Base name of the file.
        assets: Hosts in the file.
        findings: Findings kept.
        skipped_informational: Informational items dropped.
        history: Status rows this scan wrote (zero when already ingested).
        already_ingested: True if this exact file was stored before; nothing
            was changed.
        source_format: The stored format of the scan.
        refused_rows: Rows the generic adapter refused (no component and no
            finding ID).
        suffix_hosts: Short hosts the mapping's domain suffix completed.
        application_conflicts: Assets whose application name differed
            between rows.
        unscoped_instances: Instance IDs read with no account and region
            (ID-D8).
        os_conflicts: Hosts whose rows gave two different OS texts; they
            keep none (DI-D5).
        image_links: `(host, image)` links the scan recorded (spec v0.2e
            HI-D2); `linked_images` counts the images among them.
        skipped_results: Results of a Trivy report that are not packages
            (secrets, configuration, licences), skipped.
        lockfile_matched: With lockfiles stored for the asset, how many of
            its npm, PyPI, Go and Maven findings the lockfile graph lists,
            and how many there are (V4-D33); None without one.
        graphless_results: Trivy language results with no dependency
            graph (V4-D24).
        unreadable_graphs: Trivy language results whose dependency graph
            cannot be read.
        unmapped_findings: Trivy findings whose package type has no
            ecosystem, kept as products.
        digest_only_images: 1 when a Trivy image was given by digest only, so
            its tag is `@` plus 12 digest digits.
        adapter: The `--scanner` name of the adapter that read the file.
        adapter_label: How messages name it (`Nessus`, `generic`).
        how: How it was chosen: `detected`, `specified` or `fell back`.
        note: Why, when there is something to explain (a fall back).
        completed: With `--complete` on a file already stored, how many
            findings that scan had held for review were closed.
    """

    scan_id: str
    filename: str
    assets: int
    findings: int
    skipped_informational: int
    already_ingested: bool
    history: records.HistorySummary = records.HistorySummary()
    source_format: enums.SourceFormat | None = None
    refused_rows: int = 0
    suffix_hosts: int = 0
    application_conflicts: int = 0
    skipped_results: int = 0
    unmapped_findings: int = 0
    digest_only_images: int = 0
    graphless_results: int = 0
    unreadable_graphs: int = 0
    lockfile_matched: tuple[int, int] | None = None
    adapter: str = ""
    adapter_label: str = ""
    how: str = ""
    note: str | None = None
    completed: int = 0
    unscoped_instances: int = 0
    os_conflicts: int = 0
    image_links: int = 0
    linked_images: int = 0
    ignored_sources: int = 0


def _scan_id(path: pathlib.Path, salt: bytes = b"") -> str:
    """Returns `scan-` plus a prefix of the file's SHA-256.

    Args:
        path: The file to hash.
        salt: Extra bytes mixed in after the file. The generic CSV adapter
            passes its mapping, because the same file read through another
            mapping is a different scan. Empty for the Nessus formats, so
            their IDs do not change.

    Returns:
        The scan ID.

    Raises:
        UserError: The file cannot be read.
    """
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(_CHUNK):
                digest.update(chunk)
    except OSError as error:
        raise _unreadable(path, error) from error
    digest.update(salt)
    return f"scan-{digest.hexdigest()[:_SCAN_ID_HEX]}"


def _unreadable(path: pathlib.Path, error: OSError) -> errors.UserError:
    """The error for a file that cannot be read.

    Args:
        path: The file.
        error: Why it cannot be read; only its type is shown.

    Returns:
        A `FILE_UNREADABLE` error naming the file.
    """
    return errors.UserError(
        f"cannot read {path.name}: {type(error).__name__}",
        code="FILE_UNREADABLE",
    )


def _generic_mapping(
    mapping_path: str | os.PathLike[str] | None,
) -> tuple[generic_csv.Mapping, bytes]:
    """Loads the mapping for a generic CSV, from a file or the packaged one.

    Args:
        mapping_path: A mapping file, or None for the packaged default.

    Returns:
        The mapping and its bytes (mixed into the scan ID).

    Raises:
        UserError: The file cannot be read, is too large, or is invalid.
    """
    if mapping_path is None:
        return (
            generic_csv.default_mapping(),
            generic_csv.default_mapping_bytes(),
        )
    path = pathlib.Path(mapping_path)
    try:
        with path.open("rb") as stream:
            data = stream.read(generic_csv.MAX_MAPPING_BYTES + 1)
    except OSError as error:
        raise _unreadable(path, error) from error
    try:
        return generic_csv.parse_mapping(data), data
    except common.ScanParseError as error:
        raise errors.UserError(
            f"{path.name}: {error}", code="SETTINGS_INVALID"
        ) from error


def _assume_credentialed(parsed: records.ParsedScan) -> records.ParsedScan:
    """Fills every unknown credentialed result with True (design 4.2)."""
    known = {c.asset_id: c.credentialed_checks_passed for c in parsed.coverage}
    coverage = tuple(
        records.AssetCoverage(
            a.asset_id,
            True if known.get(a.asset_id) is None else known[a.asset_id],
        )
        for a in parsed.assets
    )
    return dataclasses.replace(parsed, coverage=coverage)


def _check_options(
    scanner: str, mapping_path: str | os.PathLike[str] | None
) -> None:
    """Refuses a scanner name that is unknown, or a mapping it cannot use.

    Args:
        scanner: The `--scanner` choice.
        mapping_path: The `--mapping` file, or None.

    Raises:
        UserError: The scanner is unknown, or a mapping is given with an
            adapter that does not take one.
    """
    if scanner not in scanners.CHOICES:
        raise errors.UsageError(
            "unknown scanner; choose " + ", ".join(scanners.CHOICES)
        )
    if mapping_path is not None and scanner in (
        scanners.NESSUS,
        scanners.TRIVY,
        scanners.GRYPE,
        scanners.OSV_SCANNER,
    ):
        raise errors.UsageError(
            "--mapping applies to the generic adapter only; it cannot be "
            f"used with --scanner {scanner}"
        )


def _choose_adapter(
    file_path: pathlib.Path,
    max_bytes: int,
    scanner: str,
    mapping_path: str | os.PathLike[str] | None,
) -> tuple[scanners.Sniff, scanners.Choice]:
    """Checks the file's size and picks the adapter that will read it.

    Args:
        file_path: The file to read.
        max_bytes: Largest file accepted.
        scanner: The `--scanner` choice.
        mapping_path: The `--mapping` file, or None.

    Returns:
        What the file's start shows, and the adapter chosen for it.

    Raises:
        UserError: The file cannot be read, is too large, or fits no adapter.
    """
    try:
        size = file_path.stat().st_size
        if size > max_bytes:
            raise errors.UserError(
                f"{file_path.name} is larger than the {max_bytes} byte limit",
                code="FILE_TOO_LARGE",
            )
        seen = scanners.sniff(file_path)
    except OSError as error:
        raise _unreadable(file_path, error) from error
    try:
        choice = scanners.choose(seen, scanner, mapping_path is not None)
    except common.ScanParseError as error:
        raise errors.UserError(
            f"{file_path.name}: {error}", code="FILE_NOT_RECOGNISED"
        ) from error
    return seen, choice


def _already_ingested(
    con: duckdb.DuckDBPyConnection,
    scan_id: str,
    file_path: pathlib.Path,
    choice: scanners.Choice,
    complete: bool,
) -> IngestResult:
    """Returns the result for a file whose scan is already stored.

    Args:
        con: An open, writable connection.
        scan_id: The stored scan's ID.
        file_path: The file that was read.
        choice: The adapter chosen for it.
        complete: The user says a Trivy report is unfiltered, so the findings
            the stored scan held for review close.

    Returns:
        An `already_ingested` result.

    Raises:
        UserError: `complete` was given for a scan that is no longer the
            newest of its artifact.
    """
    completed = 0
    if complete:
        try:
            completed = filtered.complete(con, scan_id)
        except filtered.NotNewestError as error:
            raise errors.UserError(
                f"{file_path.name}: {error}", code="SCAN_NOT_NEWEST"
            ) from error
    return IngestResult(
        scan_id,
        file_path.name,
        0,
        0,
        0,
        True,
        adapter=choice.adapter.name,
        adapter_label=choice.adapter.label,
        how=choice.how,
        note=choice.note,
        completed=completed,
    )


def _parser_for(
    choice: scanners.Choice,
    seen: scanners.Sniff,
    mapping: generic_csv.Mapping | None,
    asset: str | None = None,
    artifact_path: str | None = None,
) -> tuple[Callable[..., records.ParsedScan], enums.SourceFormat]:
    """Returns the parse function and source format of the chosen adapter.

    Args:
        choice: The adapter chosen for the file.
        seen: What the file's start shows (XML or CSV, for Nessus).
        mapping: The column mapping, for the generic adapter.
        asset: The repository of a SARIF log (`--asset`), or None.
        artifact_path: The full path for a Trivy report
            (`--artifact-path`), or None.

    Returns:
        The parser, and the format recorded on the scan.
    """
    if choice.adapter.name == scanners.GENERIC:
        return (
            functools.partial(generic_csv.parse, mapping=mapping),
            enums.SourceFormat.GENERIC_CSV,
        )
    if choice.adapter.name == scanners.TRIVY:
        return (
            functools.partial(trivy.parse, artifact_path=artifact_path),
            enums.SourceFormat.TRIVY_JSON,
        )
    if choice.adapter.name == scanners.GRYPE:
        return grype.parse, enums.SourceFormat.GRYPE_JSON
    if choice.adapter.name == scanners.OSV_SCANNER:
        return osv_scanner.parse, enums.SourceFormat.OSV_SCANNER_JSON
    if choice.adapter.name == scanners.SARIF:
        return (
            functools.partial(sarif.parse, asset=asset),
            enums.SourceFormat.SARIF_JSON,
        )
    if seen.is_xml:
        return nessus_xml.parse, enums.SourceFormat.NESSUS_XML
    return nessus_csv.parse, enums.SourceFormat.NESSUS_CSV


def _asset_option(choice: scanners.Choice, asset: str | None) -> bytes:
    """Checks `--asset` and returns the bytes it adds to the scan ID.

    Args:
        choice: The adapter chosen for the file.
        asset: The repository given, or None.

    Returns:
        The repository as bytes, so one log stored for two repositories is
        two scans; empty without `--asset`, so other scan IDs do not change.

    Raises:
        UserError: `--asset` was given for a file that is not a SARIF log.
    """
    if asset is None:
        return b""
    if choice.adapter.name != scanners.SARIF:
        raise errors.UserError(
            "--asset applies to SARIF logs only; this file is read with the"
            f" {choice.adapter.label} adapter",
            code="OPTION_NOT_APPLICABLE",
        )
    return b"asset\x00" + asset.encode()


def _artifact_path_option(
    choice: scanners.Choice, artifact_path: str | None
) -> bytes:
    """Checks `--artifact-path` and returns the bytes it adds to the scan ID.

    Args:
        choice: The adapter chosen for the file.
        artifact_path: The path given, or None.

    Returns:
        The path as bytes, so one report stored for two folders is two
        scans; empty without the option, so other scan IDs do not change.

    Raises:
        UserError: The option was given for a file that is not a Trivy
            report, or the path starts or ends with white space.
    """
    if artifact_path is None:
        return b""
    if artifact_path != artifact_path.strip():
        # Refused, not repaired: a stripped path would name the same asset
        # under another scan ID.
        raise errors.UsageError(
            "--artifact-path starts or ends with white space; give the"
            " path exactly"
        )
    if choice.adapter.name != scanners.TRIVY:
        raise errors.UserError(
            "--artifact-path applies to Trivy reports only; this file is"
            f" read with the {choice.adapter.label} adapter",
            code="OPTION_NOT_APPLICABLE",
        )
    return b"artifact-path\x00" + artifact_path.encode()


def _mapping_and_salt(
    choice: scanners.Choice,
    complete: bool,
    mapping_path: str | os.PathLike[str] | None,
    asset: str | None,
    artifact_path: str | None,
) -> tuple[generic_csv.Mapping | None, bytes]:
    """Checks the options that change a scan's identity.

    Args:
        choice: The adapter chosen for the file.
        complete: `--complete` was given.
        mapping_path: A column mapping file, or None.
        asset: The repository of a SARIF log (`--asset`), or None.
        artifact_path: The full path for a Trivy report
            (`--artifact-path`), or None.

    Returns:
        The generic adapter's mapping (None for any other adapter), and
        the bytes mixed into the scan ID.

    Raises:
        UserError: An option was given for a file it does not apply to, or
            the mapping is unusable.
    """
    if complete and choice.adapter.name != scanners.TRIVY:
        raise errors.UserError(
            "--complete applies to Trivy reports only; this file is read with"
            f" the {choice.adapter.label} adapter",
            code="OPTION_NOT_APPLICABLE",
        )
    path_bytes = _artifact_path_option(choice, artifact_path)
    if choice.adapter.name == scanners.GENERIC:
        return _generic_mapping(mapping_path)
    return None, _asset_option(choice, asset) + path_bytes


def _parse_file(
    file_path: pathlib.Path,
    parse: Callable[..., records.ParsedScan],
    choice: scanners.Choice,
    now: datetime.datetime,
    max_bytes: int,
) -> records.ParsedScan:
    """Reads the file with the chosen parser.

    Args:
        file_path: The file to read.
        parse: The adapter's parse function.
        choice: The adapter chosen, for the message when it fell back.
        now: Current time, recorded as the observation time.
        max_bytes: Largest file accepted.

    Returns:
        The parsed scan.

    Raises:
        UserError: The file is not a valid export, or cannot be read.
    """
    try:
        with file_path.open("rb") as stream:
            return parse(stream, observed_at=now, max_bytes=max_bytes)
    except common.ScanParseError as error:
        # A file that fell back to the generic adapter and then failed to
        # parse needs the reason it was read that way, or the error alone
        # ("missing required column") would mislead.
        why = f"; {choice.note}" if choice.how == scanners.FELL_BACK else ""
        raise errors.UserError(
            f"{file_path.name}: {error}{why}", code="FILE_INVALID"
        ) from error
    except OSError as error:
        raise _unreadable(file_path, error) from error


def _stored_result(
    scan_id: str,
    file_path: pathlib.Path,
    parsed: records.ParsedScan,
    history: records.HistorySummary,
    scan_format: enums.SourceFormat,
    choice: scanners.Choice,
) -> IngestResult:
    """Builds the result for a scan that was just stored.

    Args:
        scan_id: The new scan's ID.
        file_path: The file that was read.
        parsed: What the adapter read.
        history: How many history rows of each status the scan wrote.
        scan_format: The format recorded on the scan.
        choice: The adapter chosen for the file.

    Returns:
        The result, with the counts the adapter reported.
    """
    return IngestResult(
        scan_id,
        file_path.name,
        len(parsed.assets),
        len(parsed.findings),
        parsed.skipped_informational,
        False,
        history,
        scan_format,
        parsed.refused_rows,
        parsed.suffix_hosts,
        parsed.application_conflicts,
        parsed.skipped_results,
        parsed.unmapped_findings,
        parsed.digest_only_images,
        adapter=choice.adapter.name,
        adapter_label=choice.adapter.label,
        how=choice.how,
        note=choice.note,
        unscoped_instances=parsed.unscoped_instances,
        os_conflicts=parsed.os_conflicts,
        image_links=len(parsed.links),
        linked_images=len({image for _, image in parsed.links}),
        graphless_results=parsed.graphless_results,
        unreadable_graphs=parsed.unreadable_graphs,
        ignored_sources=parsed.ignored_sources,
    )


def read_build_files(
    paths: Sequence[str | os.PathLike[str]],
) -> records.JavaRuntime:
    """Reads a project's build files for its Java (V4-D29, V4-D30).

    Args:
        paths: `pom.xml`, `build.gradle`, `build.gradle.kts` or Dockerfile
            paths.

    Returns:
        What they say about the Java level and vendor.

    Raises:
        UserError: A file is missing, is not one of those, is too large, or
            cannot be read. The message names the file, never its content.
    """
    files = []
    for each in paths:
        path = pathlib.Path(each)
        try:
            kind = build_files.kind_of(path.name)
            with path.open("rb") as handle:
                data = handle.read(build_files.MAX_BYTES + 1)
        except build_files.BuildFileError as error:
            raise errors.UserError(
                f"{path.name}: {error}", code="FILE_INVALID"
            ) from error
        except OSError as error:
            raise _unreadable(path, error) from error
        files.append((kind, data))
    try:
        return build_files.read_java(files)
    except build_files.BuildFileError as error:
        raise errors.UserError(str(error), code="FILE_INVALID") from error


def read_lockfiles(
    paths: Sequence[str | os.PathLike[str]],
) -> list[tuple[lockfile_reader.Lockfile, str]]:
    """Reads a project's lockfiles (V4-D32).

    Args:
        paths: Lockfile paths. `NAME=FILE` gives the file the module
            label NAME (V4-D53); NAME has no path separator, and a path
            that exists as written is never read as `NAME=FILE`.

    Returns:
        Each file's graph and the SHA-256 of its bytes.

    Raises:
        UserError: A file is missing, is not a lockfile this version
            reads, is too large, or cannot be read; or a given NAME is
            empty or not printable ASCII. The message names the file or
            the option, never file content.
    """
    found = []
    for each in paths:
        given, path = _split_label(each)
        try:
            kind = lockfile_reader.kind_of(path.name)
            with path.open("rb") as handle:
                data = handle.read(lockfile_reader.MAX_BYTES + 1)
            if len(data) > lockfile_reader.MAX_BYTES:
                raise lockfile_reader.LockfileError(
                    f"larger than the {lockfile_reader.MAX_BYTES} byte limit"
                )
            read = lockfile_reader.parse(kind, data)
        except lockfile_reader.LockfileError as error:
            raise errors.UserError(
                f"{path.name}: {error}", code="FILE_INVALID"
            ) from error
        except OSError as error:
            raise _unreadable(path, error) from error
        label = given if given is not None else _module_label(path, kind)
        read = dataclasses.replace(read, label=label)
        found.append((read, hashlib.sha256(data).hexdigest()))
    return found


_LABEL_LIMIT = 64
_LABEL_UNPRINTABLE = re.compile(r"[^\x20-\x7e]")


def _split_label(
    each: str | os.PathLike[str],
) -> tuple[str | None, pathlib.Path]:
    """Splits `NAME=FILE` into the module label and the path (V4-D53).

    Args:
        each: A `--lockfile` value.

    Returns:
        The label, or None when none was given, and the file's path.

    Raises:
        UserError: NAME is empty or not printable ASCII.
    """
    text = os.fspath(each)
    name, sep, rest = text.partition("=")
    if not sep or "/" in name or "\\" in name or pathlib.Path(text).exists():
        return None, pathlib.Path(text)
    clean = name.strip()
    if not clean or _LABEL_UNPRINTABLE.search(clean):
        raise errors.UsageError(
            "--lockfile NAME=FILE: NAME must be 1 to 64 printable ASCII"
            " characters"
        )
    return clean[:_LABEL_LIMIT], pathlib.Path(rest)


def _module_label(path: pathlib.Path, kind: str) -> str:
    """A module's label from its file (V4-D51, V4-D53).

    A CycloneDX file with a free name (`billing.cdx.json`) is named by
    its file name, without the extension. Any other file, including
    `bom.json` and `bom.cdx.json`, is named by the folder that holds it.

    Args:
        path: The lockfile's path.
        kind: The lockfile's kind.

    Returns:
        The label as at most 64 printable ASCII characters, or empty for
        a file in the root folder.
    """
    name = path.resolve().parent.name
    stem = path.name.removesuffix(".cdx.json")
    if (
        kind == lockfile_reader.CYCLONEDX
        and path.name.endswith(".cdx.json")
        and stem not in ("", "bom")
    ):
        name = stem
    return _LABEL_UNPRINTABLE.sub("?", name)[:_LABEL_LIMIT].strip()


def _graph_id(
    ecosystem: str, name: str, installed: str, graph: trivy_graph.Graph
) -> str | None:
    """A finding's package ID in a lockfile graph, if the graph lists it.

    Args:
        ecosystem: The finding's ecosystem value.
        name: Its package name.
        installed: Its installed version.
        graph: The asset's lockfile graph.

    Returns:
        `name@version` (a PyPI name normalised, a Go version with its
        `v`), or None when the graph does not list the package.
    """
    if ecosystem == "pypi":
        name = lock_python_go.pypi_name(name)
    candidates = [f"{name}@{installed}"]
    if ecosystem == "go" and not installed.startswith("v"):
        candidates.append(f"{name}@v{installed}")
    return next((c for c in candidates if c in graph.relationships), None)


_LABELS = {"direct": "direct", "indirect": "indirect"}
"""The lockfile relationships the report shows; a root, workspace or
unknown one shows none."""


def _apply_lockfiles(
    con: duckdb.DuckDBPyConnection,
    asset_ids: Sequence[str],
    given: Sequence[tuple[lockfile_reader.Lockfile, str]],
    now: datetime.datetime,
) -> tuple[int, int] | None:
    """Stores new lockfiles, then names parents from the stored graph.

    The lockfile wins over the scan's own graph (V4-D33). A finding the
    lockfile does not list keeps the scan's parents.

    Args:
        con: An open, writable connection.
        asset_ids: The scan's assets.
        given: The lockfiles given with this ingest, for its one asset.
        now: The ingest time.

    Returns:
        How many npm, PyPI, Go and Maven findings the graph named and how
        many there are, or None when no asset of the scan has a lockfile.
    """
    if given:
        asset = _one_asset(asset_ids, "--lockfile")
        joined = lockfile_reader.graph([read for read, _ in given])
        lockfile_store.save(
            con,
            asset,
            [
                (sha, read.kind, len(read.relationships), read.skipped)
                for read, sha in given
            ],
            joined.relationships,
            {p for read, _ in given for p in read.dev},
            joined.pulled_by,
            now,
            documents={sha: list(read.relationships) for read, sha in given},
            labels={sha: read.label for read, sha in given if read.label},
        )
    graphs = {
        asset: trivy_graph.Graph(*stored)
        for asset in set(asset_ids)
        if (stored := lockfile_store.load(con, asset)) is not None
    }
    if not graphs:
        return None
    rows = lockfile_store.graph_findings(con, graphs)
    dev = {asset: lockfile_store.dev_packages(con, asset) for asset in graphs}
    found = []
    labels: list[tuple[str, str | None, bool | None, tuple[str, ...]]] = []
    listed = 0
    for fid, asset, ecosystem, name, installed in rows:
        graph = graphs[asset]
        package_id = _graph_id(ecosystem, name, installed, graph)
        if package_id is None:
            labels.append((fid, None, None, ()))
            continue
        listed += 1
        parents = trivy_graph.direct_parents(graph, package_id)
        labels.append(
            (
                fid,
                _LABELS.get(graph.relationships[package_id]),
                package_id in dev[asset],
                tuple(p for p in parents if p in dev[asset]),
            )
        )
        dependents = trivy_graph.dependents(graph, package_id)
        # A package the lockfile calls direct has no parents, by right. An
        # indirect one with none means the lockfile could not trace it
        # (go.mod never does). The scan's own parents are then kept, so the
        # package is not left with none.
        if parents or graph.relationships[package_id] == "direct":
            found.append((fid, parents, dependents))
    lockfile_store.set_parents(con, found)
    lockfile_store.set_labels(con, labels)
    return listed, len(rows)


def _check_stored_scope(
    con: duckdb.DuckDBPyConnection,
    scope: ingest_scope.Scope | None,
    file_path: pathlib.Path,
    asset_ids: Sequence[str],
) -> None:
    """Checks a file stored before against `--scope`, merges included.

    `--complete` on a stored scan closes findings, so the scan's assets,
    and every asset merged with them since, must be in scope.

    Args:
        con: An open connection.
        scope: The scope given, or None.
        file_path: The file, for the message.
        asset_ids: The stored scan's assets.

    Raises:
        UserError: An asset is outside the scope (OS-D28).
    """
    _check_scope(scope, file_path, asset_ids)
    if scope is None:
        return
    try:
        merges.check_scope(con, asset_ids, scope.allows)
    except merges.OutOfScopeError as error:
        raise errors.UserError(
            f"{file_path.name}: {error}, so nothing was stored",
            code="OUT_OF_SCOPE",
        ) from error


def _linked(parsed: records.ParsedScan) -> set[str]:
    """Every asset a scan's links name (a host's image or repository).

    Args:
        parsed: What the adapter read.

    Returns:
        The asset IDs at either end of a link.
    """
    pairs = (*parsed.links, *parsed.sources, *parsed.deployed)
    return {asset_id for pair in pairs for asset_id in pair}


def _save(
    con: duckdb.DuckDBPyConnection,
    scan: records.ScanRecord,
    parsed: records.ParsedScan,
    hold_filtered: bool,
    scope: ingest_scope.Scope | None,
) -> records.HistorySummary:
    """Stores the scan, with its scope checked again after its merges.

    Args:
        con: An open, writable connection.
        scan: The scan row.
        parsed: What the adapter read.
        hold_filtered: Hold absent findings of a vanished class.
        scope: The scope given, or None.

    Returns:
        How many history rows of each status the scan wrote.

    Raises:
        UserError: The scan is older than a stored scan of its hosts, or a
            merge would join an asset outside `scope` to one of the file's
            (OS-D28). Nothing is stored.
    """
    allow = scope.allows if scope is not None else None
    try:
        return repository.save_scan(
            con, scan, parsed, hold_filtered=hold_filtered, allow=allow
        )
    except repository.OutOfOrderScanError as error:
        raise errors.UserError(
            f"{scan.source_filename}: {error}", code="SCAN_OUT_OF_ORDER"
        ) from error
    except merges.OutOfScopeError as error:
        raise errors.UserError(
            f"{scan.source_filename}: {error}, so nothing was stored",
            code="OUT_OF_SCOPE",
        ) from error


def _holds(choice: scanners.Choice, complete: bool) -> bool:
    """Says whether a scan holds the findings a filter may have hidden.

    Args:
        choice: The adapter chosen for the file.
        complete: `--complete` was given.

    Returns:
        True for a Trivy report not said to be complete.
    """
    return choice.adapter.name == scanners.TRIVY and not complete


def _check_scope(
    scope: ingest_scope.Scope | None,
    file_path: pathlib.Path,
    asset_ids: Sequence[str],
) -> None:
    """Refuses a file that names an asset outside `--scope` (OS-D28).

    Args:
        scope: The scope given, or None.
        file_path: The file, for the message.
        asset_ids: Every asset the file names.

    Raises:
        UserError: An asset is outside the scope. The message gives how
            many, never which, since the file is untrusted.
    """
    if scope is None:
        return
    outside = scope.outside(asset_ids)
    if outside:
        verb = "is" if outside == 1 else "are"
        raise errors.UserError(
            f"{file_path.name}: {outside} of the file's"
            f" {len(set(asset_ids))} assets {verb} outside --scope, so"
            " nothing was stored",
            code="OUT_OF_SCOPE",
        )


def _scan_record(
    scan_id: str,
    scan_format: enums.SourceFormat,
    filename: str,
    parsed: records.ParsedScan,
    now: datetime.datetime,
    assumed: bool,
) -> records.ScanRecord:
    """The stored record of a parsed scan."""
    return records.ScanRecord(
        scan_id=scan_id,
        source_format=scan_format,
        source_filename=filename,
        scan_policy_name=parsed.scan_policy_name,
        ingested_at=now,
        scan_time=parsed.scan_time,
        image_digest=parsed.image_digest,
        image_id=parsed.image_id,
        asset_count=len(parsed.assets),
        finding_count=len(parsed.findings),
        coverage_assumed=assumed,
    )


def _one_asset(asset_ids: Sequence[str], option: str = "--build-file") -> str:
    if len(set(asset_ids)) != 1:
        raise errors.UserError(
            f"{option} applies to a scan of one repository or image;"
            f" this scan has {len(set(asset_ids))} assets",
            code="OPTION_NOT_APPLICABLE",
        )
    return asset_ids[0]


def _save_java(
    con: duckdb.DuckDBPyConnection,
    asset_ids: Sequence[str],
    java: records.JavaRuntime,
    now: datetime.datetime,
) -> None:
    repository.save_java_runtime(con, _one_asset(asset_ids), java, now)


def _with_project_files(
    con: duckdb.DuckDBPyConnection,
    asset_ids: Sequence[str],
    java: records.JavaRuntime | None,
    lockfiles: Sequence[tuple[lockfile_reader.Lockfile, str]],
    now: datetime.datetime,
    result: IngestResult,
) -> IngestResult:
    """Stores the build files and lockfiles given with a scan.

    Args:
        con: An open, writable connection.
        asset_ids: The scan's assets.
        java: The Java reading (V4-D29), or None.
        lockfiles: The lockfiles given (V4-D32).
        now: The ingest time.
        result: What the ingest did.

    Returns:
        The result, with what the lockfile graph named.
    """
    if java is not None:
        _save_java(con, asset_ids, java, now)
    matched = _apply_lockfiles(con, asset_ids, lockfiles, now)
    return dataclasses.replace(result, lockfile_matched=matched)


def ingest_file(
    con: duckdb.DuckDBPyConnection,
    path: str | os.PathLike[str],
    *,
    now: datetime.datetime,
    max_bytes: int = common.DEFAULT_MAX_BYTES,
    assume_credentialed: bool = False,
    scanner: str = scanners.AUTO,
    mapping_path: str | os.PathLike[str] | None = None,
    complete: bool = False,
    java: records.JavaRuntime | None = None,
    lockfiles: Sequence[tuple[lockfile_reader.Lockfile, str]] = (),
    asset: str | None = None,
    artifact_path: str | None = None,
    scope: ingest_scope.Scope | None = None,
) -> IngestResult:
    """Parses a scan file and stores it atomically.

    The adapter is the one named by `scanner`, or, with `auto`, the one the
    file's content shows, else the generic CSV adapter (V2-D16), and
    the result says which. Ingesting the same file again changes nothing.

    Args:
        con: An open, writable connection.
        path: The file to read.
        now: Current time, recorded as the ingest and observation time.
        max_bytes: Largest file accepted.
        assume_credentialed: Treat assets whose credentialed result is
            unknown as credentialed, so absent package findings can close.
            An explicit "no" from the scan is kept. The scan is marked
            `coverage_assumed`.
        scanner: `auto` (detect from the content) or an adapter's name.
        mapping_path: A column mapping, which chooses the generic adapter,
            or None for the packaged one.
        complete: The user says a Trivy report is unfiltered: absent
            findings close even when a whole class of them is missing. On
            a file already stored, the findings that scan held for review
            close, while it is still the newest scan of its artifact.
        java: What the project's build files say (`read_build_files`,
            `--build-file`), stored on the scan's one asset (V4-D29).
        lockfiles: The project's lockfiles (`--lockfile`, V4-D32).
        asset: The repository a SARIF log is about, when the log names none
            (`--asset`, V4-D47). Part of the scan's identity.
        artifact_path: The full path of a repository or filesystem whose
            Trivy report names it by a relative path (`--artifact-path`,
            V4-D16). Part of the scan's identity, and recorded on the scan.
        scope: What the file may be about (`--scope`, OS-D28), or None.

    Returns:
        What was stored, or an `already_ingested` result. Either says which
        adapter read the file and how it was chosen.

    Raises:
        UserError: The file is missing, too large, or not a valid export,
            the scanner or mapping option is invalid, or `complete` was
            given for a file the Trivy adapter does not read or for a
            stored scan that is no longer the newest, build files were given
            for a scan of more than one asset, or (stored before or not) the
            file names an asset outside `scope`.
    """
    _check_options(scanner, mapping_path)
    file_path = pathlib.Path(path)
    seen, choice = _choose_adapter(file_path, max_bytes, scanner, mapping_path)
    mapping, mapping_bytes = _mapping_and_salt(
        choice, complete, mapping_path, asset, artifact_path
    )
    scan_id = _scan_id(file_path, mapping_bytes)
    if repository.scan_exists(con, scan_id):
        assets = repository.scan_asset_ids(con, scan_id)
        _check_stored_scope(con, scope, file_path, assets)
        done = _already_ingested(con, scan_id, file_path, choice, complete)
        return _with_project_files(con, assets, java, lockfiles, now, done)
    parse, scan_format = _parser_for(
        choice, seen, mapping, asset, artifact_path
    )
    parsed = _parse_file(file_path, parse, choice, now, max_bytes)
    assets = [a.asset_id for a in parsed.assets]
    _check_scope(scope, file_path, [*assets, *_linked(parsed)])
    if assume_credentialed:
        parsed = _assume_credentialed(parsed)
    if java is not None or lockfiles:
        option = "--build-file" if java is not None else "--lockfile"
        _one_asset(assets, option)
    scan = _scan_record(
        scan_id, scan_format, file_path.name, parsed, now, assume_credentialed
    )
    given = artifact_path is not None
    scan = dataclasses.replace(scan, artifact_path_given=given)
    history = _save(con, scan, parsed, _holds(choice, complete), scope)
    stored = _stored_result(
        scan_id, file_path, parsed, history, scan_format, choice
    )
    return _with_project_files(con, assets, java, lockfiles, now, stored)
