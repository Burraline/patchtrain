"""OSV vulnerability data, one bulk snapshot per ecosystem (spec v0.2b T11).

OSV (osv.dev) publishes every ecosystem as one zip of one JSON file per
advisory, at a fixed address (`.../osv-vulnerabilities/<ECOSYSTEM>/all.zip`).
This is a bulk download: the same file for every user, so nothing about the
user's packages or CVEs is sent (decision 0017). The data of each source in it
keeps that source's own licence (`THIRD_PARTY_FEEDS.md`).

The zip is untrusted input. It is checked before and while it is read:

* the download is capped by size, and the zip by entry count, by the declared
  and the actual unpacked bytes (every byte counted, including the ones a
  lying header does not declare), and by the size of one entry;
* an entry must be a flat `*.json` file: no folder, path, link, password or
  unusual compression;
* each advisory is read strictly, and only the fields Stage 1 needs are kept
  (the ID, its aliases, and for the matching ecosystem the package name, the
  SEMVER and ECOSYSTEM ranges and the listed versions). One unreadable
  advisory is counted and skipped; many, or any structural problem, refuse the
  whole file, so a damaged or hostile file never becomes a snapshot.

No message repeats what the file says.
"""

import dataclasses
import io
import json
import re
import stat
import zipfile
from collections.abc import Collection, Iterator, Mapping
from typing import Any, Final

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import osv_record
from patchtrain.feeds import errors

_BASE: Final = "https://storage.googleapis.com/osv-vulnerabilities"
MAX_ENTRY_BYTES: Final = 8 * 1024 * 1024
"""The largest one advisory may be unpacked (the largest real one is 1.1 MB)."""
MAX_REFUSED_FRACTION: Final = 0.01
MIN_REFUSED_ALLOWED: Final = 10
"""A file is refused when more than this fraction of advisories (and at least
this many) cannot be read."""

_ENTRY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.json")
_ALLOWED_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})


@dataclasses.dataclass(frozen=True)
class Source:
    """One ecosystem's bulk file and the limits it is read under.

    Attributes:
        feed: The snapshot name.
        osv_name: The ecosystem as OSV writes it (`PyPI`, `crates.io`).
        url: The address of its zip, a constant.
        max_zip_bytes: The most the download may be.
        max_entries: The most advisories the zip may hold.
        max_unpacked_bytes: The most the advisories may total unpacked.
        approx_megabytes: About how large the download was on 2026-11-28,
            to tell the user before it starts.
    """

    feed: enums.FeedName
    osv_name: str
    url: str
    max_zip_bytes: int
    max_entries: int
    max_unpacked_bytes: int
    approx_megabytes: int


_MIB = 1024 * 1024
# The limits are about three times what each file held on 2026-11-28
# (zip, advisories, unpacked): PyPI 38 MB, 27,109, 83 MB; npm 223 MB,
# 233,227, 395 MB; Maven 11 MB, 7,268, 27 MB; Go 13 MB, 10,077, 29 MB;
# crates.io 4 MB, 3,226, 8 MB; RubyGems 5.5 MB on 2026-12-16 (about 3 times
# that for the zip, and room for the advisory count and unpacked size).
SOURCES: Final[Mapping[enums.FeedName, Source]] = {
    source.feed: source
    for source in (
        Source(
            enums.FeedName.OSV_PYPI,
            "PyPI",
            f"{_BASE}/PyPI/all.zip",
            128 * _MIB,
            100_000,
            256 * _MIB,
            38,
        ),
        Source(
            enums.FeedName.OSV_NPM,
            "npm",
            f"{_BASE}/npm/all.zip",
            700 * _MIB,
            700_000,
            1200 * _MIB,
            223,
        ),
        Source(
            enums.FeedName.OSV_MAVEN,
            "Maven",
            f"{_BASE}/Maven/all.zip",
            40 * _MIB,
            25_000,
            100 * _MIB,
            11,
        ),
        Source(
            enums.FeedName.OSV_GO,
            "Go",
            f"{_BASE}/Go/all.zip",
            50 * _MIB,
            30_000,
            100 * _MIB,
            13,
        ),
        Source(
            enums.FeedName.OSV_CRATES,
            "crates.io",
            f"{_BASE}/crates.io/all.zip",
            15 * _MIB,
            10_000,
            30 * _MIB,
            4,
        ),
        Source(
            enums.FeedName.OSV_RUBYGEMS,
            "RubyGems",
            f"{_BASE}/RubyGems/all.zip",
            20 * _MIB,
            15_000,
            40 * _MIB,
            6,
        ),
    )
}
FEEDS: Final = tuple(SOURCES)
NAMES: Final[Mapping[str, enums.FeedName]] = {
    "pypi": enums.FeedName.OSV_PYPI,
    "npm": enums.FeedName.OSV_NPM,
    "maven": enums.FeedName.OSV_MAVEN,
    "go": enums.FeedName.OSV_GO,
    "crates.io": enums.FeedName.OSV_CRATES,
    "cargo": enums.FeedName.OSV_CRATES,
    "rubygems": enums.FeedName.OSV_RUBYGEMS,
    "ruby": enums.FeedName.OSV_RUBYGEMS,
}
"""The names `sync-feeds --osv` accepts, in lower case, and what they mean."""


Range = osv_record.Range
Affected = osv_record.Affected
Advisory = osv_record.Advisory


@dataclasses.dataclass(frozen=True)
class Summary:
    """What reading one snapshot found.

    Attributes:
        records: Advisories in the zip.
        refused: Advisories that could not be read, and were skipped.
        withdrawn: Advisories marked withdrawn.
        in_ecosystem: Advisories that affect at least one package of the
            ecosystem.
    """

    records: int
    refused: int
    withdrawn: int
    in_ecosystem: int


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"OSV: {message}")


def _reject_constant(_: str) -> Any:
    raise ValueError("not a JSON number")


def parse_advisory(raw: bytes, ecosystem: str) -> Advisory | None:
    """Reads one advisory's JSON, strictly (`osv_record.read`).

    Args:
        raw: The entry's bytes.
        ecosystem: The ecosystem name OSV writes (`PyPI`).

    Returns:
        The advisory, or None when it is not usable: not UTF-8 JSON, nested
        too deeply, or refused by `osv_record.read`.
    """
    try:
        document = json.loads(
            raw.decode("utf-8"), parse_constant=_reject_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return osv_record.read(document, ecosystem)


def _open(
    data: bytes, source: Source
) -> tuple[zipfile.ZipFile, list[zipfile.ZipInfo]]:
    """Opens a snapshot's zip and checks the whole listing before any read."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError) as error:
        raise _error("the file is not a zip") from error
    entries = archive.infolist()
    if len(entries) > source.max_entries:
        raise _error("the zip has more advisories than the limit")
    if len({entry.filename for entry in entries}) != len(entries):
        raise _error("the zip lists a name twice")
    declared = 0
    for entry in entries:
        # The file type bits, if the zip carries any: a link, a device or a
        # folder is refused; permission bits alone (or nothing) are fine.
        mode = entry.external_attr >> 16
        if (
            _ENTRY_NAME.fullmatch(entry.filename) is None
            or entry.is_dir()
            or entry.flag_bits & 0x1  # encrypted
            or entry.compress_type not in _ALLOWED_METHODS
            or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
            or entry.file_size > MAX_ENTRY_BYTES
        ):
            raise _error("the zip has an entry that is not a plain JSON file")
        declared += entry.file_size
    if declared > source.max_unpacked_bytes:
        raise _error("the zip is too large when unpacked")
    return archive, entries


def records(data: bytes, feed: enums.FeedName) -> Iterator[Advisory | None]:
    """Reads a snapshot one advisory at a time.

    Args:
        data: The zip's bytes.
        feed: Which ecosystem's snapshot it is.

    Yields:
        Each advisory, or None for one that cannot be read. Only one is held
        at a time, so the memory used does not depend on the size of the file.

    Raises:
        FeedFormatError: The data is not a zip, or breaks a limit (see
            `raw_entries`).
    """
    source = SOURCES[feed]
    for _, raw in raw_entries(data, source):
        yield parse_advisory(raw, source.osv_name)


def raw_entries(data: bytes, source: Source) -> Iterator[tuple[str, bytes]]:
    """Reads an OSV zip one entry at a time, under the source's limits.

    Args:
        data: The zip's bytes.
        source: The ecosystem's file and limits.

    Yields:
        Each entry's name and bytes, one held at a time.

    Raises:
        FeedFormatError: The data is not a zip, or breaks a limit: too many
            entries, a name twice, an entry that is not a plain JSON file, or
            more unpacked bytes than the limit (counted as they are read, not
            as the headers declare).
    """
    archive, entries = _open(data, source)
    total = 0
    with archive:
        for entry in entries:
            try:
                with archive.open(entry) as stream:
                    raw = stream.read(MAX_ENTRY_BYTES + 1)
            except (
                zipfile.BadZipFile,
                zipfile.LargeZipFile,
                OSError,
                RuntimeError,
            ) as error:
                raise _error("an entry cannot be unpacked") from error
            if len(raw) > MAX_ENTRY_BYTES:
                raise _error("an entry is larger than the limit")
            total += len(raw)
            if total > source.max_unpacked_bytes:
                raise _error("the zip is too large when unpacked")
            yield entry.filename, raw


def validate(data: bytes, feed: enums.FeedName) -> Summary:
    """Checks a downloaded snapshot without keeping its advisories.

    Args:
        data: The zip's bytes.
        feed: Which ecosystem's snapshot it is.

    Returns:
        What was found.

    Raises:
        FeedFormatError: The zip breaks a limit (see `records`), holds no
            advisory, or too many advisories cannot be read (more than 1% and
            at least 10).
    """
    total = refused = withdrawn = in_ecosystem = 0
    for advisory in records(data, feed):
        total += 1
        if advisory is None:
            refused += 1
            continue
        withdrawn += advisory.withdrawn
        in_ecosystem += bool(advisory.affected)
    if total == 0:
        raise _error("the zip holds no advisories")
    if (
        refused >= MIN_REFUSED_ALLOWED
        and refused > total * MAX_REFUSED_FRACTION
    ):
        raise _error("too many advisories in the zip cannot be read")
    return Summary(total, refused, withdrawn, in_ecosystem)


def count_entries(data: bytes, feed: enums.FeedName) -> int:
    """Counts the advisories in a stored snapshot from its zip listing.

    Args:
        data: The zip's bytes (already checked against its stored hash).
        feed: Which ecosystem's snapshot it is.

    Returns:
        The number of entries, read from the central directory only.

    Raises:
        FeedFormatError: The data is not a zip or breaks a listing limit.
    """
    _, entries = _open(data, SOURCES[feed])
    return len(entries)


def package_key(feed: enums.FeedName, name: str) -> str:
    """The form of a package name that OSV and a scanner are matched on.

    PyPI treats `-`, `_` and `.` alike and ignores case (PEP 503), and OSV
    and scanners write a project's name either way (`PyYAML`, `pyyaml`), so
    a PyPI name is normalised. Every other ecosystem's name is exact.

    Args:
        feed: Which ecosystem's snapshot the name is matched in.
        name: A package name, from OSV or from a finding.

    Returns:
        The name to match on.
    """
    if feed == enums.FeedName.OSV_PYPI:
        return identity.pypi_name(name)
    return name


def index(
    data: bytes, feed: enums.FeedName, packages: Collection[str]
) -> Mapping[str, tuple[Advisory, ...]]:
    """Builds the advisories of the named packages, for Stage 1.

    Args:
        data: The zip's bytes.
        feed: Which ecosystem's snapshot it is.
        packages: The package names to keep, in `package_key` form. The
            caller holds the names; nothing is sent anywhere.

    Returns:
        For each package that has advisories, keyed by `package_key`, its
        advisories in file order, each once. Withdrawn advisories are not
        included. An advisory that cannot be read is skipped (it was counted
        when the snapshot was stored).

    Raises:
        FeedFormatError: The data breaks a limit (see `records`).
    """
    return index_named(data, feed, packages, ())[0]


def index_named(
    data: bytes,
    feed: enums.FeedName,
    packages: Collection[str],
    ids: Collection[str],
) -> tuple[Mapping[str, tuple[Advisory, ...]], Mapping[str, tuple[str, ...]]]:
    """Builds `index`, and the packages OSV names for some advisory IDs.

    One pass over the snapshot gives both, so a finding whose advisory is
    in OSV only for other packages can say so.

    Args:
        data: The zip's bytes.
        feed: Which ecosystem's snapshot it is.
        packages: As `index`.
        ids: Advisory IDs (a CVE, GHSA and so on) to find, upper case.
            They come from the findings and stay on this machine.

    Returns:
        `index`'s mapping, and for each ID that is an advisory's ID or
        alias, the names of the packages that advisory affects, sorted and
        each once.

    Raises:
        FeedFormatError: The data breaks a limit (see `records`).
    """
    wanted = frozenset(packages)
    asked = frozenset(ids)
    found: dict[str, list[Advisory]] = {}
    named: dict[str, set[str]] = {}
    for advisory in records(data, feed):
        if advisory is None or advisory.withdrawn:
            continue
        keys = {
            package_key(feed, affected.name) for affected in advisory.affected
        }
        for key in sorted(keys & wanted):
            found.setdefault(key, []).append(advisory)
        if asked:
            names = {advisory.osv_id, *advisory.aliases}
            for name in {n.upper() for n in names} & asked:
                named.setdefault(name, set()).update(
                    affected.name for affected in advisory.affected
                )
    return (
        {name: tuple(items) for name, items in found.items()},
        {name: tuple(sorted(items)) for name, items in named.items()},
    )
