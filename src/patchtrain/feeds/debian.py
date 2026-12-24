"""Debian Security Tracker, as one bulk file (V2B-D5, V2B-D17).

The tracker publishes everything it knows as one JSON file at a fixed
address, the same for every user, so the request names nothing of the
user's. Read on 2026-12-04: 96 MB (16 MB when the server sends it gzipped),
4,256 source packages, 86,437 CVE and `TEMP-` entries, and the releases
`bookworm`, `trixie`, `forky` and `sid` (Debian 11 "bullseye", in long-term
support, is not in it).

The shape is `{source package: {CVE: {"releases": {codename: {"status",
"fixed_version", "urgency", ...}}}}}`. The keys are **source** package names
(`openssl`, `expat`), not the binary names a scanner reports (`libssl3`,
`libexpat1`). A `fixed_version` of `0` means the release was never affected.

The file is untrusted. It is unpacked in bounded pieces, checked as strict
UTF-8, and read one package at a time, so the parsed form of the whole file
(about 635 MB for the real one) is never held: only the packages the fleet
has are kept. The text is read with every non-ASCII byte replaced by `DEL`,
so one character outside ASCII cannot make the whole text take four bytes a
character (the real file has none; a value that had one is unusable, since
kept values are ASCII). Names, CVE IDs and codenames must match strict
patterns, every kept value must be short printable text, an object that
names a key twice is unusable, and no message repeats the file. A few
unreadable packages are counted and skipped; 10 or more and over 1% refuse
the file, and so does a file with under `MIN_PACKAGES` packages or none of
the releases in `CODENAMES` (V2B-D20), so a damaged, hostile or
truncated file never becomes a snapshot.
"""

import codecs
import dataclasses
import gzip
import json
import re
import zlib
from collections.abc import Collection, Iterator, Mapping
from typing import Any, Final

from patchtrain.domain import identity
from patchtrain.feeds import errors
from patchtrain.feeds import strict_json

URL: Final = "https://security-tracker.debian.org/tracker/data/json"
MAX_DOWNLOAD_BYTES: Final = 256 * 1024 * 1024
MAX_UNPACKED_BYTES: Final = 256 * 1024 * 1024
MAX_PACKAGES: Final = 20_000
MAX_ENTRIES: Final = 400_000
MAX_RELEASES: Final = 32
MIN_REFUSED_ALLOWED: Final = 10
MAX_REFUSED_FRACTION: Final = 0.01
MIN_PACKAGES: Final = 1_000
"""The real file of 2026-12-04: 96 MB unpacked, 4,256 packages, 86,437
entries, 4 releases. The caps are about three times those or more. The
download cap allows a server that ignores the request for gzip. The floor
is about a quarter of the real count: a file below it is not the tracker's
whole data (V2B-D20)."""

CODENAMES: Final = {
    9: "stretch",
    10: "buster",
    11: "bullseye",
    12: "bookworm",
    13: "trixie",
    14: "forky",
    15: "duke",
}
"""Debian major release to the codename the tracker uses (debian.org,
read 2026-12-04; 9 and 10 added 2026-12-23 for V4-D70). A major not listed
has no codename and is not read; 9 to 11 are no longer in the tracker's
file and are read from OSV (`debian_osv`)."""

_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,99}")
_RELEASE = re.compile(r"[a-z]{2,20}")
_MAX_VALUE = 256
_WS = re.compile(r"[ \t\n\r]*")
_GZIP_MAGIC = b"\x1f\x8b"
_GZIP_HEADER = 16  # zlib wbits flag: expect a gzip header
_CHUNK = 1024 * 1024
_NON_ASCII = re.compile(rb"[\x80-\xff]+")
_DEL = 0x7F


@dataclasses.dataclass(frozen=True)
class Status:
    """What the tracker says about one CVE in one package and release.

    Attributes:
        status: `resolved`, `open`, `undetermined`, or another word (which
            Stage 1 treats as unusable).
        fixed_version: The fixed source version, `0` for never affected,
            or None when the release has no fix.
        urgency: The tracker's urgency (`unimportant`, `end-of-life`, ...),
            or None.
    """

    status: str
    fixed_version: str | None
    urgency: str | None


@dataclasses.dataclass(frozen=True)
class Summary:
    """What a check of a whole file found.

    Attributes:
        packages: Source packages read.
        refused: Packages that could not be read and were skipped.
        cves: CVE entries kept (`TEMP-` entries are not CVEs and are left
            out).
        releases: The codenames the file covers.
    """

    packages: int
    refused: int
    cves: int
    releases: frozenset[str]


@dataclasses.dataclass(frozen=True)
class DebianTracker:
    """The tracker's statements about the fleet's packages, for Stage 1.

    Attributes:
        releases: Every codename the file covers, so "this release is not
            covered" can be told from "no entry".
    """

    releases: frozenset[str]
    _index: Mapping[tuple[str, str], Mapping[str, Status]] = dataclasses.field(
        default_factory=dict, repr=False, compare=False
    )

    def status(self, package: str, cve_id: str, release: str) -> Status | None:
        """Returns the tracker's statement for one package, CVE and release.

        Args:
            package: The package name, matched exactly against the tracker's
                source package names.
            cve_id: The CVE, upper case.
            release: The codename (`bookworm`).

        Returns:
            The statement, or None when the tracker has no entry: that is
            not a statement that the package is unaffected.
        """
        return self._index.get((package, cve_id), {}).get(release)


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"Debian tracker: {message}")


def _reject_constant(_: str) -> Any:
    raise ValueError("not a JSON number")


def _plain(data: bytes) -> bytes | bytearray:
    """Returns the file's JSON bytes, unpacking gzip within the limit."""
    if not data.startswith(_GZIP_MAGIC):
        if len(data) > MAX_UNPACKED_BYTES:
            raise _error("the file is larger than the limit")
        return data
    decompressor = zlib.decompressobj(zlib.MAX_WBITS | _GZIP_HEADER)
    unpacked = bytearray()
    pending = data
    try:
        while not decompressor.eof:
            out = decompressor.decompress(
                pending or decompressor.unconsumed_tail, _CHUNK
            )
            pending = b""
            if len(unpacked) + len(out) > MAX_UNPACKED_BYTES:
                raise _error("the file is too large when unpacked")
            if not out and not decompressor.unconsumed_tail:
                if not decompressor.eof:
                    raise _error("the file is truncated")
            unpacked += out
    except zlib.error as error:
        raise _error("the file is not valid gzip") from error
    if decompressor.unused_data:
        raise _error("the file has data after the gzip stream")
    return unpacked


def _ascii_text(data: bytes | bytearray) -> str:
    """Checks the bytes are UTF-8 and reads them as ASCII text.

    Args:
        data: The unpacked file.

    Returns:
        The text, with each non-ASCII byte read as DEL (0x7F), which no
        kept value, name or CVE ID allows, and which JSON allows only inside
        a string. The text is then one byte a character, whatever the file
        holds. A `bytearray` (an unpacked gzip file, which is what a stored
        snapshot always is) is overwritten in place, so no second copy is
        made; `bytes` is copied once, only when it is not ASCII.

    Raises:
        FeedFormatError: The bytes are not UTF-8.
    """
    check = codecs.getincrementaldecoder("utf-8")()
    with memoryview(data) as view:
        try:
            for start in range(0, len(view), _CHUNK):
                check.decode(view[start : start + _CHUNK])
            check.decode(b"", final=True)
        except UnicodeDecodeError as error:
            raise _error("the file is not UTF-8 text") from error
    if not data.isascii():
        held = data if isinstance(data, bytearray) else bytearray(data)
        for run in _NON_ASCII.finditer(held):
            start, end = run.span()
            held[start:end] = bytes([_DEL]) * (end - start)
        data = held
    return data.decode("ascii")


def _skip(text: str, pos: int) -> int:
    """Returns the position after any JSON whitespace at `pos`."""
    found = _WS.match(text, pos)
    return found.end() if found else pos


def _members(text: str) -> Iterator[tuple[str, object]]:
    """Reads the top-level object one member at a time.

    Only one package's value is parsed and held at a time. A repeated
    package, a value that is not JSON, nesting too deep, or anything after
    the object refuses the file. An object inside a package that repeats a
    key is read as `strict_json.DUPLICATED`, so that package is unusable.
    """
    decoder = json.JSONDecoder(
        parse_constant=_reject_constant,
        object_pairs_hook=strict_json.unique_object,
    )
    seen: set[str] = set()
    pos = _skip(text, 0)
    if text[pos : pos + 1] != "{":
        raise _error("the file is not a JSON object")
    pos = _skip(text, pos + 1)
    if text[pos : pos + 1] == "}":
        pos += 1
    else:
        while True:
            try:
                key, pos = decoder.raw_decode(text, pos)
                pos = _skip(text, pos)
                if not isinstance(key, str) or text[pos : pos + 1] != ":":
                    raise _error("the file is not a JSON object of packages")
                pos = _skip(text, pos + 1)
                value, pos = decoder.raw_decode(text, pos)
            except (ValueError, RecursionError) as error:
                raise _error("the file is not valid JSON") from error
            if key in seen:
                # Non-ASCII bytes were read as DEL, so two different names
                # can meet here; say so rather than "twice".
                raise _error(
                    "the file has two package names that differ only in"
                    " non-ASCII characters"
                    if chr(_DEL) in key
                    else "the file names a package twice"
                )
            seen.add(key)
            if len(seen) > MAX_PACKAGES:
                raise _error("the file has more packages than the limit")
            yield key, value
            pos = _skip(text, pos)
            following = text[pos : pos + 1]
            if following == "}":
                pos += 1
                break
            if following != ",":
                raise _error("the file is not valid JSON")
            pos = _skip(text, pos + 1)
    if _skip(text, pos) != len(text):
        raise _error("the file has data after the JSON object")


def _value(raw: object) -> str | None:
    """A short printable ASCII value; anything else is not usable."""
    if (
        isinstance(raw, str)
        and 0 < len(raw) <= _MAX_VALUE
        and raw.isascii()
        and raw.isprintable()
    ):
        return raw
    return None


def _status(raw: object) -> Status | None:
    """Reads one release's statement; None means the package is unusable."""
    if not isinstance(raw, dict):
        return None
    status = _value(raw.get("status"))
    fixed = raw.get("fixed_version")
    urgency = raw.get("urgency")
    if (
        status is None
        or (fixed is not None and _value(fixed) is None)
        or (urgency is not None and _value(urgency) is None)
    ):
        return None
    return Status(status, _value(fixed), _value(urgency))


def _package(raw: object) -> dict[str, dict[str, Status]] | None:
    """Reads one source package's entries, CVEs only.

    Returns:
        CVE to codename to statement, or None when any part has the wrong
        type or an unusable value.
    """
    if not isinstance(raw, dict):
        return None
    found: dict[str, dict[str, Status]] = {}
    for cve, entry in raw.items():
        if not isinstance(entry, dict):
            return None
        releases = entry.get("releases", {})
        if not isinstance(releases, dict) or len(releases) > MAX_RELEASES:
            return None
        if not identity.CVE_ID.fullmatch(cve):
            continue  # `TEMP-` entries have no CVE to match
        statuses: dict[str, Status] = {}
        for release, statement in releases.items():
            parsed = _status(statement)
            if not _RELEASE.fullmatch(release) or parsed is None:
                return None
            statuses[release] = parsed
        found[cve] = statuses
    return found


def _packages(
    data: bytes,
) -> Iterator[tuple[str, dict[str, dict[str, Status]] | None]]:
    """Yields each package and its entries (None when it is unusable)."""
    text = _ascii_text(_plain(data))
    entries = 0
    for name, raw in _members(text):
        parsed = _package(raw) if _PACKAGE.fullmatch(name) else None
        if parsed is not None:
            entries += len(parsed)
            if entries > MAX_ENTRIES:
                raise _error("the file has more entries than the limit")
        yield name, parsed


def _check(total: int, refused: int, releases: Collection[str]) -> None:
    """Applies the rules a whole file must meet (V2B-D20 (a)).

    Args:
        total: Packages read.
        refused: Packages that could not be read.
        releases: Every release the entries name.

    Raises:
        FeedFormatError: The file holds no package, too many packages
            cannot be read (at least 10 and over 1%), it has fewer than
            `MIN_PACKAGES` packages, or none of its entries is for a
            release in `CODENAMES`.
    """
    if total == 0:
        raise _error("the file holds no packages")
    if (
        refused >= MIN_REFUSED_ALLOWED
        and refused > total * MAX_REFUSED_FRACTION
    ):
        raise _error("too many packages in the file cannot be read")
    if total < MIN_PACKAGES:
        raise _error("the file has too few packages to be the whole tracker")
    if not set(releases) & set(CODENAMES.values()):
        raise _error("the file has no entry for a supported Debian release")


def validate(data: bytes) -> Summary:
    """Checks a downloaded or stored file without keeping its entries.

    Args:
        data: The file, plain JSON or gzip.

    Returns:
        What was found.

    Raises:
        FeedFormatError: The file is not valid gzip, UTF-8 or JSON, breaks a
            limit, names a package twice, holds no package, too many
            packages cannot be read (at least 10 and over 1%), it has fewer
            than `MIN_PACKAGES` packages, or none of its entries is for a
            release in `CODENAMES`.
    """
    total = refused = cves = 0
    releases: set[str] = set()
    for _, parsed in _packages(data):
        total += 1
        if parsed is None:
            refused += 1
            continue
        cves += len(parsed)
        for statuses in parsed.values():
            releases.update(statuses)
    _check(total, refused, releases)
    return Summary(total, refused, cves, frozenset(releases))


def normalise(data: bytes) -> bytes:
    """Returns the bytes to store: the plain JSON, gzipped the same way.

    The server may send the file gzipped or not. Storing one form, packed
    with no time stamp, means identical content gives identical bytes, so
    an unchanged file is not stored twice.

    Args:
        data: The downloaded file, plain JSON or gzip.

    Returns:
        The plain JSON, gzipped with `mtime=0`.

    Raises:
        FeedFormatError: The data is not valid gzip or is too large.
    """
    return gzip.compress(_plain(data), compresslevel=6, mtime=0)


def index(data: bytes, packages: Collection[str]) -> DebianTracker:
    """Keeps the entries of the named packages, for Stage 1.

    Args:
        data: The stored file.
        packages: The package names to keep. The caller holds them; nothing
            is sent anywhere.

    Returns:
        The covered releases and the entries of each named package. An
        unusable package is skipped (it was counted when stored).

    Raises:
        FeedFormatError: The file breaks a limit or a rule of `validate`,
            so a snapshot stored before a rule was added is read under it.
    """
    wanted = frozenset(packages)
    releases: set[str] = set()
    kept: dict[tuple[str, str], Mapping[str, Status]] = {}
    total = refused = 0
    for name, parsed in _packages(data):
        total += 1
        if parsed is None:
            refused += 1
            continue
        for cve, statuses in parsed.items():
            releases.update(statuses)
            if name in wanted:
                kept[(name, cve)] = statuses
    _check(total, refused, releases)
    return DebianTracker(frozenset(releases), kept)
