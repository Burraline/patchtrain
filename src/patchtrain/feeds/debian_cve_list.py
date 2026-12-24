"""Debian 9 to 11 fixes from the tracker's CVE list (V4-D76).

OSV's Debian file (`debian_osv`) has the DSA and DLA records only, so a fix
that came in a point release, or an update whose record names no CVE, is
missing from it. The Debian Security Tracker keeps every release's fixed
version in `data/CVE/list` in its public git repository. It is one plain-text
file at a fixed address, the same for every user, so nothing of the user's is
sent.

Each entry is a `CVE-YYYY-NNNN` heading followed by indented lines. Only the
lines for Debian 9, 10 and 11 are read:

    [stretch] - glibc 2.24-11+deb9u4
    [buster] - expat <not-affected> (Vulnerable code not present)

A version is a fix for that release; `<not-affected>` says the release is not
affected. Every other tag (`<no-dsa>`, `<ignored>`, `<postponed>`,
`<end-of-life>` and the like) means no fix, so the next rule decides.

The file is untrusted input: capped, read line by line with strict patterns,
and refused rather than repaired. A line for one of these releases that does
not match is counted and skipped; many refuse the file. The tracker states no
licence for its data, so no line of the file is kept in the repository: the
tests use synthetic entries in its form. No message repeats what the file
says.
"""

import dataclasses
import gzip
import re
import zlib
from collections.abc import Collection, Iterator, Mapping
from typing import Final

from patchtrain.feeds import errors

URL: Final = (
    "https://salsa.debian.org/security-tracker-team/security-tracker"
    "/-/raw/master/data/CVE/list"
)
MAX_DOWNLOAD_BYTES: Final = 128 * 1024 * 1024
"""The real file of 2026-12-23 is 71,089,873 bytes."""
MAX_LINE_BYTES: Final = 4096
MIN_ENTRIES: Final = 50_000
"""Well below the real count: a file with fewer CVE headings is not the whole
list."""
MAX_UNREADABLE: Final = 1_000
"""Lines for Debian 9 to 11 that may fail the pattern before the file is
refused."""
RELEASES: Final = {"stretch": 9, "buster": 10, "bullseye": 11}
NOT_AFFECTED: Final = "<not-affected>"

_HEADING = re.compile(rb"CVE-[0-9]{4}-[0-9]{4,7}(?=[ \t]|$)")
_RELEASE_LINE = re.compile(rb"[ \t]+\[(stretch|buster|bullseye)\][ \t]")
_ENTRY = re.compile(
    rb"[ \t]+\[(?P<release>stretch|buster|bullseye)\] - "
    rb"(?P<package>[a-z0-9][a-z0-9+.-]{0,99}) "
    rb"(?P<value><[a-z-]{1,32}>|[0-9][0-9A-Za-z.+~:-]{0,127})"
    rb"(?: \(.{0,1000}\))?[ \t]*"
)


@dataclasses.dataclass(frozen=True)
class DebianCveList:
    """The tracker's Debian 9 to 11 statements, for Stage 1.

    Attributes:
        entries: CVE headings in the file.
        unreadable: Lines for Debian 9 to 11 that did not match.
    """

    entries: int
    unreadable: int
    _fixes: Mapping[tuple[str, str, int], tuple[str, ...]] = dataclasses.field(
        default_factory=dict, repr=False, compare=False
    )
    _not_affected: frozenset[tuple[str, str, int]] = dataclasses.field(
        default_factory=frozenset, repr=False, compare=False
    )

    def fixes(self, package: str, cve_id: str, major: int) -> tuple[str, ...]:
        """Returns the release's fixed versions for a source package and CVE.

        Args:
            package: The source package name, matched exactly.
            cve_id: The CVE, upper case.
            major: The Debian release (9, 10 or 11).

        Returns:
            The fixed versions in file order; empty when the list names
            none, which is not a statement that the package is unaffected.
        """
        return self._fixes.get((package, cve_id, major), ())

    def not_affected(self, package: str, cve_id: str, major: int) -> bool:
        """Says whether the list marks the release `<not-affected>`.

        Args:
            package: The source package name, matched exactly.
            cve_id: The CVE, upper case.
            major: The Debian release.

        Returns:
            True when the release's line says `<not-affected>`.
        """
        return (package, cve_id, major) in self._not_affected


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"Debian CVE list: {message}")


def _plain(data: bytes) -> bytes:
    """The file as plain text, whether it came gzipped or not."""
    if not data.startswith(b"\x1f\x8b"):
        return data
    try:
        reader = zlib.decompressobj(wbits=31)
        plain = reader.decompress(data, MAX_DOWNLOAD_BYTES + 1)
    except zlib.error as error:
        raise _error("the file is not valid gzip") from error
    if len(plain) > MAX_DOWNLOAD_BYTES or reader.unconsumed_tail:
        raise _error("the file is larger than its limit")
    return plain


def normalise(data: bytes) -> bytes:
    """Returns the bytes to store: the plain text, gzipped the same way.

    Args:
        data: The downloaded file, plain or gzip.

    Returns:
        The plain text gzipped with `mtime=0`, so the same file gives the
        same bytes and is not stored twice.

    Raises:
        FeedFormatError: The data is not valid gzip or is too large.
    """
    return gzip.compress(_plain(data), compresslevel=6, mtime=0)


def _lines(data: bytes) -> Iterator[bytes]:
    for line in _plain(data).split(b"\n"):
        yield line.rstrip(b"\r")


def parse(
    data: bytes, packages: Collection[str] | None = None
) -> DebianCveList:
    """Reads the list, keeping the named source packages.

    Args:
        data: The stored file (gzip) or the plain text.
        packages: The source package names to keep; None keeps all, which
            the sync uses to check the file.

    Returns:
        The fixes and `<not-affected>` statements of Debian 9 to 11.

    Raises:
        FeedFormatError: The file is too large, has fewer than
            `MIN_ENTRIES` CVE headings, or more than `MAX_UNREADABLE` lines
            that cannot be read (a line over `MAX_LINE_BYTES`, or a line for
            these releases that does not match). A long line is not read: a
            long heading ends the entry before it.
    """
    wanted = None if packages is None else frozenset(packages)
    fixes: dict[tuple[str, str, int], list[str]] = {}
    not_affected: set[tuple[str, str, int]] = set()
    entries = unreadable = 0
    cve: str | None = None
    for line in _lines(data):
        if len(line) > MAX_LINE_BYTES:
            unreadable += 1
            if line[:1] not in (b" ", b"\t"):
                cve = None
            if unreadable > MAX_UNREADABLE:
                raise _error("too many lines cannot be read")
            continue
        if line[:1] not in (b" ", b"\t"):
            heading = _HEADING.match(line)
            cve = heading.group(0).decode() if heading else None
            entries += heading is not None
            continue
        if cve is None or not _RELEASE_LINE.match(line):
            continue
        found = _ENTRY.fullmatch(line)
        if found is None:
            unreadable += 1
            if unreadable > MAX_UNREADABLE:
                raise _error("too many lines cannot be read")
            continue
        package = found["package"].decode()
        if wanted is not None and package not in wanted:
            continue
        key = (package, cve, RELEASES[found["release"].decode()])
        value = found["value"].decode()
        if value == NOT_AFFECTED:
            not_affected.add(key)
        elif not value.startswith("<"):
            fixes.setdefault(key, []).append(value)
    if entries < MIN_ENTRIES:
        raise _error("the file holds too few CVE entries")
    return DebianCveList(
        entries,
        unreadable,
        {key: tuple(found) for key, found in fixes.items()},
        frozenset(not_affected),
    )
