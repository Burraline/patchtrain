"""The Red Hat bulk VEX archive (`csaf_vex_<date>.tar.zst`).

The archive is hundreds of megabytes and unpacks to tens of gigabytes, and
it is untrusted. It is read as a stream, one member at a time, with the
standard library only (`tarfile` over `compression.zstd`). Nothing is
extracted to disk by this module: it yields `(cve_id, bytes)` and the caller
decides what to store.

A member is accepted only if it is a regular file named
`<year>/cve-<year>-<number>.json`. Everything else (absolute or `..` paths,
links, devices, sparse files, odd names, repeats) fails the whole archive.
Every decompressed byte is counted, including tar headers, so an oversize
header or a flood of empty entries is stopped as early as a big file.
"""

import datetime
import pathlib
import re
import tarfile
from collections.abc import Iterator
from compression import zstd

from patchtrain.feeds import errors
from patchtrain.feeds import redhat_csaf

BASE_URL = "https://security.access.redhat.com/data/csaf/v2/vex"
LATEST_URL = f"{BASE_URL}/archive_latest.txt"
MAX_SMALL_BYTES = 4096  # `archive_latest.txt` and the `.sha256` file.
MAX_ARCHIVE_BYTES = 1024**3  # The download, about 432 MB in 2026-11.
# shortcut: one whole file is read and validated in memory (peak about
# 1.3 GB for the 166 MB file of 2026-11); a streaming validator would cut it.
MAX_MEMBER_BYTES = redhat_csaf.MAX_BYTES
# shortcut: the archive unpacks to 24 GB (2026-11) and grows; raise this when
# a sync fails with 'too large when unpacked'.
MAX_UNPACKED_BYTES = 40 * 1024**3
MAX_ENTRIES = 250_000  # Every tar entry, folders included.
MAX_HEADER_BYTES = 1024 * 1024  # Padding plus pax or long-name headers.
_BLOCK = 512
_SLACK = 16 * 1024  # tarfile's read-ahead.
_ENTRY_OVERHEAD = 3 * _BLOCK  # Header and padding of one entry.
_WINDOW_LOG_MAX = 27  # Refuse zstd windows over 128 MB.
_REGULAR = (tarfile.REGTYPE, tarfile.AREGTYPE)
_SPARSE_PREFIX = "GNU.sparse."  # pax sparse files look like regular ones.

_NAME = re.compile(r"^csaf_vex_(\d{4}-\d{2}-\d{2})\.tar\.zst$")
_MEMBER = re.compile(r"^(\d{4})/(cve-\1-\d{4,})\.json$")
_YEAR_DIR = re.compile(r"^\d{4}/?$")
_SHA256_LINE = re.compile(r"^([0-9a-f]{64})\s+\*?(\S+)\s*$")


def parse_latest(data: bytes) -> tuple[str, datetime.datetime]:
    """Reads `archive_latest.txt`.

    Args:
        data: The file's bytes.

    Returns:
        The archive file name, and the start of its date (UTC). The start
        of the day is used so a change made on the day is mirrored again.

    Raises:
        FeedFormatError: The text is not one archive name.
    """
    try:
        found = _NAME.match(data.decode("utf-8").strip())
        if not found:
            raise errors.FeedFormatError("archive name is not recognized")
        day = datetime.date.fromisoformat(found.group(1))
    except (UnicodeDecodeError, ValueError) as error:
        raise errors.FeedFormatError(
            "archive name is not recognized"
        ) from error
    return found.group(0), datetime.datetime.combine(
        day, datetime.time(), tzinfo=datetime.timezone.utc
    )


def archive_url(name: str) -> str:
    """Address of an archive, from a name `parse_latest` accepted."""
    return f"{BASE_URL}/{name}"


def parse_checksum(data: bytes, name: str) -> str:
    """Reads the `.sha256` file for archive `name`.

    The file comes from the same host as the archive, so the check catches a
    corrupt or cut-off download, not a hostile server.

    Args:
        data: The `.sha256` file's bytes.
        name: The archive file name the checksum must be for.

    Returns:
        The expected SHA-256 as lower-case hex.

    Raises:
        FeedFormatError: The file is not `<hash>  <name>` for this archive.
    """
    try:
        found = _SHA256_LINE.match(data.decode("utf-8").strip())
    except UnicodeDecodeError:
        found = None
    if not found or found.group(2) != name:
        raise errors.FeedFormatError("archive checksum file is not valid")
    return found.group(1)


class _BoundedReader:
    """Counts every decompressed byte and refuses big reads and headers.

    `tarfile` reads a pax or long-name header body into memory before the
    caller sees the member, and a folder entry carries no data. Counting at
    the byte stream catches both. Between two members at most
    `MAX_HEADER_BYTES` may be read (padding and headers); `allow` adds the
    size of a member whose data the caller is about to read.
    """

    def __init__(self, stream: zstd.ZstdFile) -> None:
        self._stream = stream
        self._total = 0
        self._entries = 0
        self._left = MAX_HEADER_BYTES

    def allow(self, size: int) -> None:
        """Permits `size` more bytes (a member's data and its padding)."""
        self._left += size + _BLOCK

    def next_entry(self) -> None:
        """Starts the gap before the next member: only headers may follow."""
        self._entries += 1
        self._left = MAX_HEADER_BYTES

    def read(self, size: int = -1) -> bytes:
        """Reads at most `size` bytes, within the limits."""
        # `tarfile` reads 10 KB at a time; a single request bigger than what
        # is allowed (a header body in one call) is refused before the read.
        if size < 0 or size > min(
            MAX_MEMBER_BYTES + _BLOCK + _SLACK, self._left + _SLACK
        ):
            raise errors.FeedFormatError("archive asks for too large a read")
        data = self._stream.read(size)
        self._total += len(data)
        self._left -= len(data)
        # Data of every member plus a fixed cost per entry for its header.
        if self._total > (
            MAX_UNPACKED_BYTES
            + (self._entries + 1) * _ENTRY_OVERHEAD
            + MAX_HEADER_BYTES
        ):
            raise errors.FeedFormatError("archive is too large when unpacked")
        if self._left < 0:
            raise errors.FeedFormatError("archive has an oversize header")
        return data

    def close(self) -> None:
        """Closes the underlying stream."""
        self._stream.close()


def _check_member(member: tarfile.TarInfo, seen: set[str]) -> str | None:
    """Returns the CVE ID for a good member, None for a year directory.

    Raises:
        FeedFormatError: The member must not be in the archive.
    """
    if member.isdir() and _YEAR_DIR.match(member.name):
        return None
    found = _MEMBER.match(member.name)
    sparse = member.sparse is not None or any(
        key.startswith(_SPARSE_PREFIX) for key in member.pax_headers
    )
    if member.type not in _REGULAR or sparse or not found:
        raise errors.FeedFormatError("archive has an unexpected member")
    if member.size > MAX_MEMBER_BYTES:
        raise errors.FeedFormatError("archive member is too large")
    if member.name in seen:
        raise errors.FeedFormatError("archive repeats a member")
    seen.add(member.name)
    return found.group(2).upper()


def iter_files(path: pathlib.Path) -> Iterator[tuple[str, bytes]]:
    """Yields `(cve_id, raw JSON)` for every file in the archive.

    Only one member is in memory at a time. The files are not validated
    here beyond their names and sizes; the caller parses each one.

    Args:
        path: A `.tar.zst` file on disk.

    Yields:
        The CVE ID and the raw JSON bytes of each file, in archive order.

    Raises:
        FeedFormatError: The archive is not valid zstd or tar, is
            truncated, has a member that is not allowed, or goes over a
            limit on bytes, entries, or header size.
    """
    seen: set[str] = set()
    entries = 0
    options = {
        zstd.DecompressionParameter.window_log_max.value: _WINDOW_LOG_MAX
    }
    try:
        with zstd.ZstdFile(path, options=options) as packed:
            reader = _BoundedReader(packed)
            with tarfile.open(  # type: ignore[call-overload]
                fileobj=reader, mode="r|"
            ) as archive:
                for member in archive:
                    entries += 1
                    if entries > MAX_ENTRIES:
                        raise errors.FeedFormatError(
                            "archive has too many entries"
                        )
                    cve_id = _check_member(member, seen)
                    if cve_id is not None:
                        reader.allow(member.size)
                        stream = archive.extractfile(member)
                        raw = stream.read(member.size) if stream else b""
                        if len(raw) != member.size:
                            raise errors.FeedFormatError("archive is truncated")
                        yield cve_id, raw
                    reader.next_entry()
    # `tarfile` raises ValueError (and its UnicodeDecodeError) for some bad
    # headers, for example a pax sparse map it cannot read.
    except (
        zstd.ZstdError,
        tarfile.TarError,
        EOFError,
        OSError,
        ValueError,
    ) as error:
        raise errors.FeedFormatError(
            f"archive is not valid or is truncated ({type(error).__name__})"
        ) from error
