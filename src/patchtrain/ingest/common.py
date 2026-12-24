"""Pieces shared by every scan-file parser in `ingest`."""

import codecs
import csv
import datetime
import io
import ipaddress
import json
import re
from collections.abc import Callable, Iterator
from typing import IO, Any, Final

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.ingest import os_branch

DEFAULT_MAX_BYTES = 250 * 1024 * 1024
# Plugin output can be long; the default csv field limit is 128 KiB.
_CSV_FIELD_LIMIT = 4 * 1024 * 1024
_NON_ALNUM = re.compile(r"[^a-z0-9]")
HOST_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,253}$")
"""A host cell the CSV parsers accept: a name or address, never free text."""


class ScanParseError(ValueError):
    """The file cannot be ingested. Messages never include file content."""


class ScanTooLargeError(ScanParseError):
    """The file is larger than the configured limit."""


def _reject_constant(_: str) -> Any:
    """Refuses `NaN` and `Infinity`, which JSON does not define."""
    raise ValueError("not a JSON number")


_CHUNK = 1024 * 1024
# A character outside ASCII and the backslashes just before it.
_NON_ASCII = re.compile(r"(\\*)([^\x00-\x7f])")


class _BadEscapeError(ValueError):
    """A backslash escapes a character outside ASCII, which JSON refuses."""


def _escape(char: str) -> str:
    """The JSON escape of one character, as a surrogate pair above U+FFFF."""
    code = ord(char)
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    code -= 0x10000
    return f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"


def _to_ascii(text: str, carry: int) -> tuple[str, int]:
    """Escapes each character outside ASCII in one piece of the text.

    `"\\é"` is not valid JSON, but `"\\u00e9"` is, so a character after an
    odd run of backslashes is refused rather than escaped. The run can start
    in an earlier piece, so its length is carried.

    Args:
        text: One decoded piece.
        carry: The backslashes that ended the pieces before it.

    Returns:
        The piece in ASCII, and the backslashes that end it (with `carry`
        when the piece is all backslashes).

    Raises:
        _BadEscapeError: A backslash escapes a character outside ASCII.
    """
    stripped = len(text.rstrip("\\"))
    after = carry + len(text) if stripped == 0 else len(text) - stripped
    if text.isascii():
        return text, after

    def replace(match: re.Match[str]) -> str:
        run = len(match.group(1)) + (carry if match.start() == 0 else 0)
        if run % 2:
            raise _BadEscapeError("a backslash escapes a non-ASCII character")
        return match.group(1) + _escape(match.group(2))

    return _NON_ASCII.sub(replace, text), after


def _ascii_json(stream: IO[bytes], limit: int) -> str | None:
    """Reads UTF-8 JSON as the same JSON in ASCII only, a piece at a time.

    Outside a string JSON allows only ASCII, so each other character is in a
    string and becomes its `\\u` escape, which decodes to the same value.
    Python stores an ASCII string at one byte a character; one emoji would
    otherwise make the whole text four bytes a character. The file's bytes
    are never all held at once, though the whole text is.

    Args:
        stream: The file, UTF-8 with or without a BOM.
        limit: The most bytes read.

    Returns:
        The text, ASCII only, or None when the file is over `limit` (checked
        before its encoding, so the size is reported first).

    Raises:
        UnicodeDecodeError: The data is not valid UTF-8.
        _BadEscapeError: A backslash escapes a character outside ASCII.
    """
    decoder = codecs.getincrementaldecoder("utf-8-sig")()
    parts: list[str] = []
    size = 0
    carry = 0
    failed: ValueError | None = None
    while chunk := stream.read(_CHUNK):
        size += len(chunk)
        if size > limit:
            return None
        if failed is not None:
            continue
        try:
            text, carry = _to_ascii(decoder.decode(chunk), carry)
        except (UnicodeDecodeError, _BadEscapeError) as error:
            failed, parts = error, []
            continue
        parts.append(text)
    if failed is not None:
        raise failed
    parts.append(decoder.decode(b"", final=True))
    return "".join(parts)


def load_json(
    stream: IO[bytes],
    limit: int,
    cap: int,
    what: str,
    advice: str = "",
    pairs_hook: Callable[[list[tuple[str, Any]]], Any] | None = None,
) -> Any:
    """Reads a whole JSON report, strictly.

    Args:
        stream: The report, as bytes (UTF-8, with or without a BOM).
        limit: The most bytes read.
        cap: The format's own limit, named in the message.
        what: How the format names its reports, such as `Trivy reports`.
        advice: A sentence added to the message when the file is over the
            limit, saying what to do; none when empty.
        pairs_hook: Builds each object from its key and value pairs as it
            is decoded, so a reader can drop fields it never uses before
            the next object is read; None builds a plain `dict`.

    Returns:
        The decoded document.

    Raises:
        ScanParseError: The file is over the limit, not UTF-8, nested too
            deeply, or not valid JSON (`NaN` included). The message never
            repeats the file's text.
    """
    try:
        text = _ascii_json(stream, limit)
    except UnicodeDecodeError as error:
        raise ScanParseError("the report is not valid UTF-8") from error
    except _BadEscapeError as error:
        raise ScanParseError("the report is not valid JSON") from error
    if text is None:
        raise ScanParseError(
            f"the report is larger than the {limit} byte limit"
            f" ({what} are held to {cap} bytes)"
            + (f". {advice}" if advice else "")
        )
    try:
        return json.loads(
            text, parse_constant=_reject_constant, object_pairs_hook=pairs_hook
        )
    except RecursionError as error:
        raise ScanParseError("the report is nested too deeply") from error
    except ValueError as error:  # JSONDecodeError is one; it names a position.
        raise ScanParseError("the report is not valid JSON") from error


def bounded_text(value: object, limit: int) -> str | None:
    """Returns a stripped, bounded, printable string, or None.

    Args:
        value: A value from a report.
        limit: The longest text allowed.

    Returns:
        The text, or None when it is not a string, is empty, is too long, or
        holds a control character other than a tab.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > limit:
        return None
    if any(not ch.isprintable() and ch != "\t" for ch in text):
        return None
    return text


MAX_URL: Final = 500
"""The longest reference URL kept (V4-D77)."""
MAX_URLS: Final = 64
"""The most reference URLs kept for one advisory ID."""


def reference_url(value: object) -> str | None:
    """Reads one reference URL, or returns None when it is not usable.

    Args:
        value: A value from a report.

    Returns:
        The URL: `http` or `https`, at most `MAX_URL` characters, with no
        space or control character; else None.
    """
    text = bounded_text(value, MAX_URL)
    if text is None or not text.startswith(("https://", "http://")):
        return None
    return None if any(ch.isspace() for ch in text) else text


def references(primary: object, urls: object) -> records.AdvisoryReferences:
    """Reads a scanner's reference URLs for one advisory ID (V4-D77).

    Args:
        primary: The scanner's primary URL for the ID, or None.
        urls: Its list of reference URLs; anything else counts as none.

    Returns:
        The usable primary URL and up to `MAX_URLS` usable others, each
        once and in report order. An unusable URL is left out.
    """
    listed = urls if isinstance(urls, list) else []
    kept = dict.fromkeys(
        url for item in listed[: MAX_URLS * 4] if (url := reference_url(item))
    )
    return records.AdvisoryReferences(
        reference_url(primary), tuple(kept)[:MAX_URLS]
    )


def purl_qualifier(purl: object, key: str, pattern: re.Pattern[str]) -> str:
    """Reads one qualifier of a package URL.

    Args:
        purl: The package URL, such as `pkg:rpm/redhat/bash@5.1?arch=x86_64`.
        key: The qualifier's name.
        pattern: What the value must match in full.

    Returns:
        The value, or an empty string when it is missing or does not match.
    """
    if not isinstance(purl, str) or "?" not in purl:
        return ""
    for part in purl.partition("?")[2].partition("#")[0].split("&"):
        name, _, value = part.partition("=")
        if name == key and pattern.fullmatch(value):
            return value
    return ""


class LimitedReader(io.RawIOBase):
    """Wraps a stream and fails once more than `max_bytes` have been read."""

    def __init__(self, stream: IO[bytes], max_bytes: int) -> None:
        super().__init__()
        self._stream = stream
        self._remaining = max_bytes
        self._max_bytes = max_bytes

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]
        """Reads into `buffer`, enforcing the total limit."""
        data = self._stream.read(len(buffer))
        self._remaining -= len(data)
        if self._remaining < 0:
            raise ScanTooLargeError(
                f"file is larger than the {self._max_bytes} byte limit"
            )
        buffer[: len(data)] = data
        return len(data)


def normalize_header(header: str) -> str:
    """Lower-cases a CSV header and drops everything but letters and digits.

    Args:
        header: A column name from a file or from a mapping.

    Returns:
        The comparison form, so "CVSS v3.0 Base Score" and
        "cvss_v3.0_base_score" match.
    """
    return _NON_ALNUM.sub("", header.lower())


def csv_rows(stream: IO[bytes], max_bytes: int) -> Iterator[list[str]]:
    """Returns a CSV reader over `stream`, translating decoding limits.

    Args:
        stream: Binary stream of the file (UTF-8, with or without a BOM).
        max_bytes: Read limit; larger files raise `ScanTooLargeError`.

    Returns:
        An iterator of rows, each a list of cell text.
    """
    reader = io.BufferedReader(LimitedReader(stream, max_bytes))
    wrapper = io.TextIOWrapper(reader, encoding="utf-8-sig", newline="")
    csv.field_size_limit(_CSV_FIELD_LIMIT)
    return csv.reader(wrapper)


def is_ip(value: str) -> bool:
    """Returns True if `value` is an IPv4 or IPv6 address.

    Args:
        value: Text to check.

    Returns:
        Whether `value` parses as an IP address.
    """
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def build_asset(
    host_name: str,
    props: dict[str, str],
    observed_at: datetime.datetime,
    *,
    cloud: str | None = None,
    agent: str | None = None,
) -> records.AssetRecord:
    """Builds an asset from a host name and its tags.

    Args:
        host_name: A `ReportHost` name or a CSV host cell: an IP, an FQDN or
            a short name. May be empty when `cloud` or `agent` is given.
        props: Nessus host tags (`host-ip`, `host-fqdn`, ...), or empty.
        observed_at: The scan time, as first and last seen.
        cloud: A cloud instance from `identity.aws_instance`, or None.
        agent: A scanner asset ID from `identity.agent`, or None.

    Returns:
        The asset, with every identity the inputs give (ID-D3).

    Raises:
        ScanParseError: Nothing identifies the host.
    """
    ip_address = props.get("host-ip")
    fqdn = props.get("host-fqdn")
    hostname = props.get("hostname") or props.get("netbios-name")
    if host_name:
        if is_ip(host_name):
            ip_address = ip_address or host_name
        elif "." in host_name:
            fqdn = fqdn or host_name
        else:
            hostname = hostname or host_name
    try:
        host = identity.resolve_asset_identity(
            fqdn=fqdn,
            hostname=hostname,
            ip_address=ip_address,
            cloud=cloud,
            agent_id=agent,
        )
    except ValueError as error:
        raise ScanParseError("a host has no usable identifier") from error
    operating_system = props.get("operating-system")
    if operating_system:
        operating_system = operating_system.splitlines()[0].strip() or None
    release = os_branch.normalize(operating_system)
    return records.AssetRecord(
        asset_id=host.asset_id,
        asset_type=enums.AssetType.HOST,
        identity_confidence=host.confidence,
        hostname=hostname,
        fqdn=fqdn.lower().rstrip(".") if fqdn else None,
        ip_address=ip_address,
        operating_system=operating_system,
        first_seen=observed_at,
        last_seen=observed_at,
        os_major_branch=release.branch if release else None,
        is_derivative_approx=release.is_derivative_approx if release else False,
        identities=tuple(
            (kind.value, value)
            for kind, value in identity.identities(
                host.asset_id,
                fqdn=fqdn,
                hostname=hostname,
                ip_address=ip_address,
            )
        ),
    )
