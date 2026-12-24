"""FIRST EPSS daily scores.

The file is a gzip CSV: a `#model_version:...,score_date:...` comment line,
the header `cve,epss,percentile`, then one row per CVE. It has hundreds of
thousands of rows, so it is parsed as a stream, with a limit on the
decompressed size.
"""

import csv
import dataclasses
import re
import zlib
from collections.abc import Iterator

from patchtrain.domain import identity
from patchtrain.feeds import errors

# The old host, epss.cyentia.com, now redirects here. A redirect to another
# host is refused (feeds/http.py), so the final host is named directly.
URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
MAX_COMPRESSED_BYTES = 50 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 200 * 1024 * 1024

_COMMENT = re.compile(r"^#model_version:([^,]+),score_date:(.+)$")
_HEADER = ["cve", "epss", "percentile"]
_CHUNK = 64 * 1024
_GZIP_HEADER = 16  # zlib wbits flag: expect a gzip header


@dataclasses.dataclass(frozen=True)
class EpssScores:
    """EPSS scores for one day.

    Attributes:
        model_version: The EPSS model version (for attribution).
        score_date: The date the scores were computed, as published.
        scores: CVE ID to exploitation probability in [0, 1].
    """

    model_version: str
    score_date: str
    scores: dict[str, float]


def _chunks(data: bytes) -> Iterator[bytes]:
    """Yields decompressed bytes, failing past the size limit.

    Output is produced in bounded pieces, so a small file that expands
    enormously cannot exhaust memory.
    """
    decompressor = zlib.decompressobj(zlib.MAX_WBITS | _GZIP_HEADER)
    total = 0
    pending = data
    while pending and not decompressor.eof:
        out = decompressor.decompress(pending, _CHUNK)
        pending = decompressor.unconsumed_tail
        total += len(out)
        if total > MAX_DECOMPRESSED_BYTES:
            raise errors.FeedFormatError("EPSS file is too large when unpacked")
        if out:
            yield out
    if not decompressor.eof:
        raise errors.FeedFormatError("EPSS file is truncated")


def _lines(data: bytes) -> Iterator[str]:
    """Yields decoded lines of the decompressed file, without newlines."""
    carry = b""
    for chunk in _chunks(data):
        carry += chunk
        *complete, carry = carry.split(b"\n")
        for line in complete:
            yield line.decode("utf-8").rstrip("\r")
    if carry:
        yield carry.decode("utf-8").rstrip("\r")


def _score(value: str, row_number: int) -> float:
    """Parses a probability in [0, 1]."""
    try:
        number = float(value)
    except ValueError as error:
        raise errors.FeedFormatError(
            f"EPSS row {row_number}: score is not a number"
        ) from error
    if not 0.0 <= number <= 1.0:
        raise errors.FeedFormatError(
            f"EPSS row {row_number}: score is out of range"
        )
    return number


def parse(data: bytes) -> EpssScores:
    """Parses a gzip EPSS file.

    Args:
        data: The gzip bytes as downloaded.

    Returns:
        The model version, score date, and scores.

    Raises:
        FeedFormatError: The file is not valid gzip, is truncated, has the
            wrong header, or has a bad row. One bad row fails the file.
    """
    try:
        lines = _lines(data)
        found = _COMMENT.match(next(lines, ""))
        if not found:
            raise errors.FeedFormatError("EPSS file has no model line")
        reader = csv.reader(lines)
        if next(reader, None) != _HEADER:
            raise errors.FeedFormatError("EPSS file has an unexpected header")
        scores: dict[str, float] = {}
        for number, row in enumerate(reader, start=1):
            if len(row) != len(_HEADER) or not identity.CVE_ID.fullmatch(
                row[0]
            ):
                raise errors.FeedFormatError(f"EPSS row {number} is invalid")
            scores[row[0]] = _score(row[1], number)
            _score(row[2], number)
    except (zlib.error, UnicodeDecodeError) as error:
        raise errors.FeedFormatError(
            "EPSS file is not valid gzip text"
        ) from error
    return EpssScores(
        model_version=found.group(1),
        score_date=found.group(2),
        scores=scores,
    )
