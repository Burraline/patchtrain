"""endoflife.date support dates for RHEL, Node.js, JDKs and other OSes.

`parse` is a pure function from bytes to a typed result. The JSON is
untrusted: a strict model checks the fields we rely on. Every product has
the same shape, so one parser reads both.

shortcut: only the `rhel` and `nodejs` products are fetched. Add a product
here (and a `FeedName` snapshot per product) when Rocky or Alma need their
own dates. The `nodejs` product (V4-D25) says when a
Node.js line ended, for the `engines.node` warning.
"""

import dataclasses
import datetime
from collections.abc import Mapping
from typing import Final

import pydantic

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import errors

URL = "https://endoflife.date/api/rhel.json"
NODEJS_URL = "https://endoflife.date/api/nodejs.json"
JAVA_URLS: Final = {
    enums.JavaVendor.TEMURIN: "https://endoflife.date/api/eclipse-temurin.json",
    enums.JavaVendor.CORRETTO: (
        "https://endoflife.date/api/amazon-corretto.json"
    ),
    enums.JavaVendor.REDHAT: (
        "https://endoflife.date/api/redhat-build-of-openjdk.json"
    ),
    enums.JavaVendor.ORACLE: "https://endoflife.date/api/oracle-jdk.json",
}
"""The JDK lists, one per vendor (V4-D30). Each reads with
`parse`: `eol` is the end of free updates (for Oracle, Premier support) and
`extendedSupport` Oracle's paid Extended support."""
OS_URLS: Final = {
    enums.FeedName.ENDOFLIFE_DEBIAN: "https://endoflife.date/api/debian.json",
    enums.FeedName.ENDOFLIFE_UBUNTU: "https://endoflife.date/api/ubuntu.json",
    enums.FeedName.ENDOFLIFE_ALPINE: (
        "https://endoflife.date/api/alpine-linux.json"
    ),
}
"""The Debian, Ubuntu and Alpine lists (V4-D72), each read with
`parse`. Read 2026-12-23: 4.7 KB, 9.2 KB and 5.5 KB. For Debian `eol` is
the end of free LTS and `extendedSupport` paid ELTS; for Ubuntu `eol` is
the end of standard support and `extendedSupport` Ubuntu Pro; Alpine gives
`eol` only. V4-D72 (b) counts the paid support too."""
MAX_BYTES = 1024 * 1024


class _Cycle(pydantic.BaseModel):
    """One release. Dates arrive as `YYYY-MM-DD`, `false`, or missing."""

    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    cycle: str = pydantic.Field(min_length=1)
    release_date: str | None = pydantic.Field(None, alias="releaseDate")
    support: str | bool | None = None
    eol: str | bool | None = None
    extended_support: str | bool | None = pydantic.Field(
        None, alias="extendedSupport"
    )


@dataclasses.dataclass(frozen=True)
class EndOfLife:
    """Support dates for every release, keyed by `cycle`."""

    releases: Mapping[str, records.ReleaseSupport]
    ended_undated: frozenset[str] = frozenset()
    """Releases that ended on a date the list does not give (`eol: true`).
    Only the Node.js list may have them; their `eol` is None."""


def _date(value: str | bool | None, field: str) -> datetime.date | None:
    """Reads a date field. `false` and missing mean no date.

    `true` (ended, date unknown) is refused: reading it as "no date" would
    make an ended release look supported.
    """
    if value is None or value is False:
        return None
    if value is True:
        raise errors.FeedFormatError(f"endoflife.date: {field} is not a date")
    try:
        return datetime.date.fromisoformat(value)
    except ValueError as error:
        raise errors.FeedFormatError(
            f"endoflife.date: {field} is not a date"
        ) from error


def parse_nodejs(data: bytes) -> EndOfLife:
    """Parses and validates the `nodejs` release list (V4-D25).

    The list differs from `rhel` in two ways, both read here only:
    `extendedSupport: true` means paid support from a third party, not a
    date, so it is read as no date; `eol: true` (the io.js lines 1 to 3)
    means ended on a date not given, kept in `ended_undated`.

    Args:
        data: The JSON document.

    Returns:
        Support dates per release.

    Raises:
        FeedFormatError: As `parse`.
    """
    try:
        cycles = pydantic.TypeAdapter(list[_Cycle]).validate_json(data)
    except pydantic.ValidationError as error:
        raise errors.FeedFormatError(
            f"endoflife.date failed validation ({error.error_count()} problems)"
        ) from error
    undated = frozenset(c.cycle for c in cycles if c.eol is True)
    return _releases(
        [
            c.model_copy(
                update={
                    "eol": None if c.eol is True else c.eol,
                    "extended_support": (
                        None
                        if c.extended_support is True
                        else c.extended_support
                    ),
                }
            )
            for c in cycles
        ],
        undated,
    )


def parse_java(data: bytes) -> EndOfLife:
    """Parses and validates a Java vendor's release list (V4-D30).

    `extendedSupport: true` means extended support with no end date
    given (Red Hat's OpenJDK 6 and 7, as listed on 2026-12-20),
    so it is read as no date: the line counts as ended at `eol`,
    which never makes an ended line look supported. `eol: true` is still
    refused, as in `parse`.

    Args:
        data: The JSON document.

    Returns:
        Support dates per release.

    Raises:
        FeedFormatError: As `parse`.
    """
    try:
        cycles = pydantic.TypeAdapter(list[_Cycle]).validate_json(data)
    except pydantic.ValidationError as error:
        raise errors.FeedFormatError(
            f"endoflife.date failed validation ({error.error_count()} problems)"
        ) from error
    return _releases(
        [
            c.model_copy(update={"extended_support": None})
            if c.extended_support is True
            else c
            for c in cycles
        ],
        frozenset(),
    )


def parse(data: bytes) -> EndOfLife:
    """Parses and validates a product's release list (`rhel`, `nodejs`).

    Args:
        data: The JSON document.

    Returns:
        Support dates per release.

    Raises:
        FeedFormatError: The document is invalid, empty, has a repeated
            release, or has a date that is not `YYYY-MM-DD`.
    """
    try:
        cycles = pydantic.TypeAdapter(list[_Cycle]).validate_json(data)
    except pydantic.ValidationError as error:
        raise errors.FeedFormatError(
            f"endoflife.date failed validation ({error.error_count()} problems)"
        ) from error
    return _releases(cycles, frozenset())


def _releases(cycles: list[_Cycle], undated: frozenset[str]) -> EndOfLife:
    """Builds the result of `parse` and `parse_nodejs` from read cycles."""
    releases = {
        c.cycle: records.ReleaseSupport(
            c.cycle,
            _date(c.release_date, "releaseDate"),
            _date(c.support, "support"),
            _date(c.eol, "eol"),
            _date(c.extended_support, "extendedSupport"),
        )
        for c in cycles
    }
    if not releases or len(releases) != len(cycles):
        raise errors.FeedFormatError(
            "endoflife.date list is empty or repeats a release"
        )
    return EndOfLife(releases, undated)
