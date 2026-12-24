"""Debian 9 to 11 fixes, from OSV's Debian dump (V4-D70).

The Debian Security Tracker's bulk JSON (`feeds/debian.py`) no longer holds
Debian 9, 10 or 11. OSV publishes Debian's advisories (DSA, and DLA for free
LTS) as one zip at a fixed address, the same for every user, so nothing of
the user's is sent. Its `DSA-` and `DLA-` records name each fixed source
version per release (`Debian:11`); its `DEBIAN-CVE-` records cover only
Debian 12 and later, which the tracker already gives, and are not read.

The zip is untrusted input, opened and capped as every OSV zip is
(`osv.raw_entries`). Each advisory is read strictly; one that cannot be read
is counted and skipped, and many refuse the file. Only a compact extract is
kept: for each source package, CVE and release, the fixed versions. No
message repeats what the file says.
"""

import dataclasses
import json
import re
from collections.abc import Iterator, Mapping
from typing import Any, Final

from patchtrain.domain import enums
from patchtrain.feeds import errors
from patchtrain.feeds import osv

_MIB = 1024 * 1024
SOURCE: Final = osv.Source(
    enums.FeedName.OSV_DEBIAN,
    "Debian",
    "https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip",
    300 * _MIB,
    250_000,
    1024 * _MIB,
    95,
)
"""The real file of 2026-12-23: 94.6 MB, 82,371 records (6,799 DSA and
5,196 DLA), 311 MB unpacked, the largest record 65 KB. The caps are about
three times those."""
URL: Final = SOURCE.url
MAX_DOWNLOAD_BYTES: Final = SOURCE.max_zip_bytes
MIN_ADVISORIES: Final = 3_000
"""About a quarter of the real DSA and DLA count: a file below it is not
Debian's whole data."""
MAJORS: Final = frozenset({9, 10, 11})
"""The releases read from this file: the ones the tracker JSON no longer
holds (2026-12-23)."""
EXTRACT_FORMAT: Final = 2
"""2 adds `elsewhere` (V4-D74)."""

_ADVISORY_ID = re.compile(r"(DSA|DLA)-[0-9]{1,6}(-[0-9]{1,3})?")
_ECOSYSTEM = re.compile(r"Debian:([0-9]{1,2})")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,99}")
_VERSION = re.compile(r"[0-9A-Za-z.+~:-]{1,128}")
_MAX_UPSTREAM = 10_000
"""The longest real CVE list, a kernel DLA of 2026, has 3,128."""
_MAX_AFFECTED = 1_000


@dataclasses.dataclass(frozen=True)
class DebianOldFixes:
    """The fixes of Debian 9 to 11, for Stage 1.

    Attributes:
        advisories: DSA and DLA records read when the extract was built.
        majors: The releases the extract holds.
    """

    advisories: int
    majors: frozenset[int]
    _fixes: Mapping[str, Mapping[str, Mapping[str, tuple[str, ...]]]] = (
        dataclasses.field(default_factory=dict, repr=False, compare=False)
    )
    _elsewhere: Mapping[str, frozenset[str]] = dataclasses.field(
        default_factory=dict, repr=False, compare=False
    )

    def fixed_on_any_release(self, package: str, cve_id: str) -> bool:
        """Says whether a DSA or DLA fixes the package and CVE anywhere.

        Args:
            package: The source package name, matched exactly.
            cve_id: The CVE, upper case.

        Returns:
            True when a record names a fixed version for any Debian
            release, in `majors` or not (V4-D74).
        """
        return bool(self._fixes.get(package, {}).get(cve_id)) or (
            cve_id in self._elsewhere.get(package, frozenset())
        )

    def fixes(self, package: str, cve_id: str, major: int) -> tuple[str, ...]:
        """Returns the fixed versions for one source package, CVE and release.

        Args:
            package: The source package name, matched exactly.
            cve_id: The CVE, upper case.
            major: The Debian release (11).

        Returns:
            The fixed versions in sorted order; empty when no DSA or DLA
            names one, which is not a statement that the package is
            unaffected.
        """
        return self._fixes.get(package, {}).get(cve_id, {}).get(str(major), ())


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"OSV Debian: {message}")


def _reject_constant(_: str) -> Any:
    raise ValueError("not a JSON number")


def _fixed_versions(ranges: object) -> list[str] | None:
    """The `fixed` events of an entry's ranges; None when malformed."""
    if not isinstance(ranges, list):
        return None
    found = []
    for item in ranges:
        if not isinstance(item, dict) or not isinstance(
            item.get("events"), list
        ):
            return None
        for event in item["events"]:
            if not isinstance(event, dict) or len(event) != 1:
                return None
            ((name, value),) = event.items()
            if not isinstance(value, str):
                return None
            if name == "fixed":
                if _VERSION.fullmatch(value) is None:
                    return None
                found.append(value)
    return found


def _advisory(raw: bytes) -> list[tuple[str, str, str, str]] | None:
    """Reads one DSA or DLA record into (package, CVE, major, fix) rows.

    Returns:
        The rows for every release, or None when the record cannot be
        read. `extract` keeps the fixes of `MAJORS` and only the package
        and CVE of the others.
    """
    try:
        document = json.loads(
            raw.decode("utf-8"), parse_constant=_reject_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    upstream = document.get("upstream", [])
    affected = document.get("affected", [])
    if (
        not isinstance(upstream, list)
        or len(upstream) > _MAX_UPSTREAM
        or not isinstance(affected, list)
        or len(affected) > _MAX_AFFECTED
    ):
        return None
    cves = {
        item
        for item in upstream
        if isinstance(item, str) and _CVE.fullmatch(item)
    }
    rows: list[tuple[str, str, str, str]] = []
    for item in affected:
        package = item.get("package") if isinstance(item, dict) else None
        if not isinstance(package, dict):
            return None
        ecosystem = package.get("ecosystem")
        name = package.get("name")
        if not isinstance(ecosystem, str) or not isinstance(name, str):
            return None
        major = _ECOSYSTEM.fullmatch(ecosystem)
        if major is None:
            continue
        fixed = _fixed_versions(item.get("ranges", []))
        if _PACKAGE.fullmatch(name) is None or fixed is None:
            return None
        rows.extend(
            (name, cve, major.group(1), fix) for cve in cves for fix in fixed
        )
    return rows


def _rows(archive: bytes) -> Iterator[list[tuple[str, str, str, str]] | None]:
    """Each DSA and DLA record's rows, or None for one that cannot be read."""
    for name, raw in osv.raw_entries(archive, SOURCE):
        if _ADVISORY_ID.fullmatch(name.removesuffix(".json")) is not None:
            yield _advisory(raw)


def extract(archive: bytes) -> bytes:
    """Builds the compact extract `evaluate` reads.

    Args:
        archive: The downloaded `Debian/all.zip`.

    Returns:
        JSON bytes, the same for the same archive: the DSA and DLA count,
        for each source package, CVE and release in `MAJORS`, the sorted
        fixed versions, and for each source package the CVEs a record fixes
        on another release (`elsewhere`, V4-D74).

    Raises:
        FeedFormatError: The zip breaks a limit (`osv.raw_entries`), holds
            fewer than `MIN_ADVISORIES` DSA and DLA records, or 10 or more
            and over 1% of them cannot be read.
    """
    fixes: dict[str, dict[str, dict[str, set[str]]]] = {}
    elsewhere: dict[str, set[str]] = {}
    total = refused = 0
    for rows in _rows(archive):
        total += 1
        if rows is None:
            refused += 1
            continue
        for package, cve, major, fix in rows:
            if int(major) not in MAJORS:
                elsewhere.setdefault(package, set()).add(cve)
                continue
            fixes.setdefault(package, {}).setdefault(cve, {}).setdefault(
                major, set()
            ).add(fix)
    if total < MIN_ADVISORIES:
        raise _error("the zip holds too few DSA and DLA records")
    if (
        refused >= osv.MIN_REFUSED_ALLOWED
        and refused > total * osv.MAX_REFUSED_FRACTION
    ):
        raise _error("too many DSA and DLA records cannot be read")
    body = {
        "format": EXTRACT_FORMAT,
        "advisories": total - refused,
        "majors": sorted(MAJORS),
        "fixes": {
            package: {
                cve: {major: sorted(found) for major, found in releases.items()}
                for cve, releases in cves.items()
            }
            for package, cves in fixes.items()
        },
        "elsewhere": {
            package: sorted(cves) for package, cves in elsewhere.items()
        },
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def from_extract(data: bytes) -> DebianOldFixes:
    """Reads a stored extract back, checking its shape.

    Args:
        data: The bytes `extract` built.

    Returns:
        The fixes lookup.

    Raises:
        FeedFormatError: The extract is not one `extract` builds.
    """
    try:
        body = json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise _error("the stored extract is not readable") from error
    if (
        not isinstance(body, dict)
        or body.get("format") != EXTRACT_FORMAT
        or not isinstance(body.get("advisories"), int)
        or not isinstance(body.get("majors"), list)
        or not all(isinstance(m, int) for m in body["majors"])
        or not isinstance(body.get("fixes"), dict)
        or not isinstance(body.get("elsewhere"), dict)
        or not all(
            isinstance(v, list) and all(isinstance(x, str) for x in v)
            for v in body["elsewhere"].values()
        )
    ):
        raise _error("the stored extract is not readable")
    fixes: dict[str, dict[str, dict[str, tuple[str, ...]]]] = {}
    for package, cves in body["fixes"].items():
        if not isinstance(cves, dict):
            raise _error("the stored extract is not readable")
        for cve, releases in cves.items():
            if not isinstance(releases, dict) or not all(
                isinstance(v, list) and all(isinstance(x, str) for x in v)
                for v in releases.values()
            ):
                raise _error("the stored extract is not readable")
            fixes.setdefault(package, {})[cve] = {
                major: tuple(found) for major, found in releases.items()
            }
    elsewhere = {
        package: frozenset(cves) for package, cves in body["elsewhere"].items()
    }
    return DebianOldFixes(
        body["advisories"], frozenset(body["majors"]), fixes, elsewhere
    )
