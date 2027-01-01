"""One OSV advisory record, read strictly (spec v0.2b T11; GO-D4).

The OSV feed (`feeds.osv`) and the OSV-Scanner adapter (`ingest.osv_scanner`)
both read OSV records: the feed from its snapshot zip, and the adapter from the
records OSV-Scanner embeds in its report. They read them with this one module,
so a record means the same thing wherever it comes from. Only the fields Stage
1 needs are kept, and nothing here repeats what a record says.
"""

import dataclasses
import re
from typing import Final

ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
"""An advisory ID or alias."""
_MODIFIED = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z"
)
_EVENTS = frozenset({"introduced", "fixed", "last_affected", "limit"})
_CLOSING = frozenset({"fixed", "last_affected", "limit"})
# GitHub's `database_specific.last_known_affected_version_range`, such as
# `< 1.3.0` or `<= 2.4.1` (V4-D80).
_KNOWN_END = re.compile(r"(<=?) ?([^ <>=]{1,128})")
_RANGE_TYPES = frozenset({"SEMVER", "ECOSYSTEM"})
_MAX_ALIASES = 200
_MAX_AFFECTED = 10_000
_MAX_RANGES = 1_000
_MAX_EVENTS = 10_000
_MAX_VERSIONS = 50_000
_MAX_TEXT = 256


@dataclasses.dataclass(frozen=True)
class Range:
    """One affected range of an advisory.

    Attributes:
        kind: `SEMVER` or `ECOSYSTEM` (a `GIT` range is not kept).
        events: `(event, version)` pairs in the file's order; the event is
            `introduced`, `fixed`, `last_affected` or `limit`.
        known_end: The package's `last_known_affected_version_range`
            (`< 1.3.0`) when it closed this range, else empty. A range with
            no end of its own then ends with a `limit` event at that
            version (`<`) or a `last_affected` one (`<=`), so a version
            past it is not in the range (V4-D80).
    """

    kind: str
    events: tuple[tuple[str, str], ...]
    known_end: str = ""


@dataclasses.dataclass(frozen=True)
class Affected:
    """One package an advisory affects, in the snapshot's own ecosystem.

    Attributes:
        name: The package name as OSV writes it.
        ranges: Its SEMVER and ECOSYSTEM ranges.
        versions: Versions the advisory lists one by one.
    """

    name: str
    ranges: tuple[Range, ...]
    versions: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Advisory:
    """What Stage 1 keeps of one OSV advisory.

    Attributes:
        osv_id: The advisory ID (`GHSA-...`, `GO-...`, `MAL-...`).
        aliases: Other IDs, such as CVEs.
        modified: When OSV last changed it (RFC 3339, as written).
        withdrawn: True when the advisory has been withdrawn.
        affected: The packages of this ecosystem it affects; empty when it
            affects none (it was for another ecosystem).
    """

    osv_id: str
    aliases: tuple[str, ...]
    modified: str
    withdrawn: bool
    affected: tuple[Affected, ...]


def _text(value: object, limit: int = _MAX_TEXT) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit:
        return None
    if not value.isprintable():
        return None
    return value


def _ranges(raw: object) -> tuple[Range, ...] | None:
    """Reads an `affected` entry's ranges; None means the record is unusable."""
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > _MAX_RANGES:
        return None
    found = []
    for item in raw:
        if not isinstance(item, dict):
            return None
        kind = item.get("type")
        events = item.get("events")
        if not isinstance(kind, str) or not isinstance(events, list):
            return None
        if kind not in _RANGE_TYPES:
            continue  # GIT, or a type this version does not read
        if len(events) > _MAX_EVENTS:
            return None
        pairs = []
        for event in events:
            if not isinstance(event, dict) or len(event) != 1:
                return None
            ((name, value),) = event.items()
            version = _text(value)
            if name not in _EVENTS or version is None:
                return None
            pairs.append((name, version))
        found.append(Range(kind, tuple(pairs)))
    return tuple(found)


def _known_end(raw: object) -> tuple[str, str, str] | None:
    """Reads `last_known_affected_version_range` from `database_specific`.

    Args:
        raw: The `affected` entry's `database_specific` value.

    Returns:
        `(text, event, version)`, such as `("< 1.3.0", "limit", "1.3.0")`,
        or None when the field is missing or not one `<` or `<=` bound.
        A bad field is ignored, as if it were missing: the range then
        keeps no end, as before the field was read.
    """
    if not isinstance(raw, dict):
        return None
    text = _text(raw.get("last_known_affected_version_range"))
    found = _KNOWN_END.fullmatch(text.strip()) if text else None
    if found is None:
        return None
    event = "limit" if found.group(1) == "<" else "last_affected"
    return f"{found.group(1)} {found.group(2)}", event, found.group(2)


def _closed(
    ranges: tuple[Range, ...], known: tuple[str, str, str] | None
) -> tuple[Range, ...]:
    """Ends each range that has no end of its own at the known end."""
    if known is None:
        return ranges
    text, event, version = known
    return tuple(
        (
            r
            if any(name in _CLOSING for name, _ in r.events)
            or not any(name == "introduced" for name, _ in r.events)
            else Range(r.kind, (*r.events, (event, version)), text)
        )
        for r in ranges
    )


def _affected(raw: object, ecosystem: str) -> tuple[Affected, ...] | None:
    """Reads the `affected` list, keeping this ecosystem's packages."""
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > _MAX_AFFECTED:
        return None
    kept = []
    for item in raw:
        if not isinstance(item, dict):
            return None
        package = item.get("package")
        if not isinstance(package, dict):
            continue  # an advisory with no package (a git-only range)
        named = _text(package.get("ecosystem"))
        if named is None or (
            named != ecosystem and not named.startswith(ecosystem + ":")
        ):
            continue
        name = _text(package.get("name"))
        ranges = _ranges(item.get("ranges"))
        versions = item.get("versions", [])
        if (
            name is None
            or ranges is None
            or not isinstance(versions, list)
            or len(versions) > _MAX_VERSIONS
        ):
            return None
        listed = tuple(_text(v) for v in versions)
        if any(v is None for v in listed):
            return None
        ranges = _closed(ranges, _known_end(item.get("database_specific")))
        kept.append(Affected(name, ranges, tuple(v for v in listed if v)))
    return tuple(kept)


def read(document: object, ecosystem: str) -> Advisory | None:
    """Reads one decoded advisory, strictly.

    Args:
        document: The advisory's decoded JSON.
        ecosystem: The ecosystem name OSV writes (`PyPI`); only its packages
            are kept.

    Returns:
        The advisory, or None when it is not usable: not an object, or an
        ID, a date, a range or a package that is missing or malformed. A
        malformed alias is dropped, not refused.
    """
    if not isinstance(document, dict):
        return None
    osv_id = _text(document.get("id"), 128)
    modified = _text(document.get("modified"), 40)
    aliases = document.get("aliases", [])
    if (
        osv_id is None
        or ID.fullmatch(osv_id) is None
        or modified is None
        or _MODIFIED.fullmatch(modified) is None
        or not isinstance(aliases, list)
        or len(aliases) > _MAX_ALIASES
    ):
        return None
    # An alias is only a cross-reference, and real files have typos in it (one
    # reads `GHSA-...,`), so a bad alias is dropped and the advisory kept.
    kept_aliases = []
    for alias in aliases:
        text = _text(alias, 128)
        if text is not None and ID.fullmatch(text) is not None:
            kept_aliases.append(text)
    affected = _affected(document.get("affected"), ecosystem)
    if affected is None:
        return None
    return Advisory(
        osv_id,
        tuple(kept_aliases),
        modified,
        "withdrawn" in document,
        affected,
    )
