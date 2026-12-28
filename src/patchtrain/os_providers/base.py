"""Contract for operating-system providers."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from typing import Any


@dataclasses.dataclass(frozen=True, slots=True)
class FeedSpec:
    """How to download, store, and count one optional bulk feed.

    Attributes:
        feed_name: The snapshot name (an ``enums.FeedName`` value).
        download: Requests the data and returns the bytes to store.
        count: Counts the records of stored bytes, checking them again.
        extension: The snapshot file's extension, e.g. ``"json"`` or
            ``"json.gz"``.
        enabled_key: When set, the name of the boolean kwarg in
            ``sync_feeds`` that gates this feed (e.g.
            ``"alpine_enabled"``).  ``None`` means always enabled.
    """

    feed_name: Any  # enums.FeedName — kept as Any to avoid a domain import
    download: Callable[..., bytes]
    count: Callable[[bytes], int]
    extension: str
    enabled_key: str | None = None
    use_gzip: bool = False


@dataclasses.dataclass(frozen=True, slots=True)
class OSProvider:
    """Bundled hooks for a single supported operating system.

    Attributes:
        os_id: Canonical identifier, e.g. ``"alpine"``.
        endoflife_slug: The slug used on endoflife.date, e.g. ``"alpine"``.
        compare_versions: Two-argument version comparator returning an
            integer ``< 0``, ``0``, or ``> 0``, matching the
            ``functools.cmp_to_key`` contract.
        match_branch: Parses a structured release string (e.g.
            ``"3.20.3"``) into an ``OsBranch``, or returns ``None``
            when the string is not recognised.
        feed_specs: Descriptors for the optional bulk feeds this OS uses.
            Empty when the OS has no optional bulk feed of its own.
        resolve_lifecycle: Dispatches lifecycle classification for this
            OS's findings.  ``None`` when no provider-level dispatch is
            needed (the existing path in ``lifecycle._classify`` handles
            it directly).
        family_names: Lower-case family names as Trivy writes them
            (e.g. ``("alpine",)``).  Used by ``os_branch.from_family``
            to route structured ingest.
        match_text: Parses a free-form scanner OS string into an
            ``OsBranch``, or returns ``None``.  ``None`` when the OS is
            not matched from free text (most OSs).
    """

    os_id: str
    endoflife_slug: str | None
    compare_versions: Callable[[str, str], int]
    match_branch: Callable[[str], Any | None]  # str -> OsBranch | None
    feed_specs: tuple[FeedSpec, ...]
    resolve_lifecycle: Callable[..., Any] | None
    family_names: tuple[str, ...]
    match_text: Callable[[str], Any | None] | None = None
