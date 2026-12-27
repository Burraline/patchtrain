"""Debian OS provider."""

from __future__ import annotations

from collections.abc import Callable
import re

from patchtrain.domain import enums
from patchtrain.feeds import debian as debian_feed
from patchtrain.feeds import http
from patchtrain.ingest.os_branch import OsBranch
from patchtrain.os_providers.base import FeedSpec, OSProvider
from patchtrain.policy import dpkg_version
from patchtrain.policy import lifecycle

_DEBIAN_RELEASE = re.compile(r"([1-9][0-9]?)(?:\.[0-9]{1,3}){0,2}")


def _match_branch(release: str) -> OsBranch | None:
    """Returns the Debian OsBranch for a release string, or None."""
    found = _DEBIAN_RELEASE.fullmatch(release)
    if found is None:
        return None
    major = int(found.group(1))
    return OsBranch(enums.OsFamily.DEBIAN, major, f"debian-{major}", False)


def _download_debian(
    fetch: http.Fetcher, _: Callable[[float], None]
) -> bytes:
    """Downloads the Debian tracker file and packs it the stored way."""
    return debian_feed.normalise(
        fetch(debian_feed.URL, debian_feed.MAX_DOWNLOAD_BYTES)
    )


def _resolve_lifecycle(
    facts: lifecycle.Facts,
    debian_data: lifecycle.Debian,
) -> lifecycle.Result:
    """Dispatches to lifecycle.classify_debian."""
    return lifecycle.classify_debian(facts, debian_data)


PROVIDER = OSProvider(
    os_id="debian",
    family_names=("debian",),
    match_branch=_match_branch,
    compare_versions=dpkg_version.compare,
    feed_specs=(
        FeedSpec(
            feed_name=enums.FeedName.DEBIAN_TRACKER,
            download=_download_debian,
            count=lambda data: debian_feed.validate(data).cves,
            extension="json.gz",
            enabled_key="debian_enabled",
            use_gzip=True,
        ),
    ),
    resolve_lifecycle=_resolve_lifecycle,
    match_text=None,
    endoflife_slug="debian",
)
