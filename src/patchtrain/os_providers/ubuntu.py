"""Ubuntu OS provider."""

from __future__ import annotations

from collections.abc import Callable
import re

from patchtrain.domain import enums
from patchtrain.feeds import http
from patchtrain.feeds import ubuntu as ubuntu_feed
from patchtrain.ingest.os_branch import OsBranch
from patchtrain.os_providers.base import FeedSpec, OSProvider
from patchtrain.policy import dpkg_version
from patchtrain.policy import lifecycle

_FLAGS = re.IGNORECASE
_UBUNTU_RELEASE = re.compile(r"([1-9][0-9])\.(04|10)(?:\.[0-9]{1,2})?")
_UBUNTU_TEXT = re.compile(
    r"(?:^|\bon\s+)ubuntu(?:\s+linux)?\s+"
    r"([1-9][0-9]\.(?:04|10)(?:\.[0-9]{1,2})?)(?![\w.+~-])",
    _FLAGS,
)
_BASED_ON_UBUNTU = re.compile(r"based\s+on\s+ubuntu", _FLAGS)


def _match_branch(release: str) -> OsBranch | None:
    """Returns the Ubuntu OsBranch for a release string, or None."""
    found = _UBUNTU_RELEASE.fullmatch(release)
    if found is None:
        return None
    year, month = found.groups()
    return OsBranch(
        enums.OsFamily.UBUNTU, int(year), f"ubuntu-{year}.{month}", False
    )


def _match_text(first_line: str) -> OsBranch | None:
    """Matches a Nessus-style free-text Ubuntu OS string."""
    match = _UBUNTU_TEXT.search(first_line)
    if match is None or _BASED_ON_UBUNTU.search(first_line) is not None:
        return None
    return _match_branch(match.group(1))


def _ubuntu_feed_spec(feed: enums.FeedName) -> FeedSpec:
    """Builds a FeedSpec for one Ubuntu release's OVAL file."""
    release = ubuntu_feed.RELEASES[feed]

    def download(fetch: http.Fetcher, _: Callable[[float], None]) -> bytes:
        return fetch(release.url, ubuntu_feed.MAX_DOWNLOAD_BYTES)

    return FeedSpec(
        feed_name=feed,
        download=download,
        count=lambda data: ubuntu_feed.validate(data, feed).cves,
        extension="xml.bz2",
        enabled_key="ubuntu_enabled",
    )


def _resolve_lifecycle(
    facts: lifecycle.Facts,
    ubuntu_data: lifecycle.Ubuntu,
) -> lifecycle.Result:
    """Dispatches to lifecycle.classify_ubuntu."""
    return lifecycle.classify_ubuntu(facts, ubuntu_data)


PROVIDER = OSProvider(
    os_id="ubuntu",
    family_names=("ubuntu",),
    match_branch=_match_branch,
    compare_versions=dpkg_version.compare,
    feed_specs=tuple(_ubuntu_feed_spec(feed) for feed in ubuntu_feed.FEEDS),
    resolve_lifecycle=_resolve_lifecycle,
    match_text=_match_text,
    endoflife_slug="ubuntu",
)
