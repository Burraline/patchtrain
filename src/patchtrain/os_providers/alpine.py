"""Alpine Linux OS provider."""

from __future__ import annotations

from patchtrain.domain import enums
from patchtrain.feeds import alpine as alpine_feed
from patchtrain.ingest.os_branch import _alpine as _match_alpine_branch
from patchtrain.os_providers.base import FeedSpec, OSProvider
from patchtrain.policy import apk_version
from patchtrain.policy import lifecycle as _lifecycle


def _resolve_lifecycle(facts: object, alpine_data: object) -> object:
    """Dispatches to lifecycle._classify_alpine."""
    return _lifecycle._classify_alpine(  # pylint: disable=protected-access
        facts, alpine_data  # type: ignore[arg-type]
    )


PROVIDER = OSProvider(
    os_id="alpine",
    endoflife_slug="alpine",
    compare_versions=apk_version.compare,
    match_branch=_match_alpine_branch,
    feed_specs=(
        FeedSpec(
            feed_name=enums.FeedName.ALPINE_SECDB,
            download=alpine_feed.download,
            count=lambda data: alpine_feed.parse(data).fix_count,
            extension="json",
        ),
    ),
    resolve_lifecycle=_resolve_lifecycle,
    family_names=("alpine",),
)
