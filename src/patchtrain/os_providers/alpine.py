"""Alpine Linux OS provider."""

from __future__ import annotations

from patchtrain.domain import enums
from patchtrain.feeds import alpine as alpine_feed
from patchtrain.ingest.os_branch import _alpine as _match_alpine_branch
from patchtrain.os_providers.base import FeedSpec, OSProvider
from patchtrain.policy import apk_version
from patchtrain.policy.lifecycle import Alpine, Facts, Result, classify_alpine


def _resolve_lifecycle(facts: Facts, alpine_data: Alpine) -> Result:
    """Dispatches to lifecycle.classify_alpine."""
    return classify_alpine(facts, alpine_data)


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
            enabled_key="alpine_enabled",
        ),
    ),
    resolve_lifecycle=_resolve_lifecycle,
    family_names=("alpine",),
)
