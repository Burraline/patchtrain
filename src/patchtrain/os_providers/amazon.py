"""Amazon Linux OS provider."""

from __future__ import annotations

from patchtrain.domain import enums
from patchtrain.domain import nevra
from patchtrain.ingest.os_branch import OsBranch
from patchtrain.os_providers.base import OSProvider
from patchtrain.policy import lifecycle
from patchtrain.policy import rpm_version

_AMAZON_RELEASES: dict[str, int] = {"2": 2, "2023": 2023}


def _match_branch(release: str) -> OsBranch | None:
    """Returns the Amazon Linux OsBranch for a release string, or None."""
    major = _AMAZON_RELEASES.get(release)
    if major is None:
        return None
    return OsBranch(enums.OsFamily.AMAZON, major, f"amazon-{major}", False)


def _compare_versions(left: str, right: str) -> int:
    """Compares two RPM EVR strings."""
    return rpm_version.compare_evr(
        nevra.parse_evr(left), nevra.parse_evr(right)
    )


def _resolve_lifecycle(
    facts: lifecycle.Facts,
    amazon_data: lifecycle.Amazon,
) -> lifecycle.Result:
    """Dispatches to lifecycle.classify_amazon."""
    return lifecycle.classify_amazon(facts, amazon_data)


PROVIDER = OSProvider(
    os_id="amazon",
    family_names=("amazon",),
    match_branch=_match_branch,
    compare_versions=_compare_versions,
    feed_specs=(),
    resolve_lifecycle=_resolve_lifecycle,
    match_text=None,
    endoflife_slug=None,
)
