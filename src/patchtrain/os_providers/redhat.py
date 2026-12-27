"""Red Hat Enterprise Linux (and clones) OS provider."""

from __future__ import annotations

from collections.abc import Mapping
import datetime
import re

from patchtrain.domain import enums
from patchtrain.domain import nevra
from patchtrain.domain import records
from patchtrain.ingest.os_branch import OsBranch
from patchtrain.os_providers.base import OSProvider
from patchtrain.policy import lifecycle
from patchtrain.policy import rpm_version

_RHEL_RELEASE = re.compile(r"([6-9]|1[0-9])(?:\.[0-9]{1,2})?")


def _match_branch(release: str) -> OsBranch | None:
    """Returns the RHEL OsBranch for a release string, or None."""
    found = _RHEL_RELEASE.fullmatch(release)
    if found is None:
        return None
    major = int(found.group(1))
    return OsBranch(enums.OsFamily.RHEL, major, f"rhel-{major}", False)


def _compare_versions(left: str, right: str) -> int:
    """Compares two RPM EVR strings."""
    return rpm_version.compare_evr(
        nevra.parse_evr(left), nevra.parse_evr(right)
    )


def _resolve_lifecycle(
    facts: lifecycle.Facts,
    redhat: lifecycle.RedHat,
    releases: Mapping[str, records.ReleaseSupport],
    today: datetime.date,
) -> lifecycle.Result:
    """Dispatches to lifecycle.classify for Red Hat findings."""
    return lifecycle.classify(facts, redhat, releases, today)


PROVIDER = OSProvider(
    os_id="rhel",
    family_names=("rhel", "centos", "rocky", "almalinux", "oracle"),
    match_branch=_match_branch,
    compare_versions=_compare_versions,
    feed_specs=(),
    resolve_lifecycle=_resolve_lifecycle,
    match_text=None,
    endoflife_slug="rhel",
)
