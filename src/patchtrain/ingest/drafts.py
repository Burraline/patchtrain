"""Turns scanner report items into findings, for every parser (design 5.1).

A parser reads its format, then hands plain values to `make_drafts`. The
rules for which items to keep, how to name advisories, and how packages are
extracted live here once.
"""

from collections.abc import Iterable
from typing import NamedTuple

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.ingest import rpm_output

TITLE_MAX = 300
CVSS_MIN = 0.0
CVSS_MAX = 10.0


class Draft(NamedTuple):
    """A finding before its asset is known (the host tags come first)."""

    advisory_id: str
    cve_id: str | None
    plugin_id: str
    title: str | None
    cvss_score: float | None
    package: rpm_output.RpmPackage | None = None


def parse_score(value: str | None) -> float | None:
    """Returns a CVSS score in range, or None if absent or invalid."""
    if value is None or not value.strip():
        return None
    try:
        score = float(value)
    except ValueError:
        return None
    return score if CVSS_MIN <= score <= CVSS_MAX else None


def make_drafts(
    *,
    plugin_id: str,
    severity: int,
    cves: Iterable[str],
    cvss_v3: float | None,
    cvss_v2: float | None,
    title: str | None,
    plugin_output: str | None,
) -> tuple[list[Draft], bool]:
    """Turns one report item into drafts.

    Items with severity 0 and no CVE are informational and dropped. CVSS v3
    is preferred over v2. Items that name no CVE get a `NESSUS-<plugin>`
    advisory so they are never lost.

    Args:
        plugin_id: The scanner's plugin ID.
        severity: The scanner's severity; 0 is informational.
        cves: The CVE IDs the item names; malformed ones are ignored.
        cvss_v3: The CVSS v3 base score, if any.
        cvss_v2: The CVSS v2 base score, if any.
        title: The item's title, cut to `TITLE_MAX`.
        plugin_output: The item's output text, read for RPM packages.

    Returns:
        The drafts, and whether the item was skipped as informational.
    """
    valid = [cve for cve in cves if identity.CVE_ID.fullmatch(cve)]
    if severity == 0 and not valid:
        return [], True
    cvss = cvss_v3 if cvss_v3 is not None else cvss_v2
    short_title = (title or "").strip()[:TITLE_MAX] or None
    advisories: list[tuple[str, str | None]] = [(c, c) for c in valid] or [
        (f"NESSUS-{plugin_id}", None)
    ]
    packages: tuple[rpm_output.RpmPackage | None, ...] = rpm_output.extract(
        plugin_output
    ) or (None,)
    return [
        Draft(advisory_id, cve_id, plugin_id, short_title, cvss, package)
        for advisory_id, cve_id in advisories
        for package in packages
    ], False


def bind(asset_id: str, draft: Draft) -> records.FindingRecord:
    """Builds the finding for a draft, using its package when it has one."""
    package = draft.package
    return records.FindingRecord(
        asset_id=asset_id,
        advisory_id=draft.advisory_id,
        cve_id=draft.cve_id,
        package_key=package.name if package else draft.plugin_id,
        raw_plugin_id=draft.plugin_id,
        title=draft.title,
        cvss_score=draft.cvss_score,
        arch=package.arch if package else "",
        package_slot=package.package_slot if package else "",
        package_name=package.name if package else None,
        installed_version=package.installed_version if package else None,
        scanner_fixed_ver=package.fixed_version if package else None,
        is_running_kernel=package.is_running_kernel if package else False,
        # shortcut: every extracted package is RPM until the extractor is
        # limited to RPM plugin families; add the ecosystem there for DEB.
        package_ecosystem=enums.PackageEcosystem.RPM if package else None,
    )
