"""The end-of-life status of an app's own Java (V4-D29 to V4-D31).

The level and vendor come from the project's build files (V4-D29, V4-D30);
when no file names the vendor, the fleet rules' `java_vendors` may, and
otherwise every vendor's date is shown as a range and the earliest one
counts. The result is a line for the report and, when the Java has ended,
a note beside each of the asset's findings. It never changes a class,
lifecycle, tier, queue or SLA (UE-D4). Pure: the dates are passed in.
"""

import dataclasses
import datetime
from collections.abc import Mapping
from typing import Final

from patchtrain.domain import enums
from patchtrain.domain import records

_V = enums.JavaVendor

VENDOR_NAMES: Final = {
    _V.TEMURIN: "Temurin",
    _V.CORRETTO: "Corretto",
    _V.REDHAT: "Red Hat",
    _V.ORACLE: "Oracle",
}
"""How the report names each vendor."""


@dataclasses.dataclass(frozen=True)
class Status:
    """The line for one asset's Java.

    Attributes:
        text: The line, such as `java 8 (Red Hat: ended 2026-11-30)`.
        ended: True when the Java's support has ended by the given day (for
            an unknown vendor, the earliest vendor's).
    """

    text: str
    ended: bool


def status(
    runtime: records.JavaRuntime,
    vendor: enums.JavaVendor | None,
    dates: Mapping[enums.JavaVendor, Mapping[str, records.ReleaseSupport]],
    today: datetime.date,
) -> Status | None:
    """Says where an asset's Java stands, and when that was read.

    A stored reading's day ends the line (`; build files read 2026-12-20`),
    so a reading a later ingest did not renew shows its age.

    Args:
        runtime: What the build files say.
        vendor: As `_status`.
        dates: As `_status`.
        today: As `_status`.

    Returns:
        As `_status`, with the day added.
    """
    found = _status(runtime, vendor, dates, today)
    if found is None or runtime.read_on is None:
        return found
    return Status(
        f"{found.text}; build files read {runtime.read_on}", found.ended
    )


def _status(
    runtime: records.JavaRuntime,
    vendor: enums.JavaVendor | None,
    dates: Mapping[enums.JavaVendor, Mapping[str, records.ReleaseSupport]],
    today: datetime.date,
) -> Status | None:
    """Says where an asset's Java stands.

    Args:
        runtime: What the build files say.
        vendor: The vendor to use: the build files', else the fleet rules',
            else None.
        dates: Each synced vendor's releases, by cycle (`8`, `17`).
        today: The day the run is for.

    Returns:
        The line, or None when the build files state no single level.
    """
    level = runtime.level
    if level is None:
        return None
    if vendor is not None:
        name = VENDOR_NAMES[vendor]
        support = dates.get(vendor, {}).get(level)
        if vendor not in dates:
            return Status(
                f"java {level} ({name}; end-of-life dates not synced)", False
            )
        if support is None or support.eol is None:
            return Status(f"java {level} ({name}: no end date listed)", False)
        extended = (
            f", extended support to {support.extended_support_end}"
            if support.extended_support_end is not None
            else ""
        )
        if support.eol <= today:
            return Status(
                f"java {level} ({name}: ended {support.eol}{extended})", True
            )
        return Status(
            f"java {level} ({name}: supported to {support.eol}{extended})",
            False,
        )
    ends = sorted(
        (support.eol, VENDOR_NAMES[each])
        for each, releases in dates.items()
        if (support := releases.get(level)) is not None
        and support.eol is not None
    )
    if not ends:
        return Status(
            f"java {level}, vendor not detected; end-of-life dates not"
            " synced",
            False,
        )
    first, last = ends[0], ends[-1]
    span = (
        f"support ends {first[0]} ({first[1]})"
        if len(ends) == 1
        else f"support ends between {first[0]} ({first[1]}) and {last[0]}"
        f" ({last[1]})"
    )
    return Status(
        f"java {level}, vendor not detected: {span}", first[0] <= today
    )


def vendor_for(
    runtime: records.JavaRuntime,
    asset_id: str,
    owner: str | None,
    by_asset: Mapping[str, enums.JavaVendor],
    by_team: Mapping[str, enums.JavaVendor],
) -> enums.JavaVendor | None:
    """Picks the vendor: the asset's setting, else detected, else the team's.

    An asset's own `java_vendors` entry wins over a vendor read from its
    build files, so a mislabelled base image can be corrected (a
    choice made without the owner, which the owner may reverse); a team's
    entry is only a fallback.

    Args:
        runtime: What the build files say.
        asset_id: The asset.
        owner: The asset's owning team, or None.
        by_asset: The fleet rules' `java_vendors.assets`.
        by_team: The fleet rules' `java_vendors.teams`.

    Returns:
        The vendor, or None when nothing names one.
    """
    if asset_id in by_asset:
        return by_asset[asset_id]
    if runtime.vendor is not None:
        return runtime.vendor
    return by_team.get(owner) if owner is not None else None
