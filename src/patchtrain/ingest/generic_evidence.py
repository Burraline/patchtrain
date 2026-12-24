"""OS and package-ecosystem evidence in a generic CSV (DI-D2, DI-D5, DI-D6).

The `os` and `os_release` columns give a host its OS text and, for a family
Patchtrain reads, its branch. Windows, macOS and any other family get the
text but no branch, so an OS package finding on them is `UNKNOWN` with the
"OS not recognised" reason; a product finding keeps its own reason.

A finding gets a package ecosystem only on evidence (DI-D6): the `ecosystem`
column, or an RPM dist tag in the installed version on a host of the matching
OS release. A product name alone is never evidence, so `jackson-databind`
stays a `product` finding unless a column or a dist tag says otherwise.
"""

import re

from patchtrain.domain import enums
from patchtrain.ingest import common
from patchtrain.ingest import os_branch

MAX_OS = 100
"""The longest OS text kept, `os` and `os_release` together."""

ECOSYSTEMS: tuple[str, ...] = tuple(
    e.value
    for e in enums.PackageEcosystem
    if e != enums.PackageEcosystem.APPLIANCE
)
"""The values the `ecosystem` column accepts, compared without case."""

# Family names a CSV source may write, read as the family `from_family`
# takes. Compared lower-cased with runs of white space made one space. Only
# these are read; any other name is kept as text and never guessed.
_FAMILIES = {
    "rhel": "redhat",
    "red hat": "redhat",
    "red hat enterprise linux": "redhat",
    "rocky linux": "rocky",
    "almalinux": "alma",
    "alma linux": "alma",
    "amazon linux": "amazon",
}
_SPACES = re.compile(r"\s+")
# A dist tag ends the release part of an RPM version (`1.1.1k-12.el9_3`).
_EL_TAG = re.compile(r"\.el([0-9]+)(?![0-9])")
_AMAZON_TAG = re.compile(r"\.amzn(2023|2)(?![0-9])")
_EL_FAMILIES = frozenset(
    {enums.OsFamily.RHEL, enums.OsFamily.ROCKY, enums.OsFamily.ALMA}
)


def operating_system(
    family: str | None, release: str | None, number: int
) -> tuple[str, os_branch.OsBranch | None] | None:
    """Reads a row's `os` and `os_release` cells (DI-D5).

    Args:
        family: The `os` cell, stripped, or None.
        release: The `os_release` cell, stripped, or None.
        number: The row's line number, for the message.

    Returns:
        The OS text (`family release`) and its branch, None for a family or
        release that is not read; or None when the row gives no `os`. A
        release with no family is not used.

    Raises:
        ScanParseError: The text is over `MAX_OS` characters or has a
            character that does not print. The value is never echoed.
    """
    if family is None:
        return None
    joined = f"{family} {release}" if release else family
    if (
        common.bounded_text(joined, MAX_OS) != joined
        or not joined.isprintable()
    ):
        raise common.ScanParseError(f"row {number} has an unusable OS")
    name = _SPACES.sub(" ", family.lower())
    branch = os_branch.from_family(
        _FAMILIES.get(name, name), release
    ) or os_branch.normalize(joined)
    return joined, branch


def ecosystem(cell: str | None, number: int) -> enums.PackageEcosystem | None:
    """Reads a row's `ecosystem` cell (DI-D2, DI-D6).

    Args:
        cell: The cell, stripped, or None.
        number: The row's line number, for the message.

    Returns:
        The ecosystem the cell names, or None for an empty cell.

    Raises:
        ScanParseError: The cell names no accepted ecosystem; the message
            lists the accepted values and never echoes the cell.
    """
    if cell is None:
        return None
    value = cell.lower()
    if value not in ECOSYSTEMS:
        raise common.ScanParseError(
            f"row {number} has an unknown ecosystem; accepted: "
            + ", ".join(ECOSYSTEMS)
        )
    return enums.PackageEcosystem(value)


def from_dist_tag(
    version: str, branch: os_branch.OsBranch | None
) -> enums.PackageEcosystem | None:
    """Says whether a version's RPM dist tag matches the host's release.

    Args:
        version: The installed version, such as `1.1.1k-12.el9_3`.
        branch: The host's OS branch, or None.

    Returns:
        `rpm` when the release part (after the last `-`) carries `.elN` on a
        Red Hat, Rocky or Alma host of major N, or `.amzn2` or `.amzn2023`
        on that Amazon Linux release; otherwise None.
    """
    if branch is None or "-" not in version:
        return None
    release = version.rsplit("-", 1)[1]
    if branch.family in _EL_FAMILIES:
        tag = _EL_TAG.search(release)
        matches = tag is not None and int(tag.group(1)) == branch.major
    elif branch.family == enums.OsFamily.AMAZON:
        tag = _AMAZON_TAG.search(release)
        matches = tag is not None and int(tag.group(1)) == branch.major
    else:
        matches = False
    return enums.PackageEcosystem.RPM if matches else None
