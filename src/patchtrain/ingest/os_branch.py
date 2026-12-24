"""Normalizes scanner OS strings to a release branch such as `rhel-8`.

Only Red Hat Enterprise Linux, its two main rebuilds (Rocky Linux,
AlmaLinux) and Ubuntu are recognized in scanner OS text. Anything else
returns None, never a guess. CentOS, Oracle Linux, and SUSE wait for v0.2
(design section 5.2). `from_family` reads the same Red Hat three, Amazon
Linux, Debian, Alpine and Ubuntu from a structured family and release, as a
Trivy report gives them.
"""

import dataclasses
import re

from patchtrain.domain import enums

_FLAGS = re.IGNORECASE
# The OS name, optional edition words and "release", then the major number.
_RULES: tuple[tuple[enums.OsFamily, re.Pattern[str]], ...] = (
    (
        enums.OsFamily.RHEL,
        re.compile(
            r"red\s*hat\s+enterprise\s+linux"
            r"(?:\s+(?:server|workstation|client|computenode|for\s+\w+))*"
            r"(?:\s+release)?\s+(\d+)",
            _FLAGS,
        ),
    ),
    (
        enums.OsFamily.ROCKY,
        re.compile(r"rocky\s*linux(?:\s+release)?\s+(\d+)", _FLAGS),
    ),
    (
        enums.OsFamily.ALMA,
        re.compile(r"alma\s*linux(?:\s+release)?\s+(\d+)", _FLAGS),
    ),
)


# Nessus names an Ubuntu host `Ubuntu 22.04.4 LTS` or `Linux Kernel 5.15.0-91-
# generic on Ubuntu 22.04`. The name starts the line or follows
# "on", and a release must follow it, so a kernel number is never read as
# one. A derivative that is "based on Ubuntu" is refused in `_based_on`.
# The release must end there: `22.04-rc` or `22.04+dev` is not 22.04. Only
# the month is checked (04 or 10); the year is not, so `99.04` is read.
_UBUNTU_TEXT = re.compile(
    r"(?:^|\bon\s+)ubuntu(?:\s+linux)?\s+"
    r"([1-9][0-9]\.(?:04|10)(?:\.[0-9]{1,2})?)(?![\w.+~-])",
    _FLAGS,
)


@dataclasses.dataclass(frozen=True)
class OsBranch:
    """A recognized OS release.

    Attributes:
        family: The OS family.
        major: Major release number.
        branch: Normalized name such as `rhel-8` or `rocky-9`.
        is_derivative_approx: True for rebuilds that use Red Hat data as an
            approximation.
    """

    family: enums.OsFamily
    major: int
    branch: str
    is_derivative_approx: bool


_FAMILIES: dict[str, enums.OsFamily] = {
    "redhat": enums.OsFamily.RHEL,
    "rocky": enums.OsFamily.ROCKY,
    "alma": enums.OsFamily.ALMA,
}
_MAJOR = re.compile(r"[1-9][0-9]{0,2}(?=\.|$)")
# Trivy writes the Amazon Linux release as exactly `2` or `2023`. Amazon Linux
# AMI ("AMI release 2018.03") is end of life and is not recognised.
_AMAZON_RELEASES = {"2": 2, "2023": 2023}
# Trivy writes Debian's `/etc/debian_version` (`12.7`) and Alpine's
# `/etc/alpine-release` (`3.20.3`). A testing or unstable name (`trixie/sid`)
# and an Alpine pre-release (`3.21.0_alpha20240807`) are not recognised.
_DEBIAN_RELEASE = re.compile(r"([1-9][0-9]?)(?:\.[0-9]{1,3}){0,2}")
_ALPINE_RELEASE = re.compile(r"3\.(0|[1-9][0-9]{0,2})(?:\.[0-9]{1,3})?")
# Trivy writes Ubuntu's release as `/etc/os-release` `VERSION_ID` does
# (`22.04`); a point release (`22.04.4`) keeps its year and month. Releases
# come out in April and October.
_UBUNTU_RELEASE = re.compile(r"([1-9][0-9])\.(04|10)(?:\.[0-9]{1,2})?")


def _debian(release: str) -> OsBranch | None:
    found = _DEBIAN_RELEASE.fullmatch(release)
    if found is None:
        return None
    major = int(found.group(1))
    return OsBranch(enums.OsFamily.DEBIAN, major, f"debian-{major}", False)


def _alpine(release: str) -> OsBranch | None:
    found = _ALPINE_RELEASE.fullmatch(release)
    if found is None:
        return None
    return OsBranch(
        enums.OsFamily.ALPINE, 3, f"alpine-3.{int(found.group(1))}", False
    )


def _ubuntu(release: str) -> OsBranch | None:
    found = _UBUNTU_RELEASE.fullmatch(release)
    if found is None:
        return None
    year, month = found.groups()
    return OsBranch(
        enums.OsFamily.UBUNTU, int(year), f"ubuntu-{year}.{month}", False
    )


_OWN_SOURCES = {"debian": _debian, "alpine": _alpine, "ubuntu": _ubuntu}


def from_family(family: str | None, release: str | None) -> OsBranch | None:
    """Returns the OS branch for a structured family and release, or None.

    Args:
        family: The family as Trivy writes it (`redhat`, `rocky`, `alma`,
            `amazon`, `debian`, `alpine`, `ubuntu`). Any other family, such
            as `centos` or `oracle`, gives None: those are not recognized
            yet, and are never guessed.
        release: The release, such as `9.4` or `9`. The major number is the
            part before the first dot, and it must be plain ASCII digits.
            For `amazon` it must be exactly `2` or `2023`; for `debian`
            digits only (`12.7`); for `alpine` `3.N` or `3.N.P`; for
            `ubuntu` `YY.04` or `YY.10`, with an optional point release.

    Returns:
        The branch (`rhel-9`, `debian-12`, `alpine-3.20`, `ubuntu-22.04`),
        or None when the family or the release is not recognized.
    """
    own = _OWN_SOURCES.get((family or "").strip().lower())
    if own is not None:
        return own((release or "").strip())
    if (family or "").strip().lower() == "amazon":
        major = _AMAZON_RELEASES.get((release or "").strip())
        if major is None:
            return None
        return OsBranch(enums.OsFamily.AMAZON, major, f"amazon-{major}", False)
    known = _FAMILIES.get((family or "").strip().lower())
    found = _MAJOR.match((release or "").strip())
    if known is None or found is None:
        return None
    major = int(found.group(0))
    return OsBranch(
        family=known,
        major=major,
        branch=f"{known.value}-{major}",
        is_derivative_approx=known != enums.OsFamily.RHEL,
    )


def _based_on(text: str) -> bool:
    """Returns True for a derivative that names Ubuntu as its base."""
    return re.search(r"based\s+on\s+ubuntu", text, _FLAGS) is not None


def normalize(operating_system: str | None) -> OsBranch | None:
    """Returns the OS branch for a scanner OS string, or None.

    Args:
        operating_system: The scanner's description, for example
            `Linux Kernel 4.18.0 on Red Hat Enterprise Linux release 8`.
            Only the first line is read.

    Returns:
        The branch (family, major version and branch name), or None when the
        text names no family this tool reads or is ambiguous.
    """
    if not operating_system or not operating_system.strip():
        return None
    first_line = operating_system.strip().splitlines()[0]
    ubuntu = _UBUNTU_TEXT.search(first_line)
    if ubuntu is not None and not _based_on(first_line):
        # A line that also names a Red Hat family is not guessed at.
        if any(pattern.search(first_line) for _, pattern in _RULES):
            return None
        return _ubuntu(ubuntu.group(1))
    for family, pattern in _RULES:
        match = pattern.search(first_line)
        if match:
            major = int(match.group(1))
            return OsBranch(
                family=family,
                major=major,
                branch=f"{family.value}-{major}",
                is_derivative_approx=family != enums.OsFamily.RHEL,
            )
    return None
