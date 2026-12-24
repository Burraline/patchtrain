"""Parsing of RPM package strings into name, EVR, and architecture.

Lives in `domain` because both `policy` (version comparison) and `ingest`
(plugin output extraction) need it, and siblings may not import each other.
"""

import dataclasses
import re

ARCHES = frozenset(
    {
        "x86_64",
        "i386",
        "i486",
        "i586",
        "i686",
        "noarch",
        "src",
        "aarch64",
        "ppc",
        "ppc64",
        "ppc64le",
        "s390",
        "s390x",
        "armv7hl",
        "armv6hl",
    }
)
_EPOCH = re.compile(r"^(\d+):(.*)$")


@dataclasses.dataclass(frozen=True)
class Evr:
    """An RPM epoch, version, and release.

    Attributes:
        epoch: Epoch number; 0 when none is given.
        version: Upstream version.
        release: Packager release, or None when not given.
    """

    epoch: int
    version: str
    release: str | None


@dataclasses.dataclass(frozen=True)
class Nevra:
    """A parsed package name with its EVR and architecture."""

    name: str
    evr: Evr
    arch: str


def parse_evr(text: str) -> Evr:
    """Parses `[epoch:]version[-release]`.

    Args:
        text: The epoch, version and release as one string.

    Returns:
        The parsed `Evr`; the epoch is 0 when absent and the release `None`.

    Raises:
        ValueError: The text is empty or has an empty version.
    """
    text = text.strip()
    epoch = 0
    match = _EPOCH.match(text)
    if match:
        epoch, text = int(match.group(1)), match.group(2)
    version, separator, release = text.rpartition("-")
    if not separator:
        version, release = text, ""
    if not version:
        raise ValueError("empty version")
    return Evr(epoch, version, release or None)


def parse_nevra(text: str) -> Nevra:
    """Parses `name-[epoch:]version-release.arch`.

    Example: `openssl-libs-1:1.1.1k-9.el8_7.x86_64`.

    Args:
        text: A full NEVRA string.

    Returns:
        The parsed `Nevra`.

    Raises:
        ValueError: The text is not a full NEVRA.
    """
    body, _, arch = text.strip().rpartition(".")
    if arch not in ARCHES or not body:
        raise ValueError("not a NEVRA: unknown or missing architecture")
    rest, _, release = body.rpartition("-")
    name, _, version = rest.rpartition("-")
    if not release or not version or not name:
        raise ValueError("not a NEVRA: missing name, version, or release")
    evr = parse_evr(f"{version}-{release}")
    return Nevra(name, evr, arch)


def parse_package(text: str) -> Nevra:
    """Parses `name-[epoch:]version-release[.arch]`, arch being optional.

    Scanners print some packages without an architecture, for example
    `kernel-4.18.0-477.el8`. The architecture is then an empty string.

    Args:
        text: A package string, with or without an architecture.

    Returns:
        The parsed `Nevra`.

    Raises:
        ValueError: The text has no name, version, and release.
    """
    try:
        return parse_nevra(text)
    except ValueError:
        pass
    rest, _, release = text.strip().rpartition("-")
    name, _, version = rest.rpartition("-")
    if not release or not version or not name:
        raise ValueError("not a package: missing name, version, or release")
    return Nevra(name, parse_evr(f"{version}-{release}"), "")
