"""Extracts RPM packages from free-text Nessus plugin output (design 5.1).

Red Hat family local-check plugins print lines such as:

    Remote package installed : openssl-1.1.1k-9.el8.x86_64
    Should be                : openssl-1.1.1k-12.el8.x86_64

A `Should be` line belongs to the closest preceding `Remote package
installed` line. Kernel plugins may add a `Running kernel : <version-release>`
line, which marks the matching installed kernel. Lines that do not match are
ignored, so unparseable output yields no packages rather than an error.
"""

import dataclasses
import re
from collections.abc import Iterator

from patchtrain.domain import nevra

# Multi-install packages: each installed kernel is its own finding (4.2,
# V1B-D41). dnf installs these side by side (`installonlypkgs`: the packages
# that provide `installonlypkg(kernel)` or `installonlypkg(kernel-module)`),
# up to `installonly_limit` (default 3). The set is read from the RHEL 9 kernel
# spec (CentOS Stream 9, checked 2026-11-28): the kernel, its -core, -devel and
# -debuginfo parts, the -modules family, and the same parts of each variant.
# The RHEL 8, 9 and 10 specs (CentOS Stream c8s, c9s and c10s, checked
# 2026-12-06; owner 2026-12-06) add -uki-virt-addons, the
# per-architecture debuginfo-common package, and RHEL 8's realtime -kvm
# modules. There is no `kernel-uki-virt-modules` package in any of them.
# `kernel-headers`, `kernel-tools`, `kernel-doc` and similar have no such
# provide: one version is installed at a time, so they get no slot.
_KERNEL_VARIANTS = (
    "kernel",
    "kernel-debug",
    "kernel-rt",
    "kernel-rt-debug",
    "kernel-64k",
    "kernel-64k-debug",
    "kernel-zfcpdump",
)
_KERNEL_PARTS = (
    "",
    "-core",
    "-devel",
    "-debuginfo",
    "-modules",
    "-modules-core",
    "-modules-extra",
    "-modules-internal",
    "-modules-partner",
    "-uki-virt",
    "-uki-virt-addons",
)
# The architectures RHEL builds a kernel for.
_KERNEL_ARCHES = ("x86_64", "aarch64", "ppc64le", "s390x")
_OTHER_SLOTTED = (
    # RHEL 8 builds realtime as its own `kernel-rt` source package.
    "kernel-rt-kvm",
    "kernel-rt-debug-kvm",
    "kernel-rt-debuginfo-common-x86_64",
    *(f"kernel-debuginfo-common-{arch}" for arch in _KERNEL_ARCHES),
)
SLOTTED_PACKAGES = frozenset(
    variant + part for variant in _KERNEL_VARIANTS for part in _KERNEL_PARTS
) | frozenset(_OTHER_SLOTTED)

_INSTALLED = re.compile(
    r"^\s*Remote package installed\s*:\s*(\S+)\s*$", re.IGNORECASE
)
_SHOULD_BE = re.compile(r"^\s*Should be\s*:\s*(\S+)\s*$", re.IGNORECASE)
_RUNNING = re.compile(
    r"^\s*Running kernel(?:\s+level)?\s*:\s*(\S+)\s*$", re.IGNORECASE
)

# Debian and Ubuntu version markers; RPM releases do not carry them.
DEB_MARKER = re.compile(r"[+~]deb\d+(?:u\d+)?|ubuntu\d", re.IGNORECASE)
"""Matches a Debian or Ubuntu marker in a version or release."""


@dataclasses.dataclass(frozen=True)
class RpmPackage:
    """One installed package reported by a plugin.

    Attributes:
        name: Package name.
        arch: Architecture, or an empty string when the output has none.
        installed_version: `[epoch:]version-release` as installed.
        fixed_version: The `Should be` value, or None.
        package_slot: `version-release` for multi-install packages, else "".
        is_running_kernel: True when the output names this kernel as running.
    """

    name: str
    arch: str
    installed_version: str
    fixed_version: str | None
    package_slot: str
    is_running_kernel: bool


def _evr_text(evr: nevra.Evr) -> str:
    """Formats an EVR as `[epoch:]version[-release]`; epoch 0 is omitted."""
    text = (
        evr.version if evr.release is None else f"{evr.version}-{evr.release}"
    )
    return f"{evr.epoch}:{text}" if evr.epoch else text


def _release_text(evr: nevra.Evr) -> str:
    """Formats `version-release` without the epoch."""
    return _evr_text(dataclasses.replace(evr, epoch=0))


def _parse(value: str) -> nevra.Nevra | None:
    """Parses a package string, returning None when it is not one.

    Args:
        value: A package string from one plugin output line.

    Returns:
        The parsed package, or None when the text is not a package or its
        version or release carries a Debian or Ubuntu marker (`+debN`,
        `+debNuM`, `~debNuM`, `ubuntuN`). A dash joined dpkg string such as
        `openssl-1.1.1n-0+deb11u3` would otherwise parse as an RPM
        (V1B-D35). The marker is looked for in the version and
        release only, so a package whose name happens to contain marker-like
        text, such as `ubuntu1pkg`, is still an RPM.

        shortcut: only these marker families are refused. Other
        dash-joined non-RPM text still parses; gate on the plugin family
        when a real export shows one.
    """
    try:
        package = nevra.parse_package(value)
    except ValueError:
        return None
    if DEB_MARKER.search(_release_text(package.evr)):
        return None
    return package


def _running_release(value: str) -> str | None:
    """Returns the `version-release` of a `Running kernel` value, or None."""
    head, _, tail = value.rpartition(".")
    if tail in nevra.ARCHES and head:
        value = head
    try:
        return _release_text(nevra.parse_evr(value.removeprefix("kernel-")))
    except ValueError:
        return None


def _pairs(text: str) -> Iterator[tuple[nevra.Nevra, nevra.Nevra | None]]:
    """Yields each installed package with its `Should be` package, if any."""
    current: nevra.Nevra | None = None
    fixed: nevra.Nevra | None = None
    for line in text.splitlines():
        installed = _INSTALLED.match(line)
        if installed:
            if current is not None:
                yield current, fixed
            current, fixed = _parse(installed.group(1)), None
            continue
        should = _SHOULD_BE.match(line)
        if should and current is not None and fixed is None:
            candidate = _parse(should.group(1))
            if candidate is not None and candidate.name == current.name:
                fixed = candidate
    if current is not None:
        yield current, fixed


def extract(plugin_output: str | None) -> tuple[RpmPackage, ...]:
    """Extracts the packages named in `plugin_output`.

    Args:
        plugin_output: The free text of one report item, or None.

    Returns:
        Distinct packages in output order; empty when none can be parsed. A
        package repeated with the same name, architecture, and slot is kept
        once.
    """
    if not plugin_output:
        return ()
    running = next(
        (
            release
            for release in (
                _running_release(m.group(1))
                for m in map(_RUNNING.match, plugin_output.splitlines())
                if m
            )
            if release
        ),
        None,
    )
    found: dict[tuple[str, str, str], RpmPackage] = {}
    for installed, fixed in _pairs(plugin_output):
        release = _release_text(installed.evr)
        slot = release if installed.name in SLOTTED_PACKAGES else ""
        key = (installed.name, installed.arch, slot)
        if key in found:
            continue
        found[key] = RpmPackage(
            name=installed.name,
            arch=installed.arch,
            installed_version=_evr_text(installed.evr),
            fixed_version=_evr_text(fixed.evr) if fixed else None,
            package_slot=slot,
            is_running_kernel=(
                running is not None
                and installed.name in SLOTTED_PACKAGES
                and release == running
            ),
        )
    return tuple(found.values())
