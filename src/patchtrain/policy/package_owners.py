"""What a package must be changed through, from where it was found.

A module compiled into a program (V4-D82) changes only with a new
release of the program, and a package bundled inside another package
(V4-D83) changes only with a new release of that package. The plan
groups such packages under their owner, with one step and its reason,
and asks for no lockfile for them (V4-D86). Decision 0033.
"""

import dataclasses
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, Final

from patchtrain.domain import records

PROGRAM: Final = "program"
BUNDLED: Final = "bundled"

_LANGUAGES: Final = {"gobinary": "Go", "rustbinary": "Rust"}
"""The scanner types of a compiled program, and its language."""

_TOOLCHAIN: Final = {"gobinary": "stdlib"}
"""The name a program's scan gives its toolchain: Go's standard library
is the Go version the program was built with."""

_VENDORED: Final = re.compile(
    r"(?:^|/)site-packages/([A-Za-z0-9_.-]+)/_vendor/"
)
"""A Python package's own copy of another, such as pip's setuptools under
`site-packages/pip/_vendor/`."""

_NESTED: Final = re.compile(
    r"(?:^|/)(?:usr/|usr/local/|opt/homebrew/|\.nvm/versions/node/[^/]+/)"
    r"lib/node_modules/((?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+)"
    r"/node_modules/"
)
"""An npm package inside the own `node_modules` of a package installed
globally, such as npm's `cross-spawn` under
`usr/local/lib/node_modules/npm/node_modules/`. A global install is one
under npm's usual prefixes: `usr/`, `usr/local/`, `opt/homebrew/` or an
nvm version's folder; an application's own `lib` folder is not one. A
package nested in an application's `node_modules` is not bundled: npm
nests it when versions conflict, and the application's lockfile or
overrides change it."""


@dataclasses.dataclass(frozen=True, order=True)
class Owner:
    """What a package is changed through.

    Attributes:
        kind: `program` or `bundled`.
        name: The program's path, or the bundling package's name.
        language: For a program, `Go` or `Rust`; else empty.
        scanner_type: The scanner's type of what it read (`gobinary`).
        path: Where the owner is: the program's path, or the bundling
            package's folder, such as `usr/lib/python3/site-packages/pip`.
            Two copies of one package in different folders are two
            owners.
    """

    kind: str
    name: str
    language: str = ""
    scanner_type: str = ""
    path: str = ""


def owner_of(location: records.PackageLocation) -> Owner | None:
    """What a package found at one place is changed through.

    Args:
        location: Where the scanner found it.

    Returns:
        The program it is compiled into, the package it is bundled in, or
        None when changing its version changes it.
    """
    if location.kind in _LANGUAGES:
        return Owner(
            PROGRAM,
            location.target,
            _LANGUAGES[location.kind],
            location.kind,
            location.target,
        )
    for pattern in (_VENDORED, _NESTED):
        found = list(pattern.finditer(location.path))
        if found:
            # The outermost folder owns the copy a person can upgrade.
            first = found[0]
            return Owner(
                BUNDLED, first.group(1), path=location.path[: first.end(1)]
            )
    return None


def owners(
    locations: Iterable[records.PackageLocation],
) -> tuple[list[Owner], bool]:
    """What a package is changed through, over all its places.

    Args:
        locations: Where the scanner found it.

    Returns:
        Its owners, sorted, once each, and whether changing its version
        alone changes it somewhere: true when any place has no owner, or
        when no place is known.
    """
    places = list(locations)
    found = [owner_of(place) for place in places]
    kept = sorted({owner for owner in found if owner is not None})
    return kept, not places or any(owner is None for owner in found)


def _needed(
    package: Mapping[str, Any], scanner_type: str, text: Callable[[str], str]
) -> str:
    """How a step names one package its owner's release must hold."""
    minimum = text(package["minimum"])
    if _TOOLCHAIN.get(scanner_type) == package["name"]:
        return f"Go {minimum.removeprefix("v")} or later"
    return f"`{text(package["name"])}` {minimum} or later"


def named(entry: Mapping[str, Any], text: Callable[[str], str] = str) -> str:
    """How a step names its owner: a program by its path, a bundling
    package by its name and folder, so two copies stay apart.

    Args:
        entry: One `owners` or `owner_steps` entry.
        text: Applied to the scanned name and path.

    Returns:
        Such as `` `pip` at `usr/lib/python3/site-packages/pip` ``.
    """
    name = f"`{text(entry["owner"])}`"
    path = entry.get("path", "")
    if entry["kind"] == PROGRAM or not path:
        return name
    return f"{name} at `{text(path)}`"


def describe(
    entry: Mapping[str, Any], text: Callable[[str], str] = str
) -> tuple[str, str]:
    """An owner's step and why, as `owner_steps` and the brief give them.

    Args:
        entry: One `owner_steps` entry.
        text: Applied to each scanned name and version, such as the
            brief's cut to printable text.

    Returns:
        The step, and why it is the way to change these packages.
    """
    owner = text(entry["owner"])
    scanner_type = entry["type"]
    # Two installed versions of one module with one minimum name it once.
    fixed = list(
        dict.fromkeys(
            _needed(p, scanner_type, text)
            for p in entry["packages"]
            if p["minimum"]
        )
    )
    open_ = [p for p in entry["packages"] if not p["minimum"]]
    if entry["kind"] == PROGRAM:
        step = f"Get a release of `{owner}` built with " + (
            ", ".join(fixed) + "." if fixed else "fixed versions."
        )
        why = (
            f"These packages are compiled into `{owner}`, a"
            f" {_LANGUAGES.get(scanner_type, "compiled")} program, so changing"
            " them in the image changes nothing: only a release built with the"
            " fixed versions does."
        )
    else:
        step = f"Upgrade {named(entry, text)} to a release that bundles " + (
            ", ".join(fixed) if fixed else "fixed versions"
        )
        step += (
            f". Which release of `{owner}` does is not known to Patchtrain,"
            " so none is named."
        )
        why = (
            f"`{owner}` carries its own copy of these packages, so upgrading"
            " them on their own does not change that copy."
        )
    if open_:
        # Each says why it has no target: no release fixes it, or an input
        # such as the OSV data is missing.
        step += (
            " No target for "
            + "; ".join(
                f"`{text(p["name"])}` {text(p["installed_version"] or "")}"
                f" ({text(p["reason"] or "no target")})"
                for p in open_
            )
            + "."
        )
    for p in entry["packages"]:
        # A finding the minimum does not clear is named beside it, never
        # in its place (V4-D80).
        for note in p.get("not_cleared", ()):
            step += (
                f" Not cleared: {text(note["advisory"])} of"
                f" `{text(p["name"])}` {text(p["installed_version"] or "")}"
                f" ({text(note["reason"])})."
            )
    return step, why


def owner_steps(packages: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Groups an asset's packages under what they are changed through.

    Args:
        packages: The asset's package entries, each with `owners`.

    Returns:
        One entry per owner, sorted: `kind`, `owner`, `type`, `path`,
        `packages`
        (each with `name`, `installed_version`, `minimum` and `reason`),
        `step` and `why`. A package with no target is listed with a null
        `minimum` and its target reason, and the step names it with
        that reason.
    """
    grouped: dict[Owner, list[Mapping[str, Any]]] = {}
    for package in packages:
        for item in package.get("owners", ()):
            owner = Owner(
                item["kind"],
                item["owner"],
                item["language"],
                item["type"],
                item.get("path", ""),
            )
            grouped.setdefault(owner, []).append(package)
    return [
        _owner_step(owner, members)
        for owner, members in sorted(grouped.items())
    ]


def _owner_step(
    owner: Owner, members: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """One owner's entry for `owner_steps`."""
    members = sorted(
        members, key=lambda p: (p["name"], p["installed_version"] or "")
    )
    entry: dict[str, Any] = {
        "kind": owner.kind,
        "owner": owner.name,
        "type": owner.scanner_type,
        "path": owner.path,
        "packages": [
            {
                "name": p["name"],
                "installed_version": p["installed_version"],
                "minimum": p["target"],
                "reason": p["target_reason"],
                "not_cleared": list(p.get("not_cleared", ())),
            }
            for p in members
        ],
    }
    entry["step"], entry["why"] = describe(entry)
    return entry
