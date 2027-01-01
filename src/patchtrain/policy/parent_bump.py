"""The direct parent version that brings in a package target (V4-D11).

A team often cannot set a transitive npm package's version: `qs` comes
in through `express`, so the action is a new `express`. This reads each
`express` version's own range for `qs` from the registry snapshot (ADR
0028, accepted by the owner 2026-12-20) and finds the lowest later
version whose range npm would resolve to the package target or higher,
clear of the package's advisories. Only a parent that names the package
in its own dependencies is read directly. A chain of three
(`express` -> `body-parser` -> `qs`, V4-D33, accepted by the owner
2026-12-20) is followed through the middle package (`chain_bump`); a
longer one is reported, not resolved. A later parent release that no
longer names the package is reported, not recommended: the package may
still come in another way.
The result is a recommendation and changes no decision.
"""

from collections.abc import Callable
from collections.abc import Collection
from collections.abc import Mapping
from collections.abc import Sequence
from typing import Final

from packaging import specifiers
from packaging import version as packaging_version

from patchtrain.domain import records
from patchtrain.policy import npm_range
from patchtrain.policy import pep440_version

NO_DEPENDENCIES: Final = (
    "the parent's dependencies are not in the registry snapshot; run"
    " sync-feeds"
)
NO_RELEASES: Final = (
    "the parent's releases are not in the registry snapshot; run"
    " sync-feeds --registry"
)
NO_NPM_PARENT: Final = (
    "the parent is not in the registry snapshot; run sync-feeds"
)
NO_PYPI_PARENT: Final = (
    "the parent is not in the registry snapshot; run sync-feeds --registry"
)
NOT_SYNCED_REASONS: Final = (
    NO_DEPENDENCIES,
    NO_RELEASES,
    NO_NPM_PARENT,
    NO_PYPI_PARENT,
)
"""The bump reasons that say the registry snapshot lacks what a bump needs
(the plan's and the report's `hint_code` is `REGISTRY_NOT_SYNCED`).

The code is read from the stored text, so when a reason is reworded, the
old wording stays here beside the new one, or runs stored before the
change lose their code."""


def resolves_to(
    wanted: str, published: Sequence[str], withdrawn: Collection[str]
) -> str | None:
    """The version npm installs for a range, as far as it can be read.

    Args:
        wanted: The range, such as `~6.13.0`.
        published: The package's published versions.
        withdrawn: Those marked deprecated.

    Returns:
        The highest plain version inside the range, preferring one not
        deprecated, as npm does; None when none is, or the range is not
        read (`npm_range.satisfies`).
    """
    best: tuple[bool, tuple[int, int, int], str] | None = None
    for candidate in published:
        plain = npm_range.version(candidate)
        if plain is None or not npm_range.satisfies(
            text=wanted, wanted=candidate
        ):
            continue
        held = (candidate not in withdrawn, plain, candidate)
        if best is None or held > best:
            best = held
    return None if best is None else best[2]


def parent_bump(
    parent: str,
    installed: str,
    child: str,
    target: str,
    published: tuple[Sequence[str], Collection[str]],
    ranges: Mapping[str, Mapping[str, str]] | None,
    child_published: tuple[Sequence[str], Collection[str]],
    affected: Callable[[str], bool | None],
) -> records.ParentBump:
    """Finds the lowest version of a direct parent that brings in a target.

    Args:
        parent: The direct parent's npm name.
        installed: Its installed version.
        child: The package with findings.
        target: The package's target.
        published: The parent's published and deprecated versions.
        ranges: Each parent version's dependency ranges, as the snapshot
            keeps them (`registry.Published.dependencies`), or None when
            they were not recorded.
        child_published: The package's published and deprecated versions.
        affected: Says whether an advisory on the package affects a
            version (`osv.affected`).

    Returns:
        The bump, or a reason there is none.
    """
    no = records.ParentBump
    floor = npm_range.version(installed)
    goal = npm_range.version(target)
    if ranges is None:
        return no(parent, installed, None, NO_DEPENDENCIES)
    if floor is None or goal is None:
        return no(parent, installed, None, "a version could not be read")
    now = ranges.get(installed, {}).get(child)
    if now is None:
        # V4-D33: only a chain of three is followed.
        return no(parent, installed, None, f"{parent} {installed} brings in"
                  f" {child} through other packages; only a chain of three is"
                  " followed")  # fmt: skip
    if _clears(now, child_published, goal, affected):
        return no(parent, installed, None, f"its range {now} already allows"
                  f" {child} {target}: refresh the lockfile")  # fmt: skip
    versions, withdrawn = published
    later = sorted(
        (plain, text)
        for text in versions
        if (plain := npm_range.version(text)) is not None
        and plain > floor
        and text not in withdrawn
    )
    dropped = None
    for _, text in later:
        wanted = ranges.get(text, {}).get(child)
        if wanted is None:
            dropped = dropped or text
        elif _clears(wanted, child_published, goal, affected):
            got = resolves_to(wanted, *child_published)
            return no(parent, installed, text, f"its range {wanted} installs"
                      f" {child} {got}")  # fmt: skip
    reason = (
        f"no later {parent} release names a {child} range that installs"
        f" {target} or higher without a known advisory"
    )
    if dropped is not None:
        return no(parent, installed, None, f"{reason}; {parent} {dropped} no"
                  f" longer depends on {child} directly")  # fmt: skip
    return no(parent, installed, None, f"{reason}; an override is needed")


Published = tuple[Sequence[str], Collection[str]]
"""A package's published and deprecated versions."""
Ranges = Mapping[str, Mapping[str, str]] | None
"""Each version's dependency ranges, or None when not recorded."""


def chain_bump(
    parent: tuple[str, str, Published, Ranges],
    middle: tuple[str, str, Published, Ranges],
    child: str,
    target: str,
    child_published: Published,
    affected: Callable[[str], bool | None],
) -> records.ParentBump:
    """Finds a parent bump through one middle package (V4-D33).

    First the lowest `middle` release whose range installs the target,
    then the lowest `parent` release whose range installs that `middle`
    release or a later one whose own range still does.

    Args:
        parent: The direct parent's name, installed version, published
            versions and dependency ranges.
        middle: The same for the package between them.
        child: The package with findings.
        target: Its target.
        child_published: Its published and deprecated versions.
        affected: Says whether an advisory affects a child version.

    Returns:
        The parent's bump, or why there is none; the reason names the
        middle package.
    """
    name, installed, published, ranges = parent
    m_name, m_installed, m_published, m_ranges = middle
    step = parent_bump(m_name, m_installed, child, target, m_published,
                       m_ranges, child_published, affected)  # fmt: skip
    if step.version is None:
        return records.ParentBump(
            name, installed, None, f"through {m_name}: {step.reason}"
        )
    goal = npm_range.version(target)

    def middle_unclear(version: str) -> bool:
        wanted = (m_ranges or {}).get(version, {}).get(child)
        return (
            goal is None
            or wanted is None
            or not _clears(wanted, child_published, goal, affected)
        )

    bump = parent_bump(name, installed, m_name, step.version, published,
                       ranges, m_published, middle_unclear)  # fmt: skip
    return records.ParentBump(
        name,
        installed,
        bump.version,
        f"through {m_name} {step.version} ({step.reason}): {bump.reason}",
    )


def _clears(
    wanted: str,
    child_published: tuple[Sequence[str], Collection[str]],
    goal: tuple[int, int, int],
    affected: Callable[[str], bool | None],
) -> bool:
    """Whether npm would resolve a range to a clear version at the goal."""
    got = resolves_to(wanted, *child_published)
    if got is None:
        return False
    plain = npm_range.version(got)
    return plain is not None and plain >= goal and affected(got) is False


_DROPPED = "~dropped"
"""`registry.PARENT_DROPPED`: a release read that requires none of the
packages with findings."""


def _pypi_resolves(spec: str, child_published: Published) -> str | None:
    """The version pip installs for a requirement, as far as it is read."""
    try:
        allowed = specifiers.SpecifierSet(spec)
    except specifiers.InvalidSpecifier:
        return None
    versions, withdrawn = child_published
    best: tuple[packaging_version.Version, str] | None = None
    for text in versions:
        if text in withdrawn:
            continue
        try:
            found = packaging_version.Version(text)
        except packaging_version.InvalidVersion:
            continue
        if found.is_prerelease or not allowed.contains(found):
            continue
        if best is None or found > best[0]:
            best = (found, text)
    return None if best is None else best[1]


def _pypi_clears(
    spec: str,
    child_published: Published,
    target: str,
    affected: Callable[[str], bool | None],
) -> str | None:
    """The version a requirement installs, when it is the target or above
    and has no known advisory; None otherwise."""
    got = _pypi_resolves(spec, child_published)
    if got is None:
        return None
    try:
        reaches = pep440_version.compare(got, target) >= 0
    except ValueError:
        return None
    return got if reaches and affected(got) is False else None


def pypi_bump(
    parent: str,
    installed: str,
    child: str,
    target: str,
    published: Published,
    ranges: Mapping[str, Mapping[str, str]] | None,
    child_published: Published,
    affected: Callable[[str], bool | None],
) -> records.ParentBump:
    """Finds the lowest later release of a PyPI parent that brings in a target.

    Only the releases the snapshot read are considered (V4-D56): the
    window that sync-feeds chose for the installed line.

    Args:
        parent: The direct parent's name.
        installed: Its installed version.
        child: The package with findings, as the snapshot names it.
        target: The package's target.
        published: The parent's published and withdrawn versions.
        ranges: Each read release's requirement on `child` (the key
            `~dropped` for a release that requires none), or None when none
            were recorded.
        child_published: The package's published and withdrawn versions.
        affected: Says whether an advisory affects a version of the package.

    Returns:
        The bump, or the reason there is none.
    """
    no = records.ParentBump
    if not ranges:
        return no(parent, installed, None, NO_RELEASES)
    withdrawn = published[1]
    try:
        floor = packaging_version.Version(installed)
        later = sorted(
            (packaging_version.Version(text), text)
            for text in ranges
            if text not in withdrawn and packaging_version.Version(text) > floor
        )
    except packaging_version.InvalidVersion:
        return no(parent, installed, None, "a version could not be read")
    dropped = None
    for _, text in later:
        wanted = ranges[text].get(child)
        if wanted is None:
            dropped = dropped or text
            continue
        got = _pypi_clears(wanted, child_published, target, affected)
        if got is not None:
            return no(parent, installed, text, f"its requirement {wanted}"
                      f" installs {child} {got}")  # fmt: skip
    if not later:
        return no(parent, installed, None, f"none of the {parent}"
                  " releases read is later than the installed one")  # fmt: skip
    reason = (
        f"none of the {parent} releases read requires {child} in a"
        f" way that installs {target} or higher without a known advisory"
    )
    if dropped is not None:
        reason += f"; {parent} {dropped} no longer requires {child}"
    return no(parent, installed, None, reason)


_BOOT_GROUP = "org.springframework.boot"
_FRAMEWORK_GROUP = "org.springframework"


def managed_by(parent_id: str, child: str) -> records.ParentBump:
    """Names the parent that brings in a Maven package (V4-D57).

    A Maven package's version is usually set by a BOM or a parent POM, so
    the change is there, or in the parent's own release. No release is
    named and nothing is requested.

    Args:
        parent_id: The direct parent as the graph names it,
            `group:artifact@version`.
        child: The package with findings, `group:artifact`.

    Returns:
        The parent with no version, and the reason: Spring Boot's BOM for a
        Spring Framework package, else the general words.
    """
    name, _, installed = parent_id.rpartition("@")
    if not name:
        name, installed = parent_id, ""
    if (
        name.partition(":")[0] == _BOOT_GROUP
        and child.partition(":")[0] == _FRAMEWORK_GROUP
    ):
        reason = (
            f"Spring Boot's BOM sets the version of {child}: change Spring"
            " Boot, not this package (no release is named)"
        )
    else:
        reason = (
            f"{name} brings in {child}. Its version is usually set by a BOM"
            " or parent POM: change that, or the release of"
            f" {name}; no release is named"
        )  # V4-D57
    return records.ParentBump(name, installed, None, reason)
