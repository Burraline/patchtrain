"""The tier 1 upgrade ceiling (design 5.6, V2B-D7, T15).

For a language-package finding that Stage 1 found a fix for (`policy/osv`),
`min_safe_version` is that fix, and the `upgrade_ceiling` is the newest
release the registry publishes on the installed version's branch: the same
major number, or below 1.0 the same minor (V2B-D19 c). When the fix is past
the ceiling, staying on the branch cannot fix the finding, so the ceiling is
shown **still vulnerable** and the lifecycle is `MAJOR_UPGRADE_REQUIRED`.
Without registry data the ceiling is not computed, and the reason says why:
it is never a guess. The details are V2B-D22.

Every version is untrusted text: one the ecosystem's comparator cannot read
is skipped and counted, never ordered by guess. Pure functions: the
published versions are passed in, so there is no file, clock or network
access here.
"""

import dataclasses
import enum
import re
from collections.abc import Callable, Mapping

from patchtrain.domain import enums
from patchtrain.domain import versions
from patchtrain.policy import osv
from patchtrain.policy import upgrade_warnings

_E = enums.PackageEcosystem
_U = enums.UpgradeClass
_CEILING_TEXT = re.compile(r"[0-9A-Za-z._+!-]+")
"""The characters a published version may have to be a ceiling: letters,
digits and `. _ + ! -` (`!` is a PyPI epoch). Anything else, such as `<`,
`'` or `;` in a Maven version, is counted as unreadable."""


@dataclasses.dataclass(frozen=True)
class Published:
    """What a registry snapshot says is published for one package.

    Attributes:
        versions: Every published version, as the registry wrote it.
        withdrawn: The versions marked deprecated (npm) or yanked (PyPI).
        snapshot_id: The registry snapshot read, for the evidence.
        runtime: Each version's stated runtime requirement, or None when
            none were recorded (`feeds.registry.Published.runtime`).
        peers: Each npm version's peer ranges, or None when none were
            recorded (`feeds.registry.Published.peers`).
    """

    versions: tuple[str, ...]
    withdrawn: frozenset[str]
    snapshot_id: str
    runtime: Mapping[str, str] | None = None
    peers: Mapping[str, Mapping[str, str]] | None = None


class Missing(enum.Enum):
    """Why no ceiling could be computed. The value is the text shown."""

    NO_REGISTRY = "no registry is read for this ecosystem"
    NOT_DOWNLOADED = "registry data not downloaded"
    NOT_ASKED = (
        "the package is not in the registry snapshot (excluded, not asked"
        " yet, or a name the registry cannot have)"
    )
    NOT_FOUND = "the registry does not know the package (private or internal)"
    NONE_ON_BRANCH = "no published release on the installed branch"
    DEPRECATED_LINE = "every release on the installed line is deprecated"


@dataclasses.dataclass(frozen=True)
class Ceiling:
    """The ceiling of one finding.

    Attributes:
        min_safe_version: The fix to move to.
        upgrade_ceiling: The newest release published on the installed
            branch, or None when it was not computed.
        upgrade_class: How hard the move is.
        still_vulnerable: True when the ceiling is below `min_safe_version`.
        missing: Why the ceiling was not computed, or None.
        evidence: The text the rationale carries.
        warnings: Evidence beside the class that the move may break
            (UE-D1, UE-D4); it never changes the class.
    """

    min_safe_version: str
    upgrade_ceiling: str | None
    upgrade_class: enums.UpgradeClass
    still_vulnerable: bool = False
    missing: Missing | None = None
    evidence: str = ""
    warnings: tuple[str, ...] = ()


def _below_one(
    ecosystem: enums.PackageEcosystem, branch: tuple[int, ...]
) -> bool:
    """Says whether a branch is a `0.x` minor (V2B-D19 c).

    Args:
        ecosystem: The ecosystem; a PyPI branch starts with the epoch.
        branch: A branch from `osv.ECOSYSTEMS[ecosystem].branch`.

    Returns:
        True for `(0, minor)` (after the epoch for PyPI).
    """
    core = branch[1:] if ecosystem == _E.PYPI else branch
    return len(core) == 2 and core[0] == 0


def _move_class(
    ecosystem: enums.PackageEcosystem,
    installed: tuple[int, ...],
    target: tuple[int, ...] | None,
) -> enums.UpgradeClass:
    """Classes a move to another branch.

    Args:
        ecosystem: The ecosystem.
        installed: The installed version's branch.
        target: The fix's branch, or None when it has none.

    Returns:
        `POTENTIALLY_BREAKING` for a move between two `0.x` minors of one
        epoch, `MAJOR_BREAKING` for any other move, `UNKNOWN` without a
        target branch.
    """
    if target is None:
        return _U.UNKNOWN
    same_epoch = ecosystem != _E.PYPI or installed[0] == target[0]
    if (
        same_epoch
        and _below_one(ecosystem, installed)
        and _below_one(ecosystem, target)
    ):
        return _U.POTENTIALLY_BREAKING
    return _U.MAJOR_BREAKING


def _newest_on_branch(
    ecosystem: enums.PackageEcosystem,
    branch: tuple[int, ...],
    published: Published,
    line: Callable[[str], tuple[int, ...] | None],
) -> tuple[str | None, int, int, int]:
    """Finds the newest usable release on a branch.

    Args:
        ecosystem: The ecosystem.
        branch: The installed version's branch.
        published: What the registry publishes.
        line: Gives a version's branch (`osv.line_for`).

    Returns:
        The newest release on the branch that is neither withdrawn nor a
        pre-release (None when there is none), how many such releases were
        read, how many versions could not be read, and how many releases
        on the branch are withdrawn (deprecated or yanked).
    """
    rules = osv.ECOSYSTEMS[ecosystem]
    is_pre = rules.is_pre_release
    newest: str | None = None
    found = unreadable = deprecated = 0
    for version in published.versions:
        if not _CEILING_TEXT.fullmatch(version):
            unreadable += version not in published.withdrawn
            continue
        try:
            text = rules.prepare(version)
            if is_pre(text) or line(text) != branch:
                continue
            if version in published.withdrawn:
                deprecated += 1
                continue
            if newest is None or rules.compare(text, newest) > 0:
                newest = text
            found += 1
        except versions.InvalidVersionError:
            unreadable += version not in published.withdrawn
    return newest, found, unreadable, deprecated


def _way_out(
    ecosystem: enums.PackageEcosystem,
    installed: str,
    branch: tuple[int, ...],
    published: Published,
    line: Callable[[str], tuple[int, ...] | None],
) -> str:
    """Says where to go from a deprecated release line.

    This rests on an amendment to V2B-D22 not yet accepted by the owner
    (`docs/spec-rows.md`).

    Args:
        ecosystem: The ecosystem.
        installed: The installed version.
        branch: The installed version's branch.
        published: What the registry publishes.
        line: Gives a version's branch (`osv.line_for`).

    Returns:
        The first release above the installed one, on a later line, that is
        not withdrawn or a pre-release; or the statement that there is none.
    """
    rules = osv.ECOSYSTEMS[ecosystem]
    current = rules.prepare(installed)
    best: str | None = None
    for version in published.versions:
        if version in published.withdrawn or not _CEILING_TEXT.fullmatch(
            version
        ):
            continue
        try:
            text = rules.prepare(version)
            if (
                rules.is_pre_release(text)
                or line(text) == branch
                or rules.compare(text, current) <= 0
            ):
                continue
            if best is None or rules.compare(text, best) < 0:
                best = text
        except versions.InvalidVersionError:
            continue
    if best is None:
        return "no release on a later line is published that is not deprecated"
    return "the first release on a later line that is not deprecated is " + best


def compute(
    ecosystem: enums.PackageEcosystem,
    installed: str,
    min_safe: str,
    published: Published | None,
    missing: Missing | None = None,
) -> Ceiling:
    """Computes the ceiling of one finding and its warnings (UE-D1).

    Args:
        ecosystem: As `_compute`.
        installed: As `_compute`.
        min_safe: As `_compute`.
        published: As `_compute`.
        missing: As `_compute`.

    Returns:
        The ceiling from `_compute`. When a ceiling was computed, it also
        carries a warning if the fix needs a newer runtime, and the
        evidence counts runtime requirements that could not be read. The
        class never changes.
    """
    found = _compute(ecosystem, installed, min_safe, published, missing)
    if published is None or found.upgrade_ceiling is None:
        return found
    warned = upgrade_warnings.runtime_warnings(
        ecosystem, installed, min_safe, published.versions, published.runtime
    )
    plural = "s" if warned.unreadable > 1 else ""
    unread = (
        f", {warned.unreadable} runtime requirement{plural} unreadable"
        if warned.unreadable
        else ""
    )
    return dataclasses.replace(
        found, evidence=found.evidence + unread, warnings=warned.reasons
    )


def _compute(
    ecosystem: enums.PackageEcosystem,
    installed: str,
    min_safe: str,
    published: Published | None,
    missing: Missing | None = None,
) -> Ceiling:
    """Computes the ceiling of one finding (V2B-D7, V2B-D22).

    Args:
        ecosystem: One of `osv.ECOSYSTEMS`, or `product` (no registry, so
            `published` is None).
        installed: The installed version, readable by the comparator.
        min_safe: The fix Stage 1 chose, readable by the comparator.
        published: The registry's versions of the package, or None.
        missing: Why there are none, when `published` is None.

    Returns:
        The ceiling. A package numbered by single integers, such as dates,
        is one branch (V4-D5). The class is `SAME_BRANCH`
        when the fix is on the installed branch and at or below the
        ceiling, or when there is no registry data at all (the class
        reads version numbers only; an amendment to V2B-D22 not yet
        accepted by the owner); `MAJOR_BREAKING` or
        `POTENTIALLY_BREAKING` (a move between `0.x` minors) when it is on a
        later branch, or on the same branch but past every published
        release; `UNKNOWN` when the fix is on the installed branch and the
        registry lists no usable release on it. Unreadable data never
        raises.
    """
    rules = osv.rules_for(ecosystem) or osv.PRODUCT
    others = (
        [v for v in published.versions if v not in published.withdrawn]
        if published is not None
        else [min_safe]
    )
    line = osv.line_for(rules, rules.prepare(installed), others)
    try:
        branch = line(rules.prepare(installed))
        target = line(rules.prepare(min_safe))
    except versions.InvalidVersionError:
        branch = target = None
    if branch is None:
        return Ceiling(min_safe, None, _U.UNKNOWN, missing=missing)
    later = target != branch
    moved = _move_class(ecosystem, branch, target) if later else _U.UNKNOWN
    if published is None:
        # No registry data: no ceiling. A fix on the installed branch is
        # still a same-branch move, read from the version numbers alone;
        # it does not say the release is published. This rests on
        # an amendment to V2B-D22 not yet accepted by the owner.
        return Ceiling(
            min_safe,
            None,
            moved if later else _U.SAME_BRANCH,
            missing=missing or Missing.NOT_DOWNLOADED,
        )
    newest, found, unreadable, deprecated = _newest_on_branch(
        ecosystem, branch, published, line
    )
    if newest is None and deprecated:
        # The line is published, but every release on it is deprecated: say
        # so, and name the way out. A fix on the installed line is a
        # same-branch move, as it is with no registry data. Both rest on
        # an amendment to V2B-D22 not yet accepted by the owner.
        return Ceiling(
            min_safe,
            None,
            moved if later else _U.SAME_BRANCH,
            missing=Missing.DEPRECATED_LINE,
            evidence=_way_out(ecosystem, installed, branch, published, line),
        )
    if newest is None:
        return Ceiling(min_safe, None, moved, missing=Missing.NONE_ON_BRANCH)
    evidence = (
        f"newest of {found} published releases on the installed branch"
        + (f", {unreadable} unreadable skipped" if unreadable else "")
        + f" ({published.snapshot_id})"
    )
    try:
        past = rules.compare(newest, rules.prepare(min_safe)) < 0
    except versions.InvalidVersionError:
        return Ceiling(min_safe, newest, _U.UNKNOWN, evidence=evidence)
    if later:
        return Ceiling(min_safe, newest, moved, past, evidence=evidence)
    if past:
        return Ceiling(
            min_safe, newest, _U.MAJOR_BREAKING, True, evidence=evidence
        )
    return Ceiling(min_safe, newest, _U.SAME_BRANCH, evidence=evidence)
