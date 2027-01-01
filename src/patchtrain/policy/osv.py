"""Stage 1 for the language ecosystems from OSV data (spec v0.2b T13).

Design 5.2, "OSV multi-branch fix selection": first check that the installed
version is inside an affected range; then take the lowest fixed version on
the same major branch that is greater than the installed one; with none, the
lowest fix on a later major branch. Below 1.0 each minor is its own branch
(owner's answer, 2026-12-04). The details are V2B-D19.

OSV writes each affected range as events (`introduced`, `fixed`,
`last_affected`, `limit`). They are read in version order, as the OSV schema
describes: an `introduced` at or below the installed version turns the range
on, and a `fixed` or `limit` at or below it (or a `last_affected` below it)
turns it off. `introduced: 0` is the lowest version there is. A version the
advisory lists one by one (`versions`) is affected too.

Every version comes from a feed or a scanner and is untrusted: one that the
ecosystem's comparator cannot read makes the advisory's answer unusable,
never a guess. Pure functions: no file, clock or network access.
"""

import dataclasses
import enum
import functools
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Final

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.domain import versions
from patchtrain.policy import cargo_version
from patchtrain.policy import go_version
from patchtrain.policy import maven_version
from patchtrain.policy import nswg_range
from patchtrain.policy import pep440_version
from patchtrain.policy import product_version
from patchtrain.policy import rubygems_version
from patchtrain.policy import semver_version

_ZERO = "0"
"""`introduced: 0`, the lowest version there is."""
_OPENING = "introduced"
_MAX_EVIDENCE_IDS = 5
_SINGLE_NUMBER = re.compile(r"v?[0-9]+")
"""A version that is one integer, such as a date (`20240205`)."""
ONE_LINE: tuple[int, ...] = (-1,)
"""The one release line of a package numbered by single integers
(V4-D5): no real branch is negative."""
_FEATURE_LINE = re.compile(r"v?([0-9]+)(?:\.([0-9]+))?")
"""The first two numbers of a version: its feature line (`5.3`)."""
_FLAVOURS = ("jre", "android")
"""Qualifiers naming a flavour of one release, not an order (V4-D5):
Guava publishes `33.7.2-jre` and `33.7.2-android` side by side."""
# A release numbered by its build date, `yyyymmdd`, alone or followed by a
# time, such as dom4j's 2004 snapshot `20040902.021138`.
_DATE_STAMPED = re.compile(
    r"v?(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])"
    r"(?:[^0-9].*)?"
)


@dataclasses.dataclass(frozen=True)
class Range:
    """One affected range of an advisory, for one package.

    Attributes:
        events: `(event, version)` pairs in the file's order; the event is
            `introduced`, `fixed`, `last_affected` or `limit`.
        known_end: The `last_known_affected_version_range` (`< 1.3.0`)
            whose `limit` or `last_affected` event closes this range, when
            the range had no end of its own (V4-D80), else empty.
    """

    events: tuple[tuple[str, str], ...]
    known_end: str = ""


@dataclasses.dataclass(frozen=True)
class Advisory:
    """What one OSV advisory says about one package.

    Attributes:
        osv_id: The advisory ID (`GHSA-...`, `PYSEC-...`, `GO-...`).
        aliases: Its other IDs, such as a CVE.
        ranges: Its affected ranges for the package.
        versions: Versions it lists one by one as affected.
    """

    osv_id: str
    aliases: tuple[str, ...]
    ranges: tuple[Range, ...]
    versions: tuple[str, ...] = ()


def single_number_line(installed: str, others: Sequence[str]) -> bool:
    """Says whether a package is numbered by single integers (V4-D5).

    Args:
        installed: The installed version.
        others: The package's published versions, or without a registry
            snapshot the versions it is compared with.

    Returns:
        True when the installed version and every one of the others is one
        integer, so they are all one release line.
    """
    return bool(_SINGLE_NUMBER.fullmatch(installed)) and all(
        _SINGLE_NUMBER.fullmatch(other) for other in others
    )


def line_rule(
    rules: "Rules", single: bool
) -> Callable[[str], tuple[int, ...] | None]:
    """The function that gives a version's release line.

    Args:
        rules: The ecosystem's rules.
        single: True when the package is numbered by single integers
            (`single_number_line`).

    Returns:
        `rules.branch`, or with `single` a function giving `ONE_LINE` for a
        single-integer version and `rules.branch` for any other.
    """
    if not single:
        return rules.branch

    def line(text: str) -> tuple[int, ...] | None:
        if _SINGLE_NUMBER.fullmatch(text):
            return ONE_LINE
        return rules.branch(text)

    return line


_GO_PSEUDO_ZERO = re.compile(r"v0\.0\.0-[0-9]{14}-[0-9a-f]{12}")
"""A Go pseudo-version of a module with no tag yet, such as
`v0.0.0-20190404232315-eb5bcb51f2a3`."""
_ANY_ZERO: tuple[int, ...] = (0, -1)
"""The one line of every `v0.x` release, from an untagged module."""


def line_for(
    rules: "Rules", installed: str, others: Sequence[str]
) -> Callable[[str], tuple[int, ...] | None]:
    """The release-line function for one installed version.

    Args:
        rules: The ecosystem's rules.
        installed: The installed version, prepared.
        others: As `single_number_line`.

    Returns:
        `line_rule` for a package numbered by single integers. For a Go
        module installed at an untagged pseudo-version (`v0.0.0-<date>-
        <hash>`), every `v0.x` release is one line with it: moving to the
        first tag is an update, not a major move. Otherwise
        `rules.branch`.
    """
    if _GO_PSEUDO_ZERO.fullmatch(installed):

        def line(text: str) -> tuple[int, ...] | None:
            found = rules.branch(text)
            if found is not None and found[:1] == (0,):
                return _ANY_ZERO
            return found

        return line
    return line_rule(rules, single_number_line(installed, others))


def below_one(
    ecosystem: enums.PackageEcosystem | None, installed: str | None
) -> bool:
    """Says whether an installed version is below 1.0.

    Args:
        ecosystem: The finding's ecosystem.
        installed: The installed version.

    Returns:
        True when the version's release line is a `0.x` minor; False when
        it is not, or cannot be read.
    """
    rules = rules_for(ecosystem)
    if rules is None or not installed:
        return False
    try:
        branch = rules.branch(rules.prepare(installed))
    except versions.InvalidVersionError:
        return False
    if branch is None:
        return False
    core = branch[1:] if ecosystem == _E.PYPI else branch
    return len(core) == 2 and core[0] == 0


def is_date_stamped(text: str) -> bool:
    """Says whether a release is numbered by its build date.

    Args:
        text: A release, prepared.

    Returns:
        True for `yyyymmdd`, alone or followed by a time, such as dom4j's
        `20040902.021138`.
    """
    return _DATE_STAMPED.fullmatch(text) is not None


def other_scheme(text: str, installed: str) -> bool:
    """Says whether a release is numbered apart from the installed one.

    Args:
        text: A release, prepared.
        installed: The installed version, prepared.

    Returns:
        True when the release is date-stamped (`yyyymmdd`) and the
        installed version is not, so the date only looks like a higher
        number, or when the installed version has a flavour
        (`-jre`) and the release has another one. An installed
        version with no flavour is a JRE build (Guava before 22.0, and the
        plain numbers it still publishes), so an `-android` release is
        another scheme for it.
    """
    if is_date_stamped(text) and not is_date_stamped(installed):
        return True
    wanted = flavour(installed)
    if wanted is None:
        return flavour(text) == "android"
    return flavour(text) != wanted


def flavour(text: str) -> str | None:
    """The flavour qualifier a version ends with (V4-D5).

    Args:
        text: A version.

    Returns:
        The qualifier in `_FLAVOURS` after the last `-`, in lower case, or
        None.
    """
    _, dash, tail = text.rpartition("-")
    tail = tail.lower()
    return tail if dash and tail in _FLAVOURS else None


class Outcome(enum.Enum):
    """What the OSV data says about the installed version."""

    NOT_IN_RANGE = "not_in_range"
    PAST_KNOWN_END = "past_known_end"
    NO_RANGE = "no_range"
    FIX_SAME_MAJOR = "fix_same_major"
    FIX_LATER_MAJOR = "fix_later_major"
    NO_FIX = "no_fix"
    UNUSABLE = "unusable"


KNOWN_END_TEXT: Final = "last known affected"
"""How the evidence names a range's known end (V4-D80)."""

LISTED_TEXT: Final = "listed as affected"
"""How the evidence names a version an advisory lists by name."""

_PAST_END = re.compile(
    r"(?P<ids>[\w.:-]+(?:, [\w.:-]+)*)"
    r" \((?:range of (?P<holder>[\w.:-]+)|range): [^()]*?,"
    r" no fix; " + KNOWN_END_TEXT + r" (?P<end>[^()]+)\)"
)


def past_known_end(evidence: str) -> tuple[str, str] | None:
    """Reads the advisory and known end from `PAST_KNOWN_END` evidence.

    Args:
        evidence: The evidence `assess` gave, such as `GHSA-a (range:
            introduced 1.0.0, no fix; last known affected < 1.3.0)`, or
            with several advisories `GHSA-a, PYSEC-b (range of GHSA-a:
            ...)`.

    Returns:
        The advisory whose range ends there and the known end, such as
        `("GHSA-a", "< 1.3.0")`, or None for other evidence.
    """
    found = _PAST_END.search(evidence)
    if found is None:
        return None
    return found.group("holder") or found.group("ids"), found.group("end")


@dataclasses.dataclass(frozen=True)
class Assessment:
    """The answer for one installed version.

    Attributes:
        outcome: What the data says.
        fix: The fix chosen (`FIX_SAME_MAJOR`, `FIX_LATER_MAJOR`), else None.
        evidence: The advisories read and, when the installed version is
            affected, the range that holds it, such as `GHSA-xxxx-xxxx-xxxx
            (range: introduced 0, fixed 1.2.5)`. Empty for `UNUSABLE`.
        unpublished: The advisories' own fix when the registry does not
            publish it and a published release was chosen instead (V4-D3),
            else None.
        open_ended: True for `NO_FIX` when the range that holds the
            installed version has no end: no fixed version is known
            (V4-D4).
        published_only: True when the advisories name no fix above the
            installed version and the fix is the first published release
            past their range, such as above a `last_affected` version
            (V4-D4).
        way_out: When the fix is a release the registry marks deprecated
            or yanked, the first release that is not withdrawn and would
            also fix the finding, else None (owner, 2026-12-14: "There
            should be a path out of a deprecated release line").
    """

    outcome: Outcome
    fix: str | None = None
    evidence: str = ""
    unpublished: str | None = None
    open_ended: bool = False
    published_only: bool = False
    way_out: str | None = None


@dataclasses.dataclass(frozen=True)
class _Rules:
    """How one ecosystem's versions are read.

    Attributes:
        compare: Orders two versions; raises `InvalidVersionError` for one
            it cannot read.
        branch: The branch of a version (see `_branch`), or None when it
            has none.
        is_pre_release: Says whether a version, in the form `compare`
            reads, is a pre-release. A pre-release is never a ceiling
            (V2B-D22) and is chosen as the fix only when no final release
            is.
        prepare: Rewrites a version into the form `compare` reads.
        feature_lines: True when the ecosystem's advisories name feature
            lines (Maven: Spring, ActiveMQ), so a line they skip is
            `unassessed` (V4-D6, `_assessed`). For the others a release
            no advisory affects is assessed.
    """

    compare: Callable[[str, str], int]
    branch: Callable[[str], tuple[int, ...] | None]
    is_pre_release: Callable[[str], bool]
    prepare: Callable[[str], str] = lambda text: text
    feature_lines: bool = False


def _branch(major: int, minor: int) -> tuple[int, ...]:
    """The branch a fix must share with the installed version (V2B-D19 c).

    The owner's answer of 2026-12-04: below 1.0 a minor bump can break, so
    each `0.x` minor is its own branch; from 1.0 the major number is the
    branch. `0.0.z` versions share the branch `(0, 0)`.

    Args:
        major: The major number.
        minor: The minor number.

    Returns:
        `(major,)`, or `(0, minor)` when the major number is 0.
    """
    return (major,) if major else (0, minor)


def _pypi_branch(text: str) -> tuple[int, ...]:
    """The branch of a PEP 440 version, with its epoch first.

    Args:
        text: A PEP 440 version.

    Returns:
        `(epoch, *_branch(...))` from the first two release numbers.
    """
    parsed = pep440_version.parse(text)
    release = (*parsed.release, 0)
    return (parsed.epoch, *_branch(release[0], release[1]))


def _npm_branch(text: str) -> tuple[int, ...]:
    """The branch of an npm version.

    Args:
        text: A Semantic Version, with or without a leading `v`.

    Returns:
        `_branch(major, minor)`.
    """
    parsed = semver_version.parse(text, ecosystem="npm")
    return _branch(parsed.major, parsed.minor)


def _cargo_branch(text: str) -> tuple[int, ...]:
    """The branch of a Cargo version.

    Args:
        text: A strict Semantic Version.

    Returns:
        `_branch(major, minor)`.
    """
    parsed = semver_version.parse(text, allow_v=False, ecosystem="cargo")
    return _branch(parsed.major, parsed.minor)


def _go_branch(text: str) -> tuple[int, ...]:
    """The branch of a Go module version.

    Args:
        text: A Go version, starting with `v`.

    Returns:
        `_branch(major, minor)`.
    """
    parsed = go_version.parse(text)
    return _branch(parsed.major, parsed.minor)


def _go_prepare(text: str) -> str:
    """Adds the `v` that Go versions carry and OSV leaves out.

    Args:
        text: A version from OSV (`1.2.3`) or a scanner (`v1.2.3`).

    Returns:
        The version starting with `v`; `0` is left as it is.
    """
    if text == _ZERO or text.startswith("v"):
        return text
    return "v" + text


def _rubygems_branch(text: str) -> tuple[int, ...]:
    """The branch of a gem version.

    Args:
        text: A gem version.

    Returns:
        `_branch(major, minor)`.
    """
    return _branch(*rubygems_version.major_minor(text))


def _maven_branch(text: str) -> tuple[int, ...] | None:
    """The branch of a Maven version, from its first two numbers.

    Args:
        text: A Maven version.

    Returns:
        `_branch(first, second)`, where a missing second number is 0 (Maven
        drops trailing zeros, so `0.5.0` is `[0, 5]` and `0.0` is `[]`), or
        None when the version does not start with a number.
    """
    items = [*maven_version.parse(text), 0, 0]
    first, second = items[0], items[1]
    if not isinstance(first, int) or isinstance(first, bool):
        return None
    if not isinstance(second, int) or isinstance(second, bool):
        second = 0  # `1.0-alpha` is `[1, [alpha]]`: not a minor
    return _branch(first, second)


def _npm_compare(left: str, right: str) -> int:
    """Compares two npm versions (SemVer, leading `v` allowed).

    Args:
        left: A version.
        right: Another.

    Returns:
        -1, 0 or 1.
    """
    return semver_version.compare(left, right, ecosystem="npm")


_E = enums.PackageEcosystem
_MAVEN_PRE = frozenset(
    {
        "alpha",
        "beta",
        "canary",
        "dev",
        "devel",
        "development",
        "ea",
        "eap",
        "early",
        "earlyaccess",
        "milestone",
        "nightly",
        "pr",
        "pre",
        "preview",
        "rc",
        "snapshot",
        "unstable",
    }
)
"""Maven qualifiers that mark a pre-release. `ComparableVersion` sorts `ea`,
`eap`, `early` (`early-access`), `preview`, `pre`, `dev`, `devel`, `pr` and
`nightly` after the release, so without them `1.2-ea` would pass for 1.2. A
build suffix after `+` (`1.2-ea+5`) does not hide the qualifier. `sp`, `ga`,
`final` and vendor builds such as `redhat` stay releases (V2B-D22 b).
`canary`, `development`, `earlyaccess` and `unstable` were added later
(V2B-D23 d)."""
_MAVEN_WORD_SPLIT = re.compile(r"[+_]")


def _semver_pre(text: str, ecosystem: str, allow_v: bool) -> bool:
    """Says whether a Semantic Version is a pre-release.

    Args:
        text: The version.
        ecosystem: The name used in an error message.
        allow_v: True to accept a leading `v`.

    Returns:
        True when it has pre-release identifiers.
    """
    return bool(
        semver_version.parse(text, allow_v=allow_v, ecosystem=ecosystem).pre
    )


def _maven_pre(text: str) -> bool:
    """Says whether a Maven version carries a pre-release qualifier.

    Args:
        text: The version.

    Returns:
        True when a qualifier in `_MAVEN_PRE` appears anywhere in it. Each
        qualifier is split into words at `+` and `_` first, so a build
        suffix (`1.2-ea+5`), a qualifier after `+` (`1.2+ea`, `1.2-x+ea`)
        and a `_` join (`ea_5`, `early_access`) cannot hide one (V2B-D23).
        A word that only starts like one (`premium`) is not one.
    """

    def walk(items: Sequence[object]) -> bool:
        for item in items:
            if isinstance(item, list) and walk(item):
                return True
            if isinstance(item, str) and any(
                word in _MAVEN_PRE for word in _MAVEN_WORD_SPLIT.split(item)
            ):
                return True
        return False

    return walk(maven_version.parse(text))


ECOSYSTEMS: Mapping[enums.PackageEcosystem, _Rules] = {
    _E.PYPI: _Rules(
        pep440_version.compare,
        _pypi_branch,
        lambda text: pep440_version.parse(text).is_prerelease,
    ),
    _E.NPM: _Rules(
        _npm_compare, _npm_branch, lambda text: _semver_pre(text, "npm", True)
    ),
    _E.MAVEN: _Rules(
        maven_version.compare,
        _maven_branch,
        _maven_pre,
        feature_lines=True,
    ),
    _E.GO: _Rules(
        go_version.compare,
        _go_branch,
        lambda text: bool(go_version.parse(text).pre),
        _go_prepare,
    ),
    _E.CARGO: _Rules(
        cargo_version.compare,
        _cargo_branch,
        lambda text: _semver_pre(text, "cargo", False),
    ),
    _E.RUBYGEMS: _Rules(
        rubygems_version.compare,
        _rubygems_branch,
        rubygems_version.is_pre_release,
    ),
}
"""The ecosystems OSV is read for, each with its own comparator (V2B-D5 d).
One comparator per ecosystem serves both `SEMVER` and `ECOSYSTEM` ranges."""


def _product_prepare(text: str) -> str:
    """Drops the `v` that Composer and some tags put first.

    Args:
        text: A product version, such as `v2.4.4`.

    Returns:
        The version without a leading `v` or `V` before a digit.
    """
    if text[:1] in ("v", "V") and text[1:2].isdigit():
        return text[1:]
    return text


PRODUCT = _Rules(
    product_version.compare,
    lambda text: _branch(*product_version.major_minor(text)),
    lambda _: False,
    _product_prepare,
)
"""How a product finding's versions are read, for scanner fixes only (spec
v0.2b V2B-D29, amended 2026-12-11): strict dotted numbers. OSV is never read
for products."""


Rules = _Rules
"""The public name of an ecosystem's version rules."""


def rules_for(ecosystem: enums.PackageEcosystem | None) -> Rules | None:
    """The version rules of an ecosystem that has a comparator.

    Args:
        ecosystem: A finding's ecosystem, or None.

    Returns:
        The rules of an OSV ecosystem, `PRODUCT` for `product`, or None.
    """
    if ecosystem == _E.PRODUCT:
        return PRODUCT
    return ECOSYSTEMS.get(ecosystem) if ecosystem is not None else None


def matching(
    advisories: Sequence[Advisory], advisory_id: str
) -> list[Advisory]:
    """The advisories that are about the finding's advisory.

    Args:
        advisories: A package's advisories.
        advisory_id: The finding's advisory: a CVE, or the GHSA, PYSEC or
            GO ID a scanner gives when there is no CVE.

    Returns:
        The advisories whose ID or one of whose aliases is that advisory,
        compared without case, in the order given.
    """
    wanted = advisory_id.upper()
    return [
        advisory
        for advisory in advisories
        if wanted
        in {advisory.osv_id.upper(), *map(str.upper, advisory.aliases)}
    ]


def matching_fix(
    ecosystem: enums.PackageEcosystem,
    advisories: Sequence[Advisory],
    installed: str,
    fixed: str,
) -> list[Advisory]:
    """The advisories of a package that are fixed in one version.

    A Node Security WG advisory has no alias that OSV knows, so it is read
    by what it shares with an OSV advisory: the package (the caller gives
    only that package's advisories) and the version that fixes it.

    Args:
        ecosystem: The finding's ecosystem; one of `ECOSYSTEMS`.
        advisories: A package's advisories.
        installed: The installed version, already readable.
        fixed: The version that fixes the Node Security WG advisory.

    Returns:
        The advisories with a `fixed` event at that version whose ranges
        hold the installed version, in the order given. A version that
        cannot be read gives none, as does an advisory that does not hold
        the installed version: the scanner said the version is affected, so
        a match that says it is not would be a guess.
    """
    rules = ECOSYSTEMS[ecosystem]
    compare = _order(rules)
    try:
        current = rules.prepare(installed)
        target = rules.prepare(fixed)
        found = []
        for advisory in advisories:
            ordered = dataclasses.replace(
                advisory,
                ranges=tuple(
                    _ordered_range(r, compare) for r in advisory.ranges
                ),
                versions=tuple(rules.prepare(v) for v in advisory.versions),
            )
            fixes = {
                rules.prepare(at)
                for r in ordered.ranges
                for event, at in r.events
                if event == "fixed"
            }
            if any(compare(at, target) == 0 for at in fixes) and (
                _affected(current, [ordered], compare) is not None
            ):
                found.append(advisory)
        return found
    except versions.InvalidVersionError:
        return []


def _plain_compare(rules: _Rules) -> Callable[[str, str], int]:
    """A comparator for plain version text, as `nswg_range` calls it."""
    return lambda left, right: rules.compare(
        rules.prepare(left), rules.prepare(right)
    )


def advisory_span(
    ecosystem: enums.PackageEcosystem, advisory: Advisory
) -> nswg_range.Span | None:
    """The versions an advisory says are affected, as a span.

    Args:
        ecosystem: The finding's ecosystem; one of `ECOSYSTEMS`.
        advisory: An advisory of one package.

    Returns:
        The span its ranges describe: each `introduced` opens it (`0` from
        the lowest version), a `fixed` or `limit` closes it below that
        version and a `last_affected` at it. None when the advisory lists
        versions one by one, has no range, or a version cannot be read.
    """
    rules = ECOSYSTEMS[ecosystem]
    compare = _plain_compare(rules)
    if advisory.versions or not advisory.ranges:
        return None
    intervals: nswg_range.Span = []
    try:
        for r in advisory.ranges:
            low: str | None = None
            opened = False
            for event, at in _ordered_range(r, _order(rules)).events:
                if event == "introduced":
                    zero = at == _ZERO or compare(at, "0.0.0") == 0
                    low, opened = (None if zero else at), True
                elif event in ("fixed", "last_affected", "limit") and opened:
                    intervals.append((low, True, at, event == "last_affected"))
                    opened = False
            if opened:
                intervals.append((low, True, None, True))
        for item in intervals:  # Every end must be readable.
            for end in (item[0], item[2]):
                if end is not None:
                    rules.prepare(end)
                    compare(end, end)
    except versions.InvalidVersionError:
        return None
    return nswg_range.normalize(intervals, compare)


def matching_span(
    ecosystem: enums.PackageEcosystem,
    advisories: Sequence[Advisory],
    installed: str,
    vulnerable: str,
    patched: str,
) -> list[Advisory]:
    """The advisories that are a Node Security WG record by span and fix.

    A record that names no CVE and no single fix is the same advisory as an
    OSV advisory of the same package (the caller gives only that package's)
    when the advisory's affected span equals the record's
    `vulnerable_versions`, its fixed versions are the lower ends of the
    record's `patched_versions` (none, for a record that names no fix), and
    the installed version is inside the span (V4-D21 c).

    Args:
        ecosystem: The finding's ecosystem (`npm`).
        advisories: A package's advisories.
        installed: The installed version.
        vulnerable: The record's `vulnerable_versions`.
        patched: The record's `patched_versions`; empty for none.

    Returns:
        The matching advisories in the order given; none when a range is
        not read, a version cannot be compared, or nothing is equal.
    """
    rules = ECOSYSTEMS[ecosystem]
    compare = _plain_compare(rules)
    try:
        wanted = nswg_range.parse(vulnerable, compare)
        fixes = nswg_range.parse(patched, compare) if patched.strip() else []
        if wanted is None or fixes is None:
            return []
        wanted_fixes = [i[0] for i in fixes if i[0] is not None]
        if not nswg_range.contains(wanted, installed, compare):
            return []
        found = []
        for advisory in advisories:
            span = advisory_span(ecosystem, advisory)
            if span is None or not nswg_range.same(span, wanted, compare):
                continue
            own = [
                at
                for r in advisory.ranges
                for event, at in r.events
                if event == "fixed"
            ]
            if len(own) == len(wanted_fixes) and all(
                any(compare(a, b) == 0 for b in wanted_fixes) for a in own
            ):
                found.append(advisory)
        return found
    except versions.InvalidVersionError:
        return []


def _order(rules: _Rules) -> Callable[[str, str], int]:
    """A comparator for event versions where `0` is the lowest.

    Args:
        rules: The ecosystem's rules.

    Returns:
        The comparator.
    """

    def compare(left: str, right: str) -> int:
        if left == _ZERO or right == _ZERO:
            return (left != _ZERO) - (right != _ZERO)
        return rules.compare(rules.prepare(left), rules.prepare(right))

    return compare


_EVENT_RANK = {"introduced": 0, "last_affected": 1, "fixed": 2, "limit": 3}
"""Among events of one version, `introduced` is read first, so a range that
opens and closes at one version leaves that version unaffected."""


def _sorted(
    events: Sequence[tuple[str, str]], compare: Callable[[str, str], int]
) -> list[tuple[str, str]]:
    """Sorts a range's events by version, then by `_EVENT_RANK`.

    Args:
        events: The range's events.
        compare: The comparator from `_order`.

    Returns:
        The events in order.

    Raises:
        InvalidVersionError: A version cannot be read.
    """

    def by(left: tuple[str, str], right: tuple[str, str]) -> int:
        order = compare(left[1], right[1])
        if order:
            return order
        return _EVENT_RANK[left[0]] - _EVENT_RANK[right[0]]

    return sorted(events, key=functools.cmp_to_key(by))


def _ordered_range(r: Range, compare: Callable[[str, str], int]) -> Range:
    """Sorts a range's events, keeping a known end only where it fits.

    A `known_end` (V4-D80) closes the range with its last event. That end
    is dropped, and the range left open as the file wrote it, when its
    version cannot be read or is not above every `introduced` version:
    an end the check cannot place must not make a usable advisory
    unusable, or empty its range.

    Args:
        r: The range, as the feed read it.
        compare: The comparator from `_order`.

    Returns:
        The range with its events sorted by `_sorted`.

    Raises:
        InvalidVersionError: A version of the file's own events cannot be
            read.
    """
    if r.known_end:
        own = r.events[:-1]
        try:
            end = r.events[-1][1]
            compare(end, end)  # Readable on its own, not only against 0.
            if all(compare(end, at) > 0 for e, at in own if e == _OPENING):
                return Range(tuple(_sorted(r.events, compare)), r.known_end)
        except versions.InvalidVersionError:
            pass
        r = Range(own)
    return Range(tuple(_sorted(r.events, compare)))


def _closes(event: str, order: int) -> bool:
    """Says whether an event at or below the version ends the range.

    Args:
        event: The event's name.
        order: The version compared with the event's version.

    Returns:
        True when the version is past the range's end.
    """
    if event == "last_affected":
        return order > 0
    return order >= 0


def _holding(
    version: str,
    events: Sequence[tuple[str, str]],
    compare: Callable[[str, str], int],
) -> tuple[str, str | None] | None:
    """Finds whether a range holds a version, and its bounds.

    Args:
        version: The version.
        events: The range's events, sorted by `_sorted`.
        compare: The comparator from `_order`.

    Returns:
        `(introduced, end)` when the range holds the version, where `end`
        is the text of the event that closes it (`fixed 1.2.5`) or None
        when nothing does; None when the range does not hold it.

    Raises:
        InvalidVersionError: A version cannot be read.
    """
    opened: str | None = None
    for event, at in events:
        order = compare(version, at)
        if event == _OPENING:
            if order >= 0:
                opened = at
        elif opened is not None and _closes(event, order):
            opened = None
    if opened is None:
        return None
    for event, at in events:
        if event != _OPENING and not _closes(event, compare(version, at)):
            if compare(at, opened) >= 0:
                return opened, f"{event} {at}"
    return opened, None


def _affected(
    version: str,
    advisories: Sequence[Advisory],
    compare: Callable[[str, str], int],
) -> tuple[Advisory, str] | None:
    """Finds the first advisory whose data says a version is affected.

    Args:
        version: The version, in the form the comparator reads.
        advisories: The matching advisories, their events already sorted.
        compare: The comparator from `_order`.

    Returns:
        The advisory and the bounds that hold the version (`introduced 0,
        fixed 1.2.5`, or `listed as affected`), or None.

    Raises:
        InvalidVersionError: A version cannot be read.
    """
    for advisory in advisories:
        for affected_range in advisory.ranges:
            held = _holding(version, affected_range.events, compare)
            if held is not None:
                start, end = held
                if end and affected_range.known_end:
                    end = f"last known affected {affected_range.known_end}"
                bounds = f"introduced {start}" + (f", {end}" if end else "")
                return advisory, bounds
        if any(
            listed == version
            or (_readable(listed, compare) and compare(listed, version) == 0)
            for listed in advisory.versions
        ):
            return advisory, LISTED_TEXT
    return None


def _readable(version: str, compare: Callable[[str, str], int]) -> bool:
    """Says whether a listed version can be read.

    A version listed one by one that the comparator cannot read is only
    matched by its exact text; it does not make the advisory unusable.

    Args:
        version: The listed version.
        compare: The comparator from `_order`.

    Returns:
        True when the comparator reads it.
    """
    try:
        compare(version, version)
    except versions.InvalidVersionError:
        return False
    return True


def _checkable(advisory: Advisory) -> bool:
    """Says whether an advisory gives any version to check against.

    `feeds.osv` drops `GIT` ranges (commits, not versions), so an advisory
    with only those keeps no range; one could also have a range with no
    events. `_holding` opens a range only at `introduced`, so a range of
    only `fixed`, `last_affected` or `limit` events (schema-invalid, but
    not refused by the feed) can never hold a version. Such an advisory
    cannot say a version is unaffected, and neither can one that has
    such a range next to a readable one: that range says something the
    check cannot place.

    Args:
        advisory: A matching advisory.

    Returns:
        True when it has a listed version or a range with an `introduced`
        event, and no range whose events lack one.
    """
    if any(
        r.events and all(event != _OPENING for event, _ in r.events)
        for r in advisory.ranges
    ):
        return False
    return bool(advisory.versions) or any(
        event == _OPENING for r in advisory.ranges for event, _ in r.events
    )


def _ids(advisories: Sequence[Advisory]) -> str:
    """Names the advisories read, a few at most.

    Args:
        advisories: The matching advisories.

    Returns:
        Their IDs, sorted, with `and N more` past five.
    """
    ids = sorted({advisory.osv_id for advisory in advisories})
    text = ", ".join(ids[:_MAX_EVIDENCE_IDS])
    if len(ids) > _MAX_EVIDENCE_IDS:
        text += f" and {len(ids) - _MAX_EVIDENCE_IDS} more"
    return text


def _unheld(
    version: str,
    advisories: Sequence[Advisory],
    ordered: Sequence[Advisory],
    compare: Callable[[str, str], int],
) -> Assessment:
    """Answers for a version that no advisory's range holds.

    Args:
        version: The installed version, prepared.
        advisories: The matching advisories, for their IDs.
        ordered: The same advisories from `_with_ordered_events`.
        compare: The comparator from `_order`.

    Returns:
        `PAST_KNOWN_END` when only a known end keeps the version out
        (V4-D80), `NO_RANGE` when an advisory has nothing to check, else
        `NOT_IN_RANGE`.

    Raises:
        InvalidVersionError: A version cannot be read.
    """
    past = _past_known_end(version, advisories, ordered, compare)
    if past:
        return Assessment(Outcome.PAST_KNOWN_END, evidence=past)
    if not all(_checkable(advisory) for advisory in ordered):
        return Assessment(Outcome.NO_RANGE, evidence=_ids(advisories))
    return Assessment(Outcome.NOT_IN_RANGE, evidence=_outside(advisories))


def _past_known_end(
    version: str,
    advisories: Sequence[Advisory],
    ordered: Sequence[Advisory],
    compare: Callable[[str, str], int],
) -> str:
    """Says whether only a known end keeps a version out of every range.

    `_ordered_range` leaves a known end as a range's last event, so the
    range as the file wrote it is the range without that event.

    Args:
        version: The installed version, prepared.
        advisories: The matching advisories, for their IDs.
        ordered: The same advisories from `_with_ordered_events`.
        compare: The comparator from `_order`.

    Returns:
        The evidence, such as `GHSA-a (range: introduced 1.0.0-RC1, no
        fix; last known affected < 1.3.0)`, when a range without its known
        end holds the version; else empty.

    Raises:
        InvalidVersionError: A version cannot be read.
    """
    opened = [
        dataclasses.replace(
            advisory,
            ranges=tuple(
                Range(r.events[:-1]) if r.known_end else r
                for r in advisory.ranges
            ),
        )
        for advisory in ordered
    ]
    held = _affected(version, opened, compare)
    if held is None:
        return ""
    holder = next(a for a in ordered if a.osv_id == held[0].osv_id)
    ends = sorted({r.known_end for r in holder.ranges if r.known_end})
    joined = ", ".join(ends)
    bounds = f"{held[1]}, no fix; {KNOWN_END_TEXT} {joined}"
    return _evidence(advisories, held[0], bounds)


def _outside(advisories: Sequence[Advisory]) -> str:
    """Names the advisories read when none holds the installed version.

    Args:
        advisories: The matching advisories.

    Returns:
        Their IDs (`_ids`), followed by each range end that came from
        `last_known_affected_version_range` (V4-D80): `GHSA-a (last known
        affected < 1.3.0)`, or `GHSA-a, GHSA-b (GHSA-a: last known affected
        < 1.3.0)` with several. The reason then says the version is past
        the last one known affected, not past a fix.
    """
    ids = _ids(advisories)
    known = sorted(
        {
            (advisory.osv_id, r.known_end)
            for advisory in advisories
            for r in advisory.ranges
            if r.known_end
        }
    )
    if not known:
        return ids
    notes = [
        ("" if osv_id == ids else f"{osv_id}: ") + f"last known affected {end}"
        for osv_id, end in known[:_MAX_EVIDENCE_IDS]
    ]
    joined = "; ".join(notes)
    return f"{ids} ({joined})"


def _evidence(
    advisories: Sequence[Advisory], holder: Advisory, bounds: str
) -> str:
    """Formats the evidence of an affected result.

    Args:
        advisories: The matching advisories.
        holder: The one whose data holds the installed version.
        bounds: How it holds it (`introduced 0, fixed 1.2.5`).

    Returns:
        `GHSA-a (range: introduced 0, fixed 1.2.5)`, or with several
        advisories `GHSA-a, PYSEC-b (range of GHSA-a: ...)`.
    """
    ids = _ids(advisories)
    if ids == holder.osv_id:
        return f"{ids} (range: {bounds})"
    return f"{ids} (range of {holder.osv_id}: {bounds})"


def _feature_line(text: str) -> tuple[int, int] | None:
    """The feature line of a version, for the `unassessed` check.

    Args:
        text: A version.

    Returns:
        Its first two numbers (`(5, 3)` for `5.3.39`, `(7, 0)` for `7`), or
        None when it does not start with a number.
    """
    found = _FEATURE_LINE.match(text)
    if found is None:
        return None
    return int(found.group(1)), int(found.group(2) or 0)


def _assessed(text: str, advisories: Sequence[Advisory], rules: _Rules) -> bool:
    """Says whether the advisories assess a release's feature line (V4-D6).

    An advisory that lists lines on both sides of a line but none on it,
    such as the Spring Boot advisories that skip the unsupported 3.0 to
    3.2 lines, has not said that line is safe: it is `unassessed` and
    never a target (owner, 2026-12-14). A line above every line the
    advisory names on its own major is assessed, because the fix on the
    last of them carries forward, as activemq 5.19 after the 5.18 fix
    (owner, 2026-12-14); Spring Boot 3.0 stays unassessed because
    the advisory names 3.3. Feature lines (the first two numbers) are
    finer than release lines, so this only ever skips more. Only Maven
    advisories name feature lines; for npm, PyPI and the rest a release
    that no advisory affects is assessed.

    Args:
        text: A published release, prepared.
        advisories: The matching advisories.
        rules: The ecosystem's rules.

    Returns:
        True when the ecosystem's advisories do not name feature lines
        (`rules.feature_lines` is false), or an event or listed version of
        an advisory is on the release's feature line, or the line is above
        every one of them, or above every one of them on its own major.
    """
    if not rules.feature_lines:
        return True
    line = _feature_line(text)
    if line is None:
        return False
    named = {
        _feature_line(at)
        for advisory in advisories
        for r in advisory.ranges
        for _, at in r.events
    } | {_feature_line(v) for v in _listed_versions(advisories)}
    lines = {found for found in named if found is not None}
    same_major = [other for other in lines if other[0] == line[0]]
    return (
        line in lines
        or all(line > other for other in lines)
        or (bool(same_major) and all(line > other for other in same_major))
    )


def _listed_versions(advisories: Sequence[Advisory]) -> list[str]:
    """The versions the advisories list one by one.

    Args:
        advisories: Advisories.

    Returns:
        Every listed version, in order.
    """
    return [v for advisory in advisories for v in advisory.versions]


def _published_targets(
    current: str,
    published: Sequence[str],
    advisories: Sequence[Advisory],
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> list[str]:
    """The published releases that would fix the finding (V4-D3 to V4-D5).

    Args:
        current: The installed version, prepared.
        published: The registry's versions, without withdrawn ones.
        advisories: The matching advisories, their events sorted.
        rules: The ecosystem's rules.
        compare: The comparator from `_order`.

    Returns:
        The final (not pre-release) published releases above the installed
        version that no advisory says are affected and whose line the
        advisories assess (`_assessed`), in the installed version's
        numbering (`other_scheme`), lowest first. A version the
        comparator cannot read is skipped.
    """
    found: list[str] = []
    for version in published:
        try:
            text = rules.prepare(version)
            if (
                compare(text, current) <= 0
                or rules.is_pre_release(text)
                or other_scheme(text, current)
                or _affected(text, advisories, compare) is not None
                or not _assessed(text, advisories, rules)
            ):
                continue
        except versions.InvalidVersionError:
            continue
        found.append(text)
    return sorted(set(found), key=functools.cmp_to_key(compare))


def _is_published(
    version: str,
    published: Sequence[str],
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> bool:
    """Says whether the registry publishes a version.

    Args:
        version: The version, prepared.
        published: The registry's versions, without withdrawn ones.
        rules: The ecosystem's rules.
        compare: The comparator from `_order`.

    Returns:
        True when a published version equals it under the comparator.
    """
    for other in published:
        try:
            if compare(rules.prepare(other), version) == 0:
                return True
        except versions.InvalidVersionError:
            continue
    return False


def _way_out(
    fix: str,
    current: str,
    published: Sequence[str] | None,
    withdrawn: frozenset[str],
    advisories: Sequence[Advisory],
    rules: _Rules,
) -> str | None:
    """The way out of a deprecated fix (owner, 2026-12-14).

    Args:
        fix: The fix chosen, prepared.
        current: The installed version, prepared.
        published: The registry's versions, or None.
        withdrawn: The ones marked deprecated or yanked.
        advisories: The matching advisories, their events sorted.
        rules: The ecosystem's rules.

    Returns:
        When the registry marks the fix withdrawn, the lowest release from
        `_published_targets` among the rest; else None, and None too when
        no such release is published.

    Raises:
        InvalidVersionError: The fix cannot be read.
    """
    if published is None or not withdrawn:
        return None
    compare = _order(rules)
    if not _is_published(fix, sorted(withdrawn), rules, compare):
        return None
    usable = [v for v in published if v not in withdrawn]
    found = _published_targets(current, usable, advisories, rules, compare)
    return found[0] if found else None


def _open_ended(bounds: str) -> bool:
    """Says whether the bounds that hold a version have no end.

    Args:
        bounds: From `_affected`, such as `introduced 0, fixed 1.2.5`.

    Returns:
        True for `introduced X` with no closing event.
    """
    return bounds.startswith(_OPENING) and ", " not in bounds


@dataclasses.dataclass(frozen=True)
class _PublishedContext:
    """What the registry says and how versions order, for `assess`.

    Attributes:
        published: The registry snapshot's versions, or None when there is
            no snapshot.
        withdrawn: The published versions marked deprecated or yanked.
        ordered: The matching advisories, prepared (`_with_ordered_events`).
        rules: The ecosystem's version rules.
        compare: The ecosystem's version order.
    """

    published: Sequence[str] | None
    withdrawn: frozenset[str]
    ordered: Sequence[Advisory]
    rules: _Rules
    compare: Callable[[str, str], int]


def _with_ordered_events(
    advisories: Sequence[Advisory],
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> list[Advisory]:
    """Returns the advisories with each range's events and versions prepared.

    Args:
        advisories: The advisories to read.
        rules: The ecosystem's version rules.
        compare: The ecosystem's version order.

    Returns:
        Copies whose events are sorted by version and whose listed versions
        are in the ecosystem's prepared form.
    """
    return [
        dataclasses.replace(
            advisory,
            ranges=tuple(_ordered_range(r, compare) for r in advisory.ranges),
            versions=tuple(rules.prepare(v) for v in advisory.versions),
        )
        for advisory in advisories
    ]


def _fixes_above(
    current: str,
    ordered: Sequence[Advisory],
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> tuple[list[str], list[str]]:
    """Finds the `fixed` events above the installed version that are safe.

    Args:
        current: The installed version, prepared.
        ordered: The advisories (`_with_ordered_events`).
        rules: The ecosystem's version rules.
        compare: The ecosystem's version order.

    Returns:
        The safe fixes (no advisory says the fix itself is affected), lowest
        first, and those among them to prefer: the final releases, or all of
        them when there is no final one.
    """
    fixes = sorted(
        {
            rules.prepare(at)
            for advisory in ordered
            for r in advisory.ranges
            for event, at in r.events
            if event == "fixed" and compare(at, current) > 0
        },
        key=functools.cmp_to_key(compare),
    )
    safe = [fix for fix in fixes if _affected(fix, ordered, compare) is None]
    # A final release is chosen over a pre-release; a pre-release only
    # when the advisories name no final one above the installed version.
    finals = [f for f in safe if not rules.is_pre_release(f)] or safe
    return safe, finals


def _assess_advised_fix(
    advised: str | None,
    current: str,
    line: Callable[[str], tuple[int, ...] | None],
    branch: tuple[int, ...],
    context: _PublishedContext,
    evidence: str,
) -> Assessment:
    """Assesses a finding whose fix is the advisories' own (no published one).

    Args:
        advised: The advisories' preferred fix, or None.
        current: The installed version, prepared.
        line: Maps a version to its line (`line_for`).
        branch: The installed version's line.
        context: What the registry says and how versions order.
        evidence: The evidence text so far.

    Returns:
        `NO_FIX` with no advised fix, else the fix on the same or a later
        line, with the way out when the fix is not published.
    """
    if advised is None:
        return Assessment(Outcome.NO_FIX, evidence=evidence)
    if context.published is not None and not _is_published(
        advised, context.published, context.rules, context.compare
    ):
        # Nothing published above it to take instead
        evidence += f", advisory fix {advised} is not in the registry snapshot"
    same = line(advised) == branch
    outcome = Outcome.FIX_SAME_MAJOR if same else Outcome.FIX_LATER_MAJOR
    return Assessment(
        outcome,
        advised,
        evidence,
        way_out=_way_out(
            advised,
            current,
            context.published,
            context.withdrawn,
            context.ordered,
            context.rules,
        ),
    )


def _assess_published_fix(
    fix: str,
    advised: str | None,
    line: Callable[[str], tuple[int, ...] | None],
    branch: tuple[int, ...],
    context: _PublishedContext,
    evidence: str,
) -> Assessment:
    """Assesses a finding whose fix is a published release (V4-D3 to V4-D5).

    Args:
        fix: The lowest suitable published release above the installed one.
        advised: The advisories' preferred fix, or None.
        line: Maps a version to its line (`line_for`).
        branch: The installed version's line.
        context: What the registry says and how versions order.
        evidence: The evidence text so far.

    Returns:
        The fix on the same or a later line, with a note in the evidence when
        the advisories' fix was not taken.
    """
    unpublished = (
        advised
        if advised is not None
        and context.published is not None
        and context.compare(advised, fix) != 0
        and not _is_published(
            advised, context.published, context.rules, context.compare
        )
        else None
    )
    if unpublished is not None:
        evidence += (
            f", advisory fix {unpublished} is not in the registry snapshot"
        )
    elif advised is not None and flavour(advised) != flavour(fix):
        evidence += f", advisory fix {advised} taken in the installed flavour"
    outcome = (
        Outcome.FIX_SAME_MAJOR
        if line(fix) == branch
        else Outcome.FIX_LATER_MAJOR
    )
    return Assessment(
        outcome,
        fix,
        evidence,
        unpublished=unpublished,
        published_only=advised is None,
    )


def assess(
    ecosystem: enums.PackageEcosystem,
    installed: str,
    advisories: Sequence[Advisory],
    published: Sequence[str] | None = None,
    withdrawn: frozenset[str] = frozenset(),
) -> Assessment:
    """Decides what the OSV advisories of a finding say (V2B-D19, V4-D3).

    Args:
        ecosystem: The finding's ecosystem; one of `ECOSYSTEMS`.
        installed: The installed version, already readable (see
            `readable`).
        advisories: The package's advisories that match the finding's
            advisory (`matching`); not empty.
        published: The registry snapshot's versions of the package, or
            None when there is no snapshot.
        withdrawn: The published versions marked deprecated or yanked.

    Returns:
        `NOT_IN_RANGE` when no advisory holds the installed version and
        each has a version range or listed versions to check;
        `PAST_KNOWN_END` when only a known end keeps it out (V4-D80); `NO_RANGE`
        when none holds it but one has nothing to check (only a `GIT`
        range, a range with no events, or a range with no `introduced`
        event), so "not affected" would be a guess.
        Otherwise the fix: the lowest `fixed` event of any matching
        advisory above the installed version that no matching advisory
        says is affected, preferring a final release (V2B-D19).
        With `published`, when that fix is not in the registry, is in
        another flavour than the installed version, or there is none (only
        `last_affected`), the fix is instead the lowest published release
        above the installed version that is not withdrawn, not a
        pre-release, in the installed flavour, not affected and on a line
        the advisories assess (V4-D3 to V4-D5); with no such release the
        advisories' fix stands. `FIX_SAME_MAJOR` when the fix is on the
        installed line (the major number, the minor below 1.0, or the one
        line of a package numbered by single integers), else
        `FIX_LATER_MAJOR`; `NO_FIX` when there is no fix, marked
        `open_ended` when the range holding the installed version has no
        end; `UNUSABLE` when a range version cannot be read or the
        installed version has no line.
    """
    rules = ECOSYSTEMS[ecosystem]
    compare = _order(rules)
    current = rules.prepare(installed)
    try:
        ordered = _with_ordered_events(advisories, rules, compare)
        held = _affected(current, ordered, compare)
        if held is None:
            return _unheld(current, advisories, ordered, compare)
        evidence = _evidence(advisories, held[0], held[1])
        safe, finals = _fixes_above(current, ordered, rules, compare)
        targets: list[str] = []
        if published is not None and (
            not finals
            or not _is_published(finals[0], published, rules, compare)
            or flavour(finals[0]) != flavour(current)
        ):
            usable = [v for v in published if v not in withdrawn]
            targets = _published_targets(
                current, usable, ordered, rules, compare
            )
        if not finals and not targets:
            return Assessment(
                Outcome.NO_FIX,
                evidence=evidence,
                open_ended=_open_ended(held[1]),
            )
        line = line_for(
            rules,
            current,
            (
                [v for v in published if v not in withdrawn]
                if published is not None
                else safe
            ),
        )
        branch = line(current)
        if branch is None:
            return Assessment(Outcome.UNUSABLE)
        context = _PublishedContext(
            published, withdrawn, ordered, rules, compare
        )
        # Fixes above the installed version on its line sort first.
        advised = finals[0] if finals else None
        if not targets:
            return _assess_advised_fix(
                advised, current, line, branch, context, evidence
            )
        return _assess_published_fix(
            targets[0], advised, line, branch, context, evidence
        )
    except versions.InvalidVersionError:
        return Assessment(Outcome.UNUSABLE)


@dataclasses.dataclass(frozen=True)
class PackageTarget:
    """One version for a package that clears its open advisories (V4-D2).

    Attributes:
        version: The version, or None when no version clears them all.
        reason: Why: how many advisories it clears and where the version
            came from, or which advisory blocks a target.
        evidence: What set the version. Not part of equality: two
            targets are the same when the version and reason are.
    """

    version: str | None
    reason: str
    evidence: records.TargetEvidence = dataclasses.field(
        default=records.TargetEvidence(), compare=False
    )


def _sorted_advisories(
    advisories: Sequence[Advisory],
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> list[Advisory]:
    """Sorts each range's events and prepares listed versions.

    Args:
        advisories: Advisories as read.
        rules: The ecosystem's rules.
        compare: The comparator from `_order`.

    Returns:
        The advisories, ready for `_affected`.

    Raises:
        InvalidVersionError: A version cannot be read.
    """
    return [
        dataclasses.replace(
            advisory,
            ranges=tuple(_ordered_range(r, compare) for r in advisory.ranges),
            versions=tuple(rules.prepare(v) for v in advisory.versions),
        )
        for advisory in advisories
    ]


@dataclasses.dataclass(frozen=True)
class _PackageAdvisories:
    """The advisories of one package, prepared, for `package_target`.

    Attributes:
        sets: For each open finding, its matching advisories.
        opened: Those advisories, in one list.
        rest: The package's other advisories, which do not affect the
            installed version.
        every: `opened` then `rest`.
    """

    sets: list[list[Advisory]]
    opened: list[Advisory]
    rest: list[Advisory]
    every: list[Advisory]


def _candidate_pool(
    advisories: _PackageAdvisories,
    lowest: Sequence[str],
    published: Sequence[str] | None,
    withdrawn: frozenset[str],
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> tuple[list[str], str]:
    """Lists the versions that could be the target, and where they come from.

    Args:
        advisories: The package's prepared advisories.
        lowest: The findings' own fixes, prepared.
        published: The registry snapshot's versions, or None without one.
        withdrawn: The published versions marked deprecated or yanked.
        rules: The ecosystem's version rules.
        compare: The ecosystem's version order.

    Returns:
        The candidates, and the source named in the reason. With a registry
        snapshot these are the published releases that are not withdrawn,
        and a withdrawn one that is a floor itself (V4-D13). Without one they
        are the floors and the advisories' fixed versions.
    """
    if published is not None:
        pool = [
            v
            for v in published
            if v not in withdrawn
            or any(compare(rules.prepare(v), f) == 0 for f in lowest)
        ]
        return pool, "published"
    pool = [
        *lowest,
        *(
            at
            for advisory in advisories.every
            for r in advisory.ranges
            for event, at in r.events
            if event == "fixed"
        ),
    ]
    return pool, "advisory fix; registry not checked"


def _clearing_versions(
    pool: Sequence[str],
    current: str,
    lowest: Sequence[str],
    advisories: _PackageAdvisories,
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """Finds the candidates that no advisory says is affected.

    Args:
        pool: The candidate versions (`_candidate_pool`).
        current: The installed version, prepared.
        lowest: The findings' own fixes, prepared.
        advisories: The package's prepared advisories.
        rules: The ecosystem's version rules.
        compare: The ecosystem's version order.

    Returns:
        The versions that clear every advisory, and each version that only an
        advisory outside the open ones holds, with the IDs of those
        advisories.

    Raises:
        InvalidVersionError: An advisory version cannot be read, which ends
            the search: "not affected" would be a guess.
    """
    found: list[str] = []
    held_by: list[tuple[str, list[str]]] = []
    for version in dict.fromkeys(pool):
        try:
            text = rules.prepare(version)
            if (
                compare(text, current) <= 0
                or rules.is_pre_release(text)
                or other_scheme(text, current)
                or any(compare(text, f) < 0 for f in lowest)
            ):
                continue
        except versions.InvalidVersionError:
            continue  # the candidate itself cannot be read
        # An advisory version that cannot be read raises here, and
        # ends the search: "not affected" would be a guess.
        if not all(_assessed(text, a, rules) for a in advisories.sets):
            continue
        if _affected(text, advisories.every, compare) is None:
            found.append(text)
        elif _affected(text, advisories.opened, compare) is None:
            held_by.append(
                (
                    text,
                    [
                        a.osv_id
                        for a in advisories.rest
                        if _affected(text, [a], compare) is not None
                    ],
                )
            )
    return found, held_by


def _cleared_reason(
    cleared: str,
    source: str,
    best: str,
    held_by: Sequence[tuple[str, Sequence[str]]],
    compare: Callable[[str, str], int],
) -> str:
    """Writes the reason for a target that was found.

    Args:
        cleared: What the target clears ("clears its one open advisory").
        source: Where the candidates came from.
        best: The target.
        held_by: The candidates only an outside advisory holds.
        compare: The ecosystem's version order.

    Returns:
        The reason, naming how many other advisories hold releases below
        the target.
    """
    # Only a release below the target was moved past.
    later = {
        osv_id
        for text, ids in held_by
        if compare(text, best) < 0
        for osv_id in ids
    }
    if later:
        cleared += (
            " and 1 other advisory"
            if len(later) == 1
            else f" and {len(later)} other advisories"
        ) + " on lower releases"
    return f"{cleared} ({source})"


def _target_evidence(
    best: str,
    pool: Sequence[str],
    bounds: tuple[str, Sequence[str]],
    advisories: _PackageAdvisories,
    order: tuple[_Rules, Callable[[str, str], int]],
    registry: bool,
) -> records.TargetEvidence:
    """Says what kept the target from being lower.

    Args:
        best: The target.
        pool: The candidate versions.
        bounds: The installed version and the findings' own fixes, both
            prepared.
        advisories: The package's prepared advisories.
        order: The ecosystem's version rules and order.
        registry: Whether the candidates were the registry's releases.

    Returns:
        The advisories that affect the highest candidate below the target
        that a finding's fix did not rule out; or, when none was left,
        whether a fix did.
    """
    current, lowest = bounds
    rules, compare = order
    below: list[str] = []
    ruled_out = False
    for version in dict.fromkeys(pool):
        try:
            text = rules.prepare(version)
            if (
                compare(text, current) <= 0
                or compare(text, best) >= 0
                or rules.is_pre_release(text)
                or other_scheme(text, current)
            ):
                continue
            if any(compare(text, f) < 0 for f in lowest):
                ruled_out = True
                continue
        except versions.InvalidVersionError:
            continue
        below.append(text)
    if not below:
        return records.TargetEvidence(
            floor=ruled_out, registry_checked=registry
        )
    nearest = max(below, key=functools.cmp_to_key(compare))
    try:
        holding = {
            a.osv_id
            for a in advisories.every
            if _affected(nearest, [a], compare) is not None
        }
    except versions.InvalidVersionError:
        holding = set()
    return records.TargetEvidence(
        set_by=tuple(sorted(holding)), registry_checked=registry
    )


def package_target(
    ecosystem: enums.PackageEcosystem,
    installed: str,
    findings: Sequence[Sequence[Advisory]],
    floors: Sequence[str],
    published: Sequence[str] | None,
    withdrawn: frozenset[str] = frozenset(),
    others: Sequence[Advisory] = (),
) -> PackageTarget:
    """The one version that clears every open advisory on a package (V4-D2).

    Args:
        ecosystem: One of `ECOSYSTEMS`.
        installed: The installed version, readable.
        findings: For each open finding on the package at this version, its
            matching advisories (`matching`).
        floors: The findings' own fixes (`min_safe_version`); the target is
            never below any of them.
        published: The registry snapshot's versions, or None without one.
        withdrawn: The published versions marked deprecated or yanked.
        others: Every OSV advisory on the package, also those that do not
            affect the installed version: the target must not be affected
            by any of them either.

    Returns:
        The lowest version above the installed one and at or above every
        floor that no advisory of any finding, nor any of `others`, says
        is affected, that is not a pre-release, that is numbered like the
        installed version (`other_scheme`), and whose feature line every
        finding's advisories assess. With `published`, it is a published release
        that is not withdrawn, or a withdrawn one that is a floor itself
        (V4-D13); without, it is a floor or an advisory's fixed version,
        and the reason says the registry was not checked. With none, the
        version is None and the reason names an advisory that blocks it.
    """
    rules = ECOSYSTEMS[ecosystem]
    compare = _order(rules)
    current = rules.prepare(installed)
    count = len(findings)
    cleared = (
        "clears its one open advisory"
        if count == 1
        else f"clears all {count} open advisories"
    )
    try:
        sets = [_sorted_advisories(f, rules, compare) for f in findings]
        opened = [a for advisories in sets for a in advisories]
        rest = _sorted_advisories(others, rules, compare)
        advisories = _PackageAdvisories(sets, opened, rest, [*opened, *rest])
        lowest = [rules.prepare(f) for f in floors]
        pool, source = _candidate_pool(
            advisories, lowest, published, withdrawn, rules, compare
        )
        found, held_by = _clearing_versions(
            pool, current, lowest, advisories, rules, compare
        )
    except versions.InvalidVersionError:
        return PackageTarget(None, "an advisory version could not be read")
    if found:
        best = min(found, key=functools.cmp_to_key(compare))
        return PackageTarget(
            best,
            _cleared_reason(cleared, source, best, held_by, compare),
            _target_evidence(
                best,
                pool,
                (current, lowest),
                advisories,
                (rules, compare),
                source == "published",
            ),
        )
    try:
        return PackageTarget(
            None, _blocker(current, advisories.every, pool, rules, compare)
        )
    except versions.InvalidVersionError:
        return PackageTarget(None, "an advisory version could not be read")


FEATURE_RELEASE_PROJECTS: Mapping[enums.PackageEcosystem, tuple[str, ...]] = {
    _E.PYPI: ("django",),
    _E.MAVEN: ("org.springframework",),
}
"""Projects whose own release lines are feature releases (`4.2`, `6.1`),
for the path only (V4-D6): an exact PyPI name, or a Maven group
and its subgroups (Spring Framework, Boot, Data, Security), as the
upgrade-path benchmark labels them (`tests/LABELING.md`). The class and
lifecycle still read majors."""


def _feature_project(ecosystem: enums.PackageEcosystem, name: str) -> bool:
    """Says whether a package is on `FEATURE_RELEASE_PROJECTS`."""
    for project in FEATURE_RELEASE_PROJECTS.get(ecosystem, ()):
        if ecosystem is _E.MAVEN:
            group = name.partition(":")[0]
            if group == project or group.startswith(project + "."):
                return True
        elif name.lower() == project:
            return True
    return False


def _line_name(
    ecosystem: enums.PackageEcosystem, line: tuple[int, ...], feature: bool
) -> str:
    """A line as the report shows it: `5`, `0.3`, `4.2`, or `1!2` for a
    PyPI line with an epoch (`_pypi_branch` puts the epoch first)."""
    epoch = 0
    if ecosystem is _E.PYPI and not feature:
        epoch, line = line[0], line[1:]
    name = ".".join(str(part) for part in line)
    return f"{epoch}!{name}" if epoch else name


def upgrade_path(
    ecosystem: enums.PackageEcosystem,
    name: str,
    installed: str,
    target: str,
    published: Sequence[str],
    withdrawn: frozenset[str],
    findings: Sequence[Sequence[Advisory]],
    others: Sequence[Advisory] = (),
) -> tuple[records.PathStep, ...]:
    """The release lines a package target crosses (V4-D6).

    A line is crossed when it is above the installed version's line and
    at or below the target's. Each gets its newest published release that
    is not a pre-release and is numbered like the installed version
    (`other_scheme`), preferring one that is not withdrawn (a line whose
    every release is deprecated, as npm `tar` 5 and 6, still shows its
    newest), and whether that release is still
    vulnerable: `yes` when any advisory of the package affects it,
    `unassessed` when the findings' advisories do not assess its feature
    line (`_assessed`), else `no`.

    Args:
        ecosystem: One of `ECOSYSTEMS`.
        name: The package, as `osv_feed.package_key` gives it.
        installed: The installed version.
        target: The package target.
        published: The registry snapshot's versions.
        withdrawn: The published versions marked deprecated or yanked.
        findings: For each open finding, its matching advisories.
        others: Every OSV advisory on the package.

    Returns:
        The steps in line order, or empty when the target is one line away
        or less, or a version cannot be read.
    """
    rules = ECOSYSTEMS[ecosystem]
    compare = _order(rules)
    try:
        current = rules.prepare(installed)
        goal = rules.prepare(target)
        feature = _feature_project(ecosystem, name)
        if feature:
            line_of: Callable[[str], tuple[int, ...] | None] = _feature_line
        else:
            line_of = line_for(rules, current, published)
        start, end = line_of(current), line_of(goal)
        if start is None or end is None or start >= end:
            return ()
        newest: dict[tuple[int, ...], tuple[bool, str]] = {}
        for version in published:
            try:
                text = rules.prepare(version)
                if rules.is_pre_release(text) or other_scheme(text, current):
                    continue
                line = line_of(text)
            except versions.InvalidVersionError:
                continue  # One unreadable release does not hide the path.
            if line is None or not start < line <= end:
                continue
            kept = version not in withdrawn
            held = newest.get(line)
            if (
                held is None
                or (kept and not held[0])
                or (kept == held[0] and compare(text, held[1]) > 0)
            ):
                newest[line] = (kept, text)
        if len(newest) < 2:
            return ()
        sets = [_sorted_advisories(f, rules, compare) for f in findings]
        opened = [a for advisories in sets for a in advisories]
        every = [*opened, *_sorted_advisories(others, rules, compare)]
        return tuple(
            records.PathStep(
                _line_name(ecosystem, line, feature),
                text,
                _still_vulnerable(text, every, opened, rules, compare),
            )
            for line, (_, text) in sorted(newest.items())
        )
    except versions.InvalidVersionError:
        return ()


def affected(
    ecosystem: enums.PackageEcosystem,
    version: str,
    advisories: Sequence[Advisory],
) -> bool | None:
    """Says whether any advisory's data says a version is affected.

    Args:
        ecosystem: One of `ECOSYSTEMS`.
        version: The version.
        advisories: The package's advisories.

    Returns:
        True or False, or None when a version cannot be read.
    """
    rules = ECOSYSTEMS[ecosystem]
    compare = _order(rules)
    try:
        sorted_ = _sorted_advisories(advisories, rules, compare)
        return _affected(rules.prepare(version), sorted_, compare) is not None
    except versions.InvalidVersionError:
        return None


def _still_vulnerable(
    text: str,
    every: Sequence[Advisory],
    opened: Sequence[Advisory],
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> str:
    """`yes`, `unassessed` or `no` for one path step (V4-D6).

    With no advisory at all nothing has assessed the release, so it is
    `unassessed`, never `no`.
    """
    if _affected(text, every, compare) is not None:
        return "yes"
    if not every or not _assessed(text, opened, rules):
        return "unassessed"
    return "no"


def _blocker(
    current: str,
    advisories: Sequence[Advisory],
    pool: Sequence[str],
    rules: _Rules,
    compare: Callable[[str, str], int],
) -> str:
    """Says which advisory keeps a package from having one target.

    Args:
        current: The installed version, prepared.
        advisories: Every open advisory on the package, sorted.
        pool: The versions that were tried.
        rules: The ecosystem's rules.
        compare: The comparator from `_order`.

    Returns:
        `no release clears every open advisory: X affects the newest one
        (V)`, or a reason without a name when none is found.

    Raises:
        InvalidVersionError: An advisory version cannot be read.
    """
    newest: str | None = None
    for version in pool:
        try:
            text = rules.prepare(version)
            if (
                rules.is_pre_release(text)
                or other_scheme(text, current)
                or compare(text, current) <= 0
            ):
                continue
            if newest is None or compare(text, newest) > 0:
                newest = text
        except versions.InvalidVersionError:
            continue
    if newest is None:
        return "no release above the installed version is known"
    held = _affected(newest, advisories, compare)
    if held is None:
        return (
            "no release clears every open advisory on a line they all" " assess"
        )
    return (
        "no release clears every open advisory:"
        f" {held[0].osv_id} affects the newest one ({newest})"
    )


def readable(ecosystem: enums.PackageEcosystem, installed: str | None) -> bool:
    """Says whether an installed version can be compared.

    Args:
        ecosystem: One of `ECOSYSTEMS`.
        installed: The installed version, or None.

    Returns:
        True when the ecosystem's comparator reads it.
    """
    if not installed or installed == _ZERO:
        return False
    rules = ECOSYSTEMS[ecosystem]
    try:
        text = rules.prepare(installed)
        rules.compare(text, text)
    except versions.InvalidVersionError:
        return False
    return True
