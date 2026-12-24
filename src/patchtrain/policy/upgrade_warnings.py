"""Warnings beside the upgrade class (UE-D1, UE-D4).

The class (`policy.ceiling`) comes from version numbers alone. A measurement
on real upgrades found same-branch releases that break callers, so
evidence the registry already gave is shown beside it: here, a
fix that needs a newer runtime than the installed version (PyPI
`requires-python`, npm `engines.node`, Rust `rust_version`, Go `go`
line, Ruby `required_ruby_version`), and a package whose own policy lets
a minor release break callers (UE-D2). A warning never changes the class,
the lifecycle, the queue, the SLA or the ceiling (design 5.6).

A requirement is untrusted text. It is read with the ecosystem's own
grammar, and one that cannot be read is counted, never guessed. Pure
functions: no file, clock or network access.
"""

import dataclasses
import datetime
import re
from collections.abc import Collection
from collections.abc import Mapping
from typing import Final

from packaging import specifiers

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import versions
from patchtrain.policy import npm_range
from patchtrain.policy import osv

_E = enums.PackageEcosystem

MINOR_RELEASES_MAY_BREAK: Final = {
    (_E.NPM, "typescript"): (
        "https://github.com/microsoft/TypeScript/issues/14116 (team"
        " comment, 2017: TypeScript never claimed to follow semantic"
        " versioning)"
    ),
    (_E.PYPI, "numpy"): (
        "https://numpy.org/neps/nep-0023-backwards-compatibility.html"
        " (deprecated APIs may be removed in any minor release)"
    ),
}
"""The shipped list (UE-D2): packages whose own published policy lets a
minor release break callers, each with its source. A name is as the
registry keys it: npm exactly, PyPI normalised (PEP 503). Each entry needs a
row in the labelled set (`tests/LABELING.md`). A team adds names in its
fleet rules (`minor_releases_may_break`); it cannot remove shipped ones."""
_SHOWN = 48
"""The longest requirement text a warning repeats; longer text is cut."""
_PYTHONS = tuple(f"2.{minor}" for minor in range(8)) + tuple(
    f"3.{minor}" for minor in range(60)
)
"""The Python versions a `requires-python` floor is looked for in."""
_NODE_VERSION = re.compile(
    r"v?(0|[1-9][0-9]{0,5})(?:\.(0|[1-9][0-9]{0,5}|[xX*]))?"
    r"(?:\.(0|[1-9][0-9]{0,5}|[xX*]))?(?:-[0-9A-Za-z.-]{1,64})?"
)
_NODE_OPERATOR = re.compile(r"(>=|<=|>|<|=|\^|~)?\s*(\S+)")
_GO_VERSION = re.compile(
    r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})(?:\.(0|[1-9][0-9]{0,5}))?"
    r"(?:(?:alpha|beta|rc)[0-9]{1,6})?"
)
_RUBY_CONSTRAINT = re.compile(
    r"\s*(>=|<=|~>|!=|>|<|=)?\s*([0-9]{1,6}(?:\.[0-9]{1,6}){0,3})\s*"
)
_GO_HARD_MINIMUM = (1, 21, 0)
"""From Go 1.21 the `go` line is a minimum; before, it was advice."""
_STATED_ONLY = frozenset({_E.GO, _E.MAVEN})
"""Ecosystems whose floors are read one version at a time: a version whose
file was not read has no entry, and that is not "states none"."""
_RUST_VERSION = re.compile(
    r"(0|[1-9][0-9]{0,5})(?:\.(0|[1-9][0-9]{0,5}))?(?:\.(0|[1-9][0-9]{0,5}))?"
)


@dataclasses.dataclass(frozen=True)
class Warnings:
    """What the runtime requirements say about one move.

    Attributes:
        reasons: Short texts to show, such as
            `requires-python >=3.6 -> >=3.7`; empty when there is none.
        unreadable: How many of the two requirements could not be read.
    """

    reasons: tuple[str, ...] = ()
    unreadable: int = 0


def _python_floor(text: str) -> tuple[int, ...] | None:
    """The lowest Python minor a `requires-python` allows.

    Args:
        text: The stated requirement.

    Returns:
        `(major, minor)`, or None when it cannot be read or allows none of
        the known versions.
    """
    try:
        allowed = specifiers.SpecifierSet(text)
    except specifiers.InvalidSpecifier:
        return None
    for python in _PYTHONS:
        if allowed.contains(python, prereleases=True):
            return tuple(int(part) for part in python.split("."))
    return None


def _node_part(text: str | None) -> int:
    """One number of a Node version; a wildcard or a missing part is 0."""
    return int(text) if text and text.isdigit() else 0


def _node_floor(text: str) -> tuple[int, ...] | None:
    """The lowest Node version an `engines.node` range allows.

    Only the lower bounds are read: in each `||` alternative the highest
    lower bound of its comparators, and across alternatives the lowest. An
    upper bound (`<`, `<=`) does not move the floor.

    Args:
        text: The stated range.

    Returns:
        `(major, minor, patch)`, or None when a part cannot be read.
    """
    floors = []
    for alternative in text.split("||"):
        words = alternative.replace(" - ", " <= ", 1).split()
        floor: tuple[int, ...] = (0, 0, 0)
        index = 0
        while index < len(words):
            word = words[index]
            if word in (
                ">=",
                "<=",
                ">",
                "<",
                "=",
                "^",
                "~",
            ) and index + 1 < len(words):
                word += words[index + 1]
                index += 1
            index += 1
            if word in ("*", "x", "X"):
                continue
            found = _NODE_OPERATOR.fullmatch(word)
            version = _NODE_VERSION.fullmatch(found.group(2)) if found else None
            if found is None or version is None:
                return None
            if found.group(1) in ("<", "<="):
                continue
            floor = max(floor, tuple(_node_part(p) for p in version.groups()))
        floors.append(floor)
    return min(floors) if floors else None


def _rust_floor(text: str) -> tuple[int, ...] | None:
    """The Rust version a crate's `rust_version` names.

    Cargo's `rust-version` is one version, `1.70` or `1.70.0`, never a range
    or a pre-release.

    Args:
        text: The stated version.

    Returns:
        `(major, minor, patch)`, or None when it is not that form.
    """
    found = _RUST_VERSION.fullmatch(text)
    if found is None:
        return None
    return tuple(_node_part(part) for part in found.groups())


def _go_floor(text: str) -> tuple[int, ...] | None:
    """The Go version a `go.mod` names.

    Args:
        text: The stated version (`1.23.0`, `1.21rc1`), or `none` for a
            module with no `go` line.

    Returns:
        `(major, minor, patch)`, or None when it is not that form. A
        release candidate counts as its release.
    """
    if text == "none":
        return (0, 0, 0)
    found = _GO_VERSION.fullmatch(text)
    if found is None:
        return None
    return tuple(_node_part(part) for part in found.groups())


def _ruby_floor(text: str) -> tuple[int, ...] | None:
    """The lowest Ruby a gem's `required_ruby_version` allows.

    Only the lower bounds are read: of the comma-separated constraints, the
    highest of `>=`, `>`, `~>` and `=`. An upper bound or `!=` does not move
    the floor.

    Args:
        text: The stated requirement, such as `>= 2.7, < 4`.

    Returns:
        `(major, minor, patch)`, or None when a constraint cannot be read.
    """
    floor: tuple[int, ...] = (0, 0, 0)
    for part in text.split(","):
        found = _RUBY_CONSTRAINT.fullmatch(part)
        if found is None:
            return None
        if found.group(1) in ("<", "<=", "!="):
            continue
        numbers = [int(n) for n in found.group(2).split(".")]
        floor = max(floor, (tuple(numbers) + (0, 0, 0))[:3])
    return floor


_MAVEN_LINE = re.compile(r"(0|[1-9][0-9]{0,8})(?:\.(0|[1-9][0-9]{0,8}))?")


def maven_line(version: str) -> str | None:
    """The `major.minor` line of a Maven version (`6.1` for `6.1.14`).

    Args:
        version: The version.

    Returns:
        The line, or None when the version does not start with a number.
    """
    found = _MAVEN_LINE.match(version)
    if found is None:
        return None
    return f"{found.group(1)}.{found.group(2) or 0}"


def line_starts(listed: Collection[str], limit: int) -> dict[str, str]:
    """The first release of each of a Maven package's newest lines.

    A Java level is read for these releases only, whichever version the
    fleet runs, so no version of the fleet's is sent (V4-D26 (a),
    as V4-D19 b for Go). A line's other releases take its first release's
    level.

    Args:
        listed: The registry's versions.
        limit: The most lines kept, newest first.

    Returns:
        Line to its lowest release that the comparator reads and that is
        not a pre-release, for the newest `limit` lines.
    """
    rules = osv.ECOSYSTEMS[_E.MAVEN]
    starts: dict[str, tuple[str, str]] = {}
    for version in listed:
        line = maven_line(version)
        try:
            prepared = rules.prepare(version)
            if line is None or rules.is_pre_release(prepared):
                continue
            held = starts.get(line)
            if held is None or rules.compare(prepared, held[1]) < 0:
                starts[line] = (version, prepared)
        except versions.InvalidVersionError:
            continue
    newest = sorted(
        starts,
        key=lambda line: tuple(int(p) for p in line.split(".")),
        reverse=True,
    )
    return {line: starts[line][0] for line in newest[:limit]}


def _java_floor(text: str) -> tuple[int, ...] | None:
    """The Java level a Maven version's file states (`17`), as a floor."""
    return (int(text),) if text.isdigit() and len(text) <= 2 else None


_FLOORS = {
    _E.MAVEN: _java_floor,
    _E.PYPI: _python_floor,
    _E.NPM: _node_floor,
    _E.CARGO: _rust_floor,
    _E.GO: _go_floor,
    _E.RUBYGEMS: _ruby_floor,
}
_NAMES = {
    _E.MAVEN: "java",
    _E.PYPI: "requires-python",
    _E.NPM: "engines.node",
    _E.CARGO: "rust",
    _E.GO: "go",
    _E.RUBYGEMS: "ruby",
}
_OWN_JAVA: Final = " (the package's own Java level)"
"""Said after a Maven package's Java levels, so that `java 7 -> 17` does
not read as the application's Java level (the build files give that)."""
_LOWEST = {
    _E.MAVEN: (0,),
    _E.PYPI: (0, 0),
    _E.NPM: (0, 0, 0),
    _E.CARGO: (0, 0, 0),
    _E.GO: (0, 0, 0),
    _E.RUBYGEMS: (0, 0, 0),
}
"""The floor of a version that states no requirement."""


def _published_as(
    ecosystem: enums.PackageEcosystem,
    version: str,
    published: tuple[str, ...],
) -> str | None:
    """Finds a version among the published ones, as the ecosystem compares.

    Args:
        ecosystem: `pypi` or `npm`.
        version: The version to look up (`2.0` finds a published `2.0.0`
            on PyPI).
        published: The registry's versions.

    Returns:
        The published spelling, or None when it is not published or cannot
        be read.
    """
    if version in published:
        return version
    rules = osv.ECOSYSTEMS[ecosystem]
    try:
        wanted = rules.prepare(version)
    except versions.InvalidVersionError:
        return None
    for key in published:
        try:
            if rules.compare(rules.prepare(key), wanted) == 0:
                return key
        except versions.InvalidVersionError:
            continue
    return None


def _shown(text: str | None) -> str:
    if text is None:
        return "none"
    return text if len(text) <= _SHOWN else text[: _SHOWN - 3] + "..."


def listed_key(ecosystem: enums.PackageEcosystem, name: str) -> str:
    """The form a package name takes on the list.

    Args:
        ecosystem: The package's ecosystem.
        name: The name as the finding gives it.

    Returns:
        The PEP 503 form for PyPI, the name unchanged for anything else.
    """
    return identity.pypi_name(name) if ecosystem == _E.PYPI else name


def listed_reason(
    ecosystem: enums.PackageEcosystem,
    name: str,
    added: Collection[tuple[enums.PackageEcosystem, str]] = (),
) -> str | None:
    """Says whether a package is listed as breaking in minor releases.

    Args:
        ecosystem: The package's ecosystem.
        name: Its name, as the finding gives it.
        added: The team's own entries, as `(ecosystem, listed_key(...))`.

    Returns:
        `listed: minor releases may break (<name>)` for a shipped or added
        entry, `... (<name>, fleet rules)` for an added one only, or None.
    """
    key = (ecosystem, listed_key(ecosystem, name))
    if key in MINOR_RELEASES_MAY_BREAK:
        return f"listed: minor releases may break ({key[1]})"
    if key in added:
        return f"listed: minor releases may break ({key[1]}, fleet rules)"
    return None


KNOWN_BREAKS: Final = {
    "org.springframework": (
        (
            6,
            "Spring Framework 6 needs Java 17 and Jakarta EE 9 (javax.* to"
            " jakarta.*)",
            "https://github.com/spring-projects/spring-framework/wiki/"
            "Spring-Framework-6.0-Release-Notes (Spring Framework 6.0 raises"
            " the minimum requirements to Java 17+ and Jakarta EE 9+)",
        ),
    ),
    "org.springframework.security": (
        (
            6,
            "Spring Security 6 needs Java 17 and the jakarta namespace"
            " (javax.* to jakarta.*)",
            "https://spring.io/blog/2022/11/21/spring-security-5-8-and-6-0-"
            "are-now-ga (Spring Security 6 requires JDK 17 and uses the"
            " jakarta namespace)",
        ),
    ),
    "org.springframework.boot": (
        (
            3,
            "Spring Boot 3 needs Java 17 and the Jakarta EE APIs (javax.* to"
            " jakarta.*)",
            "https://github.com/spring-projects/spring-boot/wiki/"
            "Spring-Boot-3.0-Migration-Guide (Spring Boot 3.0 requires Java"
            " 17 or later; dependencies move to Jakarta EE)",
        ),
        (
            4,
            "Spring Boot 4 needs a Servlet 6.1 server (Undertow is dropped),"
            " uses Jackson 3 (tools.jackson) and splits into modular"
            " starters",
            "https://github.com/spring-projects/spring-boot/wiki/"
            "Spring-Boot-4.0-Migration-Guide (Servlet 6.1 baseline,"
            " Undertow removed, Jackson 3 as the preferred JSON library,"
            " new modular starters)",
        ),
    ),
}
"""The shipped list of known Maven breaks (V4-D26):
Maven group to its entries, each the major release that breaks, the warning
and its source. A fix, or a package target, that moves a package of the
group from below an entry's major to it or above gets that warning. An
entry needs its project's own release notes as the source."""


def known_breaks(
    ecosystem: enums.PackageEcosystem | None,
    name: str | None,
    installed: str | None,
    fix: str,
) -> tuple[str, ...]:
    """Names the shipped known breaks that a Maven fix crosses (V4-D26).

    Args:
        ecosystem: The finding's ecosystem; only Maven is listed.
        name: Its `group:artifact` name.
        installed: The installed version.
        fix: The fix chosen.

    Returns:
        The warning of each entry the move crosses, such as `Spring
        Framework 6 needs Java 17 and Jakarta EE 9 (javax.* to jakarta.*)`:
        those whose major is above the installed one and at or below the
        fix's; empty otherwise, including when either major cannot be read.
    """
    if ecosystem != _E.MAVEN or not name or not installed:
        return ()
    entries = KNOWN_BREAKS.get(name.partition(":")[0], ())
    majors = [_major(v) for v in (installed, fix)]
    if majors[0] is None or majors[1] is None:
        return ()
    return tuple(
        warning
        for first, warning, _ in entries
        if majors[0] < first <= majors[1]
    )


def _major(version: str) -> int | None:
    head = version.split(".", 1)[0]
    return int(head) if head.isdigit() and len(head) <= 6 else None


_NODE_PREFIX: Final = "engines.node "


def with_node_end(
    reason: str, ended: Mapping[str, datetime.date | None]
) -> str:
    """Adds the end date of the installed Node.js line to a warning.

    Args:
        reason: One warning, such as `engines.node >=14.0.0 -> >=20.0.0`.
        ended: Each ended Node.js line (`14`, or `0.10` before 4) with its
            end date, or None when the date is not given.

    Returns:
        The warning with `(Node.js 14 ended 2023-04-30)` when it is an
        `engines.node` warning whose installed floor is on an ended line
        (V4-D25); otherwise the warning unchanged,
        including when the installed version states none. A line ended
        on an unknown date gets `(Node.js 3 has ended)`.
    """
    if not reason.startswith(_NODE_PREFIX) or " -> " not in reason:
        return reason
    installed = reason[len(_NODE_PREFIX) :].split(" -> ", 1)[0]
    floor = _node_floor(installed) if installed != "none" else None
    if floor is None:
        return reason
    line = str(floor[0]) if floor[0] > 0 else f"0.{floor[1]}"
    if line not in ended:
        return reason
    end = ended[line]
    if end is None:
        return f"{reason} (Node.js {line} has ended)"
    return f"{reason} (Node.js {line} ended {end.isoformat()})"


_MAX_PEER_WARNINGS: Final = 5
"""The most peer warnings one fix gives, in name order."""


def dependent_warnings(
    name: str,
    installed: str,
    fix: str,
    dependent_peers: Collection[tuple[str, str]],
) -> tuple[str, ...]:
    """Names the dependents whose own peer range rules out the fix.

    A plugin pinned to `svelte ^4` breaks when Svelte moves to 5. Only a
    range that holds the installed version and not
    the fix is named, so a range that the install already breaks, or one
    that is not read (`npm_range.satisfies`), says nothing.

    Args:
        name: The finding's package, the dependents' peer.
        installed: Its installed version.
        fix: The fix chosen.
        dependent_peers: Each dependent's scanner ID (`vite-plugin@2.4.0`)
            with the peer range it states for `name`.

    Returns:
        Up to `_MAX_PEER_WARNINGS` reasons, each
        `dependent {id} peer {name} {range} excludes {fix}`, in ID order.
    """
    reasons = []
    for dependent, wanted in sorted(dependent_peers):
        if npm_range.satisfies(wanted, installed) and (
            npm_range.satisfies(wanted, fix) is False
        ):
            reasons.append(
                f"dependent {dependent} peer {name} {wanted} excludes {fix}"
            )
    return tuple(reasons[:_MAX_PEER_WARNINGS])


def _is_pre_release(version: str) -> bool:
    """Says whether an npm version has a pre-release part (`-rc.1`)."""
    return "-" in version.split("+", 1)[0]


def peer_warnings(
    fix: str,
    published: tuple[str, ...],
    peers: Mapping[str, Mapping[str, str]],
    installed: Mapping[str, tuple[str, ...]],
) -> tuple[str, ...]:
    """Warns when an npm fix's peers need newer packages than are installed.

    Only the lower bound of each range is read, as for `engines.node`
    (UE-D1): a peer installed below the range's floor would break, such as
    `react-router` 7 with `react` 17 installed. An installed pre-release of
    the floor's own version (`18.0.0-rc.1` for `>=18`) is below it, as npm
    orders it. A range or a version that cannot be read
    gives no warning.

    Args:
        fix: The version the finding moves to.
        published: The registry's versions of the package.
        peers: Each published version's `peerDependencies`.
        installed: Package name to the versions installed on the asset.

    Returns:
        Up to `_MAX_PEER_WARNINGS` reasons, such as `peer react >=18
        (installed 17.0.2)`, in name order; empty when none.
    """
    key = _published_as(_E.NPM, fix, published)
    stated = peers.get(key) if key is not None else None
    if not stated:
        return ()
    reasons = []
    for name in sorted(stated):
        floor = _node_floor(stated[name])
        if floor is None or floor == (0, 0, 0):
            continue
        below = [
            version
            for version in installed.get(name, ())
            if (have := _node_floor(version)) is not None
            and (have < floor or (have == floor and _is_pre_release(version)))
        ]
        if below:
            shown = ", ".join(below)
            reasons.append(
                f"peer {name} {_shown(stated[name])} (installed {shown})"
            )
    return tuple(reasons[:_MAX_PEER_WARNINGS])


def runtime_warnings(
    ecosystem: enums.PackageEcosystem,
    installed: str,
    fix: str,
    published: tuple[str, ...],
    runtime: Mapping[str, str] | None,
) -> Warnings:
    """Warns when the fix needs a newer runtime than the installed version.

    Args:
        ecosystem: The finding's ecosystem. Only PyPI, npm, Cargo, Go and
            RubyGems state one here.
        installed: The installed version.
        fix: The version the finding moves to.
        published: The registry's versions of the package.
        runtime: Version to stated requirement from the registry snapshot,
            or None when none were recorded (Maven, or an older snapshot).

    Returns:
        One reason when the fix's floor is above the installed version's
        (a version that states none has the lowest floor), else none. A
        version the registry does not publish gives none. A stated
        requirement that cannot be read is counted and gives no reason.
    """
    floor_of = _FLOORS.get(ecosystem)
    if floor_of is None or runtime is None:
        return Warnings()
    keys = [_published_as(ecosystem, v, published) for v in (installed, fix)]
    if None in keys:
        return Warnings()
    if ecosystem == _E.MAVEN:
        starts = line_starts(published, len(published))
        keys = [
            key if key in runtime else starts.get(maven_line(key) or "")
            for key in keys
            if key is not None
        ]
    texts = [runtime.get(key) if key is not None else None for key in keys]
    if ecosystem in _STATED_ONLY and None in texts:
        return Warnings()
    floors = [
        _LOWEST[ecosystem] if text is None else floor_of(text) if text else None
        for text in texts
    ]
    unreadable = sum(1 for floor in floors if floor is None)
    if unreadable or floors[1] <= floors[0]:  # type: ignore[operator]
        return Warnings(unreadable=unreadable)
    reason = f"{_NAMES[ecosystem]} {_shown(texts[0])} -> {_shown(texts[1])}"
    if ecosystem == _E.MAVEN:
        reason += _OWN_JAVA
    if ecosystem == _E.GO and floors[1] < _GO_HARD_MINIMUM:  # type: ignore[operator]
        reason += " (a language version before Go 1.21, not a minimum)"
    return Warnings((reason,))
