"""Semantic Versioning comparison for npm (design 5.2, spec v0.2b T10).

Precedence is the SemVer 2.0.0 rule (semver.org, section 11): compare major,
minor and patch as numbers; a version with a pre-release is older than the
same version without one; pre-release identifiers are compared one by one,
numbers as numbers and below text, text as text, and a shorter list is older
than a longer one that starts the same. Build metadata (`+...`) is ignored.

npm also accepts a leading `v` (`v1.2.3`); Cargo does not (`cargo_version`
uses this module with `allow_v=False`). Pure functions with no I/O.

The `0.x` rule (design 5.2): below 1.0.0 a minor number is where breaking
changes happen, so a move from `0.4.x` to `0.5.x` is potentially breaking
even though no major number changed (`is_potentially_breaking`).
"""

import re
from typing import NamedTuple

from patchtrain.domain import versions

_NUMBER = r"(?:0|[1-9][0-9]*)"
_IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_BUILD = r"[0-9A-Za-z-]+"
_PATTERN = re.compile(
    rf"(?P<major>{_NUMBER})\.(?P<minor>{_NUMBER})\.(?P<patch>{_NUMBER})"
    rf"(?:-(?P<pre>{_IDENTIFIER}(?:\.{_IDENTIFIER})*))?"
    rf"(?:\+(?P<build>{_BUILD}(?:\.{_BUILD})*))?"
)


class Parsed(NamedTuple):
    """A Semantic Version.

    Attributes:
        major: The major number.
        minor: The minor number.
        patch: The patch number.
        pre: The pre-release identifiers, each an `int` or a `str`; empty for
            a release.
    """

    major: int
    minor: int
    patch: int
    pre: tuple[int | str, ...] = ()


def parse(
    text: str, *, allow_v: bool = True, ecosystem: str = "semver"
) -> Parsed:
    """Parses a Semantic Version, dropping the build metadata.

    Args:
        text: For example `1.2.3-rc.1+build5`.
        allow_v: True to accept one leading `v` (npm does).
        ecosystem: The name used in an error message.

    Returns:
        The parsed version.

    Raises:
        InvalidVersionError: The text is not printable ASCII of a safe length
            or is not a valid Semantic Version: a part missing, a number with
            a leading zero, an empty or invalid identifier, or any other
            character.
    """
    versions.check_text(text, ecosystem)
    body = text[1:] if allow_v and text.startswith("v") else text
    found = _PATTERN.fullmatch(body)
    if found is None:
        raise versions.InvalidVersionError(
            f"{ecosystem}: not a valid Semantic Version"
        )
    pre: tuple[int | str, ...] = ()
    if found.group("pre"):
        pre = tuple(
            int(part) if part.isdigit() else part
            for part in found.group("pre").split(".")
        )
    return Parsed(
        int(found.group("major")),
        int(found.group("minor")),
        int(found.group("patch")),
        pre,
    )


def _compare_pre(
    left: tuple[int | str, ...], right: tuple[int | str, ...]
) -> int:
    """Compares two pre-release identifier lists (SemVer 11.4)."""
    if not left or not right:
        # A release is newer than any of its pre-releases.
        return (not left) - (not right)
    for one, two in zip(left, right):
        if one == two:
            continue
        if isinstance(one, int) and isinstance(two, int):
            return -1 if one < two else 1
        if isinstance(one, int):
            return -1  # Numbers sort below text.
        if isinstance(two, int):
            return 1
        return -1 if one < two else 1
    return (len(left) > len(right)) - (len(left) < len(right))


def compare_parsed(left: Parsed, right: Parsed) -> int:
    """Compares two parsed Semantic Versions.

    Args:
        left: A parsed version.
        right: Another.

    Returns:
        -1 if `left` is older, 0 if they have the same precedence, 1 if
        `left` is newer.
    """
    one = (left.major, left.minor, left.patch)
    two = (right.major, right.minor, right.patch)
    if one != two:
        return -1 if one < two else 1
    return _compare_pre(left.pre, right.pre)


def compare(
    left: str, right: str, *, allow_v: bool = True, ecosystem: str = "semver"
) -> int:
    """Compares two Semantic Versions.

    Args:
        left: A version, for example `1.0.0-alpha.1`.
        right: Another.
        allow_v: True to accept a leading `v` on either (npm).
        ecosystem: The name used in an error message.

    Returns:
        -1 if `left` is older, 0 if they have the same precedence (build
        metadata is ignored), 1 if `left` is newer.

    Raises:
        InvalidVersionError: Either text is not a valid Semantic Version.
    """
    return compare_parsed(
        parse(left, allow_v=allow_v, ecosystem=ecosystem),
        parse(right, allow_v=allow_v, ecosystem=ecosystem),
    )


def is_potentially_breaking(
    installed: str,
    target: str,
    *,
    allow_v: bool = True,
    ecosystem: str = "semver",
) -> bool:
    """Says whether moving to `target` is a `0.x` minor bump (design 5.2).

    Args:
        installed: The installed version.
        target: The version it would move to.
        allow_v: True to accept a leading `v`.
        ecosystem: The name used in an error message.

    Returns:
        True when both are below 1.0.0 (major 0) and the minor numbers
        differ. A move within one `0.x` line, a major bump, and a move
        from 1.0.0 or later are not flagged here: a major bump is a
        different outcome (`MAJOR_UPGRADE_REQUIRED`).

    Raises:
        InvalidVersionError: Either text is not a valid Semantic Version.
    """
    old = parse(installed, allow_v=allow_v, ecosystem=ecosystem)
    new = parse(target, allow_v=allow_v, ecosystem=ecosystem)
    return old.major == 0 and new.major == 0 and old.minor != new.minor


def major(text: str, *, allow_v: bool = True, ecosystem: str = "semver") -> int:
    """Returns the major number of a Semantic Version.

    Args:
        text: A version.
        allow_v: True to accept a leading `v`.
        ecosystem: The name used in an error message.

    Returns:
        The major number.

    Raises:
        InvalidVersionError: The text is not a valid Semantic Version.
    """
    return parse(text, allow_v=allow_v, ecosystem=ecosystem).major
