"""Debian and Ubuntu version comparison (design 5.2, spec v0.2b T10).

A Debian version is `[epoch:]upstream[-revision]` (Debian Policy section
5.6.12). The epoch is an integer that beats everything after it. The upstream
version and the revision are each compared by the same rule: alternate a run
of non-digits, compared character by character, with a run of digits,
compared as numbers. Within the non-digit runs `~` sorts before everything,
even the end of the text; a letter sorts before any other character; and the
end of the text sorts before a letter. Pure functions with no I/O.

Debian and Ubuntu must be compared with these rules, never with SemVer.
"""

import re
from typing import NamedTuple

from patchtrain.domain import versions

_ECOSYSTEM = "dpkg"
_EPOCH = re.compile(r"[0-9]+")
_UPSTREAM = re.compile(r"[0-9][A-Za-z0-9.+~:-]*")
_REVISION = re.compile(r"[A-Za-z0-9.+~]+")


class Parsed(NamedTuple):
    """A Debian version split into its three parts.

    Attributes:
        epoch: The epoch; 0 when none is written.
        upstream: The upstream version.
        revision: The Debian revision; empty when none is written.
    """

    epoch: int
    upstream: str
    revision: str


def parse(text: str) -> Parsed:
    """Splits a Debian version into epoch, upstream and revision.

    The epoch is the digits before the first `:`. The revision is what follows
    the last `-`. A `:` in the upstream version is allowed only when there is
    an epoch, and a `-` only when there is a revision, as in the Policy.

    Args:
        text: For example `1:2.30-4ubuntu1~rc1`.

    Returns:
        The three parts.

    Raises:
        InvalidVersionError: The text is not a valid Debian version: it is
            empty or too long, has a character that is not printable ASCII,
            has an empty or non-numeric epoch, an upstream version that is
            empty, does not start with a digit, or has a character outside
            letters, digits and `. + - ~ :`, or an empty or invalid revision.
    """
    versions.check_text(text, _ECOSYSTEM)
    epoch = 0
    rest = text
    if ":" in rest:
        head, _, rest = rest.partition(":")
        if _EPOCH.fullmatch(head) is None:
            raise versions.InvalidVersionError(
                f"{_ECOSYSTEM}: the epoch is not a number"
            )
        epoch = int(head)
    upstream, revision = rest, ""
    if "-" in rest:
        upstream, _, revision = rest.rpartition("-")
        if _REVISION.fullmatch(revision) is None:
            raise versions.InvalidVersionError(
                f"{_ECOSYSTEM}: the revision is empty or has an invalid "
                "character"
            )
    if _UPSTREAM.fullmatch(upstream) is None:
        raise versions.InvalidVersionError(
            f"{_ECOSYSTEM}: the upstream version must start with a digit and "
            "use letters, digits and . + - ~ :"
        )
    return Parsed(epoch, upstream, revision)


def _order(char: str) -> int:
    """Sorts one character of a non-digit run (`~` first, end of text zero)."""
    if char == "":
        return 0
    if char.isdigit():
        return 0
    if char.isalpha():
        return ord(char)
    if char == "~":
        return -1
    return ord(char) + 256


def _compare_part(left: str, right: str) -> int:
    """Compares two upstream versions or two revisions."""
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (
            j < len(right) and not right[j].isdigit()
        ):
            a = _order(left[i] if i < len(left) else "")
            b = _order(right[j] if j < len(right) else "")
            if a != b:
                return -1 if a < b else 1
            i += 1
            j += 1
        start = i
        while i < len(left) and left[i].isdigit():
            i += 1
        first = int(left[start:i] or "0")
        start = j
        while j < len(right) and right[j].isdigit():
            j += 1
        second = int(right[start:j] or "0")
        if first != second:
            return -1 if first < second else 1
    return 0


def compare(left: str, right: str) -> int:
    """Compares two Debian versions.

    Args:
        left: A Debian version, for example `1.0~rc1-1`.
        right: Another.

    Returns:
        -1 if `left` is older, 0 if they are equal, 1 if `left` is newer.

    Raises:
        InvalidVersionError: Either text is not a valid Debian version.
    """
    one, two = parse(left), parse(right)
    if one.epoch != two.epoch:
        return -1 if one.epoch < two.epoch else 1
    result = _compare_part(one.upstream, two.upstream)
    if result:
        return result
    return _compare_part(one.revision, two.revision)
