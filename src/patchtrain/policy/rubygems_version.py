"""RubyGems version comparison (design 5.2, V4-D20).

A gem version is dot-separated segments of digits and letters, ordered as
`Gem::Version` does: a segment of letters sorts below any number, so a
version with a letter segment is a pre-release of the version before it
(`1.0.0.rc1` is below `1.0.0`), and trailing zeros do not count (`2.0` is
`2.0.0`). A `-` is read as `.pre.`. The text is untrusted: it is plain
printable ASCII of a safe length, and an error never repeats it.
"""

import re

from patchtrain.domain import versions

_ECOSYSTEM = "rubygems"
_FORMAT = re.compile(
    r"[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_SEGMENT = re.compile(r"[0-9]+|[a-zA-Z]+")


def _segments(text: str) -> list[int | str]:
    """Splits a version into its numbers and letter runs.

    Args:
        text: A gem version.

    Returns:
        The segments in order; numbers are integers.

    Raises:
        InvalidVersionError: The text is not a gem version.
    """
    versions.check_text(text, _ECOSYSTEM)
    if _FORMAT.fullmatch(text) is None:
        raise versions.InvalidVersionError(f"{_ECOSYSTEM}: not a version")
    found = _SEGMENT.findall(text.replace("-", ".pre."))
    return [int(part) if part.isdigit() else part for part in found]


def _canonical(segments: list[int | str]) -> list[int | str]:
    """Drops the trailing zeros of the release part and of the rest."""
    split = next(
        (i for i, part in enumerate(segments) if isinstance(part, str)),
        len(segments),
    )
    head, tail = segments[:split], segments[split:]
    for part in (head, tail):
        while part and part[-1] == 0:
            part.pop()
    return head + tail


def compare(left: str, right: str) -> int:
    """Compares two gem versions.

    Args:
        left: A version, for example `7.1.3.4` or `1.0.0.rc1`.
        right: Another.

    Returns:
        -1 if `left` is older, 0 if they are the same version, 1 if newer.

    Raises:
        InvalidVersionError: Either text is not a gem version.
    """
    one = _canonical(_segments(left))
    two = _canonical(_segments(right))
    for index in range(max(len(one), len(two))):
        a = one[index] if index < len(one) else 0
        b = two[index] if index < len(two) else 0
        if a == b:
            continue
        if isinstance(a, str) and isinstance(b, int):
            return -1
        if isinstance(a, int) and isinstance(b, str):
            return 1
        return -1 if a < b else 1  # type: ignore[operator]
    return 0


def is_pre_release(text: str) -> bool:
    """Says whether a gem version is a pre-release.

    Args:
        text: A gem version.

    Returns:
        True when any segment is made of letters.

    Raises:
        InvalidVersionError: The text is not a gem version.
    """
    return any(isinstance(part, str) for part in _segments(text))


def major_minor(text: str) -> tuple[int, int]:
    """Reads the first two numbers of a gem version.

    Args:
        text: A gem version.

    Returns:
        `(major, minor)`; a missing or non-numeric part is 0.

    Raises:
        InvalidVersionError: The text is not a gem version.
    """
    release = [part for part in _segments(text)[:2] if isinstance(part, int)]
    release += [0] * (2 - len(release))
    return release[0], release[1]
