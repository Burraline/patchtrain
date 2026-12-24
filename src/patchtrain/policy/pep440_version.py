"""PyPI version comparison, PEP 440 (design 5.2, spec v0.2b T10).

PEP 440 orders versions with an epoch (`1!2.0`), a release (`1.4.2`), then
pre-releases (`a`, `b`, `rc`), the release itself, post-releases and
development releases, with a local version (`+ubuntu1`) after those. The
parsing and ordering are the reference implementation's, `packaging.version`;
this module adds the length and character checks that untrusted text needs
and the shared error.

PyPI versions that are not valid PEP 440 (the old "legacy" forms) are
refused, never ordered by guess.
"""

import packaging.version

from patchtrain.domain import versions

_ECOSYSTEM = "pypi"


def parse(text: str) -> packaging.version.Version:
    """Parses a PEP 440 version.

    Args:
        text: For example `1.0rc1` or `1!2.0.post3`.

    Returns:
        The parsed version.

    Raises:
        InvalidVersionError: The text is not printable ASCII of a safe
            length, or is not a valid PEP 440 version. Surrounding spaces
            are refused too, though `packaging` would trim them.
    """
    versions.check_text(text, _ECOSYSTEM)
    if text != text.strip():
        raise versions.InvalidVersionError(
            f"{_ECOSYSTEM}: the version has surrounding spaces"
        )
    try:
        return packaging.version.Version(text)
    except packaging.version.InvalidVersion as error:
        raise versions.InvalidVersionError(
            f"{_ECOSYSTEM}: not a valid PEP 440 version"
        ) from error


def line(text: str) -> tuple[int, int, int]:
    """Returns a version's epoch and major.minor line.

    Args:
        text: A PEP 440 version, such as `3.2.7` or `1!2`.

    Returns:
        `(epoch, major, minor)`: `(0, 3, 2)` for `3.2.7`, `(1, 2, 0)` for
        `1!2`.

    Raises:
        InvalidVersionError: The text is not a valid PEP 440 version.
    """
    version = parse(text)
    release = (*version.release, 0)
    return version.epoch, release[0], release[1]


def compare(left: str, right: str) -> int:
    """Compares two PEP 440 versions.

    Args:
        left: A PEP 440 version.
        right: Another.

    Returns:
        -1 if `left` is older, 0 if they are equal, 1 if `left` is newer.

    Raises:
        InvalidVersionError: Either text is not a valid PEP 440 version.
    """
    one, two = parse(left), parse(right)
    return (one > two) - (one < two)
