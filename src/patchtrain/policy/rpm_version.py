"""RPM version comparison (design section 5.2).

A faithful port of RPM's `rpmvercmp` (including `~` and `^`), plus
comparison of epoch:version-release strings (parsing lives in
`domain.nevra`). Pure functions with no I/O. Red Hat family distributions must
be compared with RPM rules, never with generic SemVer rules, because backported
fixes keep the upstream version and change only the release.
"""

import re

from patchtrain.domain import nevra

_DERIVATIVE_TAG = re.compile(r"\.(?:rocky|alma)(?:\.\d+)*", re.IGNORECASE)


def _is_digit(char: str) -> bool:
    return "0" <= char <= "9"


def _is_alpha(char: str) -> bool:
    return ("a" <= char <= "z") or ("A" <= char <= "Z")


def _is_alnum(char: str) -> bool:
    return _is_digit(char) or _is_alpha(char)


def compare_versions(left: str, right: str) -> int:
    """Compares two version or release strings with RPM's rules.

    Args:
        left: First string, for example `1.1.1k` or `12.el8_9`.
        right: Second string.

    Returns:
        -1 if `left` is older, 0 if equal, 1 if `left` is newer.
    """
    if left == right:
        return 0
    i = j = 0
    while i < len(left) or j < len(right):
        # Skip separators (anything but letters, digits, `~`, `^`).
        while i < len(left) and not _is_alnum(left[i]) and left[i] not in "~^":
            i += 1
        while (
            j < len(right) and not _is_alnum(right[j]) and right[j] not in "~^"
        ):
            j += 1

        # A tilde sorts before everything, even the end of the string.
        if (i < len(left) and left[i] == "~") or (
            j < len(right) and right[j] == "~"
        ):
            if not (i < len(left) and left[i] == "~"):
                return 1
            if not (j < len(right) and right[j] == "~"):
                return -1
            i += 1
            j += 1
            continue

        # A caret sorts after the end of the string but before anything else.
        if (i < len(left) and left[i] == "^") or (
            j < len(right) and right[j] == "^"
        ):
            if i >= len(left):
                return -1
            if j >= len(right):
                return 1
            if left[i] != "^":
                return 1
            if right[j] != "^":
                return -1
            i += 1
            j += 1
            continue

        if i >= len(left) or j >= len(right):
            break

        # Take one all-digit or all-letter segment from each side.
        start_i, start_j = i, j
        numeric = _is_digit(left[i])
        test = _is_digit if numeric else _is_alpha
        while i < len(left) and test(left[i]):
            i += 1
        while j < len(right) and test(right[j]):
            j += 1
        first, second = left[start_i:i], right[start_j:j]

        # Segments of different kinds: numeric is newer than alphabetic.
        if not second:
            return 1 if numeric else -1

        if numeric:
            first, second = first.lstrip("0"), second.lstrip("0")
            if len(first) != len(second):
                return 1 if len(first) > len(second) else -1
        if first != second:
            return -1 if first < second else 1

    if i >= len(left) and j >= len(right):
        return 0
    return -1 if i >= len(left) else 1


def strip_derivative_tag(release: str) -> str:
    """Removes a `.rocky` or `.alma` tag so derivatives compare like RHEL.

    Rocky and Alma rebuild Red Hat sources and add a tag to the release.
    Stripping it is an approximation (design section 5.2): it is right when
    the rebuild matches the Red Hat build, which is the normal case.

    Args:
        release: An RPM release string, for example `9.el8.rocky.0.1`.

    Returns:
        The release without the derivative tag.
    """
    return _DERIVATIVE_TAG.sub("", release)


def compare_evr(left: nevra.Evr | str, right: nevra.Evr | str) -> int:
    """Compares two EVRs: epoch first, then version, then release.

    The release is compared only when both sides have one.

    Args:
        left: An `Evr`, or text that `nevra.parse_evr` reads.
        right: The same, to compare with `left`.

    Returns:
        -1 if `left` is older, 0 if equal, 1 if `left` is newer.
    """
    first = nevra.parse_evr(left) if isinstance(left, str) else left
    second = nevra.parse_evr(right) if isinstance(right, str) else right
    if first.epoch != second.epoch:
        return -1 if first.epoch < second.epoch else 1
    result = compare_versions(first.version, second.version)
    if result or first.release is None or second.release is None:
        return result
    return compare_versions(first.release, second.release)
