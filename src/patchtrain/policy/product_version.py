"""Product version comparison for scanner fixes (V2B-D29).

A product finding (the generic adapter's vendor, product and version) has no
ecosystem of its own, so its versions are read strictly: one to eight
numbers of up to nine digits, separated by dots, such as `9.0.73` or
`10.0.17763.1234`. Anything else (a letter, a dash, a leading `v`, an empty
part) is refused, so an unusual version is never ordered by guess. Missing
trailing numbers are zero: `9.0` equals `9.0.0`.
"""

import re

from patchtrain.domain import versions

_ECOSYSTEM = "product"
_DOTTED = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,7}")


def parse(text: str) -> tuple[int, ...]:
    """Parses a product version.

    Args:
        text: For example `9.0.73`.

    Returns:
        The numbers, with trailing zeros removed (`9.0.0` gives `(9,)`).

    Raises:
        InvalidVersionError: The text is not one to eight dot-separated
            numbers of up to nine digits.
    """
    versions.check_text(text, _ECOSYSTEM)
    if not _DOTTED.fullmatch(text):
        raise versions.InvalidVersionError(
            f"{_ECOSYSTEM}: a version is dot-separated numbers"
        )
    numbers = [int(part) for part in text.split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def compare(left: str, right: str) -> int:
    """Orders two product versions.

    Args:
        left: A product version.
        right: Another.

    Returns:
        A negative number, zero or a positive number as `left` is lower
        than, equal to or higher than `right`.

    Raises:
        InvalidVersionError: Either version cannot be read (see `parse`).
    """
    a, b = parse(left), parse(right)
    return (a > b) - (a < b)


def major_minor(text: str) -> tuple[int, int]:
    """The first two numbers of a product version.

    Args:
        text: A product version.

    Returns:
        `(major, minor)`, with a missing minor read as 0.

    Raises:
        InvalidVersionError: The version cannot be read (see `parse`).
    """
    numbers = (*parse(text), 0)
    return numbers[0], numbers[1]
