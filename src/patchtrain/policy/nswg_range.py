"""Node Security WG version ranges (V4-D21).

A Node Security WG record writes `vulnerable_versions` and
`patched_versions` as npm ranges. Only the forms the records use are read:
`<`, `<=`, `>`, `>=` and `=` (or a bare version) with plain
`major.minor.patch` versions, joined by spaces (a set) and `||` (a union),
and `*`. A range with a caret, tilde, `x`, a short version, a pre-release or
anything else is not read: `parse` returns None and the caller does not
guess. The text is untrusted and capped.

A span is a list of intervals `(low, low_closed, high, high_closed)`, sorted
and merged, where a low of None starts at the lowest version and a high of
None has no end.
"""

import functools
import re
from collections.abc import Callable
from typing import Final

Interval = tuple[str | None, bool, str | None, bool]
Span = list[Interval]
Compare = Callable[[str, str], int]

MAX_TEXT: Final = 200
_VERSION = (
    r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})"
)
_COMPARATOR = re.compile(rf"(>=|<=|>|<|=)?\s*({_VERSION}|\*)")
_ZERO: Final = "0.0.0"
_EVERYTHING: Final = "99.999.99999"
"""The record's way of saying "every version": `<=99.999.99999`."""


def _comparators(text: str) -> list[tuple[str, str]] | None:
    """Splits one comparator set into `(operator, version)` pairs."""
    found: list[tuple[str, str]] = []
    position = 0
    text = text.strip()
    while position < len(text):
        match = _COMPARATOR.match(text, position)
        if match is None:
            return None
        found.append((match.group(1) or "=", match.group(2)))
        position = match.end()
        while position < len(text) and text[position] == " ":
            position += 1
    return found or None


def _set(pairs: list[tuple[str, str]], compare: Compare) -> Interval | None:
    """Intersects the comparators of one set; None when it is empty."""
    low: str | None = None
    low_closed = True
    high: str | None = None
    high_closed = True
    for operator, version in pairs:
        if version == "*":
            continue
        if operator in (">=", ">", "="):
            closed = operator != ">"
            if (
                low is None
                or compare(version, low) > 0
                or (compare(version, low) == 0 and not closed)
            ):
                low, low_closed = version, closed
        if operator in ("<=", "<", "="):
            closed = operator != "<"
            if (
                high is None
                or compare(version, high) < 0
                or (compare(version, high) == 0 and not closed)
            ):
                high, high_closed = version, closed
    if low is not None and compare(low, _ZERO) == 0 and low_closed:
        low = None
    if high is not None and high_closed and compare(high, _EVERYTHING) >= 0:
        high = None
    if high is not None and compare(high, _ZERO) == 0 and not high_closed:
        return None  # `< 0.0.0` holds no version.
    if low is not None and high is not None:
        order = compare(low, high)
        if order > 0 or (order == 0 and not (low_closed and high_closed)):
            return None
    return (low, low_closed, high, high_closed)


def normalize(intervals: Span, compare: Compare) -> Span:
    """Sorts intervals by their low end and joins the ones that touch.

    Args:
        intervals: Intervals in any order, possibly overlapping.
        compare: Orders two plain versions.

    Returns:
        The span: sorted, with overlapping or touching intervals joined.
    """

    def by_low(left: Interval, right: Interval) -> int:
        if left[0] is None or right[0] is None:
            return (right[0] is None) - (left[0] is None)
        order = compare(left[0], right[0])
        return order or (right[1] - left[1])

    merged: Span = []
    for item in sorted(intervals, key=functools.cmp_to_key(by_low)):
        if not merged:
            merged.append(item)
            continue
        low, low_closed, high, high_closed = merged[-1]
        if high is None:
            continue
        gap = compare(item[0], high) if item[0] is not None else -1
        if gap > 0 or (gap == 0 and not (high_closed or item[1])):
            merged.append(item)
            continue
        top, top_closed = item[2], item[3]
        if top is None:
            merged[-1] = (low, low_closed, None, True)
        else:
            order = compare(top, high)
            if order > 0 or (order == 0 and top_closed):
                merged[-1] = (low, low_closed, top, top_closed)
    return merged


def parse(text: object, compare: Compare) -> Span | None:
    """Reads a Node Security WG range into a span.

    Args:
        text: The record's `vulnerable_versions` or `patched_versions`.
        compare: Orders two plain versions (the npm comparator).

    Returns:
        The span (empty for a range that holds no version, such as
        `<0.0.0`), or None when the text is not in the grammar above.
    """
    if (
        not isinstance(text, str)
        or not text.strip()
        or len(text) > MAX_TEXT
        or not text.isascii()
        or not text.isprintable()
    ):
        return None
    intervals: Span = []
    for part in text.split("||"):
        pairs = _comparators(part)
        if pairs is None:
            return None
        interval = _set(pairs, compare)
        if interval is not None:
            intervals.append(interval)
    return normalize(intervals, compare)


def _same_end(left: str | None, right: str | None, compare: Compare) -> bool:
    if left is None or right is None:
        return left is None and right is None
    return compare(left, right) == 0


def same(left: Span, right: Span, compare: Compare) -> bool:
    """Says whether two spans hold the same versions.

    Args:
        left: A span.
        right: Another.
        compare: Orders two plain versions.

    Returns:
        True when they have the same intervals, end for end and open or
        closed alike.
    """
    if len(left) != len(right):
        return False
    return all(
        a[1] == b[1]
        and a[3] == b[3]
        and _same_end(a[0], b[0], compare)
        and _same_end(a[2], b[2], compare)
        for a, b in zip(left, right)
    )


def contains(span: Span, version: str, compare: Compare) -> bool:
    """Says whether a version is inside a span.

    Args:
        span: A span from `parse` or an advisory.
        version: A plain version.
        compare: Orders two plain versions.

    Returns:
        True when some interval holds it.
    """
    for low, low_closed, high, high_closed in span:
        if low is not None:
            order = compare(version, low)
            if order < 0 or (order == 0 and not low_closed):
                continue
        if high is not None:
            order = compare(version, high)
            if order > 0 or (order == 0 and not high_closed):
                continue
        return True
    return False
