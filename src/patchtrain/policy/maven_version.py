"""Maven version comparison, `ComparableVersion` (design 5.2, spec v0.2b T10).

Maven versions are loose: `1.0`, `1.0-SNAPSHOT`, `2.0.0.RC1`, `1.2.3-sp2`,
`4.0.0.Final` are all in use. The ordering is Maven's `ComparableVersion`
(Apache Maven 3.9): the text is lower-cased and split into items at `.` and
`-` and wherever a run of digits meets a run of letters. A `-` also opens a
nested list. Then:

* numbers compare as numbers, and a number is newer than any text or list in
  the same place (`1.1 > 1-sp`, `1.1 > 1-1`);
* known qualifiers sort `alpha` < `beta` < `milestone` < `rc` < `snapshot` <
  (empty) < `sp`; `a`, `b` and `m` mean alpha, beta and milestone only when a
  digit follows (`1a1`), `cr` means `rc`, and `ga`, `final` and `release`
  mean the empty qualifier;
* an unknown qualifier sorts after every known one, by text (`1-abc` > `1-sp`);
* trailing zeros and empty qualifiers do not matter (`1`, `1.0`, `1.0.0`,
  `1-ga` and `1.0-final` are equal), and `.X` is treated like `-X` for a
  text `X` (`1.0.0.X1` is older than `1.0.0-X2`).

Pure functions with no I/O. Written from the documented behaviour and checked
against Maven's own test vectors; it shares no code with Maven.
"""

import dataclasses
from collections.abc import Sequence

from patchtrain.domain import versions

_ECOSYSTEM = "maven"
_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_RELEASE = str(_QUALIFIERS.index(""))


@dataclasses.dataclass(frozen=True)
class _Int:
    value: int


@dataclasses.dataclass(frozen=True)
class _Text:
    value: str


class _List(list["_Item"]):
    """A nested list of items (what follows a `-`)."""


_Item = _Int | _Text | _List


def _text(value: str, followed_by_digit: bool) -> _Text:
    if followed_by_digit and len(value) == 1:
        value = _SHORT.get(value, value)
    return _Text(_ALIASES.get(value, value))


def _qualifier(value: str) -> str:
    """Ranks a qualifier; unknown ones sort after the known, by text."""
    if value in _QUALIFIERS:
        return str(_QUALIFIERS.index(value))
    return f"{len(_QUALIFIERS)}-{value}"


def _is_null(item: _Item) -> bool:
    if isinstance(item, _Int):
        return item.value == 0
    if isinstance(item, _Text):
        return _qualifier(item.value) == _RELEASE
    return not item


def _normalize(items: _List) -> None:
    """Drops trailing zeros, empty qualifiers and empty lists."""
    for index in range(len(items) - 1, -1, -1):
        last = items[index]
        if _is_null(last):
            del items[index]
        elif not isinstance(last, _List):
            break


def _parse(text: str) -> _List:
    """Parses a version into Maven's nested items."""
    text = text.lower()
    root = _List()
    current = root
    stack = [root]
    is_digit = False
    start = 0

    def item(digits: bool, chunk: str) -> _Item:
        return _Int(int(chunk)) if digits else _text(chunk, False)

    for index, char in enumerate(text):
        if char == ".":
            current.append(
                _Int(0) if index == start else item(is_digit, text[start:index])
            )
            start = index + 1
        elif char == "-":
            current.append(
                _Int(0) if index == start else item(is_digit, text[start:index])
            )
            start = index + 1
            nested = _List()
            current.append(nested)
            current = nested
            stack.append(current)
        elif char.isdigit():
            if not is_digit and index > start:
                # `1.0.0.X1 < 1.0.0-X2`: a text after a dot acts like `-X`.
                if current:
                    nested = _List()
                    current.append(nested)
                    current = nested
                    stack.append(current)
                current.append(_text(text[start:index], True))
                start = index
                nested = _List()
                current.append(nested)
                current = nested
                stack.append(current)
            is_digit = True
        else:
            if is_digit and index > start:
                current.append(_Int(int(text[start:index])))
                start = index
                nested = _List()
                current.append(nested)
                current = nested
                stack.append(current)
            is_digit = False
    if len(text) > start:
        if not is_digit and current:
            nested = _List()
            current.append(nested)
            current = nested
            stack.append(current)
        current.append(item(is_digit, text[start:]))
    for opened in reversed(stack):
        _normalize(opened)
    return root


def _compare_to_nothing(item: _Item) -> int:
    """Compares an item with a missing one (`1.0` against `1`)."""
    if isinstance(item, _Int):
        return 0 if item.value == 0 else 1
    if isinstance(item, _Text):
        return _sign_text(_qualifier(item.value), _RELEASE)
    for inner in item:
        result = _compare_to_nothing(inner)
        if result:
            return result
    return 0


def _sign(left: int, right: int) -> int:
    return (left > right) - (left < right)


def _sign_text(left: str, right: str) -> int:
    return (left > right) - (left < right)


def _compare_items(left: _Item | None, right: _Item | None) -> int:
    if left is None and right is None:
        return 0
    if left is None:
        assert right is not None
        return -_compare_items(right, None)
    if right is None:
        return _compare_to_nothing(left)
    if isinstance(left, _Int):
        if isinstance(right, _Int):
            return _sign(left.value, right.value)
        return 1  # A number is newer than text or a list.
    if isinstance(left, _Text):
        if isinstance(right, _Int):
            return -1
        if isinstance(right, _Text):
            return _sign_text(_qualifier(left.value), _qualifier(right.value))
        return -1
    if isinstance(right, _Int):
        return -1
    if isinstance(right, _Text):
        return 1
    return _compare_lists(left, right)


def _compare_lists(left: Sequence[_Item], right: Sequence[_Item]) -> int:
    for index in range(max(len(left), len(right))):
        one = left[index] if index < len(left) else None
        two = right[index] if index < len(right) else None
        result = _compare_items(one, two)
        if result:
            return result
    return 0


def parse(text: str) -> list[object]:
    """Parses a Maven version into its normalised item list.

    Args:
        text: For example `1.0-beta-2`.

    Returns:
        The items (ints, qualifier strings and nested lists), with trailing
        zeros and empty qualifiers removed. Meant for tests and messages;
        compare with `compare`.

    Raises:
        InvalidVersionError: The text is empty, too long, or has a character
            that is not printable ASCII.
    """
    versions.check_text(text, _ECOSYSTEM)

    def plain(item: _Item) -> object:
        if isinstance(item, _Int):
            return item.value
        if isinstance(item, _Text):
            return item.value
        return [plain(inner) for inner in item]

    return [plain(item) for item in _parse(text)]


def compare(left: str, right: str) -> int:
    """Compares two Maven versions.

    Args:
        left: A Maven version, for example `1.0.0.RC1`.
        right: Another.

    Returns:
        -1 if `left` is older, 0 if they are equal, 1 if `left` is newer.

    Raises:
        InvalidVersionError: Either text is empty, too long, or has a
            character that is not printable ASCII. Any other printable text
            is a version: Maven reads loose strings, so an unusual one is
            ordered, never refused.
    """
    versions.check_text(left, _ECOSYSTEM)
    versions.check_text(right, _ECOSYSTEM)
    return _compare_lists(_parse(left), _parse(right))
