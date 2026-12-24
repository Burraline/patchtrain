"""Alpine (apk) version comparison (design 5.2, spec v0.2b T10).

An Alpine version is `digits{.digits}...{letter}{_suffix{digits}}...{~hash}
{-r digits}`, for example `3.1.2_rc1-r4`. It is read as a list of tokens that
are compared in order:

* the numbers are compared as numbers, except that a number after a dot that
  starts with `0` (either side) is compared as text, so `1.01` is not `1.1`;
* a single lower-case letter after the digits sorts alphabetically;
* the suffixes sort `_alpha` < `_beta` < `_pre` < `_rc` < (no suffix) < `_cvs`
  < `_svn` < `_git` < `_hg` < `_p`, then by their number;
* a commit hash after `~` is compared as text, and `-rN` is the package
  revision, the least important part.

When one version runs out first, the other is newer, unless what is left is a
pre-release suffix (`1.0_rc1` is older than `1.0`). Pure functions with no
I/O. Written from the published format; it shares no code with `apk-tools`.
"""

import enum
from typing import NamedTuple

from patchtrain.domain import versions

_ECOSYSTEM = "apk"
_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyz")
_DIGITS = frozenset("0123456789")
_HEX = frozenset("0123456789abcdef")
_SUFFIXES = {
    "alpha": 1,
    "beta": 2,
    "pre": 3,
    "rc": 4,
    "cvs": 6,
    "svn": 7,
    "git": 8,
    "hg": 9,
    "p": 10,
}
_NO_SUFFIX = 5  # Between `_rc` and `_cvs`: a release with no suffix.


class _Kind(enum.IntEnum):
    """The kinds of token; a later kind may follow an earlier one only."""

    FIRST_NUMBER = 0
    NUMBER = 1
    LETTER = 2
    SUFFIX = 3
    SUFFIX_NUMBER = 4
    COMMIT = 5
    REVISION = 6
    END = 7


class _Token(NamedTuple):
    kind: _Kind
    text: str = ""
    number: int = 0
    suffix: int = 0


def _invalid(reason: str) -> versions.InvalidVersionError:
    return versions.InvalidVersionError(f"{_ECOSYSTEM}: {reason}")


def _digits(text: str, pos: int) -> int:
    """Returns the end of the run of digits starting at `pos`."""
    while pos < len(text) and text[pos] in _DIGITS:
        pos += 1
    return pos


def _tokens(text: str) -> list[_Token]:
    """Reads a version into tokens, refusing what the format does not allow."""
    versions.check_text(text, _ECOSYSTEM)
    end = _digits(text, 0)
    if end == 0:
        raise _invalid("the version must start with a digit")
    tokens = [_Token(_Kind.FIRST_NUMBER, text[:end], int(text[:end]))]
    pos = end
    while pos < len(text):
        previous = tokens[-1].kind
        char = text[pos]
        if char == "." and previous <= _Kind.NUMBER:
            end = _digits(text, pos + 1)
            if end == pos + 1:
                raise _invalid("a dot must be followed by digits")
            digits = text[pos + 1 : end]
            tokens.append(_Token(_Kind.NUMBER, digits, int(digits)))
        elif char in _LETTERS and previous <= _Kind.NUMBER:
            tokens.append(_Token(_Kind.LETTER, char))
            end = pos + 1
        elif char in _DIGITS and previous == _Kind.SUFFIX:
            end = _digits(text, pos)
            tokens.append(_Token(_Kind.SUFFIX_NUMBER, "", int(text[pos:end])))
        elif char == "_" and previous <= _Kind.SUFFIX_NUMBER:
            end = pos + 1
            while end < len(text) and text[end] in _LETTERS:
                end += 1
            word = text[pos + 1 : end]
            if word not in _SUFFIXES:
                raise _invalid("an unknown suffix")
            tokens.append(_Token(_Kind.SUFFIX, word, 0, _SUFFIXES[word]))
        elif char == "~" and previous < _Kind.COMMIT:
            end = pos + 1
            while end < len(text) and text[end] in _HEX:
                end += 1
            if end == pos + 1:
                raise _invalid("a commit hash is empty")
            tokens.append(_Token(_Kind.COMMIT, text[pos + 1 : end]))
        elif char == "-" and previous < _Kind.REVISION:
            if not text.startswith("-r", pos):
                raise _invalid("a revision is written -r followed by digits")
            end = _digits(text, pos + 2)
            if end == pos + 2:
                raise _invalid("a revision is written -r followed by digits")
            tokens.append(_Token(_Kind.REVISION, "", int(text[pos + 2 : end])))
        else:
            raise _invalid("an unexpected character or one out of order")
        pos = end
    return tokens


def _compare_token(left: _Token, right: _Token) -> int:
    """Compares two tokens of the same kind."""
    if left.kind == _Kind.NUMBER and (
        left.text.startswith("0") or right.text.startswith("0")
    ):
        # A leading zero means "a fraction": compare as text, as Gentoo does.
        one, two = left.text, right.text
    elif left.kind == _Kind.LETTER or left.kind == _Kind.COMMIT:
        one, two = left.text, right.text
    elif left.kind == _Kind.SUFFIX:
        return (left.suffix > right.suffix) - (left.suffix < right.suffix)
    else:
        return (left.number > right.number) - (left.number < right.number)
    return (one > two) - (one < two)


def validate(text: str) -> bool:
    """Says whether text is a valid Alpine version.

    Args:
        text: A version, for example `1.2.3_rc1-r4`.

    Returns:
        True when it is valid.
    """
    try:
        _tokens(text)
    except versions.InvalidVersionError:
        return False
    return True


def compare(left: str, right: str) -> int:
    """Compares two Alpine versions.

    Args:
        left: An Alpine version, for example `1.2.3-r1`.
        right: Another.

    Returns:
        -1 if `left` is older, 0 if they are equal, 1 if `left` is newer.

    Raises:
        InvalidVersionError: Either text is not a valid Alpine version
            (including a leading `v`, an unknown suffix, or parts out of
            order).
    """
    one = _tokens(left) + [_Token(_Kind.END)]
    two = _tokens(right) + [_Token(_Kind.END)]
    for a, b in zip(one, two):
        if a.kind != b.kind:
            # The versions agree up to here and then differ in what comes
            # next: the longer one is newer, unless what it has left is a
            # pre-release suffix.
            if a.kind == _Kind.SUFFIX and a.suffix < _NO_SUFFIX:
                return -1
            if b.kind == _Kind.SUFFIX and b.suffix < _NO_SUFFIX:
                return 1
            return -1 if a.kind > b.kind else 1
        if a.kind == _Kind.END:
            return 0
        result = _compare_token(a, b)
        if result:
            return result
    return 0
