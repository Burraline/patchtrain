"""npm semver ranges, as a package's `peerDependencies` write them.

Used by the dependents' peer warning (V4-D14): a package that depends on the
one being upgraded may name it as a peer with a range, such as `^4.0.0`, that
the fix is outside.

Read: `||` unions of space-joined comparators, each `^`, `~`, `>=`, `>`,
`<=`, `<`, `=` or none, before a version that may be short or use `x`,
`X` or `*` (`4`, `4.x`, `4.1`), with an optional leading `v`; hyphen
ranges (`1.2.3 - 2.3.4`); and `*`, `x` or empty for any version. Anything
else, including a pre-release, a build tag, a URL or a `workspace:` or
`npm:` alias, is not read: `satisfies` returns None and the caller says
nothing. The text is untrusted and capped.
"""

import re
from typing import Final

MAX_TEXT: Final = 256

_Version = tuple[int, int, int]
_Partial = tuple[int | None, int | None, int | None]
_Check = tuple[str, _Version]

_PART = r"(?:0|[1-9][0-9]{0,8}|[xX*])"
_PARTIAL = re.compile(rf"v?({_PART})(?:\.({_PART}))?(?:\.({_PART}))?")
_TOKEN = re.compile(r"\s*(\^|~>?|>=|<=|>|<|=)?\s*([^\s^~<>=]+)\s*")
_HYPHEN = re.compile(r"(\S+)\s+-\s+(\S+)")
_FULL = re.compile(
    r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
)
_NONE: Final = (("<", (0, 0, 0)),)
"""A check no version passes (`<0.0.0`, from `>*` or `<*`)."""


def _partial(text: str) -> _Partial | None:
    """Reads `4`, `4.x`, `4.1`, `4.1.2` or `*`; None for anything else."""
    found = _PARTIAL.fullmatch(text)
    if found is None:
        return None
    parts: list[int | None] = []
    wild = False
    for group in found.groups():
        if group is None or group in "xX*" or wild:
            wild = True
            parts.append(None)
        else:
            parts.append(int(group))
    return parts[0], parts[1], parts[2]


def _filled(part: _Partial) -> _Version:
    return (part[0] or 0, part[1] or 0, part[2] or 0)


def _next(part: _Partial) -> _Version | None:
    """The first version after a short one (`4.1` gives `4.2.0`)."""
    major, minor, _ = part
    if major is None:
        return None
    if minor is None:
        return (major + 1, 0, 0)
    return (major, minor + 1, 0)


def _caret(part: _Partial) -> tuple[_Check, ...]:
    major, minor, patch = part
    if major is None:
        return ()
    low = (">=", _filled(part))
    if major > 0 or minor is None:
        return (low, ("<", (major + 1, 0, 0)))
    if minor > 0 or patch is None:
        return (low, ("<", (0, minor + 1, 0)))
    return (low, ("<", (0, 0, patch + 1)))


def _tilde(part: _Partial) -> tuple[_Check, ...]:
    major, minor, _ = part
    if major is None:
        return ()
    upper = (major + 1, 0, 0) if minor is None else (major, minor + 1, 0)
    return ((">=", _filled(part)), ("<", upper))


def _comparator(operator: str, part: _Partial) -> tuple[_Check, ...]:
    """The checks one comparator stands for."""
    full = part[2] is not None
    if operator == "^":
        return _caret(part)
    if operator in ("~", "~>"):
        return _tilde(part)
    after = _next(part)
    if operator in ("", "="):
        if full:
            return (("=", _filled(part)),)
        return () if after is None else ((">=", _filled(part)), ("<", after))
    if operator == ">=":
        return () if part[0] is None else ((">=", _filled(part)),)
    if operator == ">":
        if full:
            return ((">", _filled(part)),)
        return _NONE if after is None else ((">=", after),)
    if operator == "<":
        return _NONE if part[0] is None else (("<", _filled(part)),)
    # `<=`
    if full:
        return (("<=", _filled(part)),)
    return () if after is None else (("<", after),)


def _set(text: str) -> tuple[_Check, ...] | None:
    """Reads one space-joined comparator set; None when not in the grammar."""
    hyphen = _HYPHEN.fullmatch(text)
    if hyphen is not None:
        low, high = _partial(hyphen.group(1)), _partial(hyphen.group(2))
        if low is None or high is None:
            return None
        return _comparator(">=", low) + _comparator("<=", high)
    checks: list[_Check] = []
    position = 0
    while position < len(text):
        found = _TOKEN.match(text, position)
        part = None if found is None else _partial(found.group(2))
        if found is None or part is None:
            return None
        checks.extend(_comparator(found.group(1) or "", part))
        position = found.end()
    return tuple(checks)


def _passes(plain: _Version, check: _Check) -> bool:
    operator, bound = check
    if operator == "=":
        return plain == bound
    if operator == ">=":
        return plain >= bound
    if operator == ">":
        return plain > bound
    if operator == "<":
        return plain < bound
    return plain <= bound


def version(text: object) -> _Version | None:
    """Reads a plain `major.minor.patch` version.

    Args:
        text: The version.

    Returns:
        The version's numbers, or None for anything else, such as a
        pre-release.
    """
    if not isinstance(text, str):
        return None
    found = _FULL.fullmatch(text)
    if found is None:
        return None
    major, minor, patch = (int(group) for group in found.groups())
    return major, minor, patch


def satisfies(text: object, wanted: object) -> bool | None:
    """Says whether a version is inside an npm range.

    Args:
        text: The range, such as `^4.0.0 || ^5.0.0`.
        wanted: A plain `major.minor.patch` version.

    Returns:
        True or False, or None when the range is not in the grammar above,
        is too long, or the version is not plain.
    """
    plain = version(wanted)
    if (
        plain is None
        or not isinstance(text, str)
        or len(text) > MAX_TEXT
        or not text.isascii()
        or not text.isprintable()
    ):
        return None
    sets = []
    for part in text.split("||"):
        checks = _set(part.strip())
        if checks is None:
            return None
        sets.append(checks)
    return any(
        all(_passes(plain, check) for check in checks) for checks in sets
    )
