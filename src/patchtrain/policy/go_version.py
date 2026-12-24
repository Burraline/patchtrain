"""Go module version comparison (design 5.2, spec v0.2b T10).

A Go module version is Semantic Versioning with a required leading `v` and
two shortened forms: `v1` is `v1.0.0` and `v1.2` is `v1.2.0` (only with no
pre-release or build part). The `+incompatible` suffix is build metadata and
is ignored, and a pseudo-version such as `v0.0.0-20190101000000-abcdef123456`
is an ordinary pre-release of `v0.0.0`. Ordering is the SemVer rule in
`semver_version`. Unlike `golang.org/x/mod/semver`, which sorts an invalid
version below every valid one, an invalid version is refused here.
"""

import re

from patchtrain.domain import versions
from patchtrain.policy import semver_version

_ECOSYSTEM = "go"
_SHORT = re.compile(r"v(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?")


def parse(text: str) -> semver_version.Parsed:
    """Parses a Go module version.

    Args:
        text: For example `v1.9.0`, `v1.9`, `v2.0.0+incompatible`.

    Returns:
        The parsed version, with a shortened form filled in with zeros.

    Raises:
        InvalidVersionError: The text is not printable ASCII of a safe
            length, does not start with `v`, or is not a valid version.
    """
    versions.check_text(text, _ECOSYSTEM)
    if not text.startswith("v"):
        raise versions.InvalidVersionError(
            f"{_ECOSYSTEM}: a version starts with v"
        )
    short = _SHORT.fullmatch(text)
    if short is not None:
        return semver_version.Parsed(
            int(short.group(1)), int(short.group(2) or 0), 0
        )
    return semver_version.parse(text, allow_v=True, ecosystem=_ECOSYSTEM)


def compare(left: str, right: str) -> int:
    """Compares two Go module versions.

    Args:
        left: A version, for example `v1.2.3`.
        right: Another.

    Returns:
        -1 if `left` is older, 0 if they have the same precedence (build
        metadata, including `+incompatible`, is ignored), 1 if `left` is
        newer.

    Raises:
        InvalidVersionError: Either text is not a valid Go version.
    """
    return semver_version.compare_parsed(parse(left), parse(right))


def is_potentially_breaking(installed: str, target: str) -> bool:
    """Says whether moving to `target` is a `0.x` minor bump.

    Args:
        installed: The installed version.
        target: The version it would move to.

    Returns:
        True when both are `v0.x` and the minor numbers differ.

    Raises:
        InvalidVersionError: Either text is not a valid Go version.
    """
    old, new = parse(installed), parse(target)
    return old.major == 0 and new.major == 0 and old.minor != new.minor
