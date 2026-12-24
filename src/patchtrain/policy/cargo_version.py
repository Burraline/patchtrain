"""Cargo (crates.io) version comparison (design 5.2, spec v0.2b T10).

Cargo uses strict Semantic Versioning 2.0.0: exactly `major.minor.patch`, no
leading `v`, no shortened forms. Ordering is the SemVer rule in
`semver_version`, which this module reuses with the leading `v` refused.
"""

from patchtrain.policy import semver_version

_ECOSYSTEM = "cargo"


def compare(left: str, right: str) -> int:
    """Compares two Cargo versions.

    Args:
        left: A version, for example `1.2.3-alpha.1`.
        right: Another.

    Returns:
        -1 if `left` is older, 0 if they have the same precedence (build
        metadata is ignored), 1 if `left` is newer.

    Raises:
        InvalidVersionError: Either text is not a strict Semantic Version.
    """
    return semver_version.compare(
        left, right, allow_v=False, ecosystem=_ECOSYSTEM
    )


def is_potentially_breaking(installed: str, target: str) -> bool:
    """Says whether moving to `target` is a `0.x` minor bump.

    Args:
        installed: The installed version.
        target: The version it would move to.

    Returns:
        True when both are `0.x` and the minor numbers differ.

    Raises:
        InvalidVersionError: Either text is not a strict Semantic Version.
    """
    return semver_version.is_potentially_breaking(
        installed, target, allow_v=False, ecosystem=_ECOSYSTEM
    )
