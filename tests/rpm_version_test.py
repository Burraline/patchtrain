"""Tests for RPM version comparison.

The first table is RPM's own `rpmvercmp` test suite, so the port is checked
against the reference behavior, not against our reading of it.
"""

import pytest

from patchtrain.domain import nevra
from patchtrain.policy import rpm_version

_RPM_SUITE = [
    ("1.0", "1.0", 0),
    ("1.0", "2.0", -1),
    ("2.0", "1.0", 1),
    ("2.0.1", "2.0.1", 0),
    ("2.0", "2.0.1", -1),
    ("2.0.1", "2.0", 1),
    ("2.0.1a", "2.0.1a", 0),
    ("2.0.1a", "2.0.1", 1),
    ("2.0.1", "2.0.1a", -1),
    ("5.5p1", "5.5p1", 0),
    ("5.5p1", "5.5p2", -1),
    ("5.5p2", "5.5p1", 1),
    ("5.5p10", "5.5p10", 0),
    ("5.5p1", "5.5p10", -1),
    ("5.5p10", "5.5p1", 1),
    ("10xyz", "10.1xyz", -1),
    ("10.1xyz", "10xyz", 1),
    ("xyz10", "xyz10", 0),
    ("xyz10", "xyz10.1", -1),
    ("xyz10.1", "xyz10", 1),
    ("xyz.4", "xyz.4", 0),
    ("xyz.4", "8", -1),
    ("8", "xyz.4", 1),
    ("xyz.4", "2", -1),
    ("2", "xyz.4", 1),
    ("5.5p2", "5.6p1", -1),
    ("5.6p1", "5.5p2", 1),
    ("5.6p1", "6.5p1", -1),
    ("6.5p1", "5.6p1", 1),
    ("6.0.rc1", "6.0", 1),
    ("6.0", "6.0.rc1", -1),
    ("10b2", "10a1", 1),
    ("10a2", "10b2", -1),
    ("1.0aa", "1.0aa", 0),
    ("1.0a", "1.0aa", -1),
    ("1.0aa", "1.0a", 1),
    ("10.0001", "10.0001", 0),
    ("10.0001", "10.1", 0),
    ("10.1", "10.0001", 0),
    ("10.0001", "10.0039", -1),
    ("10.0039", "10.0001", 1),
    ("4.999.9", "5.0", -1),
    ("5.0", "4.999.9", 1),
    ("20101121", "20101121", 0),
    ("20101121", "20101122", -1),
    ("20101122", "20101121", 1),
    ("2_0", "2_0", 0),
    ("2.0", "2_0", 0),
    ("2_0", "2.0", 0),
    ("a", "a", 0),
    ("a+", "a+", 0),
    ("a+", "a_", 0),
    ("a_", "a+", 0),
    ("+a", "+a", 0),
    ("+a", "_a", 0),
    ("_a", "+a", 0),
    ("+_", "+_", 0),
    ("_+", "+_", 0),
    ("_+", "_+", 0),
    ("+", "_", 0),
    ("_", "+", 0),
    ("1.0~rc1", "1.0~rc1", 0),
    ("1.0~rc1", "1.0", -1),
    ("1.0", "1.0~rc1", 1),
    ("1.0~rc1", "1.0~rc2", -1),
    ("1.0~rc2", "1.0~rc1", 1),
    ("1.0~rc1~git123", "1.0~rc1~git123", 0),
    ("1.0~rc1~git123", "1.0~rc1", -1),
    ("1.0~rc1", "1.0~rc1~git123", 1),
    ("1.0^", "1.0^", 0),
    ("1.0^", "1.0", 1),
    ("1.0", "1.0^", -1),
    ("1.0^git1", "1.0^git1", 0),
    ("1.0^git1", "1.0", 1),
    ("1.0", "1.0^git1", -1),
    ("1.0^git1", "1.0^git2", -1),
    ("1.0^git2", "1.0^git1", 1),
    ("1.0^git1", "1.01", -1),
    ("1.01", "1.0^git1", 1),
    ("1.0^20160101", "1.0^20160101", 0),
    ("1.0^20160101", "1.0.1", -1),
    ("1.0.1", "1.0^20160101", 1),
    ("1.0^20160101^git1", "1.0^20160101^git1", 0),
    ("1.0^20160102", "1.0^20160101^git1", 1),
    ("1.0^20160101^git1", "1.0^20160102", -1),
    ("1.0~rc1^git1", "1.0~rc1^git1", 0),
    ("1.0~rc1^git1", "1.0~rc1", 1),
    ("1.0~rc1", "1.0~rc1^git1", -1),
    ("1.0^git1~pre", "1.0^git1~pre", 0),
    ("1.0^git1", "1.0^git1~pre", 1),
    ("1.0^git1~pre", "1.0^git1", -1),
]


@pytest.mark.parametrize("left, right, expected", _RPM_SUITE)
def test_matches_the_rpm_reference_suite(left, right, expected):
    assert rpm_version.compare_versions(left, right) == expected


@pytest.mark.parametrize("left, right, expected", _RPM_SUITE)
def test_comparison_is_antisymmetric(left, right, expected):
    swapped = rpm_version.compare_versions(  # pylint: disable=arguments-out-of-order
        right, left
    )
    assert swapped == -expected


@pytest.mark.parametrize(
    "left, right, expected",
    [
        # Backports: same upstream version, newer release.
        ("1.1.1k-9.el8_7", "1.1.1k-12.el8_9", -1),
        ("1.1.1k-12.el8_9", "1.1.1k-9.el8_7", 1),
        ("1:1.1.1k-9.el8_7", "1:1.1.1k-9.el8_7", 0),
        ("1.1.1k-9.el8", "1.1.1k-9.el8_7", -1),
        # Epoch beats everything after it.
        ("1:1.0-1", "0:9.9-9", 1),
        ("0:1.0-1", "1.0-1", 0),
        ("2:1.0-1", "1:9.9-9", 1),
        # Newer upstream beats a bigger release.
        ("1.1.1l-1.el8", "1.1.1k-99.el8", 1),
        # Kernel style.
        ("4.18.0-425.19.2.el8_7", "4.18.0-477.10.1.el8_8", -1),
        ("4.18.0-477.10.1.el8_8", "4.18.0-477.10.1.el8_8", 0),
        # A missing release on either side is ignored.
        ("1.0", "1.0-5", 0),
        ("1.0-5", "1.0", 0),
        ("1.1", "1.0-5", 1),
    ],
)
def test_compare_evr(left, right, expected):
    assert rpm_version.compare_evr(left, right) == expected


def test_compare_evr_accepts_parsed_values():
    parsed = nevra.parse_evr("1:2.0-3")
    assert rpm_version.compare_evr(parsed, "1:2.0-3") == 0


@pytest.mark.parametrize(
    "release, expected",
    [
        ("12.el8_9", "12.el8_9"),
        ("12.el8_9.rocky", "12.el8_9"),
        ("12.el8_9.rocky.0.1", "12.el8_9"),
        ("5.el9.alma", "5.el9"),
        ("5.el9.alma.1", "5.el9"),
        ("5.el9.ALMA.1", "5.el9"),
        # Only the derivative tag goes; other text stays.
        ("5.el9_2.alma.1.x", "5.el9_2.x"),
    ],
)
def test_strip_derivative_tag(release, expected):
    assert rpm_version.strip_derivative_tag(release) == expected


def test_derivative_build_compares_equal_to_rhel_after_stripping():
    rocky = rpm_version.strip_derivative_tag("12.el8_9.rocky.0.1")
    assert rpm_version.compare_versions(rocky, "12.el8_9") == 0
