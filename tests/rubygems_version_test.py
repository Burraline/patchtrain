"""RubyGems version comparison, as `Gem::Version` orders them."""

import pytest

from patchtrain.domain import versions
from patchtrain.policy import rubygems_version as gem


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ("1.2.3", "1.2.3", 0),
        ("1.2.3", "1.10.0", -1),
        ("2.0", "2.0.0", 0),
        ("1.0.0.pre", "1.0.0", -1),
        ("1.0.0.rc1", "1.0.0", -1),
        ("1.0.0.beta2", "1.0.0.beta10", -1),
        ("1.0.0.alpha", "1.0.0.beta", -1),
        ("1.0.0.rc1", "1.0.0.beta9", 1),
        ("7.1.3.4", "7.1.3", 1),
        ("0.9", "1", -1),
        ("1.0.a", "1.0.a1", -1),
        ("1.0-rc1", "1.0.pre.rc1", 0),
        ("3.2.0", "3.1.99", 1),
    ],
)
def test_compare(first, second, expected):
    assert gem.compare(first, second) == expected
    assert gem.compare(second, first) == -expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1.0.0", False),
        ("7.1.3.4", False),
        ("1.0.0.pre", True),
        ("1.0.0.rc1", True),
        ("2.0.0.beta2", True),
        ("1.0-rc1", True),
    ],
)
def test_pre_release(text, expected):
    assert gem.is_pre_release(text) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1.2.3", (1, 2)),
        ("7", (7, 0)),
        ("0.4.1", (0, 4)),
        ("1.0.0.pre", (1, 0)),
    ],
)
def test_major_and_minor(text, expected):
    assert gem.major_minor(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "abc",
        "1..2",
        "1.2.",
        ".1",
        "1 2",
        "1.2\n",
        "v1.2",
        "1.2;3",
        "é1",
        None,
        5,
    ],
)
def test_invalid_versions_are_refused(text):
    with pytest.raises(versions.InvalidVersionError):
        gem.compare(text, "1.0")


def test_a_very_long_version_is_refused():
    with pytest.raises(versions.InvalidVersionError):
        gem.compare("1." * 300 + "1", "1.0")
