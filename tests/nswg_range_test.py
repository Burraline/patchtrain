"""Node Security WG version ranges (V4-D21).

The records write `vulnerable_versions` and `patched_versions` in a small
npm range grammar. Only the forms the records use are read; anything else is
not guessed.
"""

import pytest

from patchtrain.policy import nswg_range
from patchtrain.policy import semver_version


def _compare(left, right):
    return semver_version.compare(left, right, ecosystem="npm")


def _parse(text):
    return nswg_range.parse(text, _compare)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("<=0.5.0", [(None, True, "0.5.0", True)]),
        ("<1.2.3", [(None, True, "1.2.3", False)]),
        (">=1.0.0 <2.0.0", [("1.0.0", True, "2.0.0", False)]),
        (">= 1.0.0 < 2.0.0", [("1.0.0", True, "2.0.0", False)]),
        (">1.0.0", [("1.0.0", False, None, True)]),
        ("1.2.3", [("1.2.3", True, "1.2.3", True)]),
        ("=1.2.3", [("1.2.3", True, "1.2.3", True)]),
        ("*", [(None, True, None, True)]),
        (">=0.0.0", [(None, True, None, True)]),
        (
            ">=1.0.0 <1.5.0 || >=2.0.0 <2.2.0",
            [("1.0.0", True, "1.5.0", False), ("2.0.0", True, "2.2.0", False)],
        ),
        (
            ">=1.0.0 <3.0.0 || >=2.0.0 <4.0.0",
            [("1.0.0", True, "4.0.0", False)],
        ),
        (
            "<2.0.0 || >=2.0.0 <3.0.0",
            [(None, True, "3.0.0", False)],
        ),
        ("<=99.999.99999", [(None, True, None, True)]),
        (">=1.0.0 <=99.999.99999", [("1.0.0", True, None, True)]),
        ("<0.0.0", []),
        (">=2.0.0 <1.0.0", []),
    ],
)
def test_ranges_the_records_use(text, expected):
    assert _parse(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "junk",
        "^1.2.3",
        "~1.2.3",
        "1.x",
        ">=1.2",
        ">=1.0.0-beta.1",
        ">= <2.0.0",
        ">=1.0.0 <2.0.0 ||",
        "<=1.0.0 x",
        ">=1.0.0 - 2.0.0",
        "\n<1.0.0",
        "<" + "1" * 300 + ".0.0",
    ],
)
def test_forms_that_are_not_read_give_none(text):
    assert _parse(text) is None


def test_two_spans_are_equal_when_their_ends_are_the_same_versions():
    one = _parse("<=0.5.0")
    two = _parse("<= 0.5.0")
    other = _parse("<0.5.0")
    assert nswg_range.same(one, two, _compare)
    assert not nswg_range.same(one, other, _compare)
    assert not nswg_range.same(one, [], _compare)
    assert nswg_range.same([], [], _compare)


def test_a_version_is_inside_a_span_by_its_ends():
    span = _parse(">=1.0.0 <2.0.0 || >=3.0.0")
    assert nswg_range.contains(span, "1.0.0", _compare)
    assert nswg_range.contains(span, "1.9.9", _compare)
    assert not nswg_range.contains(span, "2.0.0", _compare)
    assert not nswg_range.contains(span, "0.9.9", _compare)
    assert nswg_range.contains(span, "9.0.0", _compare)
    assert not nswg_range.contains(_parse("<0.0.0"), "0.0.0", _compare)
