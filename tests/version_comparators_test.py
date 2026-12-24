"""The version comparators (spec v0.2b T10, design 5.2).

One section per ecosystem: an ascending list (every earlier version is older
than every later one), groups of versions that are equal, the known edge
cases, and the inputs that must be refused. The vectors are written from each
ecosystem's published rules. They were also checked, outside the repository,
against the reference implementations' own test data (apk-tools, dpkg, Maven,
`golang.org/x/mod/semver`); that data is under other licences and is not
copied here.
"""

import functools
import itertools
import time
from collections.abc import Callable
from typing import NamedTuple

import pytest

from patchtrain.domain import versions
from patchtrain.policy import apk_version
from patchtrain.policy import cargo_version
from patchtrain.policy import dpkg_version
from patchtrain.policy import go_version
from patchtrain.policy import maven_version
from patchtrain.policy import pep440_version
from patchtrain.policy import semver_version

_BAD = versions.InvalidVersionError


def _check_order(compare, ascending):
    """Every earlier version is older than every later one, both ways."""
    for i, older in enumerate(ascending):
        assert compare(older, older) == 0, older
        for newer in ascending[i + 1 :]:
            assert compare(older, newer) == -1, (older, newer)
            assert compare(newer, older) == 1, (newer, older)


def _check_equal(compare, group):
    for left, right in itertools.product(group, group):
        assert compare(left, right) == 0, (left, right)


def _sorted_like(compare, ascending):
    """Sorting a shuffled list by the comparator restores the order."""
    shuffled = sorted(ascending, key=lambda v: (hash(v) % 7, v))
    restored = sorted(shuffled, key=functools.cmp_to_key(compare))
    assert restored == ascending


# --- dpkg ------------------------------------------------------------------

_DPKG_ASCENDING = [
    "1.0~~",
    "1.0~~a",
    "1.0~",
    "1.0~rc1",
    "1.0",
    "1.0-1",
    "1.0-1ubuntu1",
    "1.0-2",
    "1.0a",
    "1.0+b1",
    "1.1",
    "1.9",
    "1.10",
    "2.0",
    "1:0.1",
    "1:0.2",
    "2:0.1",
]


def test_dpkg_order():
    _check_order(dpkg_version.compare, _DPKG_ASCENDING)
    _sorted_like(dpkg_version.compare, _DPKG_ASCENDING)


@pytest.mark.parametrize(
    "group",
    [
        ["1.2", "1.002", "1.0002"],
        ["1.0", "0:1.0", "1.0-0", "1.0-00", "0:1.0-0"],
        ["1.0-1", "1.0-001"],
        ["0", "0:0", "0:0-0"],
        ["1:2", "1:002"],
    ],
)
def test_dpkg_equal(group):
    _check_equal(dpkg_version.compare, group)


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("7.6-0", "7.6p2-4"),  # a letter sorts after the end of the text
        ("1.0~rc1", "1.0"),
        ("1.0", "1.0+nmu1"),
        ("1.0a", "1.0+b1"),  # letters sort before other characters
        ("9.9", "1:0.1"),  # the epoch beats everything after it
        ("1.9", "1.10"),  # numbers, not text
        ("1.0-9", "1.0-10"),
        ("2.30-4ubuntu1", "2.30-4ubuntu1.1"),
    ],
)
def test_dpkg_pairs(older, newer):
    assert dpkg_version.compare(older, newer) == -1
    assert dpkg_version.compare(newer, older) == 1


def test_dpkg_parse():
    assert dpkg_version.parse("1:2.30-4ubuntu1~rc1") == (
        1,
        "2.30",
        "4ubuntu1~rc1",
    )
    assert dpkg_version.parse("2.0") == (0, "2.0", "")
    # The revision is after the LAST hyphen; the epoch before the FIRST colon.
    assert dpkg_version.parse("0:1-2-3") == (0, "1-2", "3")
    assert dpkg_version.parse("0:1:2-3") == (0, "1:2", "3")
    assert dpkg_version.parse("99999999999999999999:1").epoch == 10**20 - 1


_DPKG_INVALID = [
    "a1",  # the upstream version starts with a digit
    "1.0-",  # an empty revision
    ":1.0",  # an empty epoch
    "x:1.0",
    "1:",
    "-1",
    "1.0 ",
    " 1.0",
    "1_0",
    "1.0-1_2",
    "1.0-1-",
]


@pytest.mark.parametrize("text", _DPKG_INVALID)
def test_dpkg_invalid(text):
    with pytest.raises(_BAD):
        dpkg_version.compare(text, "1.0")
    with pytest.raises(_BAD):
        dpkg_version.compare("1.0", text)


# --- apk -------------------------------------------------------------------

_APK_ASCENDING = [
    "1.0_alpha1",
    "1.0_alpha2",
    "1.0_beta1",
    "1.0_pre1",
    "1.0_rc1",
    "1.0_rc2",
    "1.0",
    "1.0-r1",
    "1.0-r2",
    "1.0-r10",
    "1.0_cvs1",
    "1.0_svn1",
    "1.0_git1",
    "1.0_hg1",
    "1.0_p1",
    "1.0_p2",
    "1.0.1_alpha1",
    "1.0.1",
    "1.1",
    "1.9",
    "1.10",
    "2.0",
]


def test_apk_order():
    _check_order(apk_version.compare, _APK_ASCENDING)
    _sorted_like(apk_version.compare, _APK_ASCENDING)


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("1.0_rc1", "1.0"),  # a pre-release suffix is older than no suffix
        ("1.0", "1.0_p1"),  # a post-release suffix is newer
        ("1.0", "1.0-r1"),
        ("1.0a", "1.0b"),  # a letter sorts alphabetically
        ("1.0", "1.0a"),
        ("1.2", "1.2.1"),
        ("1.0_alpha", "1.0_alpha1"),
        ("1.0-r1", "1.0.1"),
        ("1.9", "1.10"),
    ],
)
def test_apk_pairs(older, newer):
    assert apk_version.compare(older, newer) == -1
    assert apk_version.compare(newer, older) == 1


def test_apk_a_leading_zero_after_a_dot_is_compared_as_text():
    # "01" sorts before "1" as text, and either side starting with 0 decides it.
    assert apk_version.compare("1.01", "1.1") == -1
    assert apk_version.compare("1.1", "1.01") == 1
    assert apk_version.compare("1.002", "1.02") == -1
    # A first component is always numeric.
    assert apk_version.compare("01.0", "1.0") == 0
    assert apk_version.compare("2.0", "10.0") == -1


def test_apk_commit_hash_is_text():
    assert apk_version.compare("1.0~abc", "1.0~abd") == -1
    assert apk_version.compare("1.0~abc", "1.0") == 1
    assert apk_version.compare("1.0~ff-r1", "1.0~ff-r2") == -1


def test_apk_two_suffixes_in_a_row_are_allowed():
    # `1.0_alpha_beta` is `1.0` with the suffixes alpha, then beta.
    assert apk_version.validate("1.0_alpha_beta")
    # An extra pre-release suffix makes it older (as `1.0_rc1` is older
    # than `1.0`).
    assert apk_version.compare("1.0_alpha_beta", "1.0_alpha") == -1
    assert apk_version.compare("1.0_alpha_p1", "1.0_alpha") == 1


@pytest.mark.parametrize(
    ("shorter", "longer"),
    [("1.0_rc", "1.0_rc0"), ("1.0_p", "1.0_p0"), ("1.0", "1.0-r0")],
)
def test_apk_a_missing_suffix_number_or_revision_is_older(shorter, longer):
    # Checked 2026-12-06 against go-apk-version (Apache-2.0), the
    # comparator Trivy uses, which follows the apk-tools 2 token rules: when
    # every token so far is equal, the version that ends first is older
    # unless the other goes on with a pre-release suffix. A missing number
    # is not read as 0 and a missing revision is not read as -r0.
    assert apk_version.compare(shorter, longer) == -1
    assert apk_version.compare(longer, shorter) == 1


def test_apk_validate():
    assert apk_version.validate("1.2.3_rc1-r4")
    assert apk_version.validate("2.30.0b_p3~abc123-r9")
    assert not apk_version.validate("v1.0")
    assert not apk_version.validate("")
    assert not apk_version.validate(None)


_APK_INVALID = [
    "v1.0",
    ".1",
    "1.",
    "1..2",
    "1.0_",
    "1.0_foo",
    "1.0-1",  # a revision is -r followed by digits
    "1.0-r",
    "1.0-rx",
    "1.0-r1-r2",
    "1.0~",
    "1.0~xyz",
    "1.0-r1~abc",  # a hash must come before the revision
    "1.0a2",  # a digit cannot follow the letter
    "1.0ab",
    "1.0A",
    "1.0 ",
    "a",
    "_alpha",
]


@pytest.mark.parametrize("text", _APK_INVALID)
def test_apk_invalid(text):
    with pytest.raises(_BAD):
        apk_version.compare(text, "1.0")
    with pytest.raises(_BAD):
        apk_version.compare("1.0", text)


# --- PEP 440 ---------------------------------------------------------------

_PEP440_ASCENDING = [
    "1.dev0",
    "1.0.dev456",
    "1.0a1",
    "1.0a2.dev456",
    "1.0a12.dev456",
    "1.0a12",
    "1.0b1.dev456",
    "1.0b2",
    "1.0b2.post345.dev456",
    "1.0b2.post345",
    "1.0rc1.dev456",
    "1.0rc1",
    "1.0",
    "1.0+abc.5",
    "1.0+abc.7",
    "1.0+5",
    "1.0.post456.dev34",
    "1.0.post456",
    "1.1.dev1",
    "1.1",
    "1.10",
    "2.0",
    "1!0.1",
    "1!1.0",
    "2!0.1",
]


def test_pep440_order():
    _check_order(pep440_version.compare, _PEP440_ASCENDING)
    _sorted_like(pep440_version.compare, _PEP440_ASCENDING)


@pytest.mark.parametrize(
    "group",
    [
        ["1.0", "1.0.0", "1", "1.0.0.0", "0!1.0", "v1.0", "V1.0"],
        ["1.0rc1", "1.0RC1", "1.0-rc.1", "1.0_rc_1", "1.0c1", "1.0-c1"],
        ["1.0a1", "1.0alpha1", "1.0-alpha-1"],
        ["1.0.post1", "1.0-1", "1.0post1", "1.0.rev1", "1.0-r1"],
        ["1.0.dev0", "1.0.dev"],
    ],
)
def test_pep440_equal(group):
    _check_equal(pep440_version.compare, group)


_PEP440_INVALID = [
    "abc",
    "1.0.0.0.",
    "1..0",
    "1!",
    "!1.0",
    "1.0+",
    "1.0+a..b",
    "1.0 ",
    " 1.0",
    "1.0\n",
    "1.0-beta-?",
    "1.0a1b2",
    "1,0",
    "1.0.*",
    "1.0~1",
    ">=1.0",
]


@pytest.mark.parametrize("text", _PEP440_INVALID)
def test_pep440_invalid(text):
    with pytest.raises(_BAD):
        pep440_version.compare(text, "1.0")
    with pytest.raises(_BAD):
        pep440_version.compare("1.0", text)


# --- SemVer (npm) ----------------------------------------------------------

_SEMVER_ASCENDING = [
    "0.9.9",
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
    "1.0.1",
    "1.1.0",
    "1.10.0",
    "2.0.0",
    "10.0.0",
]


def test_semver_order():
    _check_order(semver_version.compare, _SEMVER_ASCENDING)
    _sorted_like(semver_version.compare, _SEMVER_ASCENDING)


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("1.0.0-1", "1.0.0-alpha"),  # a number sorts below text
        ("1.0.0-alpha", "1.0.0-alpha.0"),  # a shorter list is older
        ("1.0.0-a-b", "1.0.0-a-c"),
        ("1.0.0-Z", "1.0.0-a"),  # ASCII order, upper case first
        ("1.0.0-2", "1.0.0-10"),
        ("1.2.3", "1.2.10"),
        ("1.0.0-99999999999999999999", "1.0.0-100000000000000000000"),
    ],
)
def test_semver_pairs(older, newer):
    assert semver_version.compare(older, newer) == -1
    assert semver_version.compare(newer, older) == 1


@pytest.mark.parametrize(
    "group",
    [
        ["1.0.0", "1.0.0+a", "1.0.0+b.1", "v1.0.0", "v1.0.0+build"],
        ["1.0.0-rc.1", "1.0.0-rc.1+x", "v1.0.0-rc.1"],
        ["99999999999999999999.0.0", "v99999999999999999999.0.0+z"],
    ],
)
def test_semver_equal(group):
    _check_equal(semver_version.compare, group)


_SEMVER_INVALID = [
    "1",
    "1.2",
    "1.2.3.4",
    "01.2.3",
    "1.02.3",
    "1.2.03",
    "1.2.3-",
    "1.2.3-01",
    "1.2.3-a..b",
    "1.2.3-a.",
    "1.2.3+",
    "1.2.3+a..b",
    "1.2.3-a_b",
    " 1.2.3",
    "1.2.3 ",
    "1.2.3\n",
    "vv1.2.3",
    "V1.2.3",
    "=1.2.3",
    "^1.2.3",
    "1.2.x",
    "1.2.3-alpha beta",
]


@pytest.mark.parametrize("text", _SEMVER_INVALID)
def test_semver_invalid(text):
    with pytest.raises(_BAD):
        semver_version.compare(text, "1.0.0")
    with pytest.raises(_BAD):
        semver_version.compare("1.0.0", text)


@pytest.mark.parametrize(
    ("installed", "target", "expected"),
    [
        ("0.4.1", "0.5.0", True),
        ("0.4.1", "0.4.9", False),
        ("0.4.1", "0.3.0", True),
        ("0.0.1", "0.1.0", True),
        ("0.9.0", "1.0.0", False),  # a major bump is a different outcome
        ("1.2.3", "1.3.0", False),
        ("1.2.3", "2.0.0", False),
        ("v0.4.1", "v0.5.0", True),
        ("0.4.1-rc.1", "0.5.0", True),
    ],
)
def test_semver_potentially_breaking(installed, target, expected):
    assert semver_version.is_potentially_breaking(installed, target) is expected


def test_semver_major():
    assert semver_version.major("3.4.5") == 3
    assert semver_version.major("v10.0.0-rc.1") == 10
    with pytest.raises(_BAD):
        semver_version.major("3.4")


# --- Cargo -----------------------------------------------------------------


def test_cargo_order_is_semver_order():
    _check_order(cargo_version.compare, _SEMVER_ASCENDING)


@pytest.mark.parametrize("text", ["v1.0.0", "1.0", "1", "1.0.0.0", "^1.0.0"])
def test_cargo_is_strict(text):
    with pytest.raises(_BAD) as caught:
        cargo_version.compare(text, "1.0.0")
    assert str(caught.value).startswith("cargo:")
    # The same text that npm accepts is refused by Cargo only for the `v`.
    if text == "v1.0.0":
        assert semver_version.compare(text, "1.0.0") == 0


def test_cargo_potentially_breaking():
    assert cargo_version.is_potentially_breaking("0.4.1", "0.5.0") is True
    assert cargo_version.is_potentially_breaking("0.4.1", "0.4.2") is False
    with pytest.raises(_BAD):
        cargo_version.is_potentially_breaking("v0.4.1", "0.5.0")


# --- Go --------------------------------------------------------------------

_GO_ASCENDING = [
    "v0.0.0-20190101000000-aaaaaaaaaaaa",
    "v0.0.0-20190102000000-bbbbbbbbbbbb",
    "v0.0.1",
    "v0.1.0",
    "v1.0.0-alpha",
    "v1.0.0-alpha.1",
    "v1.0.0-beta.2",
    "v1.0.0-beta.11",
    "v1.0.0-rc.1",
    "v1.0.0",
    "v1.0.1",
    "v1.2",
    "v1.2.1",
    "v1.10.0",
    "v2.0.0",
    "v10.0.0",
]


def test_go_order():
    _check_order(go_version.compare, _GO_ASCENDING)
    _sorted_like(go_version.compare, _GO_ASCENDING)


@pytest.mark.parametrize(
    "group",
    [
        ["v1", "v1.0", "v1.0.0"],
        ["v1.2", "v1.2.0"],
        ["v2.0.0", "v2.0.0+incompatible", "v2.0.0+meta.1"],
        ["v1.0.0-rc.1", "v1.0.0-rc.1+build"],
    ],
)
def test_go_equal(group):
    _check_equal(go_version.compare, group)


@pytest.mark.parametrize(
    "text",
    [
        "1.2.3",  # the v is required
        "v",
        "V1.2.3",
        "v1.2-pre",  # a shortened form has no pre-release or build part
        "v1.2+meta",
        "v1-pre",
        "v01",
        "v1.02",
        "v1.2.3.4",
        "v1.2.3-",
        "v1.-2",
        "vv1.2.3",
        "v1.2.x",
        " v1.2.3",
        "v1.2.3\n",
    ],
)
def test_go_invalid(text):
    with pytest.raises(_BAD):
        go_version.compare(text, "v1.0.0")
    with pytest.raises(_BAD):
        go_version.compare("v1.0.0", text)


def test_go_potentially_breaking():
    assert go_version.is_potentially_breaking("v0.4.1", "v0.5.0") is True
    assert go_version.is_potentially_breaking("v0.4.1", "v0.4.2") is False
    assert go_version.is_potentially_breaking("v1.4.1", "v1.5.0") is False
    assert go_version.is_potentially_breaking("v0", "v0.1") is True


# --- Maven -----------------------------------------------------------------

_MAVEN_QUALIFIERS = [
    "1-alpha-1",
    "1-alpha-2",
    "1-beta-1",
    "1-milestone-1",
    "1-rc-1",
    "1-SNAPSHOT",
    "1",
    "1-sp",
    "1-sp-2",
    "1-abc",
    "1-def",
    "1-1",
    "1-2",
    "1.1",
    "1.1.1",
    "1.2",
    "1.10",
    "2",
    "11",
]


def test_maven_order():
    _check_order(maven_version.compare, _MAVEN_QUALIFIERS)
    _sorted_like(maven_version.compare, _MAVEN_QUALIFIERS)


@pytest.mark.parametrize(
    "group",
    [
        ["1", "1.0", "1.0.0", "1-0", "1.0-0", "1.0.0-0", "001", "1.00"],
        ["1-ga", "1", "1.0-final", "1-release", "1.0.0.GA", "1Final"],
        ["1cr", "1rc", "1-CR", "1.RC"],
        ["1a1", "1-alpha-1", "1alpha1", "1.0-A1"],
        ["1b2", "1-beta-2", "1B2"],
        ["1m3", "1-milestone-3", "1MILESTONE3"],
        ["1a", "1-a", "1.0-a", "1.0.0-a"],  # `a` is only "alpha" before a digit
        ["2-x", "2.0.x", "2.0.0.x"],  # `.X` is `-X` for a text X
        ["1X", "1x"],
    ],
)
def test_maven_equal(group):
    _check_equal(maven_version.compare, group)


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("1.0.0.RC1", "1.0.0-RC2"),  # `.RC1` is treated like `-RC1`
        ("1.0.0.X1", "1.0.0-X2"),
        ("1.0-SNAPSHOT", "1.0"),
        ("1.0-beta-1", "1.0-SNAPSHOT"),
        ("1.0-alpha-1-SNAPSHOT", "1.0-alpha-1"),
        ("2.0.1", "2.0.1-xyz"),  # an unknown qualifier is after the release
        ("2.0.1-xyz", "2.0.1-123"),  # a number is after an unknown qualifier
        ("2.0-1", "2.0.1"),
        ("1.0.0", "1.0-1"),
        ("6.1.0rc3", "6.1H.5-beta"),
        ("20190126.230843", "1234567890.12345"),
        ("1234567890.12345", "12345678901234567890.1H.5-beta"),
        ("9999999999", "99999999999999999999"),
    ],
)
def test_maven_pairs(older, newer):
    assert maven_version.compare(older, newer) == -1
    assert maven_version.compare(newer, older) == 1


@pytest.mark.parametrize(
    ("left", "expected"), [(" 1.0", -1), ("1.0 ", 1), ("1 .0", 1)]
)
def test_maven_a_space_is_part_of_a_token_as_in_maven(left, expected):
    # Intended. Maven's ComparableVersion never trims; a space is a
    # character of a string item, so " 1.0" is [" ", [1]], which sorts
    # before [1] (a string item is older than a number). The comparator
    # follows Maven rather than guessing that the space is noise.
    assert maven_version.compare(left, "1.0") == expected
    assert maven_version.compare("1.0", left) == -expected


def test_maven_parse_is_normalised():
    assert maven_version.parse("1") == [1]
    assert maven_version.parse("1.0.0") == [1]
    assert maven_version.parse("1.0-final") == [1]
    assert maven_version.parse("1-1") == [1, [1]]
    assert maven_version.parse("1.0.0-alpha-2") == [1, ["alpha", [2]]]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "1.0\n",
        "1.0\x00",
        ("1.0" + chr(0x00E9)),
        (chr(0xFF11) + ".0"),
        ("1.0" + chr(0x202E)),
    ],
)
def test_maven_refuses_only_unsafe_text(text):
    with pytest.raises(_BAD):
        maven_version.compare(text, "1.0")


@pytest.mark.parametrize(
    "text", ["...", "-", "--", ".", "-.-", "a", "1..2", "1--2", "x.y.z", "-1"]
)
def test_maven_orders_a_loose_string_and_never_raises(text):
    assert maven_version.compare(text, text) == 0
    assert maven_version.compare(text, "1.0") in (-1, 0, 1)


# --- every comparator ------------------------------------------------------


class _Case(NamedTuple):
    compare: Callable[[str, str], int]
    good: str


_COMPARATORS = {
    "dpkg": _Case(dpkg_version.compare, "1.0"),
    "apk": _Case(apk_version.compare, "1.0"),
    "pypi": _Case(pep440_version.compare, "1.0"),
    "semver": _Case(semver_version.compare, "1.0.0"),
    "cargo": _Case(cargo_version.compare, "1.0.0"),
    "go": _Case(go_version.compare, "v1.0.0"),
    "maven": _Case(maven_version.compare, "1.0"),
}
_PARAMS = [
    pytest.param(case.compare, case.good, id=name)
    for name, case in _COMPARATORS.items()
]


@pytest.mark.parametrize(("compare", "good"), _PARAMS)
@pytest.mark.parametrize(
    "bad",
    [
        None,
        5,
        1.5,
        b"1.0",
        ["1.0"],
        "",
        "1.0\x00",
        "1.0\n",
        "1.0\t",
        "1.0\r",
        "\x1b[31m1.0",
        ("1.0" + chr(0x202E)),  # a right-to-left override
        ("1.0" + chr(0x200B)),  # a zero-width space
        (chr(0xFF11) + "." + chr(0xFF10)),  # full-width digits
        ("1.0" + chr(0x0669)),  # an Arabic-Indic digit
        ("1." + chr(0x00E9)),
        "1" * 257,
        "1." * 200,
    ],
)
def test_unsafe_text_is_refused_both_sides(compare, good, bad):
    with pytest.raises(_BAD):
        compare(bad, good)
    with pytest.raises(_BAD):
        compare(good, bad)


@pytest.mark.parametrize(("compare", "good"), _PARAMS)
def test_errors_never_repeat_the_text(compare, good):
    marker = "SECRET-MARKER-7"
    # Invalid for every ecosystem: a control character, a non-ASCII character,
    # and text over the length limit.
    for text in (marker + "\x00", "\u00e9" + marker, marker * 40):
        with pytest.raises(_BAD) as caught:
            compare(text, good)
        assert "SECRET" not in str(caught.value)
        assert "MARKER" not in str(caught.value)


@pytest.mark.parametrize(
    ("compare", "good"),
    [p for p in _PARAMS if p.id != "maven"],  # Maven reads any safe text
)
def test_a_syntax_error_never_repeats_the_text_either(compare, good):
    with pytest.raises(_BAD) as caught:
        compare("SECRET-MARKER-7", good)
    assert "SECRET" not in str(caught.value)
    assert "MARKER" not in str(caught.value)


@pytest.mark.parametrize(("compare", "good"), _PARAMS)
def test_hostile_text_at_the_length_limit_is_fast(compare, good):
    started = time.monotonic()
    for text in (
        "1" * 256,
        "1." * 128,
        "1" + "~" * 255,
        "1" + "-" * 255,
        "1" + "a" * 255,
        "1-" + "1-" * 127,
        "9" * 255 + "a",
        "1.0-" + "alpha." * 40,
        "1+" + "a." * 127,
        "1!" * 120,
        "1:" * 120,
        ("1" + "." + "0" * 253),
    ):
        try:
            compare(text, good)
            compare(good, text)
        except versions.InvalidVersionError:
            pass
    assert time.monotonic() - started < 2


@pytest.mark.parametrize(("compare", "good"), _PARAMS)
def test_the_length_limit_is_exact(compare, good):
    if compare is maven_version.compare:
        assert compare("1" + "0" * 255, good) in (-1, 0, 1)  # 256 characters
        with pytest.raises(_BAD):
            compare("1" + "0" * 256, good)
    else:
        with pytest.raises(_BAD):
            compare(good + "0" * (257 - len(good)), good)


def test_the_error_is_a_value_error_with_the_ecosystem_named():
    assert issubclass(versions.InvalidVersionError, ValueError)
    for name, case in _COMPARATORS.items():
        with pytest.raises(_BAD) as caught:
            case.compare("", case.good)
        assert str(caught.value).startswith(f"{name}:"), name
