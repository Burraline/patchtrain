"""Tests for the per-line upgrade path (V4-D6)."""

# pylint: disable=missing-function-docstring,use-implicit-booleaness-not-comparison

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import osv
from patchtrain.store import runs

_E = enums.PackageEcosystem
_S = records.PathStep


def _advisory(osv_id, *ranges):
    return osv.Advisory(
        osv_id, (), tuple(osv.Range(tuple(events)) for events in ranges)
    )


_TAR = _advisory("GHSA-t", [("introduced", "0"), ("fixed", "7.5.16")])
_TAR_PUBLISHED = [
    "2.2.1", "3.2.3", "4.4.19", "5.0.11", "6.2.1", "7.5.15", "7.5.16",
    "7.5.24", "8.0.0-rc.1", "8.1.8",
]  # fmt: skip


def _path(ecosystem, name, installed, target, published, advisories=(_TAR,),
          withdrawn=frozenset(), others=()):  # fmt: skip
    return osv.upgrade_path(
        ecosystem,
        name,
        installed,
        target,
        published,
        withdrawn,
        [list(advisories)],
        others,
    )


def test_each_crossed_major_with_its_newest_release():
    assert _path(_E.NPM, "tar", "2.2.1", "7.5.16", _TAR_PUBLISHED) == (
        _S("3", "3.2.3", "yes"),
        _S("4", "4.4.19", "yes"),
        _S("5", "5.0.11", "yes"),
        _S("6", "6.2.1", "yes"),
        _S("7", "7.5.24", "no"),
    )


def test_a_target_one_line_away_has_no_path():
    assert _path(_E.NPM, "tar", "6.2.1", "7.5.16", _TAR_PUBLISHED) == ()
    assert _path(_E.NPM, "tar", "7.5.15", "7.5.16", _TAR_PUBLISHED) == ()


def test_a_deprecated_line_shows_its_newest_and_prefers_kept_releases():
    withdrawn = frozenset({"5.0.11", "6.2.1", "7.5.24"})
    assert _path(
        _E.NPM, "tar", "4.4.19", "7.5.16", _TAR_PUBLISHED, withdrawn=withdrawn
    ) == (
        _S("5", "5.0.11", "yes"),
        _S("6", "6.2.1", "yes"),
        _S("7", "7.5.16", "no"),
    )


def test_zero_x_minors_are_lines():
    published = ["0.7.6", "0.8.0", "0.9.6", "0.9.7"]
    advisory = _advisory("GHSA-j", [("introduced", "0"), ("fixed", "0.9.6")])
    assert _path(
        _E.MAVEN, "org.bitbucket.b_c:jose4j", "0.7.6", "0.9.6", published,
        (advisory,),
    ) == (_S("0.8", "0.8.0", "yes"), _S("0.9", "0.9.7", "no"))  # fmt: skip


def test_django_lines_are_feature_releases_and_pypi_has_no_epoch():
    published = ["3.2.18", "4.0.10", "4.1.13", "4.2.16", "4.2.30", "5.0.1"]
    advisory = _advisory("PYSEC-d", [("introduced", "0"), ("fixed", "4.2.16")])
    assert _path(
        _E.PYPI, "Django", "3.2.18", "4.2.16", published, (advisory,)
    ) == (
        _S("4.0", "4.0.10", "yes"),
        _S("4.1", "4.1.13", "yes"),
        _S("4.2", "4.2.30", "no"),
    )
    pillow = ["8.0.0", "9.5.0", "10.4.0"]
    fix = _advisory("PYSEC-p", [("introduced", "0"), ("fixed", "10.0.0")])
    assert _path(_E.PYPI, "pillow", "8.0.0", "10.4.0", pillow, (fix,)) == (
        _S("9", "9.5.0", "yes"),
        _S("10", "10.4.0", "no"),
    )


def test_spring_lines_are_feature_releases_with_unassessed_lines():
    # The advisory names 2.7 and 3.3 but not 3.0 to 3.2 (owner, 2026-12-14).
    published = ["2.7.1", "3.0.13", "3.1.12", "3.2.12", "3.3.13", "3.4.13"]
    advisory = _advisory(
        "GHSA-s",
        [("introduced", "0"), ("fixed", "2.7.18")],
        [("introduced", "3.3.0"), ("fixed", "3.3.11")],
    )
    assert _path(
        _E.MAVEN,
        "org.springframework.boot:spring-boot",
        "2.7.1",
        "3.3.13",
        published,
        (advisory,),
    ) == (
        _S("3.0", "3.0.13", "unassessed"),
        _S("3.1", "3.1.12", "unassessed"),
        _S("3.2", "3.2.12", "unassessed"),
        _S("3.3", "3.3.13", "no"),
    )
    # A group outside the list reads majors: 2.7.1 to 3.3.13 is one line.
    assert (
        _path(
            _E.MAVEN,
            "org.example.springframework:x",
            "2.7.1",
            "3.3.13",
            published,
            (advisory,),
        )
        == ()
    )


def test_another_advisory_marks_a_line_still_vulnerable():
    other = _advisory("GHSA-o", [("introduced", "4.0.0"), ("fixed", "4.4.20")])
    path = _path(
        _E.NPM, "tar", "2.2.1", "7.5.16", _TAR_PUBLISHED, others=(other,)
    )
    assert [step.still_vulnerable for step in path] == [
        "yes", "yes", "yes", "yes", "no",
    ]  # fmt: skip
    clean = _advisory("GHSA-c", [("introduced", "0"), ("fixed", "3.0.0")])
    path = _path(_E.NPM, "tar", "2.2.1", "7.5.16", _TAR_PUBLISHED, (clean,))
    assert [step.still_vulnerable for step in path] == ["no"] * 5


def test_the_installed_flavour_is_kept():
    published = [
        "30.1-jre",
        "31.1-jre",
        "31.1-android",
        "32.1.3-jre",
        "33.0.0-jre",
    ]
    fix = _advisory("GHSA-g", [("introduced", "0"), ("fixed", "32.0.0-jre")])
    assert _path(
        _E.MAVEN, "com.google.guava:guava", "30.1-jre", "33.0.0-jre",
        published, (fix,),
    ) == (
        _S("31", "31.1-jre", "yes"),
        _S("32", "32.1.3-jre", "no"),
        _S("33", "33.0.0-jre", "no"),
    )  # fmt: skip


@pytest.mark.parametrize(
    ("installed", "target", "published"),
    [
        ("not a version", "7.5.16", _TAR_PUBLISHED),
        ("7.5.16", "2.2.1", _TAR_PUBLISHED),
    ],
)
def test_unreadable_or_backward_gives_no_path(installed, target, published):
    assert _path(_E.NPM, "tar", installed, target, published) == ()


def test_an_unreadable_release_is_skipped():
    published = ["2.2.1", "junk!", "3.2.3", "7.5.16"]
    assert _path(_E.NPM, "tar", "2.2.1", "7.5.16", published) == (
        _S("3", "3.2.3", "yes"),
        _S("7", "7.5.16", "no"),
    )


def test_the_stored_form_round_trips():
    path = (_S("3", "3.2.3", "yes"), _S("4.2", "4.2.30", "unassessed"))
    assert runs.path_json(path) == (
        '[["3", "3.2.3", "yes"], ["4.2", "4.2.30", "unassessed"]]'
    )
    assert runs.path_from_json(runs.path_json(path)) == path
    assert runs.path_json(()) is None
    assert runs.path_from_json(None) == ()


def test_with_no_advisory_at_all_every_step_is_unassessed():
    # Nothing assessed the releases, so none reads as
    # safe.
    assert _path(_E.NPM, "tar", "2.2.1", "7.5.16", _TAR_PUBLISHED, ()) == (
        _S("3", "3.2.3", "unassessed"),
        _S("4", "4.4.19", "unassessed"),
        _S("5", "5.0.11", "unassessed"),
        _S("6", "6.2.1", "unassessed"),
        _S("7", "7.5.24", "unassessed"),
    )
