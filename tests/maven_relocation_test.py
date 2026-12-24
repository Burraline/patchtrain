"""Tests for reading a Maven `<relocation>` at sync (V4-D49).

Only synthetic POMs and package names are used.
"""

import dataclasses
import datetime
import types

import pytest
from package_target_test import _decision
from registry_feed_test import _ANSWERS
from registry_feed_test import _JUNIT_POM
from registry_feed_test import _maven
from registry_feed_test import _Registries
from registry_feed_test import _sync
from registry_feed_test import _T0
from registry_feed_test import _env  # pylint: disable=unused-import
from successor_test import _unpatched

from patchtrain.domain import enums
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import registry
from patchtrain.policy import successors
from patchtrain.services import evaluate
from patchtrain.services import feeds as feed_service

_MAVEN = enums.PackageEcosystem.MAVEN
_LIST = "https://repo1.maven.org/maven2/junit/junit/maven-metadata.xml"


def _pom(relocation):
    """A POM whose `distributionManagement` holds `relocation` (XML)."""
    return (
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<groupId>junit</groupId><artifactId>junit</artifactId>"
        f"<distributionManagement>{relocation}</distributionManagement>"
        "</project>"
    ).encode()


@pytest.mark.parametrize(
    ("relocation", "expected"),
    [
        (
            "<relocation><groupId>org.example</groupId>"
            "<artifactId>tester</artifactId></relocation>",
            "org.example:tester",
        ),
        (
            "<relocation><groupId>org.example</groupId></relocation>",
            "org.example:junit",
        ),
        (
            "<relocation><artifactId>junit-new</artifactId>"
            "<version>5.0</version></relocation>",
            "junit:junit-new@5.0",
        ),
        ("", ""),
        ("<relocation><version>9.0</version></relocation>", ""),
        ("<relocation><groupId>bad group</groupId></relocation>", ""),
        (
            "<relocation><groupId>org.example</groupId>"
            "<version>1 0</version></relocation>",
            "",
        ),
    ],
)
def test_the_pom_relocation_names_the_new_coordinates(relocation, expected):
    assert registry.parse_pom_relocation(_pom(relocation), "junit:junit") == (
        expected
    )


@pytest.mark.parametrize(
    "data",
    [
        b"not xml",
        b'<!DOCTYPE p [<!ENTITY x "y">]><project>&x;</project>',
    ],
)
def test_a_pom_that_is_not_safe_xml_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.parse_pom_relocation(data, "junit:junit")


def _entry(versions, relocation):
    return registry.Entry(
        "2099-01-03T08:00:00Z",
        True,
        registry.Published(
            tuple(versions), frozenset(), None, None, None, relocation
        ),
    )


def test_a_relocation_survives_the_snapshot():
    packages = {"junit:junit": _entry(["4.13"], ("4.13", "org.example:t"))}
    data = registry.encode_snapshot(_MAVEN, packages)
    assert registry.decode_snapshot(data, _MAVEN) == packages


@pytest.mark.parametrize(
    "relocation",
    [("9.9", "org.example:t"), ("4.13", "bad name"), ("4.13", "o:t@1 0")],
)
def test_a_snapshot_relocation_that_is_not_usable_is_refused(relocation):
    data = registry.encode_snapshot(
        _MAVEN, {"junit:junit": _entry(["4.13"], relocation)}
    )
    with pytest.raises(feed_errors.FeedFormatError):
        registry.decode_snapshot(data, _MAVEN)


_MOVED = _pom(
    "<relocation><groupId>org.example</groupId>"
    "<artifactId>tester</artifactId></relocation>"
)


def _stored(env_):
    _, entries = feed_service.load_registry(*env_[:2], _MAVEN)
    return entries["junit:junit"].published.relocation


def test_a_no_fix_package_has_its_newest_pom_read_and_kept(env):
    network = _Registries({**_ANSWERS, _JUNIT_POM: _MOVED})
    _sync(env, network, registry_enabled=True)
    assert network.urls.count(_JUNIT_POM) == 1
    assert _stored(env) == ("4.13", "org.example:tester")


def test_the_pom_is_not_read_again_until_a_newer_release(env):
    _sync(
        env,
        _Registries({**_ANSWERS, _JUNIT_POM: _MOVED}),
        registry_enabled=True,
    )
    later = _T0 + datetime.timedelta(days=2)
    again = _Registries({**_ANSWERS, _JUNIT_POM: _MOVED})
    _sync(env, again, registry_enabled=True, now=later)
    assert _JUNIT_POM not in again.urls
    assert _stored(env) == ("4.13", "org.example:tester")

    newer = "https://repo1.maven.org/maven2/junit/junit/4.14/junit-4.14.pom"
    third = _Registries(
        {
            **_ANSWERS,
            _LIST: _maven("4.12", "4.13", "4.14", "5.0-M1"),
            newer: _pom(""),
        }
    )
    _sync(
        env,
        third,
        registry_enabled=True,
        now=later + datetime.timedelta(days=2),
    )
    assert newer in third.urls
    assert _stored(env) == ("4.14", "")


def test_a_missing_or_unreadable_pom_is_kept_as_saying_nothing(env):
    network = _Registries(dict(_ANSWERS))
    _sync(env, network, registry_enabled=True)
    assert _JUNIT_POM in network.urls
    assert _stored(env) == ("4.13", "")


def test_a_pom_that_fails_to_download_stops_the_sync_and_keeps_the_list(env):
    network = _Registries(
        _ANSWERS,
        fail_on={_JUNIT_POM: feed_errors.FetchError("offline")},
    )
    with pytest.raises(Exception, match="run sync-feeds again"):
        _sync(env, network, registry_enabled=True)
    _, entries = feed_service.load_registry(*env[:2], _MAVEN)
    assert entries["junit:junit"].published.versions == ("4.12", "4.13")
    assert entries["junit:junit"].published.relocation is None


def test_nothing_is_read_with_registry_lookups_off_or_the_name_excluded(env):
    off = _Registries({**_ANSWERS, _JUNIT_POM: _MOVED})
    _sync(env, off)
    assert off.urls == []
    excluded = _Registries({**_ANSWERS, _JUNIT_POM: _MOVED})
    _sync(env, excluded, registry_enabled=True, registry_exclude=("junit",))
    assert not [url for url in excluded.urls if "junit" in url]


def test_the_reads_are_capped_per_sync(env, monkeypatch):
    monkeypatch.setattr(registry, "MAX_RELOCATIONS_PER_SYNC", 0)
    network = _Registries({**_ANSWERS, _JUNIT_POM: _MOVED})
    _sync(env, network, registry_enabled=True)
    assert _JUNIT_POM not in network.urls
    assert _stored(env) is None


def test_the_relocation_names_the_move_after_the_shipped_list():
    read = ("2.0", "org.example:new")
    assert successors.warning(_MAVEN, "com.example:old", relocated=read) == (
        "successor: com.example:old has no fix; move to org.example:new (the"
        " POM of com.example:old 2.0 on Maven Central says it was relocated)"
    )
    assert successors.warning(
        _MAVEN, "com.example:old", relocated=("2.0", "")
    ) is (None)
    shipped = successors.warning(
        _MAVEN, "commons-lang:commons-lang", relocated=read
    )
    assert "org.apache.commons:commons-lang3" in shipped
    team = successors.warning(
        _MAVEN,
        "com.example:old",
        {(_MAVEN, "com.example:old"): "com.example:team"},
        relocated=read,
    )
    assert "com.example:team" in team


def test_an_unpatched_finding_gets_the_relocation_warning(monkeypatch):
    monkeypatch.setattr(evaluate, "_osv_advisories", lambda *_: None)
    stored = [_unpatched("com.example:old", "1.0.0")]
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.UPSTREAM_UNPATCHED, None),
            evaluated_installed_version="1.0.0",
        )
    ]
    feeds = types.SimpleNamespace(
        registry={
            _MAVEN: (
                None,
                {
                    "com.example:old": _entry(
                        ["1.0.0", "2.0"], ("2.0", "org.example:new")
                    )
                },
            )
        }
    )

    found = evaluate.with_package_targets(stored, decisions, feeds=feeds)

    assert found[0].upgrade_warnings == (
        "successor: com.example:old has no fix; move to org.example:new (the"
        " POM of com.example:old 2.0 on Maven Central says it was relocated)",
    )


def test_a_relocation_wins_over_a_retired_projects_suggestion():
    read = ("5.0", "org.example:new")

    found = successors.warning(
        _MAVEN,
        "org.apache.tiles:tiles-core",
        retired={(_MAVEN, "org.apache.tiles"): "accept"},
        relocated=read,
    )

    assert found.startswith("successor: org.apache.tiles:tiles-core has no fix")
    assert "org.example:new" in found


# --- a date-stamped release is not the newest numbered one ----------


def test_a_date_stamped_release_is_not_the_newest_of_a_numbered_package():
    newest = feed_service._newest_release  # pylint: disable=protected-access

    assert newest(_MAVEN, ["1.5", "1.6.1", "20040902.021138"]) == "1.6.1"
    assert newest(_MAVEN, ["20040902.021138", "1.0"]) == "1.0"


def test_a_package_numbered_only_by_date_keeps_its_newest_release():
    newest = feed_service._newest_release  # pylint: disable=protected-access

    assert newest(_MAVEN, ["20040902.021138", "20050101.120000"]) == (
        "20050101.120000"
    )


def test_a_pre_release_and_a_date_stamp_are_both_skipped():
    newest = feed_service._newest_release  # pylint: disable=protected-access

    assert newest(_MAVEN, ["1.6.1", "2.0.0-M1", "20040902.021138"]) == "1.6.1"


def test_the_relocation_read_follows_the_numbered_release():
    entry = registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(
            ("1.6.1", "20040902.021138"),
            frozenset(),
            runtime={},
            relocation=("1.6.1", ""),
        ),
    )

    # The POM of 1.6.1 was read, and it is the newest numbered release.
    assert not feed_service._relocation_due(entry)  # pylint: disable=protected-access
