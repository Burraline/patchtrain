"""The RubyGems versions API as a runtime-floor source (V4-D20).

A gem's `ruby_version` is read for each release. It is a floor source only:
RubyGems gets no upgrade ceiling. No test touches the network.
"""

import json

import pytest

from patchtrain.domain import enums
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import registry

_E = enums.PackageEcosystem
_RUBY = _E.RUBYGEMS


@pytest.mark.parametrize(
    "name", ["rack", "rails", "activerecord-session_store", "a", "Rack", "x1.2"]
)
def test_valid_gem_names(name):
    assert registry.is_valid_name(_RUBY, name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "-x",
        ".x",
        "a b",
        "../x",
        "a/b",
        "x?y",
        "x#y",
        "x%2Fy",
        "a:b",
        "\u00e9clair",
        "x\n",
        "x" * 101,
        None,
        5,
    ],
)
def test_hostile_gem_names_are_refused(name):
    assert not registry.is_valid_name(_RUBY, name)


def test_the_address_is_fixed_in_shape():
    assert (
        registry.request(_RUBY, "rack")[0]
        == "https://rubygems.org/api/v1/versions/rack.json"
    )


def test_the_gems_registry_has_its_host_and_no_ceiling():
    source = registry.REGISTRIES[_RUBY]
    assert source.host == "rubygems.org"
    assert source.feed == enums.FeedName.REGISTRY_RUBYGEMS
    assert source.ceiling is False
    assert registry.CEILING_ECOSYSTEMS == {_E.NPM, _E.PYPI, _E.MAVEN}


def _answer(*items):
    return json.dumps(list(items)).encode()


def _item(number, ruby_version=None, platform="ruby", **fields):
    item = {"number": number, "platform": platform, **fields}
    if ruby_version is not None:
        item["ruby_version"] = ruby_version
    return item


def test_versions_and_ruby_versions_are_read():
    found = registry.REGISTRIES[_RUBY].parse(
        _answer(
            _item("3.1.0", ">= 2.4.0"),
            _item("3.0.0", ">= 0"),
            _item("2.0.0"),
        )
    )
    assert found.versions == ("3.1.0", "3.0.0", "2.0.0")
    assert found.withdrawn == frozenset()
    assert found.runtime == {"3.1.0": ">= 2.4.0", "3.0.0": ">= 0"}


def test_a_platform_build_of_the_same_version_is_one_version():
    found = registry.REGISTRIES[_RUBY].parse(
        _answer(
            _item("1.0.0", ">= 2.5"),
            _item("1.0.0", ">= 2.5", platform="x86_64-linux"),
        )
    )
    assert found.versions == ("1.0.0",)
    assert found.runtime == {"1.0.0": ">= 2.5"}


def test_the_source_build_is_the_one_whose_requirement_is_read():
    # Platform builds (a precompiled nokogiri) state narrower rubies; the
    # gem's own `ruby` build is the one the version number names (found by
    # the benchmark: nokogiri, json and sqlite3 all read as unreadable).
    found = registry.REGISTRIES[_RUBY].parse(
        _answer(
            _item("1.0.0", ">= 2.5"),
            _item("1.0.0", ">= 2.5, < 2.7", platform="x86_64-linux"),
            _item("1.0.0", ">= 3.0", platform="java"),
        )
    )
    assert found.runtime == {"1.0.0": ">= 2.5"}


def test_a_source_build_that_states_none_says_none_whatever_the_others_say():
    found = registry.REGISTRIES[_RUBY].parse(
        _answer(
            _item("1.0.0"),
            _item("1.0.0", ">= 3.0", platform="java"),
        )
    )
    assert found.runtime == {}


def test_builds_with_no_source_build_that_disagree_are_unreadable():
    found = registry.REGISTRIES[_RUBY].parse(
        _answer(
            _item("1.0.0", ">= 2.5", platform="x86_64-linux"),
            _item("1.0.0", ">= 3.0", platform="java"),
        )
    )
    assert found.runtime == {"1.0.0": ""}


def test_builds_with_no_source_build_that_agree_are_read():
    found = registry.REGISTRIES[_RUBY].parse(
        _answer(
            _item("1.0.0", ">= 2.5", platform="x86_64-linux"),
            _item("1.0.0", ">= 2.5", platform="java"),
        )
    )
    assert found.runtime == {"1.0.0": ">= 2.5"}


@pytest.mark.parametrize("stated", [5, "x" * 300, "caf\u00e9"])
def test_an_unusable_ruby_version_is_kept_as_unreadable(stated):
    found = registry.REGISTRIES[_RUBY].parse(
        _answer({"number": "1.0.0", "ruby_version": stated})
    )
    assert found.runtime == {"1.0.0": ""}


def test_a_null_ruby_version_states_none():
    found = registry.REGISTRIES[_RUBY].parse(
        _answer({"number": "1.0.0", "ruby_version": None})
    )
    assert found.runtime == {}


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        b"{}",
        b'["x"]',
        b'[{"platform": "ruby"}]',
        b'[{"number": 5}]',
        b'[{"number": "1 0"}]',
        b"\xff",
    ],
)
def test_an_unusable_answer_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.REGISTRIES[_RUBY].parse(data)


def test_an_empty_list_is_a_gem_with_no_versions():
    assert registry.REGISTRIES[_RUBY].parse(b"[]").versions == ()


def test_too_many_versions_are_refused(monkeypatch):
    monkeypatch.setattr(registry, "MAX_VERSIONS", 2)
    with pytest.raises(feed_errors.FeedFormatError):
        registry.REGISTRIES[_RUBY].parse(
            _answer(_item("1"), _item("2"), _item("3"))
        )


def test_a_rubygems_snapshot_round_trips():
    entry = registry.Entry(
        "2099-01-03T08:00:00Z",
        True,
        registry.Published(
            ("1.0.0", "2.0.0"), frozenset(), {"2.0.0": ">= 3.2"}
        ),
    )
    data = registry.encode_snapshot(_RUBY, {"rack": entry})
    assert registry.decode_snapshot(data, _RUBY) == {"rack": entry}
