"""The crates.io index as a runtime-floor source (V4-D18).

Rust is read for the `rust_version` each release states. It is a floor
source only: Cargo gets no upgrade ceiling (V2B-D22, V4-D18 point 5). No test
touches the network; the answers are synthetic.
"""

import json

import pytest

from patchtrain.domain import enums
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import registry
from patchtrain.policy import ceiling
from patchtrain.services import evaluate

_E = enums.PackageEcosystem
_CARGO = _E.CARGO


@pytest.mark.parametrize(
    "name", ["serde", "tokio-util", "a_b", "Serde", "a", "ab", "x" * 64]
)
def test_valid_crate_names(name):
    assert registry.is_valid_name(_CARGO, name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "1abc",
        "-x",
        "_x",
        "a b",
        "../x",
        "a/b",
        "a.b",
        "x" * 65,
        "x?y",
        "x#y",
        "x%2Fy",
        "serde:1",
        "\u00e9clair",
        "x\n",
        None,
        5,
    ],
)
def test_hostile_crate_names_are_refused(name):
    assert not registry.is_valid_name(_CARGO, name)


@pytest.mark.parametrize(
    ("name", "url"),
    [
        ("a", "https://index.crates.io/1/a"),
        ("ab", "https://index.crates.io/2/ab"),
        ("abc", "https://index.crates.io/3/a/abc"),
        ("serde", "https://index.crates.io/se/rd/serde"),
        ("Serde", "https://index.crates.io/se/rd/serde"),
        ("tokio-util", "https://index.crates.io/to/ki/tokio-util"),
    ],
)
def test_the_index_path_follows_the_name_length(name, url):
    assert registry.request(_CARGO, name)[0] == url


def test_the_crates_registry_is_on_its_own_host_and_has_no_ceiling():
    source = registry.REGISTRIES[_CARGO]
    assert source.host == "index.crates.io"
    assert source.feed == enums.FeedName.REGISTRY_CRATES
    assert source.ceiling is False


def test_only_npm_pypi_and_maven_have_ceilings():
    assert registry.CEILING_ECOSYSTEMS == {_E.NPM, _E.PYPI, _E.MAVEN}
    assert all(
        registry.REGISTRIES[eco].ceiling for eco in registry.CEILING_ECOSYSTEMS
    )


def _line(version, **fields):
    return json.dumps({"name": "x", "vers": version, **fields})


def _index(*lines):
    return ("\n".join(lines) + "\n").encode()


def test_versions_yanks_and_rust_versions_are_read():
    found = registry.REGISTRIES[_CARGO].parse(
        _index(
            _line("0.1.0", yanked=False),
            _line("0.2.0", yanked=True, rust_version="1.56"),
            _line("0.3.0", yanked=False, rust_version="1.70.0"),
        )
    )
    assert found.versions == ("0.1.0", "0.2.0", "0.3.0")
    assert found.withdrawn == frozenset({"0.2.0"})
    assert found.runtime == {"0.2.0": "1.56", "0.3.0": "1.70.0"}


def test_a_version_that_states_no_rust_version_has_no_key():
    found = registry.REGISTRIES[_CARGO].parse(_index(_line("1.0.0")))
    assert found.runtime == {}


@pytest.mark.parametrize("stated", [None, 5, "x" * 300, "caf\u00e9"])
def test_an_unusable_rust_version_is_kept_as_unreadable(stated):
    found = registry.REGISTRIES[_CARGO].parse(
        _index(_line("1.0.0", rust_version=stated))
    )
    assert found.runtime == ({} if stated is None else {"1.0.0": ""})


def test_blank_lines_are_ignored_and_repeated_versions_kept_once():
    found = registry.REGISTRIES[_CARGO].parse(
        b"\n" + _index(_line("1.0.0"), "", _line("1.0.0"), _line("1.0.1"))
    )
    assert found.versions == ("1.0.0", "1.0.1")


@pytest.mark.parametrize(
    "data",
    [
        b"not json\n",
        b"[]\n",
        b'{"name": "x"}\n',
        b'{"vers": 5}\n',
        b'{"vers": "1 0"}\n',
        b"\xff\n",
        b"",
    ],
)
def test_an_unusable_index_file_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.REGISTRIES[_CARGO].parse(data)


def test_too_many_versions_are_refused(monkeypatch):
    monkeypatch.setattr(registry, "MAX_VERSIONS", 2)
    with pytest.raises(feed_errors.FeedFormatError):
        registry.REGISTRIES[_CARGO].parse(
            _index(_line("1.0.0"), _line("1.0.1"), _line("1.0.2"))
        )


def test_a_crates_snapshot_round_trips():
    entry = registry.Entry(
        "2099-01-03T08:00:00Z",
        True,
        registry.Published(("1.0.0", "1.1.0"), frozenset(), {"1.1.0": "1.70"}),
    )
    data = registry.encode_snapshot(_CARGO, {"serde": entry})
    assert registry.decode_snapshot(data, _CARGO) == {"serde": entry}


def test_cargo_has_no_registry_for_the_ceiling():
    snapshot = object()
    feeds = type(
        "Feeds",
        (),
        {"registry": {_CARGO: (snapshot, {"serde": object()})}},
    )()
    published, missing = evaluate._published(  # pylint: disable=protected-access
        _CARGO, "serde", feeds
    )
    assert (published, missing) == (None, ceiling.Missing.NO_REGISTRY)
