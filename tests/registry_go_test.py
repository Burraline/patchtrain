"""The Go module proxy as a runtime-floor source (V4-D19 b).

A Go floor is the `go` line of each version's `go.mod`. Only the module path
leaves the machine: the answer to `@v/list` names the versions, and the
`.mod` of the newest 60 of them is asked for, whichever one the fleet runs,
and kept for good. No test touches the network.
"""

import datetime

import pytest

from patchtrain.domain import enums
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import registry
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

import feed_fakes
import registry_feed_test as base

_E = enums.PackageEcosystem
_GO = _E.GO
_T0 = datetime.datetime(2099, 1, 3, 8, 0, tzinfo=datetime.timezone.utc)
_HOST = "https://proxy.golang.org"
_MOD = "golang.org/x/crypto"


@pytest.mark.parametrize(
    "name",
    [
        "golang.org/x/crypto",
        "gopkg.in/yaml.v3",
        "github.com/Azure/azure-sdk-for-go",
        "example.test/a_b/c~d",
        "k8s.io/api",
        "x",
    ],
)
def test_valid_module_paths(name):
    assert registry.is_valid_name(_GO, name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "/x",
        "x/",
        "x//y",
        "a/../b",
        "a/./b",
        "x?y",
        "x#y",
        "x%2Fy",
        "x y",
        "a:b",
        "a@b",
        "\u00e9clair.test/x",
        "x\n",
        "x" * 300,
        "a/" * 20 + "b",
        None,
        5,
    ],
)
def test_hostile_module_paths_are_refused(name):
    assert not registry.is_valid_name(_GO, name)


@pytest.mark.parametrize(
    ("name", "url"),
    [
        (_MOD, f"{_HOST}/golang.org/x/crypto/@v/list"),
        ("gopkg.in/yaml.v3", f"{_HOST}/gopkg.in/yaml.v3/@v/list"),
        (
            "github.com/Azure/azure-sdk-for-go",
            f"{_HOST}/github.com/!azure/azure-sdk-for-go/@v/list",
        ),
    ],
)
def test_the_list_address_escapes_capitals(name, url):
    assert registry.request(_GO, name)[0] == url


def test_the_module_file_address_escapes_capitals_in_both_parts():
    assert (
        registry.go_mod_url("github.com/Azure/x", "v1.0.0-RC1")
        == f"{_HOST}/github.com/!azure/x/@v/v1.0.0-!r!c1.mod"
    )


@pytest.mark.parametrize(
    "version",
    ["1.0.0", "v1", "v1.0", "v1.0.0/../x", "v1.0.0?x", "v1.0.0 ", "", "va.b.c"],
)
def test_a_version_that_is_not_a_module_version_has_no_address(version):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.go_mod_url(_MOD, version)


def test_the_go_registry_has_its_host_and_no_ceiling():
    source = registry.REGISTRIES[_GO]
    assert source.host == "proxy.golang.org"
    assert source.feed == enums.FeedName.REGISTRY_GO
    assert source.ceiling is False
    assert registry.CEILING_ECOSYSTEMS == {_E.NPM, _E.PYPI, _E.MAVEN}


def test_the_list_gives_the_versions_and_no_runtime_yet():
    found = registry.REGISTRIES[_GO].parse(b"v0.1.0\nv0.2.0\n\nv0.2.0\n")
    assert found.versions == ("v0.1.0", "v0.2.0")
    assert found.withdrawn == frozenset()
    assert found.runtime == {}


def test_an_empty_list_is_a_module_with_no_tagged_versions():
    assert registry.REGISTRIES[_GO].parse(b"").versions == ()


@pytest.mark.parametrize(
    "data", [b"1.0.0\n", b"v1.0.0 x\n", b"\xff\n", b"v1.0.0\n../x\n"]
)
def test_an_unusable_list_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.REGISTRIES[_GO].parse(data)


@pytest.mark.parametrize(
    ("data", "floor"),
    [
        (b"module x\n\ngo 1.23.0\n", "1.23.0"),
        (b"module x\r\n\r\ngo 1.11\r\n", "1.11"),
        (b"module x\ngo 1.21rc1\n", "1.21rc1"),
        (b"module x\n// go 1.99\ngo 1.12 // comment\n", "1.12"),
        (b"module x\ngo 1.18\ntoolchain go1.22.1\n", "1.18"),
        (b"module x\nrequire (\n\tgo.uber.org/zap v1.0.0\n)\n", "none"),
        (b"module x\n", "none"),
        (b"", "none"),
        (b"module x\ngo banana\n", ""),
        (b"module x\ngo 1.2.3.4\n", ""),
    ],
)
def test_the_go_line_of_a_module_file(data, floor):
    assert registry.parse_go_mod(data) == floor


def test_a_module_file_that_is_not_text_is_refused():
    with pytest.raises(feed_errors.FeedFormatError):
        registry.parse_go_mod(b"\xff\xfe")


def test_a_go_snapshot_round_trips():
    entry = registry.Entry(
        "2099-01-03T08:00:00Z",
        True,
        registry.Published(
            ("v1.0.0", "v1.1.0"), frozenset(), {"v1.1.0": "1.23.0"}
        ),
    )
    data = registry.encode_snapshot(_GO, {_MOD: entry})
    assert registry.decode_snapshot(data, _GO) == {_MOD: entry}


# --- the sync ----------------------------------------------------------------

_LIST = f"{_HOST}/golang.org/x/crypto/@v/list"


def _mod_url(version):
    return f"{_HOST}/golang.org/x/crypto/@v/{version}.mod"


def _answers(count=3, floors=None):
    versions = [f"v0.{n}.0" for n in range(count)]
    found = {_LIST: ("\n".join(versions) + "\n").encode()}
    for version in versions:
        floor = (floors or {}).get(version, "1.13")
        found[_mod_url(version)] = f"module x\n\ngo {floor}\n".encode()
    return found


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    path = tmp_path / "scan.json"
    path.write_bytes(base._report([("gomod", _MOD)]))  # pylint: disable=W0212
    ingest_service.ingest_file(con, path, now=_T0)
    yield con, tmp_path / "vr.duckdb.snapshots", tmp_path
    con.close()


def _sync(env, network, *, now=_T0, sleeps=None):
    con, directory, _ = env
    return feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        registry_fetcher=network,
        sleep=sleeps.append if sleeps is not None else (lambda _: None),
        registry_enabled=True,
        registry_exclude=(),
    )


def _entry(env):
    con, directory, _ = env
    _, entries = feed_service.load_registry(con, directory, _GO)
    return entries[_MOD]


def test_the_list_then_every_module_file_is_asked_for_once(env):
    network = base._Registries(_answers(3))  # pylint: disable=W0212
    _sync(env, network)
    assert sorted(network.urls) == sorted(
        [_LIST, *(_mod_url(f"v0.{n}.0") for n in range(3))]
    )
    entry = _entry(env)
    assert entry.published.versions == ("v0.0.0", "v0.1.0", "v0.2.0")
    assert entry.published.runtime == {
        "v0.0.0": "1.13",
        "v0.1.0": "1.13",
        "v0.2.0": "1.13",
    }


def test_nothing_about_the_fleet_is_in_a_request(env):
    network = base._Registries(_answers(2))  # pylint: disable=W0212
    _sync(env, network)
    for url in network.urls:
        for secret in ("9.9.9", "secret", "CVE-2099", "image"):
            assert secret not in url
        assert url.startswith(f"{_HOST}/golang.org/x/crypto/@v/")


def test_only_the_newest_sixty_versions_are_asked_for(env):
    network = base._Registries(_answers(75))  # pylint: disable=W0212
    _sync(env, network)
    asked = {u for u in network.urls if u.endswith(".mod")}
    assert len(asked) == registry.MAX_MOD_VERSIONS == 60
    assert _mod_url("v0.74.0") in asked
    assert _mod_url("v0.15.0") in asked
    assert _mod_url("v0.14.0") not in asked
    assert len(_entry(env).published.versions) == 75


def test_a_second_sync_asks_for_nothing_while_answers_are_fresh(env):
    network = base._Registries(_answers(3))  # pylint: disable=W0212
    _sync(env, network)
    again = base._Registries(_answers(3))  # pylint: disable=W0212
    _sync(env, again, now=_T0 + datetime.timedelta(hours=1))
    assert again.urls == []


def test_a_new_version_asks_only_for_its_module_file(env):
    _sync(env, base._Registries(_answers(3)))  # pylint: disable=W0212
    later = base._Registries(_answers(4))  # pylint: disable=W0212
    _sync(env, later, now=_T0 + datetime.timedelta(days=2))
    assert sorted(later.urls) == sorted([_LIST, _mod_url("v0.3.0")])
    assert len(_entry(env).published.runtime) == 4


def test_a_stored_floor_is_never_asked_for_again(env):
    _sync(env, base._Registries(_answers(3, {"v0.0.0": "1.13"})))  # pylint: disable=W0212
    changed = _answers(3, {"v0.0.0": "1.99"})
    _sync(
        env,
        base._Registries(changed),  # pylint: disable=W0212
        now=_T0 + datetime.timedelta(days=2),
    )
    assert _entry(env).published.runtime["v0.0.0"] == "1.13"


def test_a_failure_keeps_what_was_stored_and_the_next_run_continues(env):
    answers = _answers(3)
    network = base._Registries(  # pylint: disable=W0212
        answers,
        fail_on={_mod_url("v0.1.0"): feed_errors.FeedError("HTTP 429")},
    )
    with pytest.raises(Exception, match="HTTP 429"):
        _sync(env, network)
    assert len(_entry(env).published.runtime) < 3
    resumed = base._Registries(answers)  # pylint: disable=W0212
    _sync(env, resumed, now=_T0 + datetime.timedelta(minutes=5))
    assert len(_entry(env).published.runtime) == 3
    assert _LIST not in resumed.urls


def test_a_module_file_the_proxy_does_not_have_is_unreadable_not_fatal(env):
    answers = _answers(2)
    del answers[_mod_url("v0.0.0")]
    _sync(env, base._Registries(answers))  # pylint: disable=W0212
    assert _entry(env).published.runtime["v0.0.0"] == ""
    assert _entry(env).published.runtime["v0.1.0"] == "1.13"


def test_requests_are_paced_one_second_apart(env):
    sleeps = []
    _sync(env, base._Registries(_answers(3)), sleeps=sleeps)  # pylint: disable=W0212
    assert len(sleeps) == 3  # four requests, a pause before each but the first
    assert set(sleeps) == {registry.MIN_INTERVAL_SECONDS}


def test_the_notice_says_how_many_requests_and_how_long(env):
    con, directory, _ = env
    plan = feed_service.registry_plan(con, directory, _T0)
    text = plan.notice()
    assert "1 to proxy.golang.org" in text
    assert "go.mod" in text
    assert "up to 61 requests" in text
    assert "about 1 minute" in text


def test_a_name_the_proxy_does_not_know_is_recorded_not_found(env):
    _sync(env, base._Registries({}))  # pylint: disable=W0212
    assert _entry(env).found is False
