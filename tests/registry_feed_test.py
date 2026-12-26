"""Registry metadata: npm, PyPI and Maven Central (spec v0.2b T14).

This is the one feature that sends something about the user's findings to a
third party: the NAME of a package, in the path of a request to the registry
that publishes it (decision 0023). So the tests are mostly about what is and
is not sent. No test touches the network; every name is synthetic or a famous
public package. The parsers were also run, outside the repository, against
the real answers for `left-pad`, `requests` and `log4j-core`.
"""

import datetime
import email.message
import http as http_status
import io
import json
import urllib.request
import urllib.response

import pytest
import typer
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import http
from patchtrain.feeds import registry
from patchtrain.services import errors as service_errors
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db
from patchtrain.store import snapshots

import feed_fakes

_E = enums.PackageEcosystem
_NPM, _PYPI, _MAVEN = _E.NPM, _E.PYPI, _E.MAVEN
_T0 = datetime.datetime(2099, 1, 3, 8, 0, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_BAD = feed_errors.FeedFormatError


# --- names -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ecosystem", "name"),
    [
        (_NPM, "left-pad"),
        (_NPM, "@types/node"),
        (_NPM, "lodash.merge"),
        (_NPM, "a"),
        (_NPM, "~tilde"),
        (_NPM, "Legacy_Name"),
        (_NPM, "x" * 214),
        (_PYPI, "requests"),
        (_PYPI, "Django"),
        (_PYPI, "zope.interface"),
        (_PYPI, "a_b-c.d"),
        (_PYPI, "x"),
        (_MAVEN, "org.apache.logging.log4j:log4j-core"),
        (_MAVEN, "junit:junit"),
        (_MAVEN, "com.google.guava:guava"),
        (_MAVEN, "_g:_a"),
    ],
)
def test_valid_names(ecosystem, name):
    assert registry.is_valid_name(ecosystem, name)


_HOSTILE = [
    "",
    " ",
    "a b",
    "../x",
    "x/..",
    "a/b/c",
    "x?y=1",
    "x#frag",
    "x%2Fy",
    "x%2e%2e",
    "x\\y",
    "x\x00",
    "x\n",
    "x\r\nHost: evil.example.test",
    "x\t",
    chr(0xE9) + "clair",
    "x" + chr(0x202E),
    "x" + chr(0x200B),
    "http://evil.example.test/x",
    "evil.example.test:80@x",
    "@",
    "@/x",
    "@scope/",
    "@@scope/x",
    "x" * 300,
    None,
    5,
    ["x"],
    b"x",
]


@pytest.mark.parametrize("ecosystem", [_NPM, _PYPI, _MAVEN])
@pytest.mark.parametrize("name", _HOSTILE)
def test_hostile_names_are_refused(ecosystem, name):
    assert registry.is_valid_name(ecosystem, name) is False
    if isinstance(name, str):
        with pytest.raises(_BAD):
            registry.request(ecosystem, name)


@pytest.mark.parametrize(
    "name",
    [
        "a",
        "a:b:c",
        ":a",
        "a:",
        "..:a",
        ".:a",
        "a..b:c",
        "a.:c",
        ".a:c",
        "a:..",
        "a:.",
        "a/b:c",
        "a:b/c",
        "a.b:c d",
        "g:" + "x" * 129,
    ],
)
def test_maven_names_need_exactly_one_colon_and_clean_parts(name):
    assert registry.is_valid_name(_MAVEN, name) is False


@pytest.mark.parametrize(
    "name", ["a:b", "a.b:c", "-x", "x-", ".x", "x_", "A.B"]
)
def test_pypi_names_start_and_end_with_a_letter_or_digit(name):
    expected = name[0].isalnum() and name[-1].isalnum() and ":" not in name
    assert registry.is_valid_name(_PYPI, name) is expected


def test_an_unsupported_ecosystem_is_never_valid():
    assert registry.is_valid_name(_E.RPM, "openssl") is False
    assert registry.is_valid_name(_E.PRODUCT, "example.test/lib") is False


@pytest.mark.parametrize(
    ("ecosystem", "name", "url"),
    [
        (_NPM, "left-pad", "https://registry.npmjs.org/left-pad"),
        (_NPM, "@types/node", "https://registry.npmjs.org/@types%2Fnode"),
        (_PYPI, "requests", "https://pypi.org/simple/requests/"),
        (
            _PYPI,
            "Django_Rest.Framework",
            "https://pypi.org/simple/django-rest-framework/",
        ),
        (
            _MAVEN,
            "org.apache.logging.log4j:log4j-core",
            "https://repo1.maven.org/maven2/org/apache/logging/log4j/"
            "log4j-core/maven-metadata.xml",
        ),
    ],
)
def test_the_address_is_fixed_in_shape(ecosystem, name, url):
    assert registry.request(ecosystem, name)[0] == url


def test_every_valid_name_stays_on_its_registry_host():
    corpus = {
        _NPM: ["a", "@a/b", "~x", "a.b-c_d", "A"],
        _PYPI: ["a", "A.b_c-d", "x1"],
        _MAVEN: ["a:b", "a.b.c:d-e", "_a:_b"],
    }
    for ecosystem, names in corpus.items():
        for name in names:
            url, source = registry.request(ecosystem, name)
            assert url.startswith(f"https://{source.host}/")
            assert "?" not in url and "#" not in url and "\\" not in url
            assert " " not in url and "@" not in url.split("/", 3)[2]


def test_pypi_names_are_normalised_like_pep_503():
    assert (
        registry.pypi_key("Django_Rest..Framework--X")
        == "django-rest-framework-x"
    )


def test_each_registry_has_its_host_and_accept():
    assert (
        registry.REGISTRIES[_NPM].accept
        == "application/vnd.npm.install-v1+json"
    )
    assert (
        registry.REGISTRIES[_PYPI].accept
        == "application/vnd.pypi.simple.v1+json"
    )
    assert {r.host for r in registry.REGISTRIES.values()} == {
        "registry.npmjs.org",
        "pypi.org",
        "repo1.maven.org",
        "index.crates.io",
        "proxy.golang.org",
        "rubygems.org",
    }


# --- npm answers -------------------------------------------------------------


def _npm(versions):
    return json.dumps(
        {"name": "x", "versions": versions, "dist-tags": {"latest": "1.0.0"}}
    ).encode()


def test_npm_versions_and_deprecation():
    published = registry.REGISTRIES[_NPM].parse(
        _npm(
            {
                "1.0.0": {"version": "1.0.0"},
                "1.1.0": {"version": "1.1.0", "deprecated": "use 2"},
                "1.2.0": {"deprecated": ""},
            }
        )
    )
    assert published.versions == ("1.0.0", "1.1.0", "1.2.0")
    assert published.withdrawn == frozenset({"1.1.0"})
    assert published.runtime == {}


def test_npm_keeps_each_version_s_node_requirement():
    published = registry.REGISTRIES[_NPM].parse(
        _npm(
            {
                "1.0.0": {"engines": {"node": ">=12.20"}},
                "1.1.0": {"engines": {"node": ">=14.17", "npm": ">=7"}},
                "1.2.0": {"engines": {"npm": ">=7"}},
                "1.3.0": {"engines": ["node >= 4"]},
                "1.4.0": {"engines": {"node": 14}},
                "1.5.0": {"engines": {"node": ">=1" + "0" * 300}},
                "1.6.0": {"engines": {"node": ">=4\n"}},
                "1.7.0": {},
            }
        )
    )
    assert published.runtime == {
        "1.0.0": ">=12.20",
        "1.1.0": ">=14.17",
        "1.3.0": "",
        "1.4.0": "",
        "1.5.0": "",
        "1.6.0": "",
    }


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not json",
        b"[]",
        b'{"versions": []}',
        b'{"versions": "x"}',
        b'{"name": "x"}',
        _npm({"1.0.0": "x"}),
        _npm({"": {}}),
        _npm({"1 0": {}}),
        _npm({"1.0.0\n": {}}),
        _npm({(chr(0x00E9)): {}}),
        _npm({"v" * 129: {}}),
        b"\xff\xfe",
        b"[" * 100000,
    ],
)
def test_unusable_npm_answers_are_refused(data):
    with pytest.raises(_BAD):
        registry.REGISTRIES[_NPM].parse(data)


def test_too_many_npm_versions_are_refused(monkeypatch):
    monkeypatch.setattr(registry, "MAX_VERSIONS", 2)
    with pytest.raises(_BAD):
        registry.REGISTRIES[_NPM].parse(_npm({"1": {}, "2": {}, "3": {}}))


# --- PyPI answers ----------------------------------------------------------


def _pypi(versions, files):
    document = {"name": "x", "meta": {"api-version": "1.1"}, "files": files}
    if versions is not None:
        document["versions"] = versions
    return json.dumps(document).encode()


def _wheel(version, yanked=False, name="x"):
    return {"filename": f"{name}-{version}-py3-none-any.whl", "yanked": yanked}


def test_pypi_a_version_is_withdrawn_only_if_every_file_is_yanked():
    published = registry.REGISTRIES[_PYPI].parse(
        _pypi(
            ["1.0", "1.1", "1.2"],
            [
                _wheel("1.0"),
                _wheel("1.1", yanked=True),
                {"filename": "x-1.1.tar.gz", "yanked": True},
                _wheel("1.2", yanked=True),
                {"filename": "x-1.2.tar.gz", "yanked": False},
            ],
        )
    )
    assert published.versions == ("1.0", "1.1", "1.2")
    assert published.withdrawn == frozenset({"1.1"})


def test_pypi_keeps_the_requires_python_the_files_agree_on():
    published = registry.REGISTRIES[_PYPI].parse(
        _pypi(
            ["1.0", "1.1", "1.2", "1.3"],
            [
                _wheel("1.0") | {"requires-python": ">=3.6"},
                {"filename": "x-1.0.tar.gz", "requires-python": ">=3.6"},
                _wheel("1.1") | {"requires-python": ">=3.7"},
                {"filename": "x-1.1.tar.gz", "requires-python": ">=3.8"},
                _wheel("1.2") | {"requires-python": None},
                _wheel("1.3") | {"requires-python": ">=3.7\x00"},
            ],
        )
    )
    assert published.runtime == {"1.0": ">=3.6", "1.1": "", "1.3": ""}


def test_pypi_without_a_version_list_reads_the_file_names():
    published = registry.REGISTRIES[_PYPI].parse(
        _pypi(
            None, [_wheel("2.0"), {"filename": "x-1.0.tar.gz"}, _wheel("2.0")]
        )
    )
    assert set(published.versions) == {"1.0", "2.0"}


def test_pypi_ignores_file_names_it_cannot_read_and_repeated_versions():
    published = registry.REGISTRIES[_PYPI].parse(
        _pypi(["1.0", "1.0", "2.0"], [{"filename": "weird"}, _wheel("1.0")])
    )
    assert published.versions == ("1.0", "2.0")
    assert published.withdrawn == frozenset()


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<html>",
        b"[]",
        _pypi(["1.0", ""], []),
        _pypi(["1.0", 5], []),
        _pypi(["1 0"], []),
        _pypi(["1.0"], "x"),
        _pypi(["1.0"], ["x"]),
        _pypi(["1.0"], [{"yanked": False}]),
        _pypi(["1.0"], [{"filename": 5}]),
    ],
)
def test_unusable_pypi_answers_are_refused(data):
    with pytest.raises(_BAD):
        registry.REGISTRIES[_PYPI].parse(data)


# --- Maven answers ---------------------------------------------------------


def _maven(*versions):
    items = "".join(f"<version>{v}</version>" for v in versions)
    return (
        "<metadata><groupId>g</groupId><artifactId>a</artifactId>"
        f"<versioning><versions>{items}</versions></versioning></metadata>"
    ).encode()


def test_maven_versions_in_order_without_repeats():
    published = registry.REGISTRIES[_MAVEN].parse(
        _maven("1.0", "1.1-SNAPSHOT", "1.0", "2.0.0.RELEASE")
    )
    assert published.versions == ("1.0", "1.1-SNAPSHOT", "2.0.0.RELEASE")
    assert published.withdrawn == frozenset()


def test_maven_with_no_versions_is_an_empty_list():
    assert registry.REGISTRIES[_MAVEN].parse(b"<metadata/>").versions == ()


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not xml",
        b"<metadata>",
        b'<!DOCTYPE m [<!ENTITY a "x">]><metadata>&a;</metadata>',
        b'<!DOCTYPE m SYSTEM "http://evil.example.test/x.dtd"><metadata/>',
        _maven(""),
        _maven("1 0"),
        _maven("v" * 129),
        _maven(("1.0" + chr(0x00E9)).encode().decode("latin-1")),
    ],
)
def test_unusable_maven_answers_are_refused(data):
    with pytest.raises(_BAD):
        registry.REGISTRIES[_MAVEN].parse(data)


# --- the stored snapshot -----------------------------------------------------


def _entry(*versions, found=True, withdrawn=()):
    return registry.Entry(
        "2099-01-03T08:00:00Z",
        found,
        registry.Published(tuple(versions), frozenset(withdrawn)),
    )


def test_a_snapshot_round_trips_and_is_stable():
    packages = {
        "b": _entry("1", "2", withdrawn=["2"]),
        "a": _entry(found=False),
    }
    data = registry.encode_snapshot(_NPM, packages)
    assert data == registry.encode_snapshot(
        _NPM, dict(reversed(packages.items()))
    )
    assert registry.decode_snapshot(data, _NPM) == packages
    assert data.isascii()


def test_runtime_requirements_round_trip_and_schema_1_has_none():
    entry = registry.Entry(
        "2099-01-03T08:00:00Z",
        True,
        registry.Published(("1", "2"), frozenset(), {"2": ">=14", "1": ""}),
    )
    data = registry.encode_snapshot(_NPM, {"a": entry})
    assert b'"runtime":{"1":"","2":">=14"}' in data
    assert registry.decode_snapshot(data, _NPM) == {"a": entry}
    old = json.loads(data)
    old["schema"] = 1
    del old["packages"]["a"]["runtime"]
    decoded = registry.decode_snapshot(json.dumps(old).encode(), _NPM)
    assert decoded["a"].published.runtime is None


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(schema=3),
        lambda d: d["packages"]["a"].update(runtime=[]),
        lambda d: d["packages"]["a"].update(runtime={"9": ">=1"}),
        lambda d: d["packages"]["a"].update(runtime={"1": 1}),
        lambda d: d["packages"]["a"].update(runtime={"1": "x" * 257}),
        lambda d: d["packages"]["a"].update(runtime={"1": ">=1\n"}),
        lambda d: d.update(ecosystem="pypi"),
        lambda d: d.update(packages=[]),
        lambda d: d["packages"].update({"bad name": d["packages"]["a"]}),
        lambda d: d["packages"].update({"b": "x"}),
        lambda d: d["packages"]["a"].update(fetched="yesterday"),
        lambda d: d["packages"]["a"].update(fetched="2099-01-03"),
        lambda d: d["packages"]["a"].update(found="yes"),
        lambda d: d["packages"]["a"].update(versions="1"),
        lambda d: d["packages"]["a"].update(versions=["1", ""]),
        lambda d: d["packages"]["a"].update(withdrawn=["9"]),
        lambda d: d["packages"]["a"].pop("withdrawn"),
    ],
)
def test_a_damaged_snapshot_is_refused(mutate):
    document = json.loads(registry.encode_snapshot(_NPM, {"a": _entry("1")}))
    mutate(document)
    with pytest.raises(_BAD):
        registry.decode_snapshot(json.dumps(document).encode(), _NPM)


@pytest.mark.parametrize("data", [b"", b"not json", b"[]", b"\xff"])
def test_a_snapshot_that_is_not_json_is_refused(data):
    with pytest.raises(_BAD):
        registry.decode_snapshot(data, _NPM)


# --- the HTTP helper -------------------------------------------------------


class _Response(io.BytesIO):

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Opener:

    def __init__(self):
        self.requests = []

    def open(self, request, timeout):
        assert timeout > 0
        self.requests.append(request)
        return _Response(b"ok")


def test_accept_is_sent_only_when_given(monkeypatch):
    opener = _Opener()
    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *handlers: opener
    )
    http.fetch("https://example.test/x", max_bytes=10)
    http.fetch(
        "https://example.test/x", max_bytes=10, accept="application/json"
    )
    plain, accepting = opener.requests[0], opener.requests[1]
    assert plain.get_header("Accept") is None
    assert accepting.get_header("Accept") == "application/json"
    assert accepting.get_header("User-agent") == http.USER_AGENT


@pytest.mark.parametrize(
    "accept",
    ["a\r\nX-Evil: 1", "a\nb", (chr(0x00E9)), "x" * 201, "\x00", "a\tb"],
)
def test_an_unsafe_accept_value_is_refused(monkeypatch, accept):
    opener = _Opener()
    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *handlers: opener
    )
    with pytest.raises(feed_errors.FetchError):
        http.fetch("https://example.test/x", max_bytes=10, accept=accept)
    assert not opener.requests


def test_the_accepting_fetcher_passes_the_header(monkeypatch):
    opener = _Opener()
    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *handlers: opener
    )
    assert (
        http.accepting_fetcher_for()("https://example.test/x", 10, "a/b")
        == b"ok"
    )
    assert opener.requests[0].get_header("Accept") == "a/b"


# --- the sync service --------------------------------------------------------


class _Registries:
    """A fake registry network that records every request."""

    def __init__(self, answers=None, fail_on=None):
        self.answers = answers or {}
        self.fail_on = fail_on or {}
        self.calls = []

    def __call__(self, url, max_bytes, accept):
        self.calls.append((url, max_bytes, accept))
        if url in self.fail_on:
            raise self.fail_on[url]
        if url not in self.answers:
            raise feed_errors.NotFoundError("no file at that address")
        return self.answers[url]

    @property
    def urls(self):
        return [url for url, _, _ in self.calls]


def _report(names, image="secret/image:1"):
    """A Trivy report with one finding per `(trivy_type, package)`."""
    results = {}
    for number, (kind, name) in enumerate(names):
        results.setdefault(kind, []).append(
            {
                "VulnerabilityID": f"CVE-2099-{number + 1:04d}",
                "PkgName": name,
                "InstalledVersion": "9.9.9-secret-version",
                "Severity": "HIGH",
            }
        )
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": f"registry.example.test/{image}",
            "ArtifactType": "container_image",
            "Results": [
                {"Class": "lang-pkgs", "Type": kind, "Vulnerabilities": found}
                for kind, found in results.items()
            ],
        }
    ).encode()


_NAMES = [
    ("npm", "left-pad"),
    ("npm", "@types/node"),
    ("pip", "Requests"),
    ("jar", "junit:junit"),
]
_JUNIT_POM = "https://repo1.maven.org/maven2/junit/junit/4.13/junit-4.13.pom"
"""junit's finding has no fix, so its newest POM is read (V4-D49)."""
_ANSWERS = {
    "https://registry.npmjs.org/left-pad": _npm({"1.0.0": {}, "1.1.0": {}}),
    "https://registry.npmjs.org/@types%2Fnode": _npm({"20.0.0": {}}),
    "https://pypi.org/simple/requests/": _pypi(
        ["2.0"], [_wheel("2.0", name="requests")]
    ),
    "https://repo1.maven.org/maven2/junit/junit/maven-metadata.xml": _maven(
        "4.12", "4.13"
    ),
}


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    path = tmp_path / "scan.json"
    path.write_bytes(_report(_NAMES))
    ingest_service.ingest_file(con, path, now=_T0)
    yield con, tmp_path / "vr.duckdb.snapshots", tmp_path
    con.close()


def _no_sleep(seconds):
    assert seconds > 0


def _sync(env, network, *, now=_T0, sleeps=None, **kwargs):
    con, directory, _ = env
    kwargs.setdefault("registry_exclude", ())
    return feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        registry_fetcher=network,
        sleep=sleeps.append if sleeps is not None else _no_sleep,
        **kwargs,
    )


def test_nothing_is_requested_by_default(env):
    network = _Registries(_ANSWERS)
    results = _sync(env, network)
    assert not network.calls
    assert not [
        r
        for r in results
        if r.feed in {s.feed for s in registry.REGISTRIES.values()}
    ]


def test_the_plan_names_only_valid_names_and_counts_the_rest(env, tmp_path):
    con, directory, _ = env
    other = tmp_path / "other.json"
    other.write_bytes(
        _report(
            [
                ("npm", "../evil"),
                ("npm", "left-pad"),
                ("pip", "bad name"),
                ("jar", "no-colon"),
            ],
            image="other/image:1",
        )
    )
    ingest_service.ingest_file(con, other, now=_T0)
    plan = feed_service.registry_plan(con, directory, _T0)
    assert plan.names[_NPM] == ("@types/node", "left-pad")
    assert plan.names[_PYPI] == ("requests",)  # normalised, once
    assert plan.names[_MAVEN] == ("junit:junit",)
    assert plan.refused == 3
    assert plan.total == 4


def test_the_notice_says_how_many_to_whom_and_never_lists_names(env):
    con, directory, _ = env
    notice = feed_service.registry_plan(con, directory, _T0).notice()
    assert notice == (
        "Sending 4 package names (2 to registry.npmjs.org, 1 to pypi.org,"
        " 1 to repo1.maven.org), one at a time. Only the names are sent: no"
        " host, image, repository, version or CVE of yours. Maven also asks"
        " for the POM of the newest release of each package with a finding"
        " that has no fix, to read where it moved, and keeps it until a"
        " newer release appears: up to 1 more request."
    )
    assert "left-pad" not in notice


def test_a_sync_sends_each_name_to_its_own_registry_and_nothing_else(env):
    network = _Registries(_ANSWERS)
    results = _sync(env, network, registry_enabled=True)
    assert sorted(network.urls) == sorted([*_ANSWERS, _JUNIT_POM])
    hosts = {url.split("/")[2] for url in network.urls}
    assert hosts == {"registry.npmjs.org", "pypi.org", "repo1.maven.org"}
    for url, max_bytes, accept in network.calls:
        if url == _JUNIT_POM:
            assert max_bytes == registry.MAX_MOD_BYTES
            continue
        source = registry.REGISTRIES[
            {
                "registry.npmjs.org": _NPM,
                "pypi.org": _PYPI,
                "repo1.maven.org": _MAVEN,
            }[url.split("/")[2]]
        ]
        assert (max_bytes, accept) == (source.max_bytes, source.accept)
        for secret in ("9.9.9", "secret", "CVE-2099", "example.test", "image"):
            assert secret not in url
    stored = {
        r.feed: r
        for r in results
        if r.feed in {s.feed for s in registry.REGISTRIES.values()}
    }
    assert [r.record_count for r in stored.values()] == [2, 1, 1]
    assert all(r.changed for r in stored.values())


def test_a_crate_name_goes_to_the_crates_index_and_its_floor_is_stored(
    env, tmp_path
):
    con, directory, _ = env
    extra = tmp_path / "extra.json"
    extra.write_bytes(_report([("cargo", "serde")], image="other/image:1"))
    ingest_service.ingest_file(con, extra, now=_T0)
    index = (
        b'{"name":"serde","vers":"1.0.0","yanked":false}\n'
        b'{"name":"serde","vers":"1.0.1","yanked":false,'
        b'"rust_version":"1.56"}\n'
    )
    network = _Registries(
        _ANSWERS | {"https://index.crates.io/se/rd/serde": index}
    )
    _sync(env, network, registry_enabled=True)
    assert "https://index.crates.io/se/rd/serde" in network.urls
    for url in network.urls:
        for secret in ("9.9.9", "secret", "CVE-2099", "image"):
            assert secret not in url
    _, entries = feed_service.load_registry(con, directory, _E.CARGO)
    assert entries["serde"].published.versions == ("1.0.0", "1.0.1")
    assert entries["serde"].published.runtime == {"1.0.1": "1.56"}


def test_the_stored_snapshot_holds_the_versions(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    con, directory, _ = env
    snapshot, entries = feed_service.load_registry(con, directory, _NPM)
    assert snapshot.local_path.endswith(".json")
    assert entries["left-pad"].published.versions == ("1.0.0", "1.1.0")
    _, maven = feed_service.load_registry(con, directory, _MAVEN)
    assert maven["junit:junit"].published.versions == ("4.12", "4.13")
    _, pypi = feed_service.load_registry(con, directory, _PYPI)
    assert list(pypi) == ["requests"]  # the name is normalised


def test_requests_are_one_at_a_time_with_a_pause(env):
    sleeps = []
    _sync(env, _Registries(_ANSWERS), sleeps=sleeps, registry_enabled=True)
    # npm has two names, and Maven asks for junit's list and then its POM:
    # one pause between each pair, none before the first of each registry.
    assert sleeps == [registry.MIN_INTERVAL_SECONDS] * 2


def test_a_name_the_registry_does_not_know_is_recorded_not_found(env):
    answers = dict(_ANSWERS)
    del answers["https://registry.npmjs.org/left-pad"]
    _sync(env, _Registries(answers), registry_enabled=True)
    _, entries = feed_service.load_registry(*env[:2], _NPM)
    assert entries["left-pad"].found is False
    assert entries["left-pad"].published.versions == ()
    assert entries["@types/node"].found is True


def test_a_second_sync_sends_nothing_while_answers_are_fresh(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    again = _Registries(_ANSWERS)
    soon = _T0 + datetime.timedelta(hours=23)
    results = _sync(env, again, now=soon, registry_enabled=True)
    assert not again.calls
    assert [
        r.changed for r in results if r.feed.value.startswith("registry_")
    ] == [False] * 3


def test_a_stale_answer_is_asked_for_again_and_only_that_one(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    con, directory, _ = env
    # Age one entry by writing the snapshot with an old date for left-pad.
    _, entries = feed_service.load_registry(con, directory, _NPM)
    entries["left-pad"] = registry.Entry(
        "2099-01-01T00:00:00Z", True, entries["left-pad"].published
    )
    feed_service.snapshots.write_snapshot(
        con,
        directory,
        registry.REGISTRIES[_NPM].feed,
        registry.encode_snapshot(_NPM, entries),
        fetched_at=_T0 + datetime.timedelta(hours=1),
        extension="json",
    )
    later = _Registries(_ANSWERS)
    _sync(
        env, later, now=_T0 + datetime.timedelta(hours=2), registry_enabled=True
    )
    assert later.urls == ["https://registry.npmjs.org/left-pad"]


def test_a_package_no_longer_in_the_findings_leaves_the_snapshot(env, tmp_path):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    con, directory, _ = env
    fixed = tmp_path / "fixed.json"
    fixed.write_bytes(_report([("npm", "left-pad")]))
    ingest_service.ingest_file(con, fixed, now=_T0 + datetime.timedelta(days=2))
    # The asset now has only left-pad; the other findings are no longer seen
    # in its latest scan, so the other names leave the snapshot.
    _sync(
        env,
        _Registries(_ANSWERS),
        now=_T0 + datetime.timedelta(days=3),
        registry_enabled=True,
    )
    _, entries = feed_service.load_registry(con, directory, _NPM)
    assert list(entries) == ["left-pad"]


def test_offline_never_sends_even_when_asked(env):
    _sync(env, _Registries())  # the online sync that offline needs first
    network = _Registries(_ANSWERS)
    results = _sync(env, network, offline=True, registry_enabled=True)
    assert not network.calls
    assert not [r for r in results if r.feed.value.startswith("registry_")]


def test_stored_snapshots_are_reported_offline_and_without_the_flag(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    for kwargs in ({}, {"offline": True}):
        silent = _Registries()
        results = _sync(
            env, silent, now=_T0 + datetime.timedelta(days=9), **kwargs
        )
        assert not silent.calls
        reported = [r for r in results if r.feed.value.startswith("registry_")]
        assert [r.changed for r in reported] == [False] * 3


@pytest.mark.parametrize(
    "error",
    [
        feed_errors.FetchError("request failed: HTTP 429"),
        feed_errors.FetchError("request failed: TimeoutError"),
        feed_errors.FeedFormatError("registry: an npm answer is not JSON"),
    ],
)
def test_a_failure_stops_the_run_keeps_the_answers_and_the_next_run_continues(
    env, error
):
    failing = _Registries(
        _ANSWERS, fail_on={"https://registry.npmjs.org/left-pad": error}
    )
    with pytest.raises(feed_service.PartialSyncError) as caught:
        _sync(env, failing, registry_enabled=True)
    assert str(caught.value).startswith("registry_npm: ")
    assert "run sync-feeds again to continue" in str(caught.value)
    # `@types/node` sorts before `left-pad`, so it was answered and kept.
    _, entries = feed_service.load_registry(*env[:2], _NPM)
    assert list(entries) == ["@types/node"]
    # Nothing after the failure was requested (be polite when refused).
    assert failing.urls == [
        "https://registry.npmjs.org/@types%2Fnode",
        "https://registry.npmjs.org/left-pad",
    ]
    resumed = _Registries(_ANSWERS)
    _sync(
        env,
        resumed,
        now=_T0 + datetime.timedelta(minutes=5),
        registry_enabled=True,
    )
    assert "https://registry.npmjs.org/@types%2Fnode" not in resumed.urls
    assert "https://registry.npmjs.org/left-pad" in resumed.urls


def test_a_hostile_answer_is_not_stored(env):
    answers = dict(_ANSWERS)
    answers["https://registry.npmjs.org/left-pad"] = (
        b"<html>captive portal</html>"
    )
    with pytest.raises(feed_service.PartialSyncError) as caught:
        _sync(env, _Registries(answers), registry_enabled=True)
    assert "captive" not in str(caught.value)
    _, entries = feed_service.load_registry(*env[:2], _NPM)
    assert "left-pad" not in entries


def test_a_stored_file_that_changed_on_disk_is_refused(env):
    results = _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    stored = next(r for r in results if r.feed == enums.FeedName.REGISTRY_NPM)
    (env[1] / stored.snapshot.local_path).write_bytes(b"tampered")
    with pytest.raises(service_errors.UserError):
        feed_service.load_registry(*env[:2], _NPM)


def test_load_registry_is_none_when_never_downloaded(env):
    assert feed_service.load_registry(*env[:2], _NPM) is None


def test_the_per_sync_cap_leaves_the_rest_for_the_next_run(env, monkeypatch):
    monkeypatch.setattr(registry, "MAX_PACKAGES_PER_SYNC", 1)
    first = _Registries(_ANSWERS)
    _sync(env, first, registry_enabled=True)
    assert len([u for u in first.urls if "npmjs" in u]) == 1
    second = _Registries(_ANSWERS)
    _sync(
        env,
        second,
        now=_T0 + datetime.timedelta(minutes=1),
        registry_enabled=True,
    )
    assert len([u for u in second.urls if "npmjs" in u]) == 1
    assert {u for u in first.urls + second.urls if "npmjs" in u} == {
        "https://registry.npmjs.org/left-pad",
        "https://registry.npmjs.org/@types%2Fnode",
    }


def test_names_from_ecosystems_without_a_registry_are_never_sent(env, tmp_path):
    con, directory, _ = env
    extra = tmp_path / "extra.json"
    extra.write_bytes(
        _report(
            [("composer", "rack"), ("cargo", "serde")],
            image="other/image:1",
        )
    )
    ingest_service.ingest_file(con, extra, now=_T0)
    plan = feed_service.registry_plan(con, directory, _T0)
    assert plan.total == 5
    assert plan.names[_E.CARGO] == ("serde",)
    assert plan.names[_E.GO] == ()
    assert sorted(plan.names) == sorted(registry.REGISTRIES)


# --- the command -------------------------------------------------------------


def _exclude_args(tmp_path, text):
    if text is None:
        return []
    path = tmp_path / "exclude.txt"
    path.write_text(text, encoding="ascii")
    return ["--registry-exclude", str(path)]


def _command(tmp_path, monkeypatch, network, *args, env=None, exclude=""):
    """Runs sync-feeds; `exclude` is the exclusion file text, None for none."""
    monkeypatch.setattr(feed_service, "default_fetcher", feed_fakes.Fetcher)
    monkeypatch.setattr(
        http, "accepting_fetcher_for", lambda bundle=None: network
    )
    scan = tmp_path / "scan.json"
    if not scan.exists():
        scan.write_bytes(_report([("npm", "left-pad"), ("pip", "requests")]))
        assert (
            _RUNNER.invoke(
                cli.app,
                ["--db", str(tmp_path / "t.duckdb"), "ingest", str(scan)],
            ).exit_code
            == 0
        )
    return _RUNNER.invoke(
        cli.app,
        [
            "--db",
            str(tmp_path / "t.duckdb"),
            "sync-feeds",
            "--no-amazon-linux",
            *_exclude_args(tmp_path, exclude),
            *args,
        ],
        env=env or {},
    )


_SMALL = {
    "https://registry.npmjs.org/left-pad": _npm({"1.0.0": {}}),
    "https://pypi.org/simple/requests/": _pypi(
        ["2.0"], [_wheel("2.0", name="requests")]
    ),
}


def test_the_command_is_off_with_no_registry(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    run = _command(tmp_path, monkeypatch, network, "--no-registry")
    assert run.exit_code == 0
    assert not network.calls
    assert "Sending" not in run.output and "registry_" not in run.output


def test_the_command_says_what_it_sends_before_sending(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    run = _command(tmp_path, monkeypatch, network, "--registry")
    assert run.exit_code == 0
    assert (
        "Sending 2 package names (1 to registry.npmjs.org, 1 to pypi.org), one"
        " at a time. Only the names are sent: no host, image, repository,"
        " version or CVE of yours."
    ) in run.output
    assert "left-pad" not in run.output and "requests" not in run.output
    assert "registry_npm: registry_npm-" in run.output
    assert "1 records, changed" in run.output.split("registry_npm:")[1]


def test_the_environment_variable_turns_it_on(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    run = _command(
        tmp_path, monkeypatch, network, env={"PATCHTRAIN_REGISTRY": "1"}
    )
    assert run.exit_code == 0
    assert len(network.calls) == 2


def test_a_repeat_says_there_is_nothing_to_look_up(tmp_path, monkeypatch):
    _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    network = _Registries(_SMALL)
    run = _command(tmp_path, monkeypatch, network, "--registry")
    assert "No package names to look up in the registries." in run.output
    assert not network.calls


def test_offline_prints_no_notice_and_sends_nothing(tmp_path, monkeypatch):
    _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    network = _Registries(_SMALL)
    run = _command(tmp_path, monkeypatch, network, "--offline", "--registry")
    assert run.exit_code == 0
    assert not network.calls
    assert "Sending" not in run.output and "No package names" not in run.output


def test_a_refused_name_is_counted_in_words(tmp_path, monkeypatch):
    scan = tmp_path / "scan.json"
    scan.write_bytes(_report([("npm", "left-pad"), ("npm", "bad name")]))
    assert (
        _RUNNER.invoke(
            cli.app, ["--db", str(tmp_path / "t.duckdb"), "ingest", str(scan)]
        ).exit_code
        == 0
    )
    run = _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    assert "1 name is not a valid package name and not sent." in run.output
    assert "bad name" not in run.output


def test_a_failure_is_reported_after_what_was_stored(tmp_path, monkeypatch):
    network = _Registries(
        _SMALL,
        fail_on={
            "https://pypi.org/simple/requests/": feed_errors.FetchError(
                "request failed: HTTP 429"
            )
        },
    )
    run = _command(tmp_path, monkeypatch, network, "--registry")
    assert run.exit_code == 1
    assert "registry_npm: registry_npm-" in run.output
    assert "registry_pypi: request failed: HTTP 429" in run.output


# --- the exclusion list (owner decision 2026-11-29) -----------------


@pytest.mark.parametrize(
    ("text", "rules"),
    [
        ("", ()),
        ("# only a comment\n\n   \n", ()),
        (
            "@Acme/\ncom.acme.\n  internal-lib  \n# x\n",
            ("@acme/", "com.acme.", "internal-lib"),
        ),
        ("a\r\nb\r\n", ("a", "b")),
    ],
)
def test_exclusion_rules_are_read(text, rules):
    assert registry.parse_exclusions(text.encode()) == rules


@pytest.mark.parametrize(
    "data",
    [
        b"x" * (registry.MAX_EXCLUDE_BYTES + 1),
        chr(0xE9).encode("latin-1"),
        "caf".encode() + bytes([0xC3, 0xA9]),
        b"a\x00b",
        b"a\x1bb",
        b"x" * (registry.MAX_EXCLUDE_RULE + 1),
        b"x\n" * (registry.MAX_EXCLUDE_RULES + 1),
    ],
)
def test_a_bad_exclusion_list_is_refused_without_echo(data):
    with pytest.raises(_BAD) as caught:
        registry.parse_exclusions(data)
    assert "xxx" not in str(caught.value)
    assert "caf" not in str(caught.value)


@pytest.mark.parametrize(
    "text",
    [
        "@acme/ # private",
        "@acme/ #private",
        "@acme/#private",
        "@acme/ internal",
        "two words",
        "a#b",
    ],
)
def test_a_rule_with_a_space_or_a_hash_inside_is_refused(text):
    # `@acme/ # private` would be read as ONE rule that matches no name, so
    # `@acme/billing` would go out: the list is refused, naming only the line.
    with pytest.raises(_BAD) as caught:
        registry.parse_exclusions(f"# my private names\n\n{text}\n".encode())
    assert str(caught.value) == (
        "registry exclusion list: line 3 has a space or a # inside a rule;"
        " put a comment on its own line, starting with #"
    )
    assert "private" not in str(caught.value)
    assert "acme" not in str(caught.value)


def test_a_tab_inside_a_rule_is_refused_too():
    with pytest.raises(_BAD):
        registry.parse_exclusions(b"@acme/\t# private\n")


def test_a_comment_on_its_own_line_still_works():
    assert registry.parse_exclusions(
        b"# private npm scope\n@acme/\n   # indented comment\ncom.acme.\n"
    ) == ("@acme/", "com.acme.")


@pytest.mark.parametrize(
    ("name", "rules", "expected"),
    [
        ("@acme/billing", ("@acme/",), True),
        ("@Acme/Billing", ("@acme/",), True),
        (
            "@acmefoo/x",
            ("@acme",),
            True,
        ),  # a prefix errs on the side of not sending
        ("@acme/billing", ("@other/",), False),
        ("@types/node", ("@acme/",), False),
        ("com.acme.core:core", ("com.acme.",), True),
        ("com.acmeish:core", ("com.acme.",), False),
        ("Internal_Lib", ("internal-lib",), True),  # PyPI normalisation
        ("internal.lib.extra", ("internal-lib",), True),
        ("requests", (), False),
        ("requests", ("req",), True),
    ],
)
def test_a_name_is_excluded_by_prefix(name, rules, expected):
    assert registry.is_excluded(name, rules) is expected


def test_the_lookup_refuses_to_send_without_an_exclusion_list(env):
    network = _Registries(_ANSWERS)
    with pytest.raises(service_errors.UserError) as caught:
        _sync(env, network, registry_enabled=True, registry_exclude=None)
    assert "exclusion list is required" in str(caught.value)
    assert not network.calls


def test_no_list_is_needed_when_nothing_is_sent(env):
    network = _Registries(_ANSWERS)
    _sync(env, _Registries())  # online without --registry
    _sync(
        env,
        network,
        offline=True,
        registry_enabled=True,
        registry_exclude=None,
    )
    assert not network.calls


def test_an_excluded_name_is_never_requested_or_stored(env):
    network = _Registries(_ANSWERS)
    _sync(
        env,
        network,
        registry_enabled=True,
        registry_exclude=("@types/", "junit"),
    )
    assert network.urls == [
        "https://registry.npmjs.org/left-pad",
        "https://pypi.org/simple/requests/",
    ]
    _, entries = feed_service.load_registry(*env[:2], _NPM)
    assert list(entries) == ["left-pad"]
    assert feed_service.load_registry(*env[:2], _MAVEN) is None or not (
        feed_service.load_registry(*env[:2], _MAVEN)[1]
    )


def test_a_name_excluded_later_leaves_the_stored_snapshot(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    _sync(
        env,
        _Registries(_ANSWERS),
        now=_T0 + datetime.timedelta(days=2),
        registry_enabled=True,
        registry_exclude=("left-pad",),
    )
    _, entries = feed_service.load_registry(*env[:2], _NPM)
    assert list(entries) == ["@types/node"]


def test_the_plan_counts_excluded_names_and_the_notice_shrinks(env):
    con, directory, _ = env
    plan = feed_service.registry_plan(
        con, directory, _T0, exclude=("@types/", "junit")
    )
    assert plan.excluded == 2
    assert plan.total == 2
    assert "@types" not in plan.notice()


def _template(tmp_path):
    return tmp_path / "t.duckdb.registry-exclude.txt"


def test_the_first_run_creates_the_list_and_sends(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    run = _command(tmp_path, monkeypatch, network, exclude=None)
    assert run.exit_code == 0
    assert sorted(network.urls) == sorted(_SMALL)
    assert "Created the registry exclusion list, still empty" in run.output
    assert "this run sends every" in run.output
    assert "Sending 2 package names" in run.output
    path = _template(tmp_path)
    assert path.read_text(encoding="ascii").startswith("# Package names")
    assert not registry.parse_exclusions(path.read_bytes())


def test_a_list_with_an_inline_comment_stops_the_sync_before_any_request(
    tmp_path, monkeypatch
):
    network = _Registries(_SMALL)
    run = _command(
        tmp_path, monkeypatch, network, exclude="left-pad # private\n"
    )
    assert run.exit_code == 1
    assert "registry exclusion list: line 1 has a space or a #" in run.output
    assert network.urls == []
    assert "private" not in run.output


def test_the_second_run_says_nothing_about_the_list(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    _command(tmp_path, monkeypatch, network, exclude=None)
    run = _command(tmp_path, monkeypatch, network, exclude=None)
    assert run.exit_code == 0
    assert "Created" not in run.output
    assert "No package names to look up" in run.output


def test_the_list_next_to_the_database_is_used(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    _template(tmp_path).write_text("left-pad\n", encoding="ascii")
    run = _command(tmp_path, monkeypatch, network, exclude=None)
    assert "1 name is on your exclusion list and not sent." in run.output
    assert network.urls == ["https://pypi.org/simple/requests/"]


def test_an_existing_list_is_never_overwritten(tmp_path):
    path = tmp_path / "x.txt"
    path.write_text("mine\n", encoding="ascii")
    assert feed_service.create_exclusion_template(path) is False
    assert path.read_text(encoding="ascii") == "mine\n"


def test_the_list_is_created_readable_by_its_owner_only(tmp_path):
    path = tmp_path / "x.txt"
    assert feed_service.create_exclusion_template(path) is True
    assert path.stat().st_mode & 0o777 == 0o600


def test_a_link_at_the_path_is_never_followed(tmp_path):
    target = tmp_path / "elsewhere.txt"
    link = tmp_path / "x.txt"
    link.symlink_to(target)  # dangling: the target does not exist yet
    assert feed_service.create_exclusion_template(link) is False
    assert not target.exists()
    target.write_text("mine\n", encoding="ascii")
    assert feed_service.create_exclusion_template(link) is False
    assert target.read_text(encoding="ascii") == "mine\n"


def test_the_template_tells_the_user_the_first_run_sends():
    text = feed_service._EXCLUSION_TEMPLATE  # pylint: disable=protected-access
    assert "sends the names of ALL" in text
    assert "only once this file exists" not in text
    # The template itself must stay a valid, empty list.
    assert not registry.parse_exclusions(text.encode("ascii"))


def test_the_help_says_the_first_run_sends_every_name():
    command = typer.main.get_command(cli.app).commands["sync-feeds"]
    text = " ".join(
        next(p for p in command.params if p.name == "registry").help.split()
    )
    assert "SENDS every name that run" in text
    assert "sends nothing" not in text


def test_a_list_that_cannot_be_created_is_a_clear_error(tmp_path):
    with pytest.raises(service_errors.UserError) as caught:
        feed_service.create_exclusion_template(tmp_path / "no" / "x.txt")
    assert str(caught.value) == (
        "The registry exclusion list could not be created."
    )


@pytest.mark.parametrize(
    ("args", "env"),
    [
        (("--no-registry",), {}),
        ((), {"PATCHTRAIN_REGISTRY": "0"}),
        (("--offline",), {}),
    ],
)
def test_no_list_is_created_when_nothing_would_be_sent(
    tmp_path, monkeypatch, args, env
):
    network = _Registries(_SMALL)
    # --offline needs an online sync first.
    _command(tmp_path, monkeypatch, network, "--no-registry", exclude=None)
    run = _command(tmp_path, monkeypatch, network, *args, exclude=None, env=env)
    assert run.exit_code == 0
    assert not network.calls
    assert not _template(tmp_path).exists()
    assert "Created" not in run.output


def test_the_command_says_how_many_names_were_kept_back(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    run = _command(
        tmp_path,
        monkeypatch,
        network,
        "--registry",
        exclude="left-pad\n",
    )
    assert run.exit_code == 0
    assert "1 name is on your exclusion list and not sent." in run.output
    assert "Sending 1 package name (1 to pypi.org)" in run.output
    assert network.urls == ["https://pypi.org/simple/requests/"]
    assert "left-pad" not in run.output


def test_the_command_refuses_a_bad_list_without_echo(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    run = _command(
        tmp_path,
        monkeypatch,
        network,
        "--registry",
        exclude="secret-" + "x" * 300 + "\n",
    )
    assert run.exit_code == 1
    assert "secret-" not in run.output
    assert not network.calls


def test_the_environment_variable_names_the_list(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    path = tmp_path / "ex.txt"
    path.write_text("", encoding="ascii")
    run = _command(
        tmp_path,
        monkeypatch,
        network,
        exclude=None,
        env={
            "PATCHTRAIN_REGISTRY": "1",
            "PATCHTRAIN_REGISTRY_EXCLUDE": str(path),
        },
    )
    assert run.exit_code == 0
    assert len(network.calls) == 2


def test_a_missing_list_file_is_a_clear_error(tmp_path, monkeypatch):
    network = _Registries(_SMALL)
    run = _command(
        tmp_path,
        monkeypatch,
        network,
        "--registry",
        "--registry-exclude",
        str(tmp_path / "nope.txt"),
        exclude=None,
    )
    assert run.exit_code == 1
    assert "could not be read" in run.output
    assert not network.calls


# --- matching cost, one plan, real HTTP -----------------


@pytest.mark.parametrize(
    ("name", "rules", "expected"),
    [
        ("left-pad", (), False),
        ("@acme/billing", ("@acme/",), True),
        ("@ACME/Billing", ("@acme/",), True),
        ("@acmeco/billing", ("@acme/",), False),
        ("Acme_Tools", ("acme-",), True),
        ("acme.tools", ("acme_",), True),
        ("com.acme.core:lib", ("com.acme.",), True),
        ("com.acmecorp:lib", ("com.acme.",), False),
        ("left-pad", ("right", "left"), True),
    ],
)
def test_the_prepared_matcher_agrees_with_is_excluded(name, rules, expected):
    assert registry.exclusion_matcher(rules)(name) is expected
    assert registry.is_excluded(name, rules) is expected


def test_each_distinct_name_is_tested_once(tmp_path, monkeypatch):
    con = db.connect(tmp_path / "vr.duckdb")
    scan = tmp_path / "scan.json"
    scan.write_bytes(
        _report([("npm", "left-pad")] * 3 + [("pip", "requests")] * 2)
    )
    ingest_service.ingest_file(con, scan, now=_T0)
    tested = []
    prepare = registry.exclusion_matcher

    def counting(rules):
        matches = prepare(rules)

        def check(name):
            tested.append(name)
            return matches(name)

        return check

    monkeypatch.setattr(registry, "exclusion_matcher", counting)
    plan = feed_service.registry_plan(
        con, tmp_path / "snapshots", _T0, ("left-",)
    )
    con.close()
    assert sorted(tested) == ["left-pad", "requests"]
    assert plan.excluded == 1
    assert plan.names[_PYPI] == ("requests",)


def test_the_command_builds_the_plan_once_and_decodes_once(
    tmp_path, monkeypatch
):
    _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    built, decoded = [], []
    plan, decode = feed_service.registry_plan, registry.decode_snapshot
    monkeypatch.setattr(
        feed_service,
        "registry_plan",
        lambda *a, **k: built.append(1) or plan(*a, **k),
    )
    monkeypatch.setattr(
        registry,
        "decode_snapshot",
        lambda data, eco: decoded.append(eco) or decode(data, eco),
    )
    run = _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    assert run.exit_code == 0
    assert built == [1]
    # One decode for each registry that has a snapshot (npm and PyPI).
    assert sorted(decoded) == sorted([_NPM, _PYPI])


def test_the_sync_sends_exactly_the_names_it_announced(env):
    con, directory, tmp_path = env
    plan = feed_service.registry_plan(con, directory, _T0, ())
    later = tmp_path / "later.json"
    later.write_bytes(_report([("npm", "is-even")], image="later/image:1"))
    ingest_service.ingest_file(con, later, now=_T0)
    network = _Registries(_ANSWERS)
    _sync(env, network, registry_enabled=True, planned_registry=plan)
    assert sorted(network.urls) == sorted([*_ANSWERS, _JUNIT_POM])
    assert not [url for url in network.urls if "is-even" in url]


@pytest.mark.parametrize(
    ("count", "words"),
    [
        (0, "Sending 0 package names ("),
        (1, "Sending 1 package name ("),
        (2, "Sending 2 package names ("),
    ],
)
def test_the_notice_counts_in_words(count, words):
    names = tuple(f"p{n}" for n in range(count))
    notice = feed_service.RegistryPlan({_NPM: names}, 0).notice()
    assert notice.startswith(words)


@pytest.mark.parametrize("off", [["--offline"], ["--no-registry"]])
def test_a_bad_list_in_the_environment_does_not_fail_an_unrelated_sync(
    tmp_path, monkeypatch, off
):
    # Stored snapshots first, so an offline run has something to use.
    assert (
        _command(
            tmp_path, monkeypatch, _Registries(_SMALL), "--no-registry"
        ).exit_code
        == 0
    )
    path = tmp_path / "bad.txt"
    path.write_text("left-pad # private\n", encoding="ascii")
    network = _Registries(_SMALL)
    run = _command(
        tmp_path,
        monkeypatch,
        network,
        *off,
        exclude=None,
        env={"PATCHTRAIN_REGISTRY_EXCLUDE": str(path)},
    )
    assert run.exit_code == 0
    assert "exclusion list" not in run.output
    assert not network.calls


def _serve(monkeypatch, routes):
    """Fakes only the socket: the real fetch, redirect and error handling run.

    Args:
        monkeypatch: The test's monkeypatch.
        routes: URL to `(status, headers, body)`; any other URL answers 404.

    Returns:
        The URLs asked for, in order.
    """
    asked = []
    real = urllib.request.HTTPSHandler

    class _Socketless(real):
        """Answers from `routes` instead of opening a socket."""

        def https_open(self, req):
            asked.append(req.full_url)
            status, headers, body = routes.get(req.full_url, (404, {}, b""))
            message = email.message.Message()
            for key, value in headers.items():
                message[key] = value
            answer = urllib.response.addinfourl(
                io.BytesIO(body), message, req.full_url, status
            )
            answer.msg = http_status.HTTPStatus(status).phrase
            return answer

    monkeypatch.setattr(urllib.request, "HTTPSHandler", _Socketless)
    return asked


def _over_http(tmp_path, monkeypatch, routes):
    asked = _serve(monkeypatch, routes)
    run = _command(
        tmp_path, monkeypatch, http.accepting_fetcher_for(), "--registry"
    )
    return run, asked


_LEFT_PAD = "https://registry.npmjs.org/left-pad"
_REQUESTS = "https://pypi.org/simple/requests/"


def test_a_real_http_429_stops_the_run_and_keeps_the_rest(
    tmp_path, monkeypatch
):
    run, asked = _over_http(
        tmp_path,
        monkeypatch,
        {_LEFT_PAD: (429, {"Retry-After": "60"}, b"slow down")},
    )
    assert run.exit_code == 1
    assert (
        "error: registry_npm: request failed: HTTP 429. The answers received"
        " are kept; run sync-feeds again to continue"
    ) in run.output
    # npm is asked first; the run stops there, so PyPI is not asked.
    assert asked == [_LEFT_PAD]
    # The feeds synced before the registries are still reported.
    assert "cisa_kev: " in run.output
    assert "slow down" not in run.output


def test_an_npm_answer_over_its_limit_is_refused(tmp_path, monkeypatch):
    limit = registry.REGISTRIES[_NPM].max_bytes
    run, asked = _over_http(
        tmp_path, monkeypatch, {_LEFT_PAD: (200, {}, b" " * (limit + 1))}
    )
    assert run.exit_code == 1
    assert f"registry_npm: response exceeds {limit} bytes" in run.output
    assert asked == [_LEFT_PAD]


def test_a_very_large_npm_answer_within_its_limit_is_stored(
    tmp_path, monkeypatch
):
    versions = {f"1.0.{n}": {"version": f"1.0.{n}"} for n in range(50_000)}
    body = _npm(versions)
    assert len(body) < registry.REGISTRIES[_NPM].max_bytes
    run, asked = _over_http(
        tmp_path,
        monkeypatch,
        {
            _LEFT_PAD: (200, {}, body),
            _REQUESTS: (200, {}, _SMALL[_REQUESTS]),
        },
    )
    assert run.exit_code == 0
    assert asked == [_LEFT_PAD, _REQUESTS]
    con = db.connect(tmp_path / "t.duckdb")
    try:
        _, entries = feed_service.load_registry(
            con, tmp_path / "t.duckdb.snapshots", _NPM
        )
    finally:
        con.close()
    assert len(entries["left-pad"].published.versions) == 50_000


@pytest.mark.parametrize(
    ("location", "message"),
    [
        (
            "https://evil.example.test/left-pad",
            "redirect to another host refused",
        ),
        (
            "http://registry.npmjs.org/left-pad",
            "redirect to a non-HTTPS address refused",
        ),
    ],
)
def test_a_registry_answer_cannot_redirect_the_run_elsewhere(
    tmp_path, monkeypatch, location, message
):
    run, asked = _over_http(
        tmp_path,
        monkeypatch,
        {_LEFT_PAD: (302, {"Location": location}, b"")},
    )
    assert run.exit_code == 1
    assert f"error: registry_npm: {message}. The answers" in run.output
    # The redirect is refused before it is followed.
    assert asked == [_LEFT_PAD]
    assert "evil" not in run.output


def test_a_same_host_redirect_is_followed(tmp_path, monkeypatch):
    moved = "https://registry.npmjs.org/left-pad-moved"
    run, asked = _over_http(
        tmp_path,
        monkeypatch,
        {
            _LEFT_PAD: (301, {"Location": moved}, b""),
            moved: (200, {}, _SMALL[_LEFT_PAD]),
            _REQUESTS: (200, {}, _SMALL[_REQUESTS]),
        },
    )
    assert run.exit_code == 0
    assert asked == [_LEFT_PAD, moved, _REQUESTS]


# --- item 1: a damaged stored file -----------------------------------


def _damage(env, feed=enums.FeedName.REGISTRY_NPM):
    """Overwrites the newest stored file of one registry."""
    con, directory, _ = env
    held = snapshots.latest_snapshot(con, feed)
    (directory / held.local_path).write_bytes(b"tampered")


def test_a_damaged_file_is_asked_again_and_replaced(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    _damage(env)
    warnings = []
    network = _Registries(_ANSWERS)
    # Within a day: only npm, whose answers are not used, is asked again.
    results = _sync(
        env,
        network,
        now=_T0 + datetime.timedelta(hours=1),
        registry_enabled=True,
        warn=warnings.append,
    )
    assert warnings == [
        "registry_npm: the stored answers fail their check and are not"
        " used; asking again for every name"
    ]
    assert sorted(network.urls) == [
        "https://registry.npmjs.org/@types%2Fnode",
        "https://registry.npmjs.org/left-pad",
    ]
    npm = next(r for r in results if r.feed == enums.FeedName.REGISTRY_NPM)
    assert (npm.changed, npm.record_count) == (True, 2)
    _, entries = feed_service.load_registry(*env[:2], _NPM)
    assert sorted(entries) == ["@types/node", "left-pad"]


def test_the_plan_lists_a_damaged_registry_and_counts_its_names(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    _damage(env)
    con, directory, _ = env
    plan = feed_service.registry_plan(
        con, directory, _T0 + datetime.timedelta(hours=1)
    )
    assert plan.damaged == (enums.FeedName.REGISTRY_NPM,)
    assert plan.names[_NPM] == ("@types/node", "left-pad")
    assert plan.names[_PYPI] == ()


def test_a_damaged_file_with_nothing_to_ask_is_replaced_by_an_empty_one(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    _damage(env)
    network = _Registries(_ANSWERS)
    results = _sync(
        env,
        network,
        now=_T0 + datetime.timedelta(hours=1),
        registry_enabled=True,
        registry_exclude=("left-pad", "@types/"),
        warn=[].append,
    )
    assert not [url for url in network.urls if "npmjs" in url]
    npm = next(r for r in results if r.feed == enums.FeedName.REGISTRY_NPM)
    assert npm.record_count == 0
    # The damaged file is no longer the newest, so evaluation can read it.
    _, entries = feed_service.load_registry(*env[:2], _NPM)
    assert entries == {}


def test_with_lookups_off_a_damaged_file_is_left_out_and_the_rest_sync(env):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    _damage(env)
    warnings = []
    network = _Registries(_ANSWERS)
    results = _sync(env, network, warn=warnings.append)
    assert not network.calls
    assert warnings == [
        "registry_npm: the stored answers fail their check and are not"
        " used; a sync with the registry lookups on asks again"
    ]
    feeds = {r.feed for r in results}
    assert enums.FeedName.REGISTRY_NPM not in feeds
    assert {enums.FeedName.REGISTRY_PYPI, enums.FeedName.CISA_KEV} <= feeds
    # Evaluation still refuses the damaged file rather than using it.
    with pytest.raises(service_errors.UserError):
        feed_service.load_registry(*env[:2], _NPM)


def test_the_command_prints_the_warning_and_carries_on(tmp_path, monkeypatch):
    _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    con = db.connect(tmp_path / "t.duckdb")
    try:
        held = snapshots.latest_snapshot(con, enums.FeedName.REGISTRY_NPM)
    finally:
        con.close()
    (tmp_path / "t.duckdb.snapshots" / held.local_path).write_bytes(b"x")
    run = _command(tmp_path, monkeypatch, _Registries(_SMALL), "--offline")
    assert run.exit_code == 0
    assert (
        "warning: registry_npm: the stored answers fail their check and are"
        " not used; a sync with the registry lookups on asks again"
    ) in run.output
    assert "registry_pypi: registry_pypi-" in run.output
    network = _Registries(_SMALL)
    run = _command(tmp_path, monkeypatch, network, "--registry")
    assert run.exit_code == 0
    assert "Sending 1 package name (1 to registry.npmjs.org)" in run.output
    assert network.urls == ["https://registry.npmjs.org/left-pad"]


def test_without_a_warn_function_the_warning_is_logged(env, caplog):
    _sync(env, _Registries(_ANSWERS), registry_enabled=True)
    _damage(env)
    with caplog.at_level("WARNING", logger=feed_service.__name__):
        _sync(env, _Registries(_ANSWERS))
    assert [
        r.getMessage() for r in caplog.records if r.levelname == "WARNING"
    ] == [
        "registry_npm: the stored answers fail their check and are not"
        " used; a sync with the registry lookups on asks again"
    ]


@pytest.mark.parametrize("flags", [("--offline",), ("--no-registry",)])
def test_a_named_list_is_checked_with_lookups_off(tmp_path, monkeypatch, flags):
    """A bad list is refused even when no name would be sent."""
    _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    network = _Registries(_SMALL)
    run = _command(
        tmp_path, monkeypatch, network, *flags, exclude="@acme/ # private\n"
    )
    assert run.exit_code == 1
    # With --no-registry the download notice comes first; nothing is
    # downloaded, because the list is read before the sync starts.
    assert run.stderr.endswith(
        "error: registry exclusion list: line 1 has a space or a # inside a"
        " rule; put a comment on its own line, starting with #\n"
    )
    assert "acme" not in run.stderr
    assert not network.calls


@pytest.mark.parametrize("flags", [("--offline",), ("--no-registry",)])
def test_a_good_named_list_with_lookups_off_changes_nothing(
    tmp_path, monkeypatch, flags
):
    _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    network = _Registries(_SMALL)
    run = _command(tmp_path, monkeypatch, network, *flags, exclude="@acme/\n")
    assert run.exit_code == 0, run.output
    assert not network.calls
    assert "Sending" not in run.output


def test_a_missing_named_list_is_refused_offline(tmp_path, monkeypatch):
    _command(tmp_path, monkeypatch, _Registries(_SMALL), "--registry")
    run = _command(
        tmp_path,
        monkeypatch,
        _Registries(_SMALL),
        "--offline",
        "--registry-exclude",
        str(tmp_path / "missing.txt"),
        exclude=None,
    )
    assert run.exit_code == 1
    assert "The registry exclusion list could not be read." in run.stderr


def test_offline_never_creates_the_default_list(tmp_path, monkeypatch):
    _command(
        tmp_path, monkeypatch, _Registries(_SMALL), "--offline", exclude=None
    )
    assert not (tmp_path / "t.duckdb.registry-exclude.txt").exists()
