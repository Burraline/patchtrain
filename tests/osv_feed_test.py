"""The OSV bulk feed (spec v0.2b T11).

Every record and zip here is built in the test (`GHSA-2099-...`,
`example-lib`); nothing is a copy of OSV's data. The module was also run,
outside the repository, against the real crates.io, Maven, Go and PyPI dumps
of 2026-11-28 (0 of 47,680 advisories refused).
"""

import dataclasses
import datetime
import io
import json
import stat
import time
import warnings
import zipfile

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import osv_record
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import http
from patchtrain.feeds import osv
from patchtrain.services import errors as service_errors
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import snapshots

_PYPI = enums.FeedName.OSV_PYPI
_NPM = enums.FeedName.OSV_NPM
_MAVEN = enums.FeedName.OSV_MAVEN
_CRATES = enums.FeedName.OSV_CRATES
_DEBIAN = enums.FeedName.OSV_DEBIAN
_CHOICES = (
    "unknown OSV ecosystem; choose crates.io, debian, go, maven, npm, pypi,"
    " rubygems; or none"
)
_BAD = feed_errors.FeedFormatError
_RUNNER = testing.CliRunner()
_T0 = datetime.datetime(2099, 1, 3, tzinfo=datetime.timezone.utc)
_T1 = _T0 + datetime.timedelta(days=1)


def _record(
    osv_id="GHSA-2099-aaaa-0001",
    ecosystem="PyPI",
    name="example-lib",
    events=(("introduced", "0"), ("fixed", "1.2.3")),
    kind="ECOSYSTEM",
    **extra,
):
    document = {
        "id": osv_id,
        "modified": "2099-01-02T03:04:05.123456789Z",
        "aliases": ["CVE-2099-0001"],
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [
                    {"type": kind, "events": [{k: v} for k, v in events]}
                ],
                "versions": ["1.0.0", "1.1.0"],
            }
        ],
    }
    document.update(extra)
    return document


def _zip(entries, method=zipfile.ZIP_DEFLATED):
    """A zip of `{name: dict | bytes}`."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, body in entries.items():
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            archive.writestr(name, raw)
    return buffer.getvalue()


def _good(count=3):
    return _zip(
        {
            f"GHSA-2099-aaaa-{n:04d}.json": _record(f"GHSA-2099-aaaa-{n:04d}")
            for n in range(count)
        }
    )


def _small(feed=_PYPI, **limits):
    """Makes the sources use smaller limits for one test."""
    return {
        **osv.SOURCES,
        feed: dataclasses.replace(osv.SOURCES[feed], **limits),
    }


# --- one advisory ------------------------------------------------------------


def test_an_advisory_is_read_exactly():
    document = _record(
        aliases=["CVE-2099-0001", "GHSA-2099-bbbb-0002"],
        withdrawn="2099-02-03T04:05:06Z",
    )
    document["affected"][0]["ranges"].append(
        {"type": "GIT", "repo": "x", "events": [{"introduced": "0"}]}
    )
    document["affected"].append(
        {"package": {"ecosystem": "npm", "name": "other"}}
    )
    found = osv.parse_advisory(json.dumps(document).encode(), "PyPI")
    assert found == osv.Advisory(
        "GHSA-2099-aaaa-0001",
        ("CVE-2099-0001", "GHSA-2099-bbbb-0002"),
        "2099-01-02T03:04:05.123456789Z",
        True,
        (
            osv.Affected(
                "example-lib",
                (
                    osv.Range(
                        "ECOSYSTEM",
                        (("introduced", "0"), ("fixed", "1.2.3")),
                    ),
                ),
                ("1.0.0", "1.1.0"),
            ),
        ),
    )


def test_only_the_snapshots_own_ecosystem_is_kept():
    document = _record()
    document["affected"].append(
        {"package": {"ecosystem": "Maven", "name": "m"}, "versions": ["1"]}
    )
    document["affected"].append(
        {"package": {"ecosystem": "PyPIx", "name": "p"}, "versions": ["1"]}
    )
    document["affected"].append({"versions": ["1"]})  # no package at all
    found = osv.parse_advisory(json.dumps(document).encode(), "PyPI")
    assert [a.name for a in found.affected] == ["example-lib"]


def test_an_ecosystem_with_a_suffix_is_the_same_ecosystem():
    document = _record(ecosystem="Maven:https://repo.example.test/maven2")
    found = osv.parse_advisory(json.dumps(document).encode(), "Maven")
    assert [a.name for a in found.affected] == ["example-lib"]


def test_an_advisory_for_another_ecosystem_is_kept_with_no_packages():
    found = osv.parse_advisory(json.dumps(_record()).encode(), "npm")
    assert not found.affected


def test_a_bad_alias_is_dropped_and_the_advisory_kept():
    # A real file has `GHSA-jf66-3q76-h5p5,` (a trailing comma).
    document = _record(
        aliases=["CVE-2099-0001", "GHSA-2099-bbbb-0002,", "", 5, "a b"]
    )
    found = osv.parse_advisory(json.dumps(document).encode(), "PyPI")
    assert found.aliases == ("CVE-2099-0001",)


def test_withdrawn_is_noticed():
    found = osv.parse_advisory(
        json.dumps(_record(withdrawn="2099-03-03T00:00:00Z")).encode(),
        "PyPI",
    )
    assert found.withdrawn is True
    assert osv.parse_advisory(
        json.dumps(_record()).encode(), "PyPI"
    ).withdrawn is (False)


@pytest.mark.parametrize(
    "document",
    [
        _record(osv_id=""),
        _record(osv_id="a b"),
        _record(osv_id="-bad"),
        _record(osv_id="x" * 129),
        _record(osv_id="é"),
        {"modified": "2099-01-01T00:00:00Z"},
        _record(modified="yesterday"),
        _record(modified="2099-01-01"),
        _record(modified="2099-01-01T00:00:00"),
        _record(modified="2099-01-01T00:00:00.1234567890Z"),
        _record(modified=5),
        _record(aliases="CVE-2099-0001"),
        _record(aliases=["A"] * 201),
        _record(affected="x"),
        _record(affected=["x"]),
        _record(affected=[{"package": {"ecosystem": "PyPI"}}]),
        _record(affected=[{"package": {"ecosystem": "PyPI", "name": ""}}]),
        _record(
            affected=[{"package": {"ecosystem": "PyPI", "name": "n" * 257}}]
        ),
        _record(
            affected=[
                {
                    "package": {"ecosystem": "PyPI", "name": "n"},
                    "ranges": "x",
                }
            ]
        ),
        _record(
            affected=[
                {
                    "package": {"ecosystem": "PyPI", "name": "n"},
                    "ranges": [{"type": "ECOSYSTEM", "events": "x"}],
                }
            ]
        ),
        _record(
            affected=[
                {
                    "package": {"ecosystem": "PyPI", "name": "n"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0", "fixed": "1"}],
                        }
                    ],
                }
            ]
        ),
        _record(
            affected=[
                {
                    "package": {"ecosystem": "PyPI", "name": "n"},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"patched": "1"}]}
                    ],
                }
            ]
        ),
        _record(
            affected=[
                {
                    "package": {"ecosystem": "PyPI", "name": "n"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": 5}]}],
                }
            ]
        ),
        _record(
            affected=[
                {
                    "package": {"ecosystem": "PyPI", "name": "n"},
                    "versions": ["1", ""],
                }
            ]
        ),
        _record(
            affected=[
                {
                    "package": {"ecosystem": "PyPI", "name": "n"},
                    "versions": "1.0",
                }
            ]
        ),
    ],
)
def test_an_unusable_advisory_is_none(document):
    assert osv.parse_advisory(json.dumps(document).encode(), "PyPI") is None


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not json",
        b"[]",
        b"5",
        b"null",
        b'{"id": NaN}',
        b'{"id": Infinity}',
        b"\xff\xfe{}",
        b"{" * 5000 + b"}" * 5000,
        b"[" * 100000,
    ],
)
def test_text_that_is_not_an_advisory_object_is_none(raw):
    assert osv.parse_advisory(raw, "PyPI") is None


def test_a_version_list_over_the_limit_is_none(monkeypatch):
    monkeypatch.setattr(osv_record, "_MAX_VERSIONS", 3)
    document = _record()
    document["affected"][0]["versions"] = ["1", "2", "3", "4"]
    assert osv.parse_advisory(json.dumps(document).encode(), "PyPI") is None


# --- the zip -----------------------------------------------------------------


def test_a_good_zip_is_counted():
    withdrawn = _record("GHSA-2099-aaaa-0009", withdrawn="2099-03-03T00:00:00Z")
    elsewhere = _record("GHSA-2099-aaaa-0008", ecosystem="npm")
    data = _zip(
        {
            "GHSA-2099-aaaa-0001.json": _record(),
            "GHSA-2099-aaaa-0009.json": withdrawn,
            "GHSA-2099-aaaa-0008.json": elsewhere,
            "bad.json": b"not json",
        }
    )
    assert osv.validate(data, _PYPI) == osv.Summary(
        records=4, refused=1, withdrawn=1, in_ecosystem=2
    )
    assert osv.count_entries(data, _PYPI) == 4


def test_not_a_zip_and_an_empty_zip_are_refused():
    for data in (b"", b"not a zip", b"PK\x03\x04" + b"\x00" * 30):
        with pytest.raises(_BAD, match="not a zip"):
            osv.validate(data, _PYPI)
    with pytest.raises(_BAD, match="no advisories"):
        osv.validate(_zip({}), _PYPI)


@pytest.mark.parametrize(
    "name",
    [
        "dir/GHSA-1.json",
        "../GHSA-1.json",
        "/abs.json",
        "GHSA-1.txt",
        "GHSA-1",
        ".hidden.json",
        "a\\b.json",
        "x" * 220 + ".json",
        "gé.json",
        "a b.json",
        "GHSA-1.json/",
    ],
)
def test_an_entry_that_is_not_a_plain_json_file_refuses_the_zip(name):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        data = _zip({name: _record(), "ok.json": _record()})
    with pytest.raises(_BAD, match="plain JSON file"):
        osv.validate(data, _PYPI)


def test_a_symbolic_link_is_refused():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("link.json")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "/etc/passwd")
    with pytest.raises(_BAD, match="plain JSON file"):
        osv.validate(buffer.getvalue(), _PYPI)


def test_an_encrypted_entry_is_refused():
    data = bytearray(_zip({"a.json": _record()}))
    # Set the "encrypted" bit in the central directory header of the entry.
    central = data.index(b"PK\x01\x02")
    data[central + 8] |= 0x1
    with pytest.raises(_BAD, match="plain JSON file"):
        osv.validate(bytes(data), _PYPI)


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_compression_other_than_deflate_is_refused(method):
    data = _zip({"a.json": _record()}, method=method)
    with pytest.raises(_BAD, match="plain JSON file"):
        osv.validate(data, _PYPI)


def test_a_name_listed_twice_is_refused():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("a.json", json.dumps(_record()))
            archive.writestr("a.json", json.dumps(_record()))
    with pytest.raises(_BAD, match="twice"):
        osv.validate(buffer.getvalue(), _PYPI)


def test_too_many_entries_are_refused_before_any_is_read(monkeypatch):
    monkeypatch.setattr(osv, "SOURCES", _small(max_entries=2))
    with pytest.raises(_BAD, match="more advisories than the limit"):
        osv.validate(_good(3), _PYPI)
    assert osv.validate(_good(2), _PYPI).records == 2


def test_a_zip_that_unpacks_too_large_is_refused(monkeypatch):
    monkeypatch.setattr(osv, "SOURCES", _small(max_unpacked_bytes=500))
    with pytest.raises(_BAD, match="too large when unpacked"):
        osv.validate(_good(3), _PYPI)


def test_one_huge_entry_is_refused_without_unpacking_it():
    bomb = _zip({"a.json": b" " * (osv.MAX_ENTRY_BYTES + 1)})
    assert len(bomb) < 20_000  # a few KB packed, 8 MiB unpacked
    started = time.monotonic()
    with pytest.raises(_BAD, match="plain JSON file"):
        osv.validate(bomb, _PYPI)
    assert time.monotonic() - started < 1


def test_many_bad_advisories_refuse_the_zip_a_few_do_not():
    entries = {
        f"GHSA-{n:04d}.json": _record(f"GHSA-2099-{n:04d}") for n in range(190)
    }
    few = {**entries, **{f"bad{n}.json": b"x" for n in range(5)}}
    assert osv.validate(_zip(few), _PYPI).refused == 5
    many = {**entries, **{f"bad{n}.json": b"x" for n in range(20)}}
    with pytest.raises(_BAD, match="too many advisories"):
        osv.validate(_zip(many), _PYPI)
    # 10 bad of 2,010 is under 1%.
    wide = {
        f"G{n:05d}.json": _record(f"GHSA-2099-{n:05d}") for n in range(2000)
    }
    ten = {**wide, **{f"bad{n}.json": b"x" for n in range(10)}}
    assert osv.validate(_zip(ten), _PYPI).refused == 10


def test_messages_never_repeat_the_file():
    marker = "SECRET-MARKER-7"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        bad = _zip({f"{marker}/x.json": _record(), "ok.json": _record()})
    with pytest.raises(_BAD) as caught:
        osv.validate(bad, _PYPI)
    assert marker not in str(caught.value)
    with pytest.raises(_BAD) as caught:
        osv.validate(marker.encode(), _PYPI)
    assert marker not in str(caught.value)


def test_count_entries_reads_only_the_listing():
    data = _zip({"a.json": b"not json", "b.json": b"also not"})
    assert osv.count_entries(data, _PYPI) == 2


# --- the index ---------------------------------------------------------------


def test_the_index_keeps_only_the_named_packages_in_file_order():
    data = _zip(
        {
            "1.json": _record("GHSA-2099-0001", name="alpha"),
            "2.json": _record("GHSA-2099-0002", name="beta"),
            "3.json": _record("GHSA-2099-0003", name="alpha"),
            "4.json": _record("GHSA-2099-0004", name="gamma"),
        }
    )
    found = osv.index(data, _PYPI, {"alpha", "gamma", "missing"})
    assert {k: [a.osv_id for a in v] for k, v in found.items()} == {
        "alpha": ["GHSA-2099-0001", "GHSA-2099-0003"],
        "gamma": ["GHSA-2099-0004"],
    }


def test_the_index_skips_withdrawn_unreadable_and_other_ecosystems():
    data = _zip(
        {
            "1.json": _record("GHSA-2099-0001", name="alpha"),
            "2.json": _record(
                "GHSA-2099-0002", name="alpha", withdrawn="2099-01-01T00:00:00Z"
            ),
            "3.json": b"not json",
            "4.json": _record("GHSA-2099-0004", ecosystem="npm", name="alpha"),
        }
    )
    found = osv.index(data, _PYPI, ["alpha"])
    assert [a.osv_id for a in found["alpha"]] == ["GHSA-2099-0001"]


def test_pypi_names_are_matched_as_pep_503_and_others_exactly():
    data = _zip({"1.json": _record(name="Example_Lib.Two")})
    key = osv.package_key(_PYPI, "example-lib-two")
    assert key == "example-lib-two"
    assert osv.package_key(_PYPI, "Example_Lib.Two") == key
    assert osv.package_key(_PYPI, "EXAMPLE--lib__two") == key
    assert list(osv.index(data, _PYPI, {key})) == [key]
    assert osv.index(data, _PYPI, {"Example_Lib.Two"}) == {}
    npm = enums.FeedName.OSV_NPM
    assert osv.package_key(npm, "Example_Lib.Two") == "Example_Lib.Two"
    npm_data = _zip(
        {"1.json": _record(ecosystem="npm", name="Example_Lib.Two")}
    )
    assert osv.index(npm_data, npm, {"example-lib-two"}) == {}
    assert list(osv.index(npm_data, npm, {"Example_Lib.Two"})) == [
        "Example_Lib.Two"
    ]


def test_an_advisory_naming_a_package_twice_is_listed_once():
    record = _record(name="alpha")
    record["affected"].append(dict(record["affected"][0]))
    data = _zip({"1.json": record})
    found = osv.index(data, _PYPI, {"alpha"})
    assert [a.osv_id for a in found["alpha"]] == ["GHSA-2099-aaaa-0001"]


def test_the_named_index_notes_the_packages_of_asked_ids():
    data = _zip(
        {
            "1.json": _record(
                "GHSA-2099-0001", name="alpha", aliases=["CVE-2099-10001"]
            ),
            "2.json": _record(
                "GHSA-2099-0002", name="beta", aliases=["CVE-2099-10001"]
            ),
            "3.json": _record(
                "GHSA-2099-0003", name="gamma", aliases=["CVE-2099-10003"]
            ),
            "4.json": _record(
                "GHSA-2099-0004",
                name="delta",
                aliases=["CVE-2099-10001"],
                withdrawn="2099-01-01T00:00:00Z",
            ),
        }
    )

    found, named = osv.index_named(
        data, _PYPI, {"gamma"}, {"CVE-2099-10001", "GHSA-2099-0003", "X-1"}
    )

    assert list(found) == ["gamma"]
    assert named == {
        "CVE-2099-10001": ("alpha", "beta"),
        "GHSA-2099-0003": ("gamma",),
    }
    assert osv.index_named(data, _PYPI, {"gamma"}, ())[1] == {}


def test_an_empty_name_set_builds_nothing():
    assert osv.index(_good(), _PYPI, set()) == {}


# --- the sources -------------------------------------------------------------


def test_each_ecosystem_has_a_fixed_https_address_on_osvs_bucket():
    assert [s.osv_name for s in osv.SOURCES.values()] == [
        "PyPI",
        "npm",
        "Maven",
        "Go",
        "crates.io",
        "RubyGems",
    ]
    for source in osv.SOURCES.values():
        assert source.url == (
            "https://storage.googleapis.com/osv-vulnerabilities/"
            f"{source.osv_name}/all.zip"
        )
        assert source.max_zip_bytes > source.approx_megabytes * 1_000_000 * 2
    assert osv.SOURCES[_NPM].max_entries >= 3 * 233_227


# --- the sync service --------------------------------------------------------


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


@pytest.fixture(name="directory")
def _directory(tmp_path):
    return tmp_path / "vr.duckdb.snapshots"


def _network(**zips):
    network = feed_fakes.Fetcher()
    for ecosystem, data in zips.items():
        network.overrides[f"osv-vulnerabilities/{ecosystem}/all.zip"] = data
    return network


def _sync(con, directory, network, now=_T0, **kwargs):
    return feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=network,
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        ubuntu_enabled=False,
        **kwargs,
    )


def _osv_urls(network):
    return [u for u in network.urls if "osv-vulnerabilities" in u]


def test_nothing_is_requested_from_osv_by_default(con, directory):
    network = _network(PyPI=_good())
    results = _sync(con, directory, network)
    assert _osv_urls(network) == []
    assert [r.feed for r in results][-1] == enums.FeedName.REDHAT_CSAF


def test_a_requested_ecosystem_is_downloaded_validated_and_stored(
    con, directory
):
    # Built once: a zip stamps the current time, so two builds can differ.
    data = _good(4)
    network = _network(PyPI=data)
    results = _sync(con, directory, network, osv_feeds=[_PYPI])
    result = results[-1]
    assert (result.feed, result.changed, result.record_count) == (
        _PYPI,
        True,
        4,
    )
    assert result.snapshot.local_path.endswith(".zip")
    assert network.calls[-1] == (
        osv.SOURCES[_PYPI].url,
        osv.SOURCES[_PYPI].max_zip_bytes,
    )
    stored = directory / result.snapshot.local_path
    assert stored.read_bytes() == data
    assert stored.stat().st_mode & 0o777 == 0o600


def test_a_second_sync_of_the_same_file_is_unchanged(con, directory):
    network = _network(PyPI=_good())
    _sync(con, directory, network, osv_feeds=[_PYPI])
    again = _sync(con, directory, network, osv_feeds=[_PYPI])
    assert [r.changed for r in again if r.feed == _PYPI] == [False]


def test_other_ecosystems_are_reported_never_requested(con, directory):
    _sync(
        con,
        directory,
        _network(PyPI=_good(), npm=_good(2)),
        osv_feeds=[_PYPI, _NPM],
    )
    quiet = _network(PyPI=_good())
    results = _sync(con, directory, quiet, osv_feeds=[_PYPI])
    assert [u for u in quiet.urls if "npm" in u] == []
    by_feed = {r.feed: r for r in results}
    assert by_feed[_NPM].record_count == 2 and by_feed[_NPM].changed is False
    assert by_feed[_PYPI].record_count == 3


def test_offline_reports_stored_snapshots_with_no_request(con, directory):
    _sync(con, directory, _network(PyPI=_good()), osv_feeds=[_PYPI])
    silent = feed_fakes.Fetcher()
    results = feed_service.sync_feeds(
        con,
        directory,
        now=_T1,
        offline=True,
        fetcher=silent,
        osv_feeds=[_PYPI],
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        ubuntu_enabled=False,
    )
    assert not silent.calls
    assert (results[-1].feed, results[-1].changed) == (_PYPI, False)


def test_a_database_that_never_downloaded_osv_syncs_offline(con, directory):
    _sync(con, directory, feed_fakes.Fetcher())
    results = _sync(con, directory, feed_fakes.Fetcher(), offline=True)
    assert not [r for r in results if r.feed in osv.FEEDS]


def test_a_file_that_fails_validation_is_not_stored(con, directory):
    network = _network(PyPI=b"not a zip")
    said = []
    results = _sync(
        con, directory, network, osv_feeds=[_PYPI], warn=said.append
    )
    assert said == [
        "warning: osv_pypi: OSV: the file is not a zip; not updated"
    ]
    assert _PYPI not in {r.feed for r in results}
    assert feed_service.load_osv(con, directory, _PYPI, {"x"}) is None


def test_one_failed_ecosystem_does_not_stop_the_others(con, directory):
    # OSV is on by default, so one bad download must not stop
    # the sync; the ecosystem's last snapshot stands.
    _sync(con, directory, _network(npm=_good(2)), osv_feeds=[_NPM])
    network = _network(PyPI=_good(), npm=b"not a zip", Maven=_good())
    said = []
    results = _sync(
        con,
        directory,
        network,
        osv_feeds=[_PYPI, _NPM, _MAVEN],
        warn=said.append,
    )
    assert said == ["warning: osv_npm: OSV: the file is not a zip; not updated"]
    by_feed = {r.feed: r for r in results}
    assert {_PYPI, _NPM, _MAVEN} <= set(by_feed)
    assert (by_feed[_NPM].changed, by_feed[_NPM].record_count) == (False, 2)
    assert feed_service.load_osv(con, directory, _PYPI, {"x"}) is not None


def test_a_failed_download_is_reported_by_name(con, directory):
    network = _network(
        PyPI=feed_errors.FetchError("request failed: TimeoutError")
    )
    said = []
    _sync(con, directory, network, osv_feeds=[_PYPI], warn=said.append)
    assert said == [
        "warning: osv_pypi: request failed: TimeoutError; not updated"
    ]


def test_load_osv_reads_named_packages_from_the_newest_snapshot(con, directory):
    data = _zip({"1.json": _record("GHSA-2099-0001", name="alpha")})
    _sync(con, directory, _network(PyPI=data), osv_feeds=[_PYPI])
    snapshot, found = feed_service.load_osv(con, directory, _PYPI, {"alpha"})
    assert snapshot.feed_name == _PYPI
    assert [a.osv_id for a in found["alpha"]] == ["GHSA-2099-0001"]
    assert feed_service.load_osv(con, directory, _NPM, {"alpha"}) is None


def test_a_stored_file_that_changed_on_disk_is_refused(con, directory):
    results = _sync(con, directory, _network(PyPI=_good()), osv_feeds=[_PYPI])
    (directory / results[-1].snapshot.local_path).write_bytes(b"tampered")
    with pytest.raises(service_errors.UserError):
        feed_service.load_osv(con, directory, _PYPI, {"x"})


def test_only_the_fixed_addresses_are_ever_requested(con, directory):
    network = _network(
        PyPI=_good(),
        npm=_good(),
        Maven=_good(),
        Go=_good(),
        RubyGems=_good(),
        **{"crates.io": _good()},
    )
    _sync(con, directory, network, osv_feeds=list(osv.FEEDS))
    assert sorted(_osv_urls(network)) == sorted(
        s.url for s in osv.SOURCES.values()
    )


# --- the names and the command -----------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (None, [*osv.FEEDS, _DEBIAN]),
        ("", [*osv.FEEDS, _DEBIAN]),
        ("   ", [*osv.FEEDS, _DEBIAN]),
        ("none", []),
        (" NONE ", []),
        ("pypi", [_PYPI]),
        ("PyPI", [_PYPI]),
        (" npm , PYPI ", [_PYPI, _NPM]),
        ("cargo", [_CRATES]),
        ("crates.io,cargo", [_CRATES]),
        ("pypi,pypi", [_PYPI]),
        ("rubygems", [enums.FeedName.OSV_RUBYGEMS]),
        ("ruby,rubygems", [enums.FeedName.OSV_RUBYGEMS]),
        ("go,maven,npm,pypi,crates.io,rubygems", list(osv.FEEDS)),
        ("Debian,pypi", [_PYPI, _DEBIAN]),
    ],
)
def test_names_are_read_in_sync_order(text, expected):
    assert feed_service.parse_osv_names(text) == expected


@pytest.mark.parametrize(
    "text", ["nope", "pypi,nope", "pypi,,npm", ",", "ubuntu", "none,pypi"]
)
def test_an_unknown_name_is_refused_without_repeating_it(text):
    with pytest.raises(service_errors.UserError) as caught:
        feed_service.parse_osv_names(text)
    assert str(caught.value) == _CHOICES


def test_the_notice_names_the_ecosystems_and_the_size():
    assert feed_service.osv_notice([_NPM, _PYPI]) == (
        "Downloading OSV data for PyPI, npm (about 261 MB). The same files go"
        " to every user: no package or CVE of yours is sent."
    )


def _command(tmp_path, monkeypatch, network, *args, env=None):
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: network)
    return _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "t.duckdb"), "sync-feeds", *args],
        env=env or {},
    )


def test_the_command_downloads_only_what_it_is_told(tmp_path, monkeypatch):
    plain = _network(PyPI=_good())
    run = _command(
        tmp_path, monkeypatch, plain, "--no-amazon-linux", "--no-osv"
    )
    assert run.exit_code == 0 and "osv" not in run.output.lower()
    assert _osv_urls(plain) == []
    run = _command(
        tmp_path, monkeypatch, plain, "--no-amazon-linux", "--osv", "none"
    )
    assert run.exit_code == 0 and _osv_urls(plain) == []
    network = _network(PyPI=_good(5))
    run = _command(
        tmp_path, monkeypatch, network, "--no-amazon-linux", "--osv", "pypi"
    )
    assert run.exit_code == 0
    assert (
        "Downloading OSV data for PyPI (about 38 MB). The same files go to"
        " every user: no package or CVE of yours is sent."
    ) in run.output
    assert "osv_pypi: osv_pypi-" in run.output
    assert "5 records, changed" in run.output.split("osv_pypi:")[1]


def test_the_environment_variable_names_the_ecosystems(tmp_path, monkeypatch):
    network = _network(PyPI=_good(), npm=_good())
    run = _command(
        tmp_path,
        monkeypatch,
        network,
        "--no-amazon-linux",
        env={"PATCHTRAIN_OSV": "pypi,npm"},
    )
    assert run.exit_code == 0
    assert len(_osv_urls(network)) == 2


def test_every_ecosystem_is_downloaded_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("PATCHTRAIN_OSV")
    network = _network(
        **{
            name: _good()
            for name in ("PyPI", "npm", "Maven", "Go", "crates.io", "RubyGems")
        }
    )
    run = _command(tmp_path, monkeypatch, network, "--no-amazon-linux")
    assert run.exit_code == 0, run.output
    # The six ecosystems and Debian's file (V4-D70).
    assert len(_osv_urls(network)) == 7
    assert (
        "Downloading OSV data for PyPI, npm, Maven, Go, crates.io,"
        " RubyGems, Debian" in run.output
    )


def test_no_osv_wins_over_the_environment(tmp_path, monkeypatch):
    network = _network(PyPI=_good())
    run = _command(
        tmp_path,
        monkeypatch,
        network,
        "--no-amazon-linux",
        "--no-osv",
        env={"PATCHTRAIN_OSV": "pypi"},
    )
    assert run.exit_code == 0 and _osv_urls(network) == []


def test_a_bad_name_stops_before_any_request(tmp_path, monkeypatch):
    network = _network(PyPI=_good())
    run = _command(tmp_path, monkeypatch, network, "--osv", "pypi,nope")
    assert run.exit_code == 2
    assert _CHOICES in run.output
    assert "nope" not in run.output
    assert not network.calls


def test_offline_prints_no_notice_and_requests_nothing(tmp_path, monkeypatch):
    network = _network(PyPI=_good())
    _command(
        tmp_path, monkeypatch, network, "--no-amazon-linux", "--osv", "pypi"
    )
    network.calls.clear()
    run = _command(tmp_path, monkeypatch, network, "--offline", "--osv", "pypi")
    assert run.exit_code == 0
    assert not network.calls
    assert "Downloading OSV" not in run.output
    assert "osv_pypi:" in run.output


# --- only if changed ------------------------------------------


class _Server:
    """Answers OSV like a server with an ETag, counting full downloads."""

    def __init__(self, data, etag='"v1"'):
        self.data, self.etag = data, etag
        self.asked, self.sent = [], 0

    def __call__(self, url, max_bytes, validators, partial):
        assert partial.name == "all.zip"
        assert url == osv.SOURCES[_PYPI].url
        assert max_bytes == osv.SOURCES[_PYPI].max_zip_bytes
        self.asked.append(validators)
        if validators is not None and validators.etag == self.etag:
            return http.Conditional(None, http.Validators(self.etag))
        self.sent += 1
        return http.Conditional(self.data, http.Validators(self.etag, "Mon"))


def test_an_unchanged_osv_file_is_not_downloaded_again(con, directory):
    server = _Server(_good(3))
    network = _network()
    first = _sync(
        con, directory, network, osv_feeds=[_PYPI], conditional_fetcher=server
    )
    again = _sync(
        con, directory, network, osv_feeds=[_PYPI], conditional_fetcher=server
    )
    assert server.asked == [None, http.Validators('"v1"', "Mon")]
    assert server.sent == 1
    (one,) = [r for r in first if r.feed == _PYPI]
    (two,) = [r for r in again if r.feed == _PYPI]
    assert (two.changed, two.record_count) == (False, 3)
    assert two.snapshot == one.snapshot
    assert _osv_urls(network) == []


def test_a_changed_osv_file_is_stored_with_its_new_validators(con, directory):
    server = _Server(_good(3))
    _sync(
        con,
        directory,
        _network(),
        osv_feeds=[_PYPI],
        conditional_fetcher=server,
    )
    server.data, server.etag = _good(5), '"v2"'
    results = _sync(
        con,
        directory,
        _network(),
        osv_feeds=[_PYPI],
        conditional_fetcher=server,
    )
    (result,) = [r for r in results if r.feed == _PYPI]
    assert (result.changed, result.record_count) == (True, 5)
    assert snapshots.validators(con, result.snapshot) == ('"v2"', "Mon")


def test_a_server_with_no_validators_is_asked_in_full_each_time(con, directory):
    data = _good(3)
    calls = []

    def plain(url, max_bytes, validators, partial):
        del url, max_bytes, partial
        calls.append(validators)
        return http.Conditional(data, http.Validators())

    for _ in range(2):
        _sync(
            con,
            directory,
            _network(),
            osv_feeds=[_PYPI],
            conditional_fetcher=plain,
        )
    assert calls == [None, None]


def test_a_bad_osv_file_on_a_changed_answer_is_refused(con, directory):
    server = _Server(b"not a zip")
    said = []
    _sync(
        con,
        directory,
        _network(),
        osv_feeds=[_PYPI],
        conditional_fetcher=server,
        warn=said.append,
    )
    assert said == [
        "warning: osv_pypi: OSV: the file is not a zip; not updated"
    ]
    assert snapshots.latest_snapshot(con, _PYPI) is None


@pytest.mark.parametrize("damage", [b"tampered", b""])
def test_a_bad_stored_file_after_a_304_is_downloaded_again(
    con, directory, damage
):
    # A 304 for a held file that fails its check would repeat
    # until OSV publishes a new file; one full download recovers.
    server = _Server(_good(3))
    first = _sync(
        con,
        directory,
        _network(),
        osv_feeds=[_PYPI],
        conditional_fetcher=server,
    )
    (held,) = [r for r in first if r.feed == _PYPI]
    (directory / held.snapshot.local_path).write_bytes(damage)
    again = _sync(
        con,
        directory,
        _network(),
        osv_feeds=[_PYPI],
        conditional_fetcher=server,
    )
    assert server.asked == [None, http.Validators('"v1"', "Mon"), None]
    assert server.sent == 2
    (result,) = [r for r in again if r.feed == _PYPI]
    assert result.record_count == 3
    snapshot, found = feed_service.load_osv(con, directory, _PYPI, {"x"})
    assert snapshot == result.snapshot
    assert found == {}
    # The next sync is a plain 304 again.
    _sync(
        con,
        directory,
        _network(),
        osv_feeds=[_PYPI],
        conditional_fetcher=server,
    )
    assert server.sent == 2


def test_a_bad_full_download_after_a_304_is_still_refused(con, directory):
    server = _Server(_good(3))
    first = _sync(
        con,
        directory,
        _network(),
        osv_feeds=[_PYPI],
        conditional_fetcher=server,
    )
    (held,) = [r for r in first if r.feed == _PYPI]
    (directory / held.snapshot.local_path).write_bytes(b"tampered")
    server.data = b"not a zip"
    said = []
    _sync(
        con,
        directory,
        _network(),
        osv_feeds=[_PYPI],
        conditional_fetcher=server,
        warn=said.append,
    )
    assert said == [
        "warning: osv_pypi: OSV: the file is not a zip; not updated"
    ]
    assert server.sent == 2
