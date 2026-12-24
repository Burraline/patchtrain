"""Tests for syncing Red Hat VEX snapshots: seed, mirror, opt-in (fakes)."""

import datetime
import gzip
import hashlib
import logging
import os
import pathlib
import tarfile

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import redhat_archive
from patchtrain.feeds import redhat_csaf
from patchtrain.ingest import nessus_xml
from patchtrain.services import errors as service_errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import repository
from patchtrain.store import snapshots

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_T1 = datetime.datetime(2026, 11, 24, 8, 0, 5, tzinfo=datetime.timezone.utc)
_T2 = _T1 + datetime.timedelta(days=1)
_REDHAT = enums.FeedName.REDHAT_CSAF
_AS_OF = datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc)
# CVEs in the bulk archive. None of them is a CVE of the fleet below.
_ARCHIVED = ["CVE-2099-20001", "CVE-2099-20002", "CVE-2099-20003"]
_FLEET = ["CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10003"]


def _no_sleep(seconds):
    del seconds


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    with (_FIXTURES / "nessus" / "minimal.nessus").open("rb") as stream:
        parsed = nessus_xml.parse(stream, observed_at=_T1)
    scan = records.ScanRecord(
        "scan-min",
        enums.SourceFormat.NESSUS_XML,
        "minimal.nessus",
        parsed.scan_policy_name,
        _T1,
        len(parsed.assets),
        len(parsed.findings),
    )
    repository.save_scan(connection, scan, parsed)
    connection.execute("UPDATE findings SET package_name = 'libfoo'")
    yield connection
    connection.close()


@pytest.fixture(name="directory")
def _directory(tmp_path):
    return tmp_path / "vr.duckdb.snapshots"


def _network(archive=None, cves=tuple(_ARCHIVED)):
    """A fetcher and a downloader that serve the same good archive."""
    archive = archive if archive is not None else feed_fakes.archive_for(cves)
    return (
        feed_fakes.Fetcher(vex_cves=(), archive=archive),
        feed_fakes.Downloader(archive),
    )


def _sync(con, directory, fetcher, downloader, now=_T1, **kwargs):
    kwargs.setdefault("sleep", _no_sleep)
    kwargs.setdefault("redhat_mirror_enabled", True)
    # Debian and Alpine have their own tests; here they would add requests
    # and pauses to the counts these tests check.
    kwargs.setdefault("debian_enabled", False)
    kwargs.setdefault("alpine_enabled", False)
    kwargs.setdefault("ubuntu_enabled", False)
    return feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=fetcher,
        downloader=downloader,
        **kwargs,
    )


def _redhat(results):
    return next(r for r in results if r.feed is _REDHAT)


def _redhat_urls(fetcher):
    return [u for u in fetcher.urls if "redhat.com" in u]


def _changes(*rows):
    return "".join(f'"{path}","{when}"\n' for path, when in rows).encode()


def _row(cve_id, when):
    return (feed_fakes.member_name(cve_id), when)


def _stored_files(directory):
    return sorted(p for p in directory.rglob("*") if p.is_file())


def _redhat_files(directory):
    return sorted((directory / "redhat_csaf" / "files").glob("*.gz"))


# --- off by default (V1B-D5, V1B-D18, section 15) ------------------------


def test_default_is_off_writes_an_empty_snapshot_and_asks_nobody(
    con, directory
):
    fetcher, downloader = _network()
    results = _sync(
        con, directory, fetcher, downloader, redhat_mirror_enabled=False
    )
    assert _redhat_urls(fetcher) == []
    # KEV, EPSS, endoflife (RHEL, Node.js, four JDK and three OS lists), and
    # three requests for each Amazon release
    assert len(fetcher.urls) == 17
    assert not downloader.calls
    result = _redhat(results)
    assert result.changed and result.record_count == 0
    data = feed_service.load_redhat(con, directory)
    assert not data.files and not data.no_record
    assert not (directory / "redhat_csaf" / "files").exists()


def test_the_default_of_sync_feeds_is_off(con, directory):
    fetcher, downloader = _network()
    feed_service.sync_feeds(
        con,
        directory,
        now=_T1,
        fetcher=fetcher,
        downloader=downloader,
        sleep=_no_sleep,
    )
    assert _redhat_urls(fetcher) == [] and not downloader.calls


def test_off_keeps_a_mirror_that_was_stored(con, directory):
    fetcher, downloader = _network()
    _sync(con, directory, fetcher, downloader)
    off, off_downloader = _network()
    result = _redhat(
        _sync(
            con,
            directory,
            off,
            off_downloader,
            now=_T2,
            redhat_mirror_enabled=False,
        )
    )
    assert _redhat_urls(off) == [] and not off_downloader.calls
    assert not result.changed and result.record_count == len(_ARCHIVED)


def test_evaluate_works_on_an_empty_snapshot_without_the_network(
    con, directory
):
    fetcher, downloader = _network()
    _sync(con, directory, fetcher, downloader, redhat_mirror_enabled=False)
    result = evaluate_service.evaluate(
        con, directory, now=_T2, run_id="run-empty"
    )
    assert result.rows
    assert len(result.run.feed_snapshot_ids) == 6


# --- seed ----------------------------------------------------------------


def test_the_first_run_seeds_from_the_archive(con, directory):
    fetcher, downloader = _network()
    result = _redhat(_sync(con, directory, fetcher, downloader))
    assert result.changed and result.record_count == len(_ARCHIVED)
    assert downloader.calls == [
        (feed_fakes.ARCHIVE_URL, 0, redhat_archive.MAX_ARCHIVE_BYTES)
    ]
    data = feed_service.load_redhat(con, directory)
    assert set(data.files) == set(_ARCHIVED)
    assert data.document("cve-2099-20001").cve_id == "CVE-2099-20001"
    assert data.document("CVE-2099-10001") is None
    manifest = redhat_csaf.parse_manifest(
        (directory / data.snapshot.local_path).read_bytes()
    )
    assert manifest.as_of == _AS_OF


def test_stored_files_are_private_named_by_hash_and_leave_no_scratch(
    con, directory
):
    fetcher, downloader = _network()
    _sync(con, directory, fetcher, downloader)
    data = feed_service.load_redhat(con, directory)
    files = directory / "redhat_csaf" / "files"
    assert sorted(p.name for p in files.iterdir()) == sorted(
        f"{h}.gz" for h in set(data.files.values())
    )
    for path in files.iterdir():
        assert path.stat().st_mode & 0o777 == 0o600
    assert files.stat().st_mode & 0o777 == 0o700
    assert not (directory / "redhat_csaf" / "staging").exists()
    assert not list((directory / "redhat_csaf" / "download").iterdir())


def test_no_request_depends_on_the_fleet(tmp_path, con, directory):
    """The same URLs are requested with findings as without any."""
    fetcher, downloader = _network()
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00")
    )
    fetcher.vex_cves = {"CVE-2099-30001"}
    _sync(con, directory, fetcher, downloader)
    empty = db.connect(tmp_path / "empty.duckdb")
    other, other_downloader = _network()
    other.overrides = dict(fetcher.overrides)
    other.vex_cves = set(fetcher.vex_cves)
    _sync(empty, tmp_path / "empty.snapshots", other, other_downloader)
    empty.close()
    assert fetcher.urls == other.urls
    assert downloader.calls == other_downloader.calls
    assert not [
        u for u in fetcher.urls if any(c.lower() in u.lower() for c in _FLEET)
    ]


def test_seed_then_unchanged_sync_makes_no_new_snapshot(con, directory):
    fetcher, downloader = _network()
    first = _redhat(_sync(con, directory, fetcher, downloader))
    before = _stored_files(directory)
    again, again_downloader = _network()
    second = _redhat(_sync(con, directory, again, again_downloader, now=_T2))
    assert not second.changed
    assert second.snapshot == first.snapshot
    assert _stored_files(directory) == before
    assert not again_downloader.calls  # seeded once
    assert _redhat_urls(again) == [redhat_csaf.CHANGES_URL]


def test_stored_bytes_depend_only_on_the_content(con, directory):
    fetcher, downloader = _network()
    result = _redhat(_sync(con, directory, fetcher, downloader))
    data = feed_service.load_redhat(con, directory)
    assert (
        result.snapshot.content_sha256
        == hashlib.sha256(
            redhat_csaf.encode_manifest(
                redhat_csaf.Manifest(data.files, data.no_record, _AS_OF)
            )
        ).hexdigest()
    )
    for path in (directory / "redhat_csaf" / "files").iterdir():
        assert path.read_bytes()[4:8] == b"\0\0\0\0"  # gzip mtime is zero


def test_every_red_hat_request_is_paced_including_the_seed(con, directory):
    fetcher, downloader = _network()
    pauses = []
    _sync(con, directory, fetcher, downloader, sleep=pauses.append)
    requests = len(_redhat_urls(fetcher)) + len(downloader.calls)
    assert requests == 4  # latest, checksum, archive, changes.csv
    assert pauses == [redhat_csaf.REQUEST_DELAY_SECONDS] * (requests - 1)


# --- mirror of changes.csv -------------------------------------------------


def _seeded(con, directory):
    fetcher, downloader = _network()
    _sync(con, directory, fetcher, downloader)


def test_every_listed_change_is_fetched_in_time_order_with_a_pause(
    con, directory
):
    _seeded(con, directory)
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001", "CVE-2099-30002", "CVE-2099-20001"}
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30002", "2099-01-03T00:00:00+00:00"),
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"),
        _row("CVE-2099-20001", "2099-01-04T00:00:00+00:00"),
        _row("CVE-2099-20002", "2098-12-31T00:00:00+00:00"),  # before as_of
    )
    pauses = []
    result = _redhat(
        _sync(con, directory, fetcher, downloader, now=_T2, sleep=pauses.append)
    )
    assert [u.rsplit("/", 1)[1] for u in fetcher.urls if "/2099/" in u] == [
        "cve-2099-30001.json",
        "cve-2099-30002.json",
        "cve-2099-20001.json",
    ]
    # One pause before every request but the first: changes.csv, 3 files.
    assert pauses == [redhat_csaf.REQUEST_DELAY_SECONDS] * 3
    assert not downloader.calls
    assert result.changed and result.record_count == len(_ARCHIVED) + 2
    data = feed_service.load_redhat(con, directory)
    assert {"CVE-2099-30001", "CVE-2099-30002"} <= set(data.files)
    manifest = redhat_csaf.parse_manifest(
        (directory / data.snapshot.local_path).read_bytes()
    )
    assert manifest.as_of == datetime.datetime(
        2099, 1, 4, tzinfo=datetime.timezone.utc
    )


def test_after_a_mirror_the_same_changes_are_not_fetched_again(con, directory):
    _seeded(con, directory)
    rows = _changes(_row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"))
    first, first_downloader = _network()
    first.vex_cves = {"CVE-2099-30001"}
    first.overrides["changes.csv"] = rows
    _sync(con, directory, first, first_downloader, now=_T2)
    again, again_downloader = _network()
    again.overrides["changes.csv"] = rows
    result = _redhat(_sync(con, directory, again, again_downloader, now=_T2))
    assert not result.changed
    assert [u for u in again.urls if "/2099/" in u] == []


def test_a_changed_file_gives_a_new_snapshot_and_keeps_the_old(con, directory):
    _seeded(con, directory)
    old = feed_service.load_redhat(con, directory)
    fetcher, downloader = _network()
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-20001", "2099-01-02T00:00:00+00:00")
    )
    fetcher.overrides["cve-2099-20001.json"] = feed_fakes.vex_for(
        "CVE-2099-20001"
    ).replace(b"libbar", b"libbaz")
    result = _redhat(_sync(con, directory, fetcher, downloader, now=_T2))
    new = feed_service.load_redhat(con, directory)
    assert result.changed and new.snapshot != old.snapshot
    assert new.files["CVE-2099-20001"] != old.files["CVE-2099-20001"]
    assert new.files["CVE-2099-20002"] == old.files["CVE-2099-20002"]
    assert len(_redhat_files(directory)) == len(_ARCHIVED) + 1
    assert snapshots.read_snapshot(directory, old.snapshot)


def test_a_listed_file_that_was_withdrawn_is_dropped(con, directory):
    _seeded(con, directory)
    fetcher, downloader = _network()
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-20003", "2099-01-02T00:00:00+00:00")
    )  # no vex_cves: the server answers 404
    result = _redhat(_sync(con, directory, fetcher, downloader, now=_T2))
    data = feed_service.load_redhat(con, directory)
    assert result.changed and "CVE-2099-20003" not in data.files
    assert len(data.files) == len(_ARCHIVED) - 1


# --- hostile input: clear error, nothing written -------------------------


def _assert_nothing_stored(con, directory):
    assert snapshots.latest_snapshot(con, _REDHAT) is None
    root = directory / "redhat_csaf"
    assert not list(root.rglob("*.gz")) if root.exists() else True
    assert not (root / "staging").exists()


def _good(cve_id="CVE-2099-20001"):
    return (feed_fakes.member_name(cve_id), feed_fakes.vex_for(cve_id))


def _bad_archives():
    good = feed_fakes.archive_for(_ARCHIVED)
    return {
        "bad_json_member": feed_fakes.build_archive(
            [_good(), ("2099/cve-2099-20002.json", b"{not json")]
        ),
        "member_for_another_cve": feed_fakes.build_archive(
            [("2099/cve-2099-20002.json", feed_fakes.vex_for("CVE-2099-20009"))]
        ),
        "path_traversal": feed_fakes.build_archive(
            [_good(), ("../2099/cve-2099-20002.json", b"{}")]
        ),
        "absolute_path": feed_fakes.build_archive([("/etc/cron.d/x", b"x")]),
        "symlink": feed_fakes.build_archive(
            [
                _good(),
                ("2099/cve-2099-20002.json", b"", tarfile.SYMTYPE, "/etc"),
            ]
        ),
        "hardlink": feed_fakes.build_archive(
            [_good(), ("2099/cve-2099-20002.json", b"", tarfile.LNKTYPE, "x")]
        ),
        "device": feed_fakes.build_archive(
            [("2099/cve-2099-20002.json", b"", tarfile.CHRTYPE, "")]
        ),
        "odd_name": feed_fakes.build_archive([("README", b"hello")]),
        "repeated_member": feed_fakes.build_archive([_good(), _good()]),
        "truncated": good[: len(good) // 2],
        "not_zstd": b"PK\x03\x04 this is a zip",
        "empty_file": b"",
    }


@pytest.mark.parametrize("kind", sorted(_bad_archives()))
def test_hostile_archive_gives_a_user_error_and_writes_nothing(
    con, directory, kind
):
    fetcher, downloader = _network(archive=_bad_archives()[kind])
    with pytest.raises(service_errors.UserError, match="redhat_csaf"):
        _sync(con, directory, fetcher, downloader)
    _assert_nothing_stored(con, directory)
    # Bad content is deleted, so the next run downloads it again.
    assert not list((directory / "redhat_csaf" / "download").iterdir())


def test_an_oversize_member_is_refused(con, directory, monkeypatch):
    monkeypatch.setattr(redhat_archive, "MAX_MEMBER_BYTES", 100)
    fetcher, downloader = _network()
    with pytest.raises(service_errors.UserError, match="too large"):
        _sync(con, directory, fetcher, downloader)
    _assert_nothing_stored(con, directory)


def test_a_decompression_bomb_is_refused(con, directory, monkeypatch):
    zeros = b"\0" * 3_000_000
    members = [
        (feed_fakes.member_name(f"CVE-2099-5000{n}"), zeros) for n in range(3)
    ]
    archive = feed_fakes.build_archive(members)
    assert len(archive) < 10_000  # tiny on the wire, 9 MB unpacked
    monkeypatch.setattr(redhat_archive, "MAX_UNPACKED_BYTES", 1_000_000)
    fetcher, downloader = _network(archive=archive)
    with pytest.raises(service_errors.UserError, match="too large"):
        _sync(con, directory, fetcher, downloader)
    _assert_nothing_stored(con, directory)


def test_too_many_entries_are_refused(con, directory, monkeypatch):
    monkeypatch.setattr(redhat_archive, "MAX_ENTRIES", 2)
    fetcher, downloader = _network()
    with pytest.raises(service_errors.UserError, match="too many entries"):
        _sync(con, directory, fetcher, downloader)
    _assert_nothing_stored(con, directory)


def test_a_download_that_fails_its_checksum_is_rejected_and_deleted(
    con, directory
):
    archive = feed_fakes.archive_for(_ARCHIVED)
    fetcher, _ = _network(archive=archive)
    downloader = feed_fakes.Downloader(archive[:-1] + b"X")  # tampered
    with pytest.raises(service_errors.UserError, match="checksum"):
        _sync(con, directory, fetcher, downloader)
    _assert_nothing_stored(con, directory)
    assert not list((directory / "redhat_csaf" / "download").iterdir())


@pytest.mark.parametrize(
    "body",
    [b"", b"nothing useful", b"abc  other.tar.zst", b"\xff\xfe"],
)
def test_a_bad_checksum_file_is_a_user_error(con, directory, body):
    fetcher, downloader = _network()
    fetcher.overrides[".sha256"] = body
    with pytest.raises(service_errors.UserError, match="checksum"):
        _sync(con, directory, fetcher, downloader)
    assert not downloader.calls
    _assert_nothing_stored(con, directory)


@pytest.mark.parametrize(
    "body", [b"", b"../../etc/passwd", b"csaf_vex_2099-13-45.tar.zst", b"\xff"]
)
def test_a_bad_archive_name_is_a_user_error(con, directory, body):
    fetcher, downloader = _network()
    fetcher.overrides["archive_latest.txt"] = body
    with pytest.raises(service_errors.UserError, match="redhat_csaf"):
        _sync(con, directory, fetcher, downloader)
    assert not downloader.calls
    _assert_nothing_stored(con, directory)


def test_a_failed_first_change_keeps_the_old_snapshot_and_files(con, directory):
    _seeded(con, directory)
    before = _stored_files(directory)
    old = snapshots.latest_snapshot(con, _REDHAT)
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001"}
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"),
    )
    fetcher.overrides["cve-2099-30001.json"] = b"{bad"
    with pytest.raises(service_errors.UserError, match="redhat_csaf"):
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert snapshots.latest_snapshot(con, _REDHAT) == old
    assert _stored_files(directory) == before


def _as_of(con, directory):
    data = feed_service.load_redhat(con, directory)
    return (
        data,
        redhat_csaf.parse_manifest(
            (directory / data.snapshot.local_path).read_bytes()
        ).as_of,
    )


def test_a_failed_change_keeps_the_good_files_and_resumes_after_them(
    con, directory
):
    _seeded(con, directory)
    changes = _changes(
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"),
        _row("CVE-2099-30002", "2099-01-03T00:00:00+00:00"),
        _row("CVE-2099-30003", "2099-01-04T00:00:00+00:00"),
    )
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001", "CVE-2099-30002", "CVE-2099-30003"}
    fetcher.overrides["changes.csv"] = changes
    fetcher.overrides["cve-2099-30002.json"] = b"{bad"
    with pytest.raises(service_errors.UserError, match="kept"):
        _sync(con, directory, fetcher, downloader, now=_T2)
    data, as_of = _as_of(con, directory)
    assert "CVE-2099-30001" in data.files
    assert not {"CVE-2099-30002", "CVE-2099-30003"} & set(data.files)
    assert as_of == datetime.datetime(2099, 1, 2, tzinfo=datetime.timezone.utc)
    assert not (directory / "redhat_csaf" / "staging").exists()
    # The next run fetches the failed file and the one after it, not more.
    again, again_downloader = _network()
    again.vex_cves = {"CVE-2099-30001", "CVE-2099-30002", "CVE-2099-30003"}
    again.overrides["changes.csv"] = changes
    _sync(con, directory, again, again_downloader, now=_T2)
    assert [u.rsplit("/", 1)[1] for u in again.urls if "/2099/" in u] == [
        "cve-2099-30002.json",
        "cve-2099-30003.json",
    ]
    data, as_of = _as_of(con, directory)
    assert {"CVE-2099-30001", "CVE-2099-30002", "CVE-2099-30003"} <= set(
        data.files
    )
    assert as_of == datetime.datetime(2099, 1, 4, tzinfo=datetime.timezone.utc)


def test_a_failure_at_the_same_time_as_a_good_file_is_fetched_again(
    con, directory
):
    _seeded(con, directory)
    when = "2099-01-02T00:00:00+00:00"
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001", "CVE-2099-30002"}
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30001", "2099-01-01T00:00:00+00:00"),
        _row("CVE-2099-30002", when),
        _row("CVE-2099-30003", when),
    )
    fetcher.overrides["cve-2099-30003.json"] = b"{bad"
    with pytest.raises(service_errors.UserError, match="kept"):
        _sync(con, directory, fetcher, downloader, now=_T2)
    _, as_of = _as_of(con, directory)
    # Not the shared time, or the failed file would never be listed again.
    assert as_of == datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc)


def test_a_failed_change_after_the_seed_keeps_the_seed(con, directory):
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001"}
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"),
    )
    fetcher.overrides["cve-2099-30001.json"] = b"{bad"
    with pytest.raises(service_errors.UserError, match="kept"):
        _sync(con, directory, fetcher, downloader)
    data, as_of = _as_of(con, directory)
    assert set(data.files) == set(_ARCHIVED)
    assert as_of is not None and len(downloader.calls) == 1
    again, again_downloader = _network()
    _sync(con, directory, again, again_downloader, now=_T2)
    assert not again_downloader.calls  # No second 400 MB download.


@pytest.mark.parametrize(
    "override",
    [
        b'"../../etc/passwd","2099-01-02T00:00:00+00:00"\n',
        b'"2099/cve-2099-30001.json","yesterday"\n',
        feed_errors.FetchError("response exceeds 16777216 bytes"),
        feed_errors.FetchError("redirect to another host refused"),
    ],
)
def test_a_hostile_changes_list_stores_nothing(con, directory, override):
    _seeded(con, directory)
    before = _stored_files(directory)
    fetcher, downloader = _network()
    fetcher.overrides["changes.csv"] = override
    with pytest.raises(service_errors.UserError, match="redhat_csaf"):
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert _stored_files(directory) == before


def test_the_per_sync_size_cap_stops_a_mirror(con, directory, monkeypatch):
    _seeded(con, directory)
    before = _stored_files(directory)
    monkeypatch.setattr(redhat_csaf, "MAX_SYNC_BYTES", 1000)
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001"}
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00")
    )
    with pytest.raises(service_errors.UserError, match="total size"):
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert _stored_files(directory) == before


# --- resumable download ----------------------------------------------------


def test_an_interrupted_seed_continues_instead_of_starting_over(con, directory):
    archive = feed_fakes.archive_for(_ARCHIVED)
    fetcher, _ = _network(archive=archive)
    downloader = feed_fakes.Downloader(archive, stop_after=40)
    with pytest.raises(service_errors.UserError, match="request failed"):
        _sync(con, directory, fetcher, downloader)
    partial = list((directory / "redhat_csaf" / "download").iterdir())
    assert len(partial) == 1 and partial[0].stat().st_size == 40
    assert snapshots.latest_snapshot(con, _REDHAT) is None
    result = _redhat(_sync(con, directory, fetcher, downloader))
    assert [offset for _, offset, _ in downloader.calls] == [0, 40]
    assert result.record_count == len(_ARCHIVED)


# --- opt-in and offline ------------------------------------------------------


def _forbidden(url, max_bytes):
    raise AssertionError(f"network used: {url} {max_bytes}")


def _forbidden_download(url, destination, max_bytes):
    raise AssertionError(f"download used: {url} {destination} {max_bytes}")


def test_offline_with_the_mirror_on_requests_nothing_and_uses_the_snapshot(
    con, directory
):
    _seeded(con, directory)
    results = feed_service.sync_feeds(
        con,
        directory,
        now=_T2,
        offline=True,
        redhat_mirror_enabled=True,
        fetcher=_forbidden,
        downloader=_forbidden_download,
        sleep=_no_sleep,
    )
    assert not any(r.changed for r in results)
    assert _redhat(results).record_count == len(_ARCHIVED)


@pytest.mark.parametrize(
    "feed", [enums.FeedName.ENDOFLIFE, enums.FeedName.REDHAT_CSAF]
)
def test_offline_names_the_missing_feed_and_never_fetches(con, directory, feed):
    _seeded(con, directory)
    con.execute("DELETE FROM feed_snapshots WHERE feed_name = ?", [feed.value])
    with pytest.raises(feed_service.MissingSnapshotError, match=feed.value):
        feed_service.sync_feeds(
            con,
            directory,
            now=_T2,
            offline=True,
            fetcher=_forbidden,
            downloader=_forbidden_download,
        )


def test_offline_with_no_snapshots_at_all_never_fetches(con, directory):
    with pytest.raises(feed_service.MissingSnapshotError, match="cisa_kev"):
        feed_service.sync_feeds(
            con,
            directory,
            now=_T1,
            offline=True,
            fetcher=_forbidden,
            downloader=_forbidden_download,
        )


@pytest.mark.parametrize(
    "feed", [enums.FeedName.ENDOFLIFE, enums.FeedName.REDHAT_CSAF]
)
def test_load_feeds_without_this_snapshot_says_to_sync(con, directory, feed):
    _seeded(con, directory)
    con.execute("DELETE FROM feed_snapshots WHERE feed_name = ?", [feed.value])
    with pytest.raises(feed_service.MissingSnapshotError) as caught:
        feed_service.load_feeds(con, directory)
    assert feed.value in str(caught.value) and "sync-feeds" in str(caught.value)


def test_load_feeds_reads_stored_files_without_the_network(con, directory):
    _seeded(con, directory)
    loaded = feed_service.load_feeds(con, directory)
    assert len(loaded.snapshot_ids) == 6
    assert set(loaded.endoflife.releases) == {"7", "8", "9"}
    assert loaded.redhat.document("CVE-2099-20001") is not None


def test_load_endoflife_detects_a_corrupt_file(con, directory):
    _seeded(con, directory)
    snapshot = snapshots.latest_snapshot(con, enums.FeedName.ENDOFLIFE)
    (directory / snapshot.local_path).write_bytes(b"[]")
    with pytest.raises(service_errors.UserError):
        feed_service.load_endoflife(con, directory)


def test_invalid_endoflife_download_stores_nothing(con, directory):
    fetcher, downloader = _network()
    fetcher.overrides["endoflife.date"] = b'[{"cycle": "8", "eol": true}]'
    with pytest.raises(service_errors.UserError, match="endoflife"):
        _sync(con, directory, fetcher, downloader)
    assert snapshots.latest_snapshot(con, enums.FeedName.ENDOFLIFE) is None


# --- manifests written by earlier versions -------------------

_OLD_FORMS = {
    "pr12": lambda sha: b'{"cves":{"CVE-2099-10001":"' + sha + b'"}}',
    "pr13_empty": lambda sha: b'{"cves":{}}',
    "pr13_with_404": lambda sha: (
        b'{"cves":{"CVE-2099-10001":"' + sha + b'"},'
        b'"no_record":{"CVE-2099-10002":"2026-11-24"}}'
    ),
}


def _write_old_manifest(con, directory, form):
    raw = feed_fakes.vex_for("CVE-2099-10001")
    digest = snapshots.sha256_hex(raw)
    snapshots.write_blob(directory, _REDHAT, digest, redhat_csaf.compress(raw))
    snapshots.write_snapshot(
        con,
        directory,
        _REDHAT,
        _OLD_FORMS[form](digest.encode()),
        fetched_at=_T1,
        extension="json",
    )


@pytest.mark.parametrize("form", sorted(_OLD_FORMS))
def test_old_manifests_still_work_offline_off_and_on(con, directory, form):
    fetcher, downloader = _network()
    _sync(con, directory, fetcher, downloader, redhat_mirror_enabled=False)
    con.execute("DELETE FROM feed_snapshots WHERE feed_name = 'redhat_csaf'")
    _write_old_manifest(con, directory, form)
    data = feed_service.load_redhat(con, directory)
    assert data.snapshot.snapshot_id.startswith("redhat_csaf-")
    held = len(data.files)
    # Offline: reads it, no request.
    offline = feed_service.sync_feeds(
        con,
        directory,
        now=_T2,
        offline=True,
        fetcher=_forbidden,
        downloader=_forbidden_download,
    )
    assert _redhat(offline).record_count == held
    # Off: keeps it, no new snapshot, no request.
    kept = _redhat(
        _sync(
            con,
            directory,
            fetcher,
            downloader,
            now=_T2,
            redhat_mirror_enabled=False,
        )
    )
    assert not kept.changed and not downloader.calls
    assert evaluate_service.evaluate(
        con, directory, now=_T2, run_id="run-old"
    ).rows
    # On: it has no `as_of`, so it is seeded from the archive and goes on.
    on = _redhat(_sync(con, directory, fetcher, downloader, now=_T2))
    assert on.changed and len(downloader.calls) == 1
    assert set(feed_service.load_redhat(con, directory).files) >= set(_ARCHIVED)


# --- reading stored files is not trusted either ------------------------------


def _first_blob(con, directory):
    _seeded(con, directory)
    data = feed_service.load_redhat(con, directory)
    digest = data.files["CVE-2099-20001"]
    return data, directory / "redhat_csaf" / "files" / f"{digest}.gz"


def test_a_missing_stored_file_is_a_user_error(con, directory):
    data, path = _first_blob(con, directory)
    path.unlink()
    with pytest.raises(service_errors.UserError, match="missing"):
        data.document("CVE-2099-20001")


def test_an_altered_stored_file_fails_the_hash_check(con, directory):
    data, path = _first_blob(con, directory)
    path.write_bytes(
        redhat_csaf.compress(feed_fakes.vex_for("CVE-2099-20001") + b" ")
    )
    with pytest.raises(service_errors.UserError, match="hash"):
        data.document("CVE-2099-20001")


def test_a_stored_decompression_bomb_is_refused(con, directory, monkeypatch):
    data, path = _first_blob(con, directory)
    path.write_bytes(gzip.compress(b"\0" * 5_000_000, mtime=0))
    monkeypatch.setattr(redhat_csaf, "MAX_BYTES", 1000)
    with pytest.raises(service_errors.UserError, match="too large"):
        data.document("CVE-2099-20001")


def test_a_tampered_manifest_is_a_user_error(con, directory):
    _seeded(con, directory)
    snapshot = snapshots.latest_snapshot(con, _REDHAT)
    (directory / snapshot.local_path).write_bytes(b'{"cves":{"x":"y"}}')
    with pytest.raises(service_errors.UserError):
        feed_service.load_redhat(con, directory)


# --- what a stopped mirror keeps, names and cleans up ----------------


def test_a_seed_is_kept_when_changes_csv_cannot_be_fetched(con, directory):
    """The seed is one large download: a later failure must not discard it."""
    fetcher, downloader = _network()
    fetcher.overrides["changes.csv"] = feed_errors.FetchError("unreachable")
    with pytest.raises(service_errors.UserError, match="kept"):
        _sync(con, directory, fetcher, downloader)
    data, as_of = _as_of(con, directory)
    assert set(_ARCHIVED) == set(data.files)
    assert as_of == _AS_OF  # The seed's own date.
    assert len(_redhat_files(directory)) == len(_ARCHIVED)
    # The next run does not download the archive again.
    again, again_downloader = _network()
    _sync(con, directory, again, again_downloader, now=_T2)
    assert not again_downloader.calls
    assert _redhat_urls(again) == [redhat_csaf.CHANGES_URL]


def test_a_seed_is_kept_when_changes_csv_is_not_valid(con, directory):
    fetcher, downloader = _network()
    fetcher.overrides["changes.csv"] = b"not,a,valid row\n"
    with pytest.raises(service_errors.UserError, match="kept"):
        _sync(con, directory, fetcher, downloader)
    data, as_of = _as_of(con, directory)
    assert set(_ARCHIVED) == set(data.files) and as_of == _AS_OF


def test_a_failed_changes_csv_without_a_seed_stores_nothing(con, directory):
    fetcher, downloader = _network()
    fetcher.overrides["latest"] = feed_errors.FetchError("unreachable")
    with pytest.raises(service_errors.UserError):
        _sync(con, directory, fetcher, downloader)
    _assert_nothing_stored(con, directory)


def test_a_failed_changes_csv_on_a_seeded_database_changes_nothing(
    con, directory
):
    _seeded(con, directory)
    before = _stored_files(directory)
    fetcher, downloader = _network()
    fetcher.overrides["changes.csv"] = feed_errors.FetchError("unreachable")
    with pytest.raises(service_errors.UserError, match="redhat_csaf"):
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert _stored_files(directory) == before


def test_a_failing_change_file_names_its_cve_id(con, directory):
    _seeded(con, directory)
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001", "CVE-2099-30002"}
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"),
        _row("CVE-2099-30002", "2099-01-03T00:00:00+00:00"),
    )
    fetcher.overrides["cve-2099-30002.json"] = b"{bad"
    with pytest.raises(service_errors.UserError) as caught:
        _sync(con, directory, fetcher, downloader, now=_T2)
    message = str(caught.value)
    assert message.startswith("redhat_csaf: CVE-2099-30002: ")
    assert "CVE-2099-30001" not in message  # Only the one that failed.
    assert "bad" not in message  # Never the file's content.


def test_the_first_failing_change_file_is_named_too(con, directory):
    _seeded(con, directory)
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001"}
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"),
    )
    fetcher.overrides["cve-2099-30001.json"] = b"{bad"
    with pytest.raises(service_errors.UserError) as caught:
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert str(caught.value).startswith("redhat_csaf: CVE-2099-30001: ")


def _blob(directory, name):
    path = directory / "redhat_csaf" / "files" / name
    path.write_bytes(b"unreferenced")
    return path


def test_files_no_manifest_lists_are_removed_by_the_next_mirror_run(
    con, directory
):
    _seeded(con, directory)
    kept = _redhat_files(directory)
    stray = _blob(directory, "a" * 64 + ".gz")
    other = _blob(directory, "not-a-hash.gz")  # Not a stored file's name.
    fetcher, downloader = _network()
    _sync(con, directory, fetcher, downloader, now=_T2)
    assert not stray.exists()
    assert other.exists()  # Only files named by a hash are touched.
    assert _redhat_files(directory) == sorted(kept + [other])


def test_the_cleanup_does_not_follow_a_linked_files_folder(
    con, directory, tmp_path, caplog
):
    _seeded(con, directory)
    files = directory / "redhat_csaf" / "files"
    elsewhere = tmp_path / "elsewhere"
    os.replace(files, elsewhere)
    files.symlink_to(elsewhere, target_is_directory=True)
    outside = elsewhere / ("c" * 64 + ".gz")
    outside.write_bytes(b"not ours")
    fetcher, downloader = _network()
    with caplog.at_level(logging.WARNING, logger="patchtrain.store.snapshots"):
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert outside.read_bytes() == b"not ours"
    assert caplog.messages == [
        "redhat_csaf: the files folder is a symbolic link;"
        " files in it are not touched"
    ]


_LINKED_STAGING = (
    "redhat_csaf: the staging folder is a symbolic link; nothing was stored."
    " Remove the link and sync again"
)


def test_download_path_refuses_a_linked_feed_folder_and_creates_nothing(
    tmp_path,
):
    feed = enums.FeedName.REDHAT_CSAF
    empty = tmp_path / "elsewhere-empty"
    empty.mkdir()
    os.chmod(empty, 0o755)
    (tmp_path / "root").mkdir()
    root = tmp_path / "root"
    (root / "redhat_csaf").symlink_to(empty, target_is_directory=True)
    with pytest.raises(snapshots.LinkedFolderError) as raised:
        snapshots.download_path(root, feed, "csaf_vex_2026-11-22.tar.zst")
    assert str(raised.value) == _LINKED_FEED
    assert not any(empty.iterdir())  # No `download` folder made there.
    assert empty.stat().st_mode & 0o777 == 0o755


def test_a_dangling_feed_folder_link_is_refused_and_left_alone(tmp_path):
    feed = enums.FeedName.REDHAT_CSAF
    root = tmp_path / "root"
    root.mkdir()
    (root / "redhat_csaf").symlink_to(tmp_path / "nowhere")
    with pytest.raises(snapshots.LinkedFolderError) as raised:
        snapshots.download_path(root, feed, "csaf_vex_2026-11-22.tar.zst")
    assert str(raised.value) == _LINKED_FEED
    assert not (tmp_path / "nowhere").exists()
    assert (root / "redhat_csaf").is_symlink()


def test_a_file_where_a_folder_belongs_is_not_called_a_link(tmp_path):
    feed = enums.FeedName.REDHAT_CSAF
    (tmp_path / "redhat_csaf").mkdir()
    (tmp_path / "redhat_csaf" / "staging").write_bytes(b"a file")
    (tmp_path / "redhat_csaf" / "download").write_bytes(b"a file")
    with pytest.raises(snapshots.LinkedFolderError) as raised:
        snapshots.write_blob(tmp_path, feed, "e" * 64, b"x", staged=True)
    assert str(raised.value) == (
        "redhat_csaf: the staging folder is not a folder; nothing was"
        " stored. Remove it and sync again"
    )
    with pytest.raises(snapshots.LinkedFolderError) as downloading:
        snapshots.download_path(tmp_path, feed, "csaf_vex_2026-11-22.tar.zst")
    assert str(downloading.value) == (
        "redhat_csaf: the download folder is not a folder; nothing was"
        " stored. Remove it and sync again"
    )
    assert (tmp_path / "redhat_csaf" / "download").read_bytes() == b"a file"


def test_a_linked_staging_folder_stops_the_sync_and_stores_nothing(
    con, directory, tmp_path
):
    feed = directory / "redhat_csaf"
    feed.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    kept = elsewhere / ("d" * 64 + ".gz")
    kept.write_bytes(b"not ours")
    (feed / "staging").symlink_to(elsewhere, target_is_directory=True)
    fetcher, downloader = _network()
    with pytest.raises(service_errors.UserError) as raised:
        _sync(con, directory, fetcher, downloader)
    assert str(raised.value) == _LINKED_STAGING
    assert snapshots.latest_snapshot(con, _REDHAT) is None
    assert sorted(p.name for p in elsewhere.iterdir()) == [kept.name]
    assert kept.read_bytes() == b"not ours"
    assert (feed / "staging").is_symlink()  # The link itself is kept too.
    assert not (feed / "files").exists()


def test_a_linked_staging_folder_keeps_the_last_good_snapshot(
    con, directory, tmp_path
):
    _seeded(con, directory)
    before = _stored_files(directory)
    old = snapshots.latest_snapshot(con, _REDHAT)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    staging = directory / "redhat_csaf" / "staging"
    staging.symlink_to(elsewhere, target_is_directory=True)
    fetcher, downloader = _network()
    fetcher.vex_cves = {"CVE-2099-30001"}
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"),
    )
    with pytest.raises(service_errors.UserError) as raised:
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert str(raised.value) == _LINKED_STAGING
    assert snapshots.latest_snapshot(con, _REDHAT) == old
    assert _stored_files(directory) == before
    assert not list(elsewhere.iterdir())


def test_commit_and_discard_leave_a_linked_staging_folder_alone(tmp_path):
    feed = enums.FeedName.REDHAT_CSAF
    (tmp_path / "redhat_csaf").mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    kept = elsewhere / ("d" * 64 + ".gz")
    kept.write_bytes(b"not ours")
    staging = tmp_path / "redhat_csaf" / "staging"
    staging.symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(snapshots.LinkedFolderError) as raised:
        snapshots.commit_staged(tmp_path, feed)
    assert str(raised.value) == _LINKED_STAGING
    with pytest.raises(snapshots.LinkedFolderError):
        snapshots.write_blob(tmp_path, feed, "e" * 64, b"x", staged=True)
    snapshots.discard_staged(tmp_path, feed)
    assert sorted(p.name for p in elsewhere.iterdir()) == [kept.name]
    assert kept.read_bytes() == b"not ours"
    assert staging.is_symlink()
    assert not (tmp_path / "redhat_csaf" / "files").exists()


def test_a_linked_files_folder_keeps_its_mode(tmp_path):
    feed = enums.FeedName.REDHAT_CSAF
    (tmp_path / "redhat_csaf").mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.chmod(elsewhere, 0o755)
    files = tmp_path / "redhat_csaf" / "files"
    files.symlink_to(elsewhere, target_is_directory=True)
    snapshots.write_blob(tmp_path, feed, "e" * 64, b"x")
    assert elsewhere.stat().st_mode & 0o777 == 0o755
    snapshots.write_blob(tmp_path, feed, "f" * 64, b"y", staged=True)
    snapshots.commit_staged(tmp_path, feed)
    assert elsewhere.stat().st_mode & 0o777 == 0o755
    assert sorted(p.name for p in elsewhere.iterdir()) == [
        "e" * 64 + ".gz",
        "f" * 64 + ".gz",
    ]


def test_a_linked_download_folder_is_refused_and_keeps_its_files(tmp_path):
    feed = enums.FeedName.REDHAT_CSAF
    (tmp_path / "redhat_csaf").mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.chmod(elsewhere, 0o755)
    kept = elsewhere / "csaf_vex_2026-11-01.tar.zst"
    kept.write_bytes(b"not ours")
    folder = tmp_path / "redhat_csaf" / "download"
    folder.symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(snapshots.LinkedFolderError) as raised:
        snapshots.download_path(tmp_path, feed, "csaf_vex_2026-11-22.tar.zst")
    assert str(raised.value) == (
        "redhat_csaf: the download folder is a symbolic link; nothing was"
        " stored. Remove the link and sync again"
    )
    assert [p.name for p in elsewhere.iterdir()] == [kept.name]
    assert kept.read_bytes() == b"not ours"
    assert elsewhere.stat().st_mode & 0o777 == 0o755  # Mode left alone too.


# --- a linked feed folder, a linked root, a swap mid-step ---------

_LINKED_FEED = (
    "redhat_csaf: the redhat_csaf folder is a symbolic link; nothing was"
    " stored. Remove the link and sync again"
)


def _link_feed_folder(directory, tmp_path):
    """Moves the feed's own folder away and links its name to it."""
    feed = directory / "redhat_csaf"
    elsewhere = tmp_path / "elsewhere-feed"
    os.replace(feed, elsewhere)
    feed.symlink_to(elsewhere, target_is_directory=True)
    return elsewhere


def test_a_linked_feed_folder_stops_the_mirror_and_deletes_nothing(
    con, directory, tmp_path
):
    _seeded(con, directory)
    old = snapshots.latest_snapshot(con, _REDHAT)
    elsewhere = _link_feed_folder(directory, tmp_path)
    stray = elsewhere / "files" / ("c" * 64 + ".gz")
    stray.write_bytes(b"not ours")
    before = sorted(p.name for p in (elsewhere / "files").iterdir())
    fetcher, downloader = _network()
    with pytest.raises(service_errors.UserError) as raised:
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert str(raised.value) == _LINKED_FEED
    assert snapshots.latest_snapshot(con, _REDHAT) == old
    assert sorted(p.name for p in (elsewhere / "files").iterdir()) == before
    assert stray.read_bytes() == b"not ours"


@pytest.mark.parametrize("with_download_folder", [False, True])
def test_a_linked_feed_folder_stops_the_first_sync_before_any_download(
    con, directory, tmp_path, with_download_folder
):
    elsewhere = tmp_path / "elsewhere-feed"
    elsewhere.mkdir()
    os.chmod(elsewhere, 0o755)
    if with_download_folder:
        (elsewhere / "download").mkdir()
    directory.mkdir()
    (directory / "redhat_csaf").symlink_to(elsewhere, target_is_directory=True)
    before = sorted(p.name for p in elsewhere.rglob("*"))
    fetcher, downloader = _network()
    with pytest.raises(service_errors.UserError) as raised:
        _sync(con, directory, fetcher, downloader)
    assert str(raised.value) == _LINKED_FEED
    assert not downloader.calls
    assert sorted(p.name for p in elsewhere.rglob("*")) == before
    assert snapshots.latest_snapshot(con, _REDHAT) is None


def test_a_download_folder_that_is_a_file_stops_the_sync_before_a_download(
    con, directory
):
    (directory / "redhat_csaf").mkdir(parents=True)
    (directory / "redhat_csaf" / "download").write_bytes(b"a file")
    fetcher, downloader = _network()
    with pytest.raises(service_errors.UserError) as raised:
        _sync(con, directory, fetcher, downloader)
    assert str(raised.value) == (
        "redhat_csaf: the download folder is not a folder; nothing was"
        " stored. Remove it and sync again"
    )
    assert not downloader.calls
    assert (directory / "redhat_csaf" / "download").read_bytes() == b"a file"


def test_the_steps_leave_a_linked_feed_folder_alone(tmp_path, caplog):
    feed = enums.FeedName.REDHAT_CSAF
    elsewhere = tmp_path / "elsewhere-feed"
    for name in ("files", "download", "staging"):
        (elsewhere / name).mkdir(parents=True)
    os.chmod(elsewhere, 0o755)
    stray = elsewhere / "files" / ("c" * 64 + ".gz")
    stray.write_bytes(b"not ours")
    old_download = elsewhere / "download" / "csaf_vex_2026-11-01.tar.zst"
    old_download.write_bytes(b"not ours")
    staged = elsewhere / "staging" / ("d" * 64 + ".gz")
    staged.write_bytes(b"not ours")
    (tmp_path / "redhat_csaf").symlink_to(elsewhere, target_is_directory=True)
    with caplog.at_level(logging.WARNING, logger="patchtrain.store.snapshots"):
        assert snapshots.remove_unreferenced_blobs(tmp_path, feed, ()) == 0
    with pytest.raises(snapshots.LinkedFolderError) as downloading:
        snapshots.download_path(tmp_path, feed, "csaf_vex_2026-11-22.tar.zst")
    assert str(downloading.value) == _LINKED_FEED
    with pytest.raises(snapshots.LinkedFolderError) as raised:
        snapshots.commit_staged(tmp_path, feed)
    assert str(raised.value) == _LINKED_FEED
    with pytest.raises(snapshots.LinkedFolderError):
        snapshots.write_blob(tmp_path, feed, "e" * 64, b"x", staged=True)
    snapshots.discard_staged(tmp_path, feed)
    for path in (stray, old_download, staged):
        assert path.read_bytes() == b"not ours"
    assert elsewhere.stat().st_mode & 0o777 == 0o755  # Not made private.
    assert caplog.messages == [
        "redhat_csaf: the redhat_csaf folder is a symbolic link;"
        " files in it are not touched"
    ]


def test_a_linked_snapshot_root_is_where_snapshots_live(con, tmp_path, caplog):
    """The root is the user's choice of location (V1B-D46)."""
    real = tmp_path / "other-disk"
    real.mkdir()
    directory = tmp_path / "vr.duckdb.snapshots"
    directory.symlink_to(real, target_is_directory=True)
    _seeded(con, directory)
    stray = real / "redhat_csaf" / "files" / ("a" * 64 + ".gz")
    stray.write_bytes(b"unreferenced")
    fetcher, downloader = _network()
    with caplog.at_level(logging.WARNING, logger="patchtrain.store.snapshots"):
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert not stray.exists()  # Cleaned up as in any snapshot folder.
    assert caplog.messages == []
    assert real.stat().st_mode & 0o777 == 0o700
    assert feed_service.load_redhat(con, directory).files


def _swap_on_listing(monkeypatch, folder, elsewhere):
    """Swaps `folder` for a link to `elsewhere` once its handle is open."""
    moved = folder.with_name(folder.name + "-moved")
    listing = os.scandir

    def swapped(target):
        # Swaps on the first listing, by path or by handle, after any check.
        if not folder.is_symlink() and not moved.exists():
            os.replace(folder, moved)
            folder.symlink_to(elsewhere, target_is_directory=True)
        return listing(target)

    monkeypatch.setattr(snapshots.os, "scandir", swapped)
    return moved


def test_a_folder_swapped_for_a_link_mid_cleanup_is_not_followed(
    tmp_path, monkeypatch
):
    feed = enums.FeedName.REDHAT_CSAF
    name = "c" * 64 + ".gz"
    files = tmp_path / "redhat_csaf" / "files"
    files.mkdir(parents=True)
    (files / name).write_bytes(b"ours, unreferenced")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / name).write_bytes(b"not ours")
    moved = _swap_on_listing(monkeypatch, files, elsewhere)
    assert snapshots.remove_unreferenced_blobs(tmp_path, feed, ()) == 1
    assert (elsewhere / name).read_bytes() == b"not ours"
    assert not (moved / name).exists()  # The real folder was cleaned.


def test_a_download_folder_swapped_mid_cleanup_is_not_followed(
    tmp_path, monkeypatch
):
    feed = enums.FeedName.REDHAT_CSAF
    old = "csaf_vex_2026-11-01.tar.zst"
    folder = tmp_path / "redhat_csaf" / "download"
    folder.mkdir(parents=True)
    (folder / old).write_bytes(b"ours")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / old).write_bytes(b"not ours")
    moved = _swap_on_listing(monkeypatch, folder, elsewhere)
    snapshots.download_path(tmp_path, feed, "csaf_vex_2026-11-22.tar.zst")
    assert (elsewhere / old).read_bytes() == b"not ours"
    assert not (moved / old).exists()


def test_a_files_folder_swapped_mid_commit_is_not_followed(
    tmp_path, monkeypatch
):
    feed = enums.FeedName.REDHAT_CSAF
    name = "f" * 64 + ".gz"
    files = tmp_path / "redhat_csaf" / "files"
    files.mkdir(parents=True)
    snapshots.write_blob(tmp_path, feed, "f" * 64, b"staged", staged=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    moved = _swap_on_listing(monkeypatch, files, elsewhere)
    snapshots.commit_staged(tmp_path, feed)
    assert files.is_symlink()  # The swap did happen.
    assert not list(elsewhere.iterdir())
    assert sorted(p.name for p in moved.iterdir()) == [name]
    assert (moved / name).read_bytes() == b"staged"
    assert moved.stat().st_mode & 0o777 == 0o700
    assert not (tmp_path / "redhat_csaf" / "staging").exists()


def test_a_file_an_older_manifest_lists_is_kept(con, directory):
    """An older run must stay reproducible, so its files are not removed."""
    _seeded(con, directory)
    old_data = feed_service.load_redhat(con, directory)
    withdrawn = old_data.files["CVE-2099-20001"]
    fetcher, downloader = _network()
    fetcher.vex_cves = set()  # Listed in changes.csv, then withdrawn: a 404.
    fetcher.overrides["changes.csv"] = _changes(
        _row("CVE-2099-20001", "2099-01-02T00:00:00+00:00"),
    )
    _sync(con, directory, fetcher, downloader, now=_T2)
    newest = feed_service.load_redhat(con, directory)
    assert "CVE-2099-20001" not in newest.files  # No longer in the newest.
    blob = directory / "redhat_csaf" / "files" / f"{withdrawn}.gz"
    assert blob.exists()  # But the first snapshot's manifest still lists it.


def test_nothing_is_removed_when_a_stored_manifest_is_unreadable(
    con, directory
):
    _seeded(con, directory)
    stray = _blob(directory, "b" * 64 + ".gz")
    old = snapshots.latest_snapshot(con, _REDHAT)
    assert old is not None
    (directory / old.local_path).write_bytes(b"corrupt")
    fetcher, downloader = _network()
    # The corrupt newest manifest stops the sync before any cleanup runs.
    with pytest.raises(service_errors.UserError):
        _sync(con, directory, fetcher, downloader, now=_T2)
    assert stray.exists()


def test_a_run_without_the_mirror_removes_nothing(con, directory):
    _seeded(con, directory)
    stray = _blob(directory, "c" * 64 + ".gz")
    fetcher, downloader = _network()
    _sync(
        con,
        directory,
        fetcher,
        downloader,
        now=_T2,
        redhat_mirror_enabled=False,
    )
    assert stray.exists()
