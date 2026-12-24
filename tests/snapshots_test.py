"""Tests for snapshot storage and the feed sync service."""

import datetime
import gzip
import json
import os
import pathlib
import stat

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.services import errors as service_errors
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import snapshots

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "feeds"
_T1 = datetime.datetime(2026, 11, 24, 8, 0, 5, tzinfo=datetime.timezone.utc)
_T2 = _T1 + datetime.timedelta(days=1)
_KEV = enums.FeedName.CISA_KEV


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


@pytest.fixture(name="directory")
def _directory(tmp_path):
    return tmp_path / "vr.duckdb.snapshots"


def _kev_bytes(*cves):
    entries = [{"cveID": cve} for cve in cves]
    return json.dumps(
        {
            "catalogVersion": "v",
            "dateReleased": "d",
            "count": len(entries),
            "vulnerabilities": entries,
        }
    ).encode()


def _epss_bytes(rows="CVE-2099-10001,0.5,0.5\n", day="2099-01-01"):
    text = (
        f"#model_version:v1,score_date:{day}T00:00:00Z\n"
        "cve,epss,percentile\n" + rows
    )
    return gzip.compress(text.encode(), mtime=0)


class _FakeFetcher(feed_fakes.Fetcher):
    """The shared fake, with the KEV and EPSS bodies chosen by the test."""

    def __init__(self, kev, epss):
        super().__init__()
        self.overrides = {"known_exploited": kev, "epss": epss}


# --- store ---------------------------------------------------------------


def test_write_snapshot_stores_file_row_and_private_modes(con, directory):
    record, created = snapshots.write_snapshot(
        con, directory, _KEV, b"abc", fetched_at=_T1, extension="json"
    )
    assert created
    assert record.snapshot_id == "cisa_kev-20261124T080005Z"
    assert record.local_path == "cisa_kev/cisa_kev-20261124T080005Z.json"
    path = directory / record.local_path
    assert path.read_bytes() == b"abc"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert not list(path.parent.glob("*.part"))
    assert snapshots.latest_snapshot(con, _KEV) == record


def test_identical_content_is_not_stored_again(con, directory):
    first, _ = snapshots.write_snapshot(
        con, directory, _KEV, b"abc", fetched_at=_T1, extension="json"
    )
    second, created = snapshots.write_snapshot(
        con, directory, _KEV, b"abc", fetched_at=_T2, extension="json"
    )
    assert not created
    assert second == first
    assert len(list((directory / "cisa_kev").iterdir())) == 1


@pytest.mark.parametrize("damage", ["changed", "missing"])
def test_identical_content_replaces_a_damaged_newest_snapshot(
    con, directory, damage
):
    # A snapshot whose file fails its check is not reused.
    first, _ = snapshots.write_snapshot(
        con, directory, _KEV, b"abc", fetched_at=_T1, extension="json"
    )
    path = directory / first.local_path
    if damage == "changed":
        path.write_bytes(b"abd")
    else:
        path.unlink()
    second, created = snapshots.write_snapshot(
        con, directory, _KEV, b"abc", fetched_at=_T2, extension="json"
    )
    assert created
    assert second.snapshot_id != first.snapshot_id
    assert second.content_sha256 == first.content_sha256
    assert snapshots.read_snapshot(directory, second) == b"abc"
    assert snapshots.latest_snapshot(con, _KEV) == second


def test_changed_content_creates_a_new_snapshot_and_keeps_the_old(
    con, directory
):
    first, _ = snapshots.write_snapshot(
        con, directory, _KEV, b"abc", fetched_at=_T1, extension="json"
    )
    second, created = snapshots.write_snapshot(
        con, directory, _KEV, b"abcd", fetched_at=_T2, extension="json"
    )
    assert created and second.snapshot_id != first.snapshot_id
    assert snapshots.latest_snapshot(con, _KEV) == second
    assert snapshots.read_snapshot(directory, first) == b"abc"


def test_same_second_different_content_gets_a_suffix(con, directory):
    one, _ = snapshots.write_snapshot(
        con, directory, _KEV, b"1", fetched_at=_T1, extension="json"
    )
    two, _ = snapshots.write_snapshot(
        con, directory, _KEV, b"2", fetched_at=_T1, extension="json"
    )
    assert two.snapshot_id == one.snapshot_id + "-2"


def test_latest_snapshot_is_none_when_empty(con):
    assert snapshots.latest_snapshot(con, _KEV) is None


def test_read_snapshot_detects_tampering_and_loss(con, directory):
    record, _ = snapshots.write_snapshot(
        con, directory, _KEV, b"abc", fetched_at=_T1, extension="json"
    )
    path = directory / record.local_path
    path.write_bytes(b"tampered")
    with pytest.raises(snapshots.SnapshotCorruptError, match="hash"):
        snapshots.read_snapshot(directory, record)
    os.remove(path)
    with pytest.raises(snapshots.SnapshotCorruptError, match="missing"):
        snapshots.read_snapshot(directory, record)


# --- service -------------------------------------------------------------


def test_sync_stores_both_feeds(con, directory):
    fetcher = _FakeFetcher(_kev_bytes("CVE-2099-10001"), _epss_bytes())
    results = feed_service.sync_feeds(con, directory, now=_T1, fetcher=fetcher)
    assert [r.feed for r in results] == [
        enums.FeedName.CISA_KEV,
        enums.FeedName.FIRST_EPSS,
        enums.FeedName.ENDOFLIFE,
        enums.FeedName.ENDOFLIFE_NODEJS,
        enums.FeedName.ENDOFLIFE_JAVA_TEMURIN,
        enums.FeedName.ENDOFLIFE_JAVA_CORRETTO,
        enums.FeedName.ENDOFLIFE_JAVA_REDHAT,
        enums.FeedName.ENDOFLIFE_JAVA_ORACLE,
        enums.FeedName.ENDOFLIFE_DEBIAN,
        enums.FeedName.ENDOFLIFE_UBUNTU,
        enums.FeedName.ENDOFLIFE_ALPINE,
        enums.FeedName.REDHAT_CSAF,
        enums.FeedName.AMAZON_AL2,
        enums.FeedName.AMAZON_AL2023,
        enums.FeedName.DEBIAN_TRACKER,
        enums.FeedName.ALPINE_SECDB,
        enums.FeedName.UBUNTU_FOCAL,
        enums.FeedName.UBUNTU_JAMMY,
        enums.FeedName.UBUNTU_NOBLE,
    ]
    assert all(r.changed for r in results)
    assert [r.record_count for r in results] == [
        1,
        1,
        3,
        3,
        3,
        3,
        3,
        3,
        3,
        3,
        3,
        0,
        1,
        1,
        1,
        1,
        1,
        1,
        1,
    ]
    # KEV, EPSS, endoflife (RHEL, Node.js, four JDK and three OS lists), 3
    # per Amazon release, the Debian file, Alpine's index, `main` and
    # `community` (a 404, left out), and the Ubuntu 20.04, 22.04 and 24.04
    # files.
    assert len(fetcher.urls) == 24
    assert all(limit > 0 for _, limit in fetcher.calls)


def test_second_sync_with_same_content_reports_unchanged(con, directory):
    fetcher = _FakeFetcher(_kev_bytes("CVE-2099-10001"), _epss_bytes())
    feed_service.sync_feeds(con, directory, now=_T1, fetcher=fetcher)
    again = feed_service.sync_feeds(con, directory, now=_T2, fetcher=fetcher)
    assert not any(r.changed for r in again)


def _epss_urls(fetcher):
    return [url for url in fetcher.urls if "epss" in url]


def test_todays_epss_is_not_fetched_again(con, directory):
    """Once the stored scores are today's (UTC), a second sync the
    same day does not ask FIRST again, and says so."""
    today = _epss_bytes(day=_T1.date().isoformat())
    fetcher = _FakeFetcher(_kev_bytes("CVE-2099-10001"), today)
    first = feed_service.sync_feeds(con, directory, now=_T1, fetcher=fetcher)
    assert len(_epss_urls(fetcher)) == 1
    later = _T1 + datetime.timedelta(hours=15)  # 23:00 UTC, the same day.
    again = feed_service.sync_feeds(con, directory, now=later, fetcher=fetcher)
    assert len(_epss_urls(fetcher)) == 1  # Not asked again.
    (epss,) = [r for r in again if r.feed == enums.FeedName.FIRST_EPSS]
    assert epss.not_fetched and not epss.changed and epss.record_count == 1
    assert epss.snapshot == first[1].snapshot
    # KEV is still fetched every run.
    assert len([u for u in fetcher.urls if "known_exploited" in u]) == 2


@pytest.mark.parametrize(
    "stored_day, now",
    [
        # Yesterday's scores: today's may be out, so FIRST is asked.
        ("2026-11-23", _T1),
        # The next UTC day, even if it is still the same day elsewhere.
        ("2026-11-24", _T2.replace(hour=0, minute=0, second=1)),
        # The same instant written in another time zone is still 24 Nov UTC.
        (
            "2026-11-25",
            _T1.astimezone(
                datetime.timezone(datetime.timedelta(hours=11))
            ).replace(hour=1),
        ),
    ],
)
def test_epss_is_fetched_when_the_stored_scores_are_not_today(
    con, directory, stored_day, now
):
    fetcher = _FakeFetcher(
        _kev_bytes("CVE-2099-10001"), _epss_bytes(day=stored_day)
    )
    feed_service.sync_feeds(con, directory, now=_T1, fetcher=fetcher)
    again = feed_service.sync_feeds(con, directory, now=now, fetcher=fetcher)
    assert len(_epss_urls(fetcher)) == 2
    (epss,) = [r for r in again if r.feed == enums.FeedName.FIRST_EPSS]
    assert not epss.not_fetched


def test_a_damaged_stored_epss_file_is_fetched_again(con, directory):
    today = _epss_bytes(day=_T1.date().isoformat())
    fetcher = _FakeFetcher(_kev_bytes("CVE-2099-10001"), today)
    first = feed_service.sync_feeds(con, directory, now=_T1, fetcher=fetcher)
    (directory / first[1].snapshot.local_path).write_bytes(b"damaged")
    feed_service.sync_feeds(con, directory, now=_T1, fetcher=fetcher)
    assert len(_epss_urls(fetcher)) == 2


def test_invalid_download_is_not_stored(con, directory):
    fetcher = _FakeFetcher(b"not json", _epss_bytes())
    with pytest.raises(service_errors.UserError, match="cisa_kev"):
        feed_service.sync_feeds(con, directory, now=_T1, fetcher=fetcher)
    assert snapshots.latest_snapshot(con, _KEV) is None
    assert not directory.exists() or not list(directory.rglob("*.json"))


def test_offline_without_snapshots_fails_with_the_feed_name(con, directory):
    with pytest.raises(feed_service.MissingSnapshotError, match="cisa_kev"):
        feed_service.sync_feeds(con, directory, now=_T1, offline=True)


def test_offline_uses_existing_snapshots_and_never_fetches(con, directory):
    feed_service.sync_feeds(
        con,
        directory,
        now=_T1,
        fetcher=_FakeFetcher(_kev_bytes("CVE-2099-10001"), _epss_bytes()),
    )

    def forbidden(url, max_bytes):
        raise AssertionError("network used while offline")

    results = feed_service.sync_feeds(
        con, directory, now=_T2, offline=True, fetcher=forbidden
    )
    assert [r.record_count for r in results] == [
        1,
        1,
        3,
        3,
        3,
        3,
        3,
        3,
        3,
        3,
        3,
        0,
        1,
        1,
        1,
        1,
        1,
        1,
        1,
    ]
    assert not any(r.changed for r in results)


def test_load_feeds_returns_parsed_newest_snapshots(con, directory):
    feed_service.sync_feeds(
        con,
        directory,
        now=_T1,
        fetcher=_FakeFetcher(_kev_bytes("CVE-2099-10001"), _epss_bytes()),
    )
    loaded = feed_service.load_feeds(con, directory)
    assert loaded.kev.cve_ids == {"CVE-2099-10001"}
    assert loaded.epss.scores == {"CVE-2099-10001": 0.5}
    assert loaded.snapshot_ids == [
        loaded.kev_snapshot.snapshot_id,
        loaded.epss_snapshot.snapshot_id,
        loaded.redhat.snapshot.snapshot_id,
        loaded.endoflife_snapshot.snapshot_id,
        *(snapshot.snapshot_id for snapshot, _ in loaded.amazon.values()),
        loaded.debian[0].snapshot_id,
        loaded.alpine[0].snapshot_id,
    ]
    assert list(loaded.amazon) == [
        enums.FeedName.AMAZON_AL2,
        enums.FeedName.AMAZON_AL2023,
    ]


def test_load_feeds_without_snapshots_says_to_sync(con, directory):
    with pytest.raises(feed_service.MissingSnapshotError, match="sync-feeds"):
        feed_service.load_feeds(con, directory)


def test_snapshot_directory_sits_beside_the_database():
    assert str(feed_service.snapshot_directory("/data/vr.duckdb")) == (
        "/data/vr.duckdb.snapshots"
    )
