"""Tests for Node.js end-of-life in the engines warning (V4-D25)."""

import datetime
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.feeds import endoflife
from patchtrain.feeds import errors as feed_errors
from patchtrain.policy import lifecycle
from patchtrain.policy import upgrade_warnings
from patchtrain.services import feeds as feed_service
from patchtrain.store import db

_D = datetime.date
_ENDED = {
    "14": _D(2023, 4, 30),
    "16": _D(2023, 9, 11),
    "0.10": _D(2016, 10, 31),
    "3": None,
}


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        (
            "engines.node >=14.0.0 -> >=20.0.0",
            "engines.node >=14.0.0 -> >=20.0.0 (Node.js 14 ended 2023-04-30)",
        ),
        (
            "engines.node ^16.14.0 || >=18 -> >=20",
            "engines.node ^16.14.0 || >=18 -> >=20"
            " (Node.js 16 ended 2023-09-11)",
        ),
        (
            "engines.node >=0.10 -> >=4",
            "engines.node >=0.10 -> >=4 (Node.js 0.10 ended 2016-10-31)",
        ),
        (
            "engines.node >=3.0.0 -> >=4",
            "engines.node >=3.0.0 -> >=4 (Node.js 3 has ended)",
        ),
        # A line that has not ended, or none stated, gets nothing.
        ("engines.node >=18.0.0 -> >=20.0.0", None),
        ("engines.node none -> >=20.0.0", None),
        ("engines.node ??? -> >=20.0.0", None),
        ("requires-python >=3.6 -> >=3.7", None),
        ("peer react >=18 (installed 17.0.2)", None),
        ("engines.node >=14.0.0", None),
    ],
)
def test_the_installed_line_s_end_is_added(reason, expected):
    assert upgrade_warnings.with_node_end(reason, _ENDED) == (
        expected or reason
    )


def _result(*warnings):
    note = "ceiling 6.30.3" + "".join(f", warning: {w}" for w in warnings)
    return lifecycle.Result(
        enums.LifecycleState.PATCH_AVAILABLE,
        enums.LifecycleReason.OSV_FIX_AVAILABLE,
        ceiling_note=note,
        upgrade_warnings=warnings,
    )


def test_stage_1_notes_the_end_in_the_warning_and_the_note():
    found = lifecycle._with_node_ended(  # pylint: disable=protected-access
        _result("engines.node >=14 -> >=20", "peer react >=18 (installed 17)"),
        lifecycle.Osv(node_ended=_ENDED),
    )
    noted = "engines.node >=14 -> >=20 (Node.js 14 ended 2023-04-30)"
    assert found.upgrade_warnings == (noted, "peer react >=18 (installed 17)")
    assert found.ceiling_note == (
        f"ceiling 6.30.3, warning: {noted},"
        " warning: peer react >=18 (installed 17)"
    )
    assert found.state == enums.LifecycleState.PATCH_AVAILABLE


def test_stage_1_without_node_dates_is_unchanged():
    result = _result("engines.node >=14 -> >=20")
    assert (
        lifecycle._with_node_ended(  # pylint: disable=protected-access
            result, lifecycle.Osv()
        )
        == result
    )


def test_the_nodejs_list_reads_its_own_true_values():
    data = json.dumps(
        [
            {"cycle": "20", "eol": "2026-04-30", "extendedSupport": True},
            {"cycle": "14", "eol": "2023-04-30", "extendedSupport": True},
            {"cycle": "3", "eol": True},
        ]
    ).encode()
    read = endoflife.parse_nodejs(data)
    assert read.releases["14"].eol == _D(2023, 4, 30)
    assert read.releases["14"].extended_support_end is None
    assert read.releases["3"].eol is None
    assert read.ended_undated == frozenset({"3"})
    # The RHEL list still refuses `true`: there it would hide an end.
    with pytest.raises(feed_errors.FeedFormatError):
        endoflife.parse(data)


def test_a_java_list_reads_extended_support_true_as_no_date():
    # Red Hat's OpenJDK 6 and 7, as endoflife.date listed them on
    # 2026-12-20.
    data = json.dumps(
        [
            {"cycle": "7", "eol": "2020-06-30", "extendedSupport": True},
            {
                "cycle": "8",
                "eol": "2026-11-30",
                "extendedSupport": "2030-11-30",
            },
        ]
    ).encode()
    read = endoflife.parse_java(data)
    assert read.releases["7"].eol == _D(2020, 6, 30)
    assert read.releases["7"].extended_support_end is None
    assert read.releases["8"].extended_support_end == _D(2030, 11, 30)
    assert read.ended_undated == frozenset()
    with pytest.raises(feed_errors.FeedFormatError):
        endoflife.parse_java(b'[{"cycle": "6", "eol": true}]')


@pytest.mark.parametrize(
    "data",
    [b"[]", b"{}", b'[{"cycle": "14", "eol": "soon"}]', b'[{"cycle": ""}]'],
)
def test_a_bad_nodejs_list_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        endoflife.parse_nodejs(data)
    assert endoflife.NODEJS_URL == "https://endoflife.date/api/nodejs.json"


def test_an_offline_sync_without_the_nodejs_snapshot_carries_on(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    directory = tmp_path / "t.duckdb.snapshots"
    now = datetime.datetime(2099, 1, 2, 3, 4, 5, tzinfo=datetime.UTC)
    feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
    )
    con.execute(
        "DELETE FROM feed_snapshots WHERE feed_name = ?",
        [enums.FeedName.ENDOFLIFE_NODEJS.value],
    )
    offline = feed_service.sync_feeds(
        con, directory, now=now, offline=True, amazon_enabled=False
    )
    names = [r.feed for r in offline]
    assert enums.FeedName.ENDOFLIFE in names
    assert enums.FeedName.ENDOFLIFE_NODEJS not in names
    assert feed_service.load_nodejs(con, directory) is None


@pytest.mark.parametrize(
    "answer",
    [feed_errors.FetchError("request failed: TimeoutError"), b"not json"],
)
def test_a_failed_nodejs_download_online_keeps_the_last_copy(tmp_path, answer):
    # An optional feed that fails online does not stop the sync.
    con = db.connect(tmp_path / "t.duckdb")
    directory = tmp_path / "t.duckdb.snapshots"
    now = datetime.datetime(2099, 1, 2, 3, 4, 5, tzinfo=datetime.UTC)
    first = feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
    )
    kept = next(r for r in first if r.feed == enums.FeedName.ENDOFLIFE_NODEJS)
    broken = feed_fakes.Fetcher()
    broken.overrides["nodejs.json"] = answer
    said = []
    later = feed_service.sync_feeds(
        con,
        directory,
        now=now + datetime.timedelta(days=1),
        fetcher=broken,
        amazon_enabled=False,
        warn=said.append,
    )
    assert len(said) == 1
    warning = said[0]
    assert warning.startswith("warning: endoflife_nodejs: ")
    assert warning.endswith(
        f"; not updated, so {kept.snapshot.snapshot_id} is used"
    )
    again = next(r for r in later if r.feed == enums.FeedName.ENDOFLIFE_NODEJS)
    assert (again.snapshot, again.changed) == (kept.snapshot, False)
    assert enums.FeedName.ALPINE_SECDB in {r.feed for r in later}


def test_a_failed_nodejs_download_with_no_copy_is_left_out(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    directory = tmp_path / "t.duckdb.snapshots"
    now = datetime.datetime(2099, 1, 2, 3, 4, 5, tzinfo=datetime.UTC)
    broken = feed_fakes.Fetcher()
    broken.overrides["nodejs.json"] = feed_errors.FetchError("request failed")
    said = []
    results = feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=broken,
        amazon_enabled=False,
        warn=said.append,
    )
    assert said == [
        "warning: endoflife_nodejs: request failed; not updated, and no"
        " stored copy is used"
    ]
    assert enums.FeedName.ENDOFLIFE_NODEJS not in {r.feed for r in results}


def test_a_failed_required_feed_still_stops_the_sync(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    broken = feed_fakes.Fetcher()
    broken.overrides["known_exploited"] = feed_errors.FetchError(
        "request failed"
    )
    with pytest.raises(feed_service.errors.UserError, match="cisa_kev"):
        feed_service.sync_feeds(
            con,
            tmp_path / "t.duckdb.snapshots",
            now=datetime.datetime(2099, 1, 2, tzinfo=datetime.UTC),
            fetcher=broken,
            amazon_enabled=False,
        )
