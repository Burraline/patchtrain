"""Tests for the Ubuntu OVAL extract.

`sync-feeds` stores an extract of every statement beside each Ubuntu
snapshot, and `evaluate` reads it instead of parsing the whole OVAL file.
The extract must give exactly what the file gives, and a changed, missing or
malformed one must never be read as if it were right.
"""

import datetime
import gzip
import json
import os

import feed_fakes
import pytest
import ubuntu_lifecycle_test as lifecycle_case

from patchtrain.domain import enums
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import ubuntu
from patchtrain.services import errors
from patchtrain.services import feeds as feed_service
from patchtrain.services import snapshot_prune
from patchtrain.store import db, snapshots

_JAMMY = enums.FeedName.UBUNTU_JAMMY
_NOW = datetime.datetime(2026, 12, 11, 9, 0, tzinfo=datetime.timezone.utc)
_NAMES = (
    "libexpat1",
    "expat",
    "nodejs",
    "curl",
    "libcurl4",
    "linux-image-5.15.0-52-generic",
    "linux-image-5.15.0-52-generic-64k",
    "linux-image-5.15.0-52-lowlatency",
    "linux-image-5.15.0-52-oem",
    "zlib1g",
)


def _data():
    return feed_fakes.ubuntu_oval(
        lifecycle_case._ENTRIES,  # pylint: disable=protected-access
        kernels=lifecycle_case._KERNELS,  # pylint: disable=protected-access
    )


def _held(found):
    return found._index  # pylint: disable=protected-access


# --- the extract itself -----------------------------------------------------


@pytest.mark.parametrize(
    "names",
    [_NAMES, ("libexpat1",), ("linux-image-5.15.0-52-generic",), ("none",)],
)
def test_the_extract_gives_exactly_what_the_file_gives(names):
    data = _data()
    packed = ubuntu.extract(data, _JAMMY)
    assert _held(ubuntu.from_extract(packed, _JAMMY, names)) == _held(
        ubuntu.index(data, _JAMMY, names)
    )


def test_the_riscv_kernel_keeps_its_own_key_in_the_extract():
    packed = ubuntu.extract(_data(), _JAMMY)
    found = ubuntu.from_extract(packed, _JAMMY, ())
    assert not _held(found)
    lines = gzip.decompress(packed).decode().splitlines()
    names = dict(json.loads(line) for line in lines[1:])
    assert names["linux:5.15.0:generic:riscv64"] == [
        [lifecycle_case._CVE, [[None, "jammy"]]]  # pylint: disable=protected-access
    ]


def test_the_same_file_always_gives_the_same_extract():
    assert ubuntu.extract(_data(), _JAMMY) == ubuntu.extract(_data(), _JAMMY)


def test_a_file_that_fails_its_checks_gives_no_extract():
    with pytest.raises(feed_errors.FeedFormatError):
        ubuntu.extract(feed_fakes.ubuntu_oval(codename="noble"), _JAMMY)


def _pack(document):
    """Packs a document as the extract writes it: a header, then a line per
    name; anything else as one line."""
    if not isinstance(document, dict) or not isinstance(
        document.get("names"), dict
    ):
        return gzip.compress(json.dumps(document).encode())
    header = {k: v for k, v in document.items() if k != "names"}
    lines = [json.dumps(header)]
    lines += [json.dumps([k, v]) for k, v in sorted(document["names"].items())]
    return gzip.compress(("\n".join(lines) + "\n").encode())


def _lines(*lines):
    header = json.dumps(
        {"format": ubuntu.EXTRACT_FORMAT, "feed": "ubuntu_jammy"}
    )
    return gzip.compress("\n".join([header, *lines]).encode())


def _good(**changes):
    document = {
        "format": ubuntu.EXTRACT_FORMAT,
        "feed": "ubuntu_jammy",
        "names": {
            "expat": [["CVE-2099-0001", [["2.4.7-1ubuntu0.3", "jammy"]]]]
        },
    }
    document.update(changes)
    return document


@pytest.mark.parametrize(
    ("packed", "message"),
    [
        (b"not gzip", "not valid packed JSON"),
        (gzip.compress(b"{"), "not valid packed JSON"),
        (_pack([]), "not of this format and release"),
        (_pack(_good(format=1)), "not of this format and release"),
        # Format 1, one whole object, is not read: it is rebuilt.
        (
            gzip.compress(json.dumps(_good(format=1)).encode()),
            "not of this format and release",
        ),
        (_pack(_good(feed="ubuntu_noble")), "not of this format and release"),
        (_lines('{"expat": []}'), "entry is malformed"),
        (_lines('["Bad Name", []]'), "entry is malformed"),
        (_lines('["zlib1g", []]', '["expat", []]'), "entry is malformed"),
        (_lines('["expat", []]', '["expat", []]'), "entry is malformed"),
        (_lines('["expat", [], 1]'), "entry is malformed"),
        (_lines('["expat", [}'), "entry is malformed"),
        (_pack(_good(names={"expat": {}})), "entry is malformed"),
        (_pack(_good(names={"expat": [["CVE-2099-0001"]]})), "malformed"),
        (
            _pack(_good(names={"expat": [["CVE-1", [["1", "jammy"]]]]})),
            "unusable CVE ID",
        ),
        (_pack(_good(names={"expat": [["CVE-2099-0001", []]]})), "no statem"),
        (
            _pack(_good(names={"expat": [["CVE-2099-0001", [["1"]]]]})),
            "statement is malformed",
        ),
        (
            _pack(
                _good(names={"expat": [["CVE-2099-0001", [[" 1", "jammy"]]]]})
            ),
            "unusable version",
        ),
        (
            _pack(_good(names={"expat": [["CVE-2099-0001", [["1", "../x"]]]]})),
            "unusable pocket",
        ),
    ],
)
def test_a_malformed_extract_is_refused(packed, message):
    with pytest.raises(feed_errors.FeedFormatError, match=message):
        ubuntu.from_extract(packed, _JAMMY, ("expat",))


def test_a_name_never_asked_for_is_not_parsed_or_kept():
    # Only the lines of the names the fleet holds are parsed;
    # the others are checked for their key and order only.
    packed = _pack(_good(names={**_good()["names"], "zlib1g": "anything"}))
    found = ubuntu.from_extract(packed, _JAMMY, ("expat",))
    assert _held(found) == {
        ("expat", "CVE-2099-0001"): (
            ubuntu.Statement("2.4.7-1ubuntu0.3", "jammy"),
        )
    }


def test_an_oversized_extract_is_refused(monkeypatch):
    monkeypatch.setattr(ubuntu, "MAX_EXTRACT_BYTES", 10)
    with pytest.raises(feed_errors.FeedFormatError, match="larger than"):
        ubuntu.from_extract(_pack(_good()), _JAMMY, ("expat",))


# --- sync and evaluate ------------------------------------------------------


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    network = feed_fakes.Fetcher()
    network.ubuntu["jammy"] = _data()
    feed_service.sync_feeds(
        con, directory, now=_NOW, fetcher=network, sleep=lambda _: None
    )
    # Only jammy is read here: noble's snapshot and extract are set aside.
    for other in ("ubuntu_focal", "ubuntu_noble"):
        con.execute("DELETE FROM feed_snapshots WHERE feed_name = ?", [other])
        con.execute(
            "DELETE FROM feed_extracts WHERE snapshot_id LIKE ?", [f"{other}-%"]
        )
    yield con, directory
    con.close()


def _row(con):
    return con.execute(
        "SELECT snapshot_id, format_version, local_path FROM feed_extracts"
    ).fetchall()


def test_sync_stores_one_extract_of_the_newest_snapshot(env):
    con, directory = env
    held = snapshots.latest_snapshot(con, _JAMMY)
    assert _row(con) == [
        (
            held.snapshot_id,
            ubuntu.EXTRACT_FORMAT,
            f"ubuntu_jammy/{held.snapshot_id}.extract.json.gz",
        )
    ]
    path = directory / _row(con)[0][2]
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.read_bytes() == ubuntu.extract(_data(), _JAMMY)
    # A second sync finds it in place and builds nothing.
    assert feed_service.ensure_ubuntu_extracts(con, directory, now=_NOW) == 0


def test_evaluate_reads_the_extract_not_the_file(env, monkeypatch):
    con, directory = env
    expected = _held(ubuntu.index(_data(), _JAMMY, ("expat",)))
    monkeypatch.setattr(
        feed_service.ubuntu,
        "index",
        lambda *args: pytest.fail("the whole file was parsed"),
    )
    loaded = feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})
    assert _held(loaded[_JAMMY][1]) == expected


def test_a_database_with_no_extract_reads_the_file(env):
    con, directory = env
    con.execute("DELETE FROM feed_extracts")
    loaded = feed_service.load_ubuntu(con, directory, {_JAMMY: _NAMES})
    assert _held(loaded[_JAMMY][1]) == _held(
        ubuntu.index(_data(), _JAMMY, _NAMES)
    )


def test_a_changed_extract_is_refused_and_offline_sync_rebuilds_it(env):
    con, directory = env
    path = directory / _row(con)[0][2]
    path.write_bytes(_pack(_good()))
    with pytest.raises(errors.UserError, match="does not match its hash"):
        feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con,
        directory,
        now=_NOW,
        fetcher=silent,
        sleep=lambda _: None,
        offline=True,
    )
    assert not silent.calls
    assert path.read_bytes() == ubuntu.extract(_data(), _JAMMY)
    assert feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})


def test_a_missing_extract_is_refused_and_rebuilt(env):
    con, directory = env
    path = directory / _row(con)[0][2]
    path.rename(path.with_name("moved"))
    with pytest.raises(errors.UserError, match="is missing; run sync-feeds"):
        feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})
    assert feed_service.ensure_ubuntu_extracts(con, directory, now=_NOW) == 1
    assert path.read_bytes() == ubuntu.extract(_data(), _JAMMY)


def test_an_extract_of_an_older_format_is_rebuilt(env):
    con, directory = env
    con.execute("UPDATE feed_extracts SET format_version = 0")
    assert feed_service.ensure_ubuntu_extracts(con, directory, now=_NOW) == 1
    assert _row(con)[0][1] == ubuntu.EXTRACT_FORMAT


def test_an_extract_at_an_unexpected_path_is_refused(env):
    con, directory = env
    con.execute("UPDATE feed_extracts SET local_path = 'cisa_kev/x.json'")
    with pytest.raises(errors.UserError, match="unexpected path"):
        feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})


def test_an_unreadable_snapshot_gets_no_extract(env):
    con, directory = env
    held = snapshots.latest_snapshot(con, _JAMMY)
    con.execute("DELETE FROM feed_extracts")
    (directory / held.local_path).write_bytes(b"changed")
    assert feed_service.ensure_ubuntu_extracts(con, directory, now=_NOW) == 0
    assert not _row(con)
    # Evaluate reads the snapshot itself and says what is wrong.
    with pytest.raises(errors.UserError, match="does not match its hash"):
        feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})


def test_a_linked_extract_part_file_is_not_followed(env, tmp_path):
    con, directory = env
    held = snapshots.latest_snapshot(con, _JAMMY)
    outside = tmp_path / "outside"
    outside.write_bytes(b"keep")
    part = (
        directory / "ubuntu_jammy" / f"{held.snapshot_id}.extract.json.gz.part"
    )
    part.symlink_to(outside)
    con.execute("DELETE FROM feed_extracts")
    with pytest.raises(OSError):
        feed_service.ensure_ubuntu_extracts(con, directory, now=_NOW)
    assert outside.read_bytes() == b"keep"


def _part(directory, held):
    return (
        directory / "ubuntu_jammy" / f"{held.snapshot_id}.extract.json.gz.part"
    )


def test_a_stale_extract_part_file_is_replaced(env):
    # The `.part` is opened with O_EXCL, so one left by a stopped
    # build is unlinked and created anew, not written through.
    con, directory = env
    held = snapshots.latest_snapshot(con, _JAMMY)
    _part(directory, held).write_bytes(b"left over")
    con.execute("DELETE FROM feed_extracts")
    assert feed_service.ensure_ubuntu_extracts(con, directory, now=_NOW) == 1
    assert not _part(directory, held).exists()
    assert (directory / _row(con)[0][2]).read_bytes() == ubuntu.extract(
        _data(), _JAMMY
    )


def test_a_hard_linked_extract_part_file_is_not_written_through(env, tmp_path):
    con, directory = env
    held = snapshots.latest_snapshot(con, _JAMMY)
    other = tmp_path / "other"
    other.write_bytes(b"keep")
    os.link(other, _part(directory, held))
    con.execute("DELETE FROM feed_extracts")
    assert feed_service.ensure_ubuntu_extracts(con, directory, now=_NOW) == 1
    assert other.read_bytes() == b"keep"


def test_the_rebuild_advice_needs_the_core_feeds_offline(env):
    # An offline sync stops without a KEV snapshot, so the advice
    # names the online sync then.
    con, directory = env
    path = directory / _row(con)[0][2]
    path.write_bytes(b"changed")
    with pytest.raises(errors.UserError, match="run sync-feeds --offline"):
        feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})
    con.execute("DELETE FROM feed_snapshots WHERE feed_name = 'cisa_kev'")
    with pytest.raises(
        errors.UserError, match=r"; run sync-feeds to rebuild it$"
    ):
        feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})


def _sync_newer(con, directory):
    newer = feed_fakes.ubuntu_oval(
        lifecycle_case._ENTRIES[:1],  # pylint: disable=protected-access
    )
    network = feed_fakes.Fetcher()
    network.ubuntu["jammy"] = newer
    feed_service.sync_feeds(
        con,
        directory,
        now=_NOW + datetime.timedelta(days=1),
        fetcher=network,
        sleep=lambda _: None,
    )
    return newer


def test_prune_removes_an_old_snapshots_extract_with_it(env):
    con, directory = env
    old = snapshots.latest_snapshot(con, _JAMMY)
    old_extract = directory / _row(con)[0][2]
    newer = _sync_newer(con, directory)
    new = snapshots.latest_snapshot(con, _JAMMY)
    assert new.snapshot_id != old.snapshot_id
    size = (
        old_extract.stat().st_size + (directory / old.local_path).stat().st_size
    )
    result = snapshot_prune.prune(con, directory, 1)
    jammy = next(f for f in result.feeds if f.feed == _JAMMY)
    assert (jammy.removed, jammy.freed_bytes) == ((old.snapshot_id,), size)
    assert not old_extract.exists()
    assert [r[0] for r in _row(con) if r[0].startswith("ubuntu_jammy")] == [
        new.snapshot_id
    ]
    loaded = feed_service.load_ubuntu(con, directory, {_JAMMY: ("expat",)})
    assert _held(loaded[_JAMMY][1]) == _held(
        ubuntu.index(newer, _JAMMY, ("expat",))
    )


def test_a_dry_run_prune_keeps_the_extract(env):
    con, directory = env
    old = snapshots.latest_snapshot(con, _JAMMY)
    old_extract = directory / _row(con)[0][2]
    size = (
        old_extract.stat().st_size + (directory / old.local_path).stat().st_size
    )
    _sync_newer(con, directory)
    result = snapshot_prune.prune(con, directory, 1, dry_run=True)
    jammy = next(f for f in result.feeds if f.feed == _JAMMY)
    assert (jammy.removed, jammy.freed_bytes) == ((old.snapshot_id,), size)
    assert old_extract.exists()
    assert len([r for r in _row(con) if r[0].startswith("ubuntu_jammy")]) == 2
