"""An interrupted OSV download is continued by the next sync (OS-D39).

Every server here is a fake opener; nothing touches the network.
"""

import datetime
import io
import json
import os
import urllib.error
import zipfile

import pytest

import feed_fakes
from patchtrain.domain import enums
from patchtrain.feeds import errors
from patchtrain.feeds import http
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import snapshots

_URL = "https://example.test/PyPI/all.zip"
_ETAG = '"abc123"'
_BODY = b"0123456789abcdefghij"
_PYPI = enums.FeedName.OSV_PYPI
_FINISHED = ["all.zip", "all.zip.done", "all.zip.etag"]
_DEBIAN = enums.FeedName.OSV_DEBIAN


class _Response(io.BytesIO):
    """A response with a status and headers, that can fail after N bytes."""

    def __init__(self, body, status=200, headers=None, fail_after=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}
        self.fail_after = fail_after

    def read(self, size=-1):
        if self.fail_after is not None and self.tell() >= self.fail_after:
            raise self.fail_after_error
        if self.fail_after is not None:
            size = min(size, self.fail_after - self.tell())
        return super().read(size)

    fail_after_error: BaseException = TimeoutError()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _Opener:
    """Answers each request with the next response or error, in order."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def open(self, request, timeout):
        del timeout
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _use(monkeypatch, opener):
    monkeypatch.setattr(
        http.urllib.request, "build_opener", lambda *handlers: opener
    )


def _whole(body=_BODY, etag=_ETAG, **kwargs):
    headers = {"Content-Length": str(len(body))}
    if etag is not None:
        headers["ETag"] = etag
    return _Response(body, 200, headers, **kwargs)


def _rest(start, body=_BODY, etag=_ETAG):
    headers = {
        "Content-Range": f"bytes {start}-{len(body) - 1}/{len(body)}",
        "Content-Length": str(len(body) - start),
        "ETag": etag,
    }
    return _Response(body[start:], 206, headers)


def _partial(tmp_path, held=b"", etag=_ETAG):
    folder = tmp_path / "download"
    folder.mkdir(mode=0o700, exist_ok=True)
    partial = folder / "all.zip"
    if held:
        partial.write_bytes(held)
    if etag is not None:
        http.etag_path(partial).write_text(etag, encoding="ascii")
    return partial


def _fetch(partial, validators=None, max_bytes=100):
    return http.fetch_if_changed(
        _URL, partial, max_bytes=max_bytes, validators=validators
    )


def _files(partial):
    return sorted(p.name for p in partial.parent.iterdir())


# --- the download ------------------------------------------------------------


def test_a_whole_download_is_kept_and_marked_until_dropped(
    tmp_path, monkeypatch
):
    opener = _Opener(_whole())
    _use(monkeypatch, opener)
    partial = _partial(tmp_path, etag=None)
    answer = _fetch(partial)
    assert answer == http.Conditional(_BODY, http.Validators(_ETAG, None))
    assert _files(partial) == _FINISHED
    assert not opener.requests[0].has_header("Range")
    assert not opener.requests[0].has_header("If-range")


@pytest.mark.parametrize("stop", [TimeoutError(), KeyboardInterrupt()])
def test_an_interrupted_download_keeps_its_bytes_and_etag(
    tmp_path, monkeypatch, stop
):
    response = _whole(fail_after=12)
    response.fail_after_error = stop
    _use(monkeypatch, _Opener(response))
    partial = _partial(tmp_path, etag=None)
    with pytest.raises((errors.FetchError, KeyboardInterrupt)):
        _fetch(partial)
    assert partial.read_bytes() == _BODY[:12]
    assert http.etag_path(partial).read_text(encoding="ascii") == _ETAG
    assert partial.stat().st_mode & 0o777 == 0o600
    assert http.etag_path(partial).stat().st_mode & 0o777 == 0o600


def test_the_next_call_asks_only_for_the_rest(tmp_path, monkeypatch):
    opener = _Opener(_rest(12))
    _use(monkeypatch, opener)
    partial = _partial(tmp_path, _BODY[:12])
    answer = _fetch(partial, http.Validators('"old"', "Mon"))
    assert answer == http.Conditional(_BODY, http.Validators(_ETAG, None))
    sent = opener.requests[0]
    assert sent.get_header("Range") == "bytes=12-"
    assert sent.get_header("If-range") == _ETAG
    assert sent.get_header("If-none-match") == '"old"'
    assert _files(partial) == _FINISHED


def test_a_file_changed_upstream_is_downloaded_whole_again(
    tmp_path, monkeypatch
):
    # If-Range does not match, so the server sends the new file whole.
    new = b"NEW-FILE-CONTENTS"
    _use(monkeypatch, _Opener(_whole(new, '"v2"')))
    partial = _partial(tmp_path, _BODY[:12])
    answer = _fetch(partial)
    assert answer == http.Conditional(new, http.Validators('"v2"', None))
    assert _files(partial) == _FINISHED


def test_a_new_file_interrupted_keeps_only_its_own_bytes_and_etag(
    tmp_path, monkeypatch
):
    new = b"NEW-FILE-CONTENTS"
    _use(monkeypatch, _Opener(_whole(new, '"v2"', fail_after=5)))
    partial = _partial(tmp_path, _BODY[:12])
    with pytest.raises(errors.FetchError):
        _fetch(partial)
    assert partial.read_bytes() == b"NEW-F"
    assert http.etag_path(partial).read_text(encoding="ascii") == '"v2"'


@pytest.mark.parametrize(
    "response",
    [
        _rest(5),  # starts at the wrong byte
        _rest(5, etag='"other"'),  # wrong byte, another file
        _Response(b"xyz", 206, {"ETag": _ETAG}),  # no Content-Range
    ],
)
def test_a_range_that_does_not_continue_the_file_is_refused(
    tmp_path, monkeypatch, response
):
    _use(monkeypatch, _Opener(response))
    partial = _partial(tmp_path, _BODY[:12])
    with pytest.raises(errors.FetchError, match="unexpected range"):
        _fetch(partial)
    assert _files(partial) == []


def test_a_206_of_a_changed_file_starts_over_in_the_same_call(
    tmp_path, monkeypatch
):
    # Google Cloud Storage ignores If-Range: for a file that changed, it
    # sends the asked-for range of the new file, with the new ETag.
    new = b"NEW-FILE-CONTENTS-LONGER"
    opener = _Opener(_rest(12, new, '"v2"'), _whole(new, '"v2"'))
    _use(monkeypatch, opener)
    partial = _partial(tmp_path, _BODY[:12])
    answer = _fetch(partial, http.Validators('"v0"', None))
    assert answer == http.Conditional(new, http.Validators('"v2"', None))
    first, second = opener.requests[0], opener.requests[1]
    assert len(opener.requests) == 2
    assert first.get_header("Range") == "bytes=12-"
    assert first.get_header("If-range") == _ETAG
    assert not second.has_header("Range")
    assert not second.has_header("If-range")
    assert second.get_header("If-none-match") == '"v0"'
    assert _files(partial) == _FINISHED


def test_a_restart_after_a_changed_file_keeps_only_the_new_bytes(
    tmp_path, monkeypatch
):
    new = b"NEW-FILE-CONTENTS-LONGER"
    opener = _Opener(_rest(12, new, '"v2"'), _whole(new, '"v2"', fail_after=7))
    _use(monkeypatch, opener)
    partial = _partial(tmp_path, _BODY[:12])
    with pytest.raises(errors.FetchError):
        _fetch(partial)
    assert partial.read_bytes() == new[:7]
    assert http.etag_path(partial).read_text(encoding="ascii") == '"v2"'


def test_a_server_that_ignores_the_range_starts_over(tmp_path, monkeypatch):
    _use(monkeypatch, _Opener(_whole()))
    partial = _partial(tmp_path, b"stale bytes!")
    answer = _fetch(partial)
    assert answer.body == _BODY
    assert _files(partial) == _FINISHED


@pytest.mark.parametrize("etag", [None, 'W/"weak"', "bad\nvalue"])
def test_a_partial_file_without_a_strong_etag_is_started_over(
    tmp_path, monkeypatch, etag
):
    opener = _Opener(_whole())
    _use(monkeypatch, opener)
    partial = _partial(tmp_path, _BODY[:12], etag=etag)
    assert _fetch(partial).body == _BODY
    assert not opener.requests[0].has_header("Range")


@pytest.mark.parametrize("etag", [None, 'W/"weak"'])
def test_a_file_sent_without_a_strong_etag_is_not_continued(
    tmp_path, monkeypatch, etag
):
    _use(monkeypatch, _Opener(_whole(etag=etag, fail_after=12)))
    partial = _partial(tmp_path, etag=None)
    with pytest.raises(errors.FetchError):
        _fetch(partial)
    assert not http.etag_path(partial).exists()
    opener = _Opener(_whole(etag=etag))
    _use(monkeypatch, opener)
    assert _fetch(partial).body == _BODY
    assert not opener.requests[0].has_header("Range")
    assert _files(partial) == ["all.zip"]


def test_a_body_shorter_than_announced_is_never_returned(tmp_path, monkeypatch):
    # The connection closes cleanly after 12 of 20 bytes.
    short = _Response(_BODY[:12], 200, {"ETag": _ETAG, "Content-Length": "20"})
    _use(monkeypatch, _Opener(short))
    partial = _partial(tmp_path, etag=None)
    with pytest.raises(errors.FetchError, match=r"ended early \(12 of 20"):
        _fetch(partial)
    assert partial.read_bytes() == _BODY[:12]
    opener = _Opener(_rest(12))
    _use(monkeypatch, opener)
    assert _fetch(partial).body == _BODY
    assert opener.requests[0].get_header("Range") == "bytes=12-"


def test_a_body_longer_than_announced_is_refused_and_dropped(
    tmp_path, monkeypatch
):
    long = _Response(_BODY, 200, {"ETag": _ETAG, "Content-Length": "5"})
    _use(monkeypatch, _Opener(long))
    partial = _partial(tmp_path, etag=None)
    with pytest.raises(errors.FetchError, match="longer than the server said"):
        _fetch(partial)
    assert _files(partial) == []


def test_a_304_deletes_a_leftover_partial_file(tmp_path, monkeypatch):
    error = urllib.error.HTTPError(_URL, 304, "Not Modified", {}, None)
    _use(monkeypatch, _Opener(error))
    partial = _partial(tmp_path, _BODY[:12])
    answer = _fetch(partial, http.Validators(_ETAG, None))
    assert answer == http.Conditional(None, http.Validators(_ETAG, None))
    assert _files(partial) == []


def test_a_416_starts_over_once_from_zero(tmp_path, monkeypatch):
    error = urllib.error.HTTPError(_URL, 416, "Range", {}, None)
    opener = _Opener(error, _whole())
    _use(monkeypatch, opener)
    partial = _partial(tmp_path, _BODY)
    assert _fetch(partial).body == _BODY
    assert opener.requests[0].get_header("Range") == "bytes=20-"
    assert not opener.requests[1].has_header("Range")
    assert _files(partial) == _FINISHED


def test_a_partial_file_over_the_cap_is_dropped_first(tmp_path, monkeypatch):
    opener = _Opener(_whole(b"abc"))
    _use(monkeypatch, opener)
    partial = _partial(tmp_path, b"x" * 50)
    assert _fetch(partial, max_bytes=10).body == b"abc"
    assert not opener.requests[0].has_header("Range")


def test_the_cap_counts_what_is_already_there(tmp_path, monkeypatch):
    _use(monkeypatch, _Opener(_rest(12)))
    partial = _partial(tmp_path, _BODY[:12])
    with pytest.raises(errors.FetchError, match="exceeds 15 bytes"):
        _fetch(partial, max_bytes=15)
    assert not partial.exists()


def test_a_download_requires_https(tmp_path):
    with pytest.raises(errors.FetchError, match="HTTPS"):
        http.fetch_if_changed(
            "http://example.test/x",
            tmp_path / "x",
            max_bytes=10,
            validators=None,
        )


def test_a_finished_download_is_marked_with_its_last_modified(
    tmp_path, monkeypatch
):
    response = _whole()
    response.headers["Last-Modified"] = "Wed, 30 Dec 2099 20:50:22 GMT"
    _use(monkeypatch, _Opener(response))
    partial = _partial(tmp_path, etag=None)
    _fetch(partial)
    mark = http.done_path(partial)
    assert mark.read_text(encoding="ascii") == "Wed, 30 Dec 2099 20:50:22 GMT"
    assert mark.stat().st_mode & 0o777 == 0o600
    http.drop_partial(partial)
    assert _files(partial) == []


def _marked(tmp_path, body=_BODY):
    """A finished download that was stopped before its copy was stored."""
    partial = _partial(tmp_path, body)
    http.done_path(partial).write_text("Mon", encoding="ascii")
    return partial


def _not_modified():
    return urllib.error.HTTPError(_URL, 304, "Not Modified", {}, None)


def test_a_marked_file_is_reused_when_the_server_says_unchanged(
    tmp_path, monkeypatch
):
    opener = _Opener(_not_modified())
    _use(monkeypatch, opener)
    partial = _marked(tmp_path)
    answer = _fetch(partial, http.Validators('"older"', "Sun"))
    assert answer == http.Conditional(_BODY, http.Validators(_ETAG, "Mon"))
    assert len(opener.requests) == 1
    sent = opener.requests[0]
    assert sent.get_header("If-none-match") == _ETAG
    assert not sent.has_header("If-modified-since")
    assert not sent.has_header("Range")
    assert not sent.has_header("If-range")
    assert _files(partial) == _FINISHED


def test_a_marked_file_that_changed_upstream_is_replaced(tmp_path, monkeypatch):
    new = b"NEW-FILE-CONTENTS"
    _use(monkeypatch, _Opener(_whole(new, '"v2"')))
    partial = _marked(tmp_path)
    answer = _fetch(partial)
    assert answer == http.Conditional(new, http.Validators('"v2"', None))
    assert partial.read_bytes() == new
    assert http.etag_path(partial).read_text(encoding="ascii") == '"v2"'
    assert _files(partial) == _FINISHED


@pytest.mark.parametrize(
    "failure",
    [
        urllib.error.HTTPError(_URL, 503, "Unavailable", {}, None),
        urllib.error.URLError(TimeoutError()),
    ],
)
def test_a_marked_file_is_kept_when_the_server_cannot_be_asked(
    tmp_path, monkeypatch, failure
):
    _use(monkeypatch, _Opener(failure))
    partial = _marked(tmp_path)
    with pytest.raises(errors.FetchError):
        _fetch(partial)
    assert partial.read_bytes() == _BODY
    assert http.done_path(partial).read_text(encoding="ascii") == "Mon"
    assert _files(partial) == _FINISHED


@pytest.mark.parametrize(
    "etag, held", [(None, _BODY), ('W/"weak"', _BODY), (_ETAG, b"x" * 101)]
)
def test_a_mark_that_does_not_hold_is_dropped_and_downloaded(
    tmp_path, monkeypatch, etag, held
):
    opener = _Opener(_whole())
    _use(monkeypatch, opener)
    partial = _partial(tmp_path, held, etag=etag)
    http.done_path(partial).write_text("", encoding="ascii")
    assert _fetch(partial).body == _BODY
    assert not opener.requests[0].has_header("Range")
    assert _files(partial) == _FINISHED


# --- the sync ----------------------------------------------------------------


@pytest.fixture(name="osv_zip")
def _osv_zip():
    """A synthetic PyPI OSV zip of three advisories."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for n in range(3):
            osv_id = f"GHSA-2099-aaaa-{n:04d}"
            document = {
                "id": osv_id,
                "modified": "2099-01-02T03:04:05Z",
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "example-lib"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "1.2.3"},
                                ],
                            }
                        ],
                    }
                ],
            }
            archive.writestr(f"{osv_id}.json", json.dumps(document))
    return buffer.getvalue()


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


def _sync(con, directory, feed=_PYPI):
    return feed_service.sync_feeds(
        con,
        directory,
        now=datetime.datetime(2099, 1, 3, tzinfo=datetime.timezone.utc),
        fetcher=feed_fakes.Fetcher(),
        conditional_fetcher=http.conditional_fetcher_for(),
        osv_feeds=[feed],
        amazon_enabled=False,
        debian_enabled=feed == _DEBIAN,
        alpine_enabled=False,
        ubuntu_enabled=False,
    )


def test_a_sync_stopped_mid_download_is_finished_by_the_next(
    con, tmp_path, monkeypatch, osv_zip
):
    directory = tmp_path / "snapshots"
    first = _whole(osv_zip, fail_after=len(osv_zip) // 2)
    first.fail_after_error = KeyboardInterrupt()
    _use(monkeypatch, _Opener(first))
    with pytest.raises(KeyboardInterrupt):
        _sync(con, directory)
    folder = directory / _PYPI.value / "download"
    assert sorted(p.name for p in folder.iterdir()) == [
        "all.zip",
        "all.zip.etag",
    ]
    assert snapshots.latest_snapshot(con, _PYPI) is None
    half = len(osv_zip) // 2
    opener = _Opener(_rest(half, osv_zip))
    _use(monkeypatch, opener)
    results = _sync(con, directory)
    assert opener.requests[0].get_header("Range") == f"bytes={half}-"
    (result,) = [r for r in results if r.feed == _PYPI]
    assert (result.changed, result.record_count) == (True, 3)
    assert snapshots.validators(con, result.snapshot) == (_ETAG, None)
    assert not list(folder.iterdir())


def test_a_sync_whose_file_changed_mid_download_finishes_in_one_go(
    con, tmp_path, monkeypatch, osv_zip
):
    directory = tmp_path / "snapshots"
    held = snapshots.download_path(directory, _PYPI, "all.zip")
    held.write_bytes(b"old file's first bytes")
    http.etag_path(held).write_text('"old"', encoding="ascii")
    opener = _Opener(_rest(22, osv_zip, '"new"'), _whole(osv_zip, '"new"'))
    _use(monkeypatch, opener)
    results = _sync(con, directory)
    (result,) = [r for r in results if r.feed == _PYPI]
    assert (result.changed, result.record_count) == (True, 3)
    assert snapshots.validators(con, result.snapshot) == ('"new"', None)
    assert not opener.requests[1].has_header("Range")
    assert not list(held.parent.iterdir())


def test_osv_debian_file_is_continued_by_the_next_sync(
    con, tmp_path, monkeypatch
):
    directory = tmp_path / "snapshots"
    zipped = feed_fakes.debian_osv_zip()
    half = len(zipped) // 2
    first = _whole(zipped, fail_after=half)
    first.fail_after_error = KeyboardInterrupt()
    _use(monkeypatch, _Opener(first))
    with pytest.raises(KeyboardInterrupt):
        _sync(con, directory, _DEBIAN)
    folder = directory / _DEBIAN.value / "download"
    assert (folder / "all.zip").stat().st_size == half
    opener = _Opener(_rest(half, zipped))
    _use(monkeypatch, opener)
    results = _sync(con, directory, _DEBIAN)
    sent = opener.requests[0]
    assert sent.get_header("Range") == f"bytes={half}-"
    assert not sent.has_header("If-none-match")
    (result,) = [r for r in results if r.feed == _DEBIAN]
    assert result.changed
    assert result.record_count == 1 + feed_fakes.DEBIAN_OSV_FILLER
    assert not list(folder.iterdir())


def _stop_storing_once(monkeypatch, feed):
    """Makes the first snapshot write of `feed` stop as Ctrl-C would."""
    real = snapshots.write_snapshot
    calls = []

    def write(*args, **kwargs):
        if args[2] == feed:
            calls.append(feed)
            if len(calls) == 1:
                raise KeyboardInterrupt
        return real(*args, **kwargs)

    monkeypatch.setattr(snapshots, "write_snapshot", write)
    return calls


@pytest.mark.parametrize("feed", [_PYPI, _DEBIAN])
def test_a_stop_before_the_copy_is_stored_downloads_nothing_again(
    con, tmp_path, monkeypatch, osv_zip, feed
):
    zipped = osv_zip if feed == _PYPI else feed_fakes.debian_osv_zip()
    directory = tmp_path / "snapshots"
    _use(monkeypatch, _Opener(_whole(zipped)))
    calls = _stop_storing_once(monkeypatch, feed)
    with pytest.raises(KeyboardInterrupt):
        _sync(con, directory, feed)
    folder = directory / feed.value / "download"
    assert sorted(p.name for p in folder.iterdir()) == _FINISHED
    opener = _Opener(_not_modified())
    _use(monkeypatch, opener)
    results = _sync(con, directory, feed)
    assert len(opener.requests) == 1
    sent = opener.requests[0]
    assert sent.get_header("If-none-match") == _ETAG
    assert not sent.has_header("Range")
    assert calls == [feed, feed]
    (result,) = [r for r in results if r.feed == feed]
    assert result.changed
    assert not list(folder.iterdir())


@pytest.mark.parametrize("feed", [_PYPI, _DEBIAN])
def test_a_finished_file_that_is_bad_is_deleted_not_retried(
    con, tmp_path, monkeypatch, osv_zip, feed
):
    zipped = osv_zip if feed == _PYPI else feed_fakes.debian_osv_zip()
    directory = tmp_path / "snapshots"
    held = snapshots.download_path(directory, feed, "all.zip")
    held.write_bytes(b"not a zip at all")
    http.etag_path(held).write_text(_ETAG, encoding="ascii")
    http.done_path(held).write_text("", encoding="ascii")
    _use(monkeypatch, _Opener(_not_modified()))
    if feed == _PYPI:
        _sync(con, directory, feed)  # A warning: an optional feed.
    else:
        with pytest.raises(feed_service.PartialSyncError):
            _sync(con, directory, feed)
    assert snapshots.latest_snapshot(con, feed) is None
    assert not list(held.parent.iterdir())
    opener = _Opener(_whole(zipped))
    _use(monkeypatch, opener)
    results = _sync(con, directory, feed)
    assert not opener.requests[0].has_header("Range")
    (result,) = [r for r in results if r.feed == feed]
    assert result.changed
    assert not list(held.parent.iterdir())


@pytest.mark.parametrize("feed", [_PYPI, _DEBIAN])
def test_a_marked_file_is_not_stored_when_the_server_cannot_be_asked(
    con, tmp_path, monkeypatch, osv_zip, feed
):
    # Stored as fetched now, an old file would carry a false date.
    zipped = osv_zip if feed == _PYPI else feed_fakes.debian_osv_zip()
    directory = tmp_path / "snapshots"
    held = snapshots.download_path(directory, feed, "all.zip")
    held.write_bytes(zipped)
    http.etag_path(held).write_text(_ETAG, encoding="ascii")
    http.done_path(held).write_text("", encoding="ascii")
    failure = urllib.error.HTTPError(_URL, 503, "Unavailable", {}, None)
    _use(monkeypatch, _Opener(failure))
    if feed == _PYPI:
        _sync(con, directory, feed)  # A warning: an optional feed.
    else:
        with pytest.raises(feed_service.PartialSyncError):
            _sync(con, directory, feed)
    assert snapshots.latest_snapshot(con, feed) is None
    assert sorted(p.name for p in held.parent.iterdir()) == _FINISHED


def test_a_linked_feed_folder_downloads_without_resuming(
    con, tmp_path, monkeypatch, osv_zip
):
    directory = tmp_path / "snapshots"
    directory.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(elsewhere, directory / _PYPI.value)
    _use(monkeypatch, _Opener(_whole(osv_zip)))
    results = _sync(con, directory)
    (result,) = [r for r in results if r.feed == _PYPI]
    assert result.record_count == 3
    assert not (elsewhere / "download").exists()


def test_download_path_keeps_the_names_it_is_told_to(tmp_path):
    first = snapshots.download_path(tmp_path, _PYPI, "all.zip")
    first.write_bytes(b"part")
    http.etag_path(first).write_text(_ETAG, encoding="ascii")
    (first.parent / "old.zip").write_bytes(b"old")
    again = snapshots.download_path(
        tmp_path, _PYPI, "all.zip", keep=("all.zip.etag",)
    )
    assert again == first
    assert sorted(p.name for p in first.parent.iterdir()) == [
        "all.zip",
        "all.zip.etag",
    ]
