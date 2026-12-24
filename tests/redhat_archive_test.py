"""Tests for the bulk archive reader and the file download (no network)."""

import datetime
import hashlib
import io
import tarfile
import urllib.error
import urllib.request
from compression import zstd

import feed_fakes
import pytest

from patchtrain.feeds import errors
from patchtrain.feeds import http
from patchtrain.feeds import redhat_archive

_SHA = "ab" * 32
_NAME = "csaf_vex_2026-11-22.tar.zst"


def _read(tmp_path, data):
    path = tmp_path / "a.tar.zst"
    path.write_bytes(data)
    return list(redhat_archive.iter_files(path))


# --- names and checksum ------------------------------------------------------


def test_latest_gives_the_name_and_the_start_of_its_day():
    name, covers = redhat_archive.parse_latest(
        b" csaf_vex_2026-11-22.tar.zst\n"
    )
    assert name == _NAME
    assert covers == datetime.datetime(
        2026, 11, 22, tzinfo=datetime.timezone.utc
    )
    assert redhat_archive.archive_url(name).endswith("/" + _NAME)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"../csaf_vex_2026-11-22.tar.zst",
        b"csaf_vex_2026-11-22.tar.zst\nsecond line",
        b"csaf_vex_2026-13-40.tar.zst",
        b"csaf_vex_2026-11-22.tar.gz",
        b"\xff\xfe",
    ],
)
def test_latest_rejects_anything_else(data):
    with pytest.raises(errors.FeedFormatError):
        redhat_archive.parse_latest(data)


def test_checksum_reads_the_hash_for_this_archive_only():
    line = f"{_SHA}  {_NAME}".encode()
    assert redhat_archive.parse_checksum(line, _NAME) == _SHA
    assert redhat_archive.parse_checksum(line + b"\n", _NAME) == _SHA


@pytest.mark.parametrize(
    "data",
    [
        b"",
        f"{_SHA}  other.tar.zst".encode(),
        f"{_SHA[:-1]}  {_NAME}".encode(),
        f"{_SHA.upper()}  {_NAME}".encode(),
        _SHA.encode(),
        b"\xff",
    ],
)
def test_checksum_rejects_anything_else(data):
    with pytest.raises(errors.FeedFormatError):
        redhat_archive.parse_checksum(data, _NAME)


# --- members ---------------------------------------------------------


def test_a_good_archive_yields_each_file_once(tmp_path):
    items = _read(
        tmp_path, feed_fakes.archive_for(["CVE-2099-0002", "CVE-2099-0001"])
    )
    assert [cve for cve, _ in items] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert items[0][1] == feed_fakes.vex_for("CVE-2099-0001")


def test_an_empty_tar_is_valid_and_year_folders_are_skipped(tmp_path):
    assert not _read(tmp_path, feed_fakes.build_archive([]))
    folder = feed_fakes.build_archive(
        [("2099", b"", tarfile.DIRTYPE, ""), ("2099/cve-2099-0001.json", b"{}")]
    )
    assert [cve for cve, _ in _read(tmp_path, folder)] == ["CVE-2099-0001"]


@pytest.mark.parametrize(
    "name",
    [
        "../2099/cve-2099-0001.json",
        "2099/../cve-2099-0001.json",
        "/2099/cve-2099-0001.json",
        "./2099/cve-2099-0001.json",
        "2099//cve-2099-0001.json",
        "2098/cve-2099-0001.json",
        "2099/cve-2099-1.json",
        "2099/sub/cve-2099-0001.json",
        "2099/cve-2099-0001.json.bak",
        "2099/CVE-2099-0001.json",
        "cve-2099-0001.json",
        "..",
        "",
    ],
)
def test_names_outside_the_pattern_are_refused(tmp_path, name):
    with pytest.raises(errors.FeedFormatError, match="unexpected member"):
        _read(
            tmp_path,
            feed_fakes.build_archive([(name or "x", b"{}")])
            if name
            else feed_fakes.build_archive([("", b"{}")]),
        )


@pytest.mark.parametrize(
    "kind",
    [
        tarfile.SYMTYPE,
        tarfile.LNKTYPE,
        tarfile.CHRTYPE,
        tarfile.BLKTYPE,
        tarfile.FIFOTYPE,
    ],
)
def test_links_and_devices_are_refused_even_with_a_good_name(tmp_path, kind):
    archive = feed_fakes.build_archive(
        [("2099/cve-2099-0001.json", b"", kind, "target")]
    )
    with pytest.raises(errors.FeedFormatError, match="unexpected member"):
        _read(tmp_path, archive)


def test_a_folder_that_is_not_a_year_is_refused(tmp_path):
    archive = feed_fakes.build_archive([("etc", b"", tarfile.DIRTYPE, "")])
    with pytest.raises(errors.FeedFormatError, match="unexpected member"):
        _read(tmp_path, archive)


def test_a_repeated_name_is_refused(tmp_path):
    member = ("2099/cve-2099-0001.json", b"{}")
    with pytest.raises(errors.FeedFormatError, match="repeats"):
        _read(tmp_path, feed_fakes.build_archive([member, member]))


def test_an_oversize_member_is_refused_before_it_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(redhat_archive, "MAX_MEMBER_BYTES", 10)
    archive = feed_fakes.build_archive([("2099/cve-2099-0001.json", b"x" * 11)])
    with pytest.raises(errors.FeedFormatError, match="too large"):
        _read(tmp_path, archive)


def test_a_member_at_the_limit_is_accepted(tmp_path, monkeypatch):
    monkeypatch.setattr(redhat_archive, "MAX_MEMBER_BYTES", 10)
    archive = feed_fakes.build_archive([("2099/cve-2099-0001.json", b"x" * 10)])
    assert _read(tmp_path, archive) == [("CVE-2099-0001", b"x" * 10)]


def test_the_unpacked_total_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(redhat_archive, "MAX_UNPACKED_BYTES", 30_000)
    monkeypatch.setattr(redhat_archive, "MAX_HEADER_BYTES", 20_000)
    archive = feed_fakes.build_archive(
        [(f"2099/cve-2099-000{n}.json", b"x" * 20_000) for n in range(1, 6)]
    )
    with pytest.raises(errors.FeedFormatError, match="too large"):
        _read(tmp_path, archive)


def test_a_total_under_the_cap_is_accepted(tmp_path, monkeypatch):
    monkeypatch.setattr(redhat_archive, "MAX_UNPACKED_BYTES", 80_000)
    monkeypatch.setattr(redhat_archive, "MAX_HEADER_BYTES", 20_000)
    archive = feed_fakes.build_archive(
        [(f"2099/cve-2099-000{n}.json", b"x" * 20_000) for n in range(1, 4)]
    )
    assert len(_read(tmp_path, archive)) == 3


# --- headers and empty entries count too ---------------


def _tar_zst(infos, fmt=tarfile.GNU_FORMAT):
    """Builds `.tar.zst` bytes from `(TarInfo, content)` pairs."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=fmt) as archive:
        for info, content in infos:
            info.mtime = 0
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content) if content else None)
    return zstd.compress(buffer.getvalue())


def test_an_oversize_pax_header_is_refused_and_small_on_the_wire(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(redhat_archive, "MAX_HEADER_BYTES", 100_000)
    info = tarfile.TarInfo("2099/cve-2099-0001.json")
    info.pax_headers = {"comment": "x" * 5_000_000}
    archive = _tar_zst([(info, b"{}")], tarfile.PAX_FORMAT)
    assert len(archive) < 10_000  # 5 MB header, a few KB on the wire
    with pytest.raises(errors.FeedFormatError, match="header|too large a read"):
        _read(tmp_path, archive)


def test_a_normal_pax_header_is_accepted(tmp_path):
    info = tarfile.TarInfo("2099/cve-2099-0001.json")
    info.pax_headers = {"comment": "x" * 2000}
    archive = _tar_zst([(info, b"{}")], tarfile.PAX_FORMAT)
    assert _read(tmp_path, archive) == [("CVE-2099-0001", b"{}")]


def test_an_oversize_gnu_long_name_header_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(redhat_archive, "MAX_HEADER_BYTES", 1000)
    info = tarfile.TarInfo("2099/" + "a" * 300_000 + ".json")
    with pytest.raises(errors.FeedFormatError, match="header|too large a read"):
        _read(tmp_path, _tar_zst([(info, b"{}")]))


def test_a_flood_of_folder_entries_is_stopped_by_the_entry_cap(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(redhat_archive, "MAX_ENTRIES", 50)
    folders = []
    for _ in range(5000):
        info = tarfile.TarInfo("2099")
        info.type = tarfile.DIRTYPE
        folders.append((info, b""))
    archive = _tar_zst(folders)
    assert len(archive) < 10_000
    with pytest.raises(errors.FeedFormatError, match="too many entries"):
        _read(tmp_path, archive)


def test_the_entry_cap_counts_files_too(tmp_path, monkeypatch):
    monkeypatch.setattr(redhat_archive, "MAX_ENTRIES", 2)
    archive = feed_fakes.archive_for(
        ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]
    )
    with pytest.raises(errors.FeedFormatError, match="too many entries"):
        _read(tmp_path, archive)


@pytest.mark.parametrize("size", [-1, 10**9])
def test_one_huge_read_is_refused_before_it_happens(size):
    class _Stream:
        reads = 0

        def read(self, count):
            type(self).reads += 1
            return b"\0" * count

    reader = redhat_archive._BoundedReader(  # pylint: disable=protected-access
        _Stream()
    )
    with pytest.raises(errors.FeedFormatError, match="too large a read"):
        reader.read(size)
    assert _Stream.reads == 0


@pytest.mark.parametrize(
    "pax",
    [
        {"GNU.sparse.major": "1", "GNU.sparse.minor": "0"},
        {"GNU.sparse.realsize": "100", "GNU.sparse.name": "x"},
        {"GNU.sparse.map": "0,10"},
        {"GNU.sparse.numblocks": "1", "GNU.sparse.offset": "0"},
    ],
)
def test_pax_sparse_members_are_refused(tmp_path, pax):
    """A pax 1.0 sparse file has the regular type, so the type is no test."""
    info = tarfile.TarInfo("2099/cve-2099-0001.json")
    info.pax_headers = pax
    archive = _tar_zst([(info, b"{}")], tarfile.PAX_FORMAT)
    with pytest.raises(errors.FeedFormatError):
        _read(tmp_path, archive)


@pytest.mark.parametrize("how", ["pax key", "sparse map"])
def test_the_member_check_itself_refuses_sparse_files(how):
    """Where `tarfile` does not stop first, `_check_member` must."""
    info = tarfile.TarInfo("2099/cve-2099-0001.json")
    assert info.type == tarfile.REGTYPE
    if how == "pax key":
        info.pax_headers = {"GNU.sparse.map": "0,1"}
    else:
        info.sparse = [(0, 1)]
    with pytest.raises(errors.FeedFormatError, match="unexpected member"):
        # Called directly: `tarfile` stops some sparse members before this
        # check, and the check must hold on its own.
        redhat_archive._check_member(  # pylint: disable=protected-access
            info, set()
        )


def test_an_ordinary_pax_key_is_not_mistaken_for_sparse(tmp_path):
    info = tarfile.TarInfo("2099/cve-2099-0001.json")
    info.pax_headers = {"comment": "plain", "SCHILY.xattr.user.a": "b"}
    archive = _tar_zst([(info, b"{}")], tarfile.PAX_FORMAT)
    assert _read(tmp_path, archive) == [("CVE-2099-0001", b"{}")]


def test_a_contiguous_file_member_is_refused(tmp_path):
    archive = feed_fakes.build_archive(
        [("2099/cve-2099-0001.json", b"", tarfile.CONTTYPE, "")]
    )
    with pytest.raises(errors.FeedFormatError, match="unexpected member"):
        _read(tmp_path, archive)


@pytest.mark.parametrize(
    "data",
    [b"", b"not zstd at all", b"\x28\xb5\x2f\xfd" + b"\0" * 8],
)
def test_garbage_is_a_clean_error(tmp_path, data):
    with pytest.raises(errors.FeedFormatError):
        _read(tmp_path, data)


def test_every_truncation_point_is_a_clean_error(tmp_path):
    good = feed_fakes.archive_for(["CVE-2099-0001", "CVE-2099-0002"])
    for cut in range(0, len(good), max(1, len(good) // 40)):
        try:
            _read(tmp_path, good[:cut])
        except errors.FeedFormatError:
            continue
        pytest.fail(f"truncation at {cut} was not refused")


def test_a_zstd_window_over_the_limit_is_refused(tmp_path, monkeypatch):
    archive = feed_fakes.build_archive(
        [("2099/cve-2099-0001.json", b"\0" * 3_000_000)]
    )
    assert len(_read(tmp_path, archive)) == 1  # fine with the real limit
    monkeypatch.setattr(redhat_archive, "_WINDOW_LOG_MAX", 10)
    with pytest.raises(errors.FeedFormatError):
        _read(tmp_path, archive)


# --- redirect pin and resumable download ----------------------------------


def test_redirects_to_another_host_are_refused():
    handler = http._HttpsOnlyRedirects()  # pylint: disable=protected-access
    request = urllib.request.Request("https://a.example.test/x")
    with pytest.raises(errors.FetchError, match="another host"):
        handler.redirect_request(
            request, io.BytesIO(), 302, "Found", {}, "https://b.example.test/x"
        )
    same = handler.redirect_request(
        request, io.BytesIO(), 302, "Found", {}, "https://A.example.test/y"
    )
    assert same.full_url == "https://A.example.test/y"


class _Response(io.BytesIO):
    """A response with a status and headers."""

    def __init__(self, body, status=200, headers=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _Opener:
    """An opener that returns a response or raises, and records requests."""

    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.requests = []

    def open(self, request, timeout):
        del timeout
        self.requests.append(request)
        if self.error:
            raise self.error
        return self.response


def _use(monkeypatch, opener):
    monkeypatch.setattr(
        http.urllib.request, "build_opener", lambda *handlers: opener
    )


_URL = "https://example.test/a.tar.zst"


def test_a_download_writes_a_private_file(tmp_path, monkeypatch):
    opener = _Opener(_Response(b"abcdef"))
    _use(monkeypatch, opener)
    target = tmp_path / "a.part"
    http.fetch_to_file(_URL, target, max_bytes=100)
    assert target.read_bytes() == b"abcdef"
    assert target.stat().st_mode & 0o777 == 0o600
    assert not opener.requests[0].has_header("Range")


class _SizeWatchingResponse(_Response):
    """A response that records the size of the target before each read."""

    def __init__(self, body, target):
        super().__init__(body)
        self.target = target
        self.sizes = []

    def read(self, size=-1):
        self.sizes.append(
            self.target.stat().st_size if self.target.exists() else None
        )
        return super().read(size)


def test_a_download_grows_the_final_file_while_it_runs(tmp_path, monkeypatch):
    # The mirror's "bytes so far" counter reads the size of this path while
    # the download runs, so the bytes must land in it as they come,
    # not in a temporary file renamed at the end.
    target = tmp_path / "a.part"
    chunk = 64 * 1024
    response = _SizeWatchingResponse(b"x" * (3 * chunk), target)
    _use(monkeypatch, _Opener(response))
    http.fetch_to_file(_URL, target, max_bytes=4 * chunk)
    assert response.sizes == [0, chunk, 2 * chunk, 3 * chunk]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.part"]


def test_a_partial_file_is_continued_with_a_range_request(
    tmp_path, monkeypatch
):
    target = tmp_path / "a.part"
    target.write_bytes(b"abc")
    opener = _Opener(_Response(b"def", 206, {"Content-Range": "bytes 3-5/6"}))
    _use(monkeypatch, opener)
    http.fetch_to_file(_URL, target, max_bytes=100)
    assert opener.requests[0].get_header("Range") == "bytes=3-"
    assert target.read_bytes() == b"abcdef"


def test_a_server_that_sends_everything_again_starts_over(
    tmp_path, monkeypatch
):
    target = tmp_path / "a.part"
    target.write_bytes(b"abc")
    _use(monkeypatch, _Opener(_Response(b"abcdef", 200)))
    http.fetch_to_file(_URL, target, max_bytes=100)
    assert target.read_bytes() == b"abcdef"


@pytest.mark.parametrize(
    "header", [None, "bytes 0-5/6", "bytes 9-12/20", "junk"]
)
def test_a_range_that_does_not_start_where_asked_is_refused(
    tmp_path, monkeypatch, header
):
    target = tmp_path / "a.part"
    target.write_bytes(b"abc")
    headers = {"Content-Range": header} if header else {}
    _use(monkeypatch, _Opener(_Response(b"xyz", 206, headers)))
    with pytest.raises(errors.FetchError, match="range"):
        http.fetch_to_file(_URL, target, max_bytes=100)
    assert not target.exists()


def test_a_complete_file_answers_416_and_is_left_alone(tmp_path, monkeypatch):
    target = tmp_path / "a.part"
    target.write_bytes(b"abcdef")
    error = urllib.error.HTTPError(_URL, 416, "Range", {}, None)
    _use(monkeypatch, _Opener(error=error))
    http.fetch_to_file(_URL, target, max_bytes=100)
    assert target.read_bytes() == b"abcdef"


def test_the_size_cap_counts_what_is_already_there(tmp_path, monkeypatch):
    target = tmp_path / "a.part"
    target.write_bytes(b"abc")
    _use(
        monkeypatch,
        _Opener(_Response(b"defgh", 206, {"Content-Range": "bytes 3-7/8"})),
    )
    with pytest.raises(errors.FetchError, match="exceeds"):
        http.fetch_to_file(_URL, target, max_bytes=6)
    assert not target.exists()


def test_a_partial_file_over_the_cap_is_dropped_first(tmp_path, monkeypatch):
    target = tmp_path / "a.part"
    target.write_bytes(b"x" * 50)
    opener = _Opener(_Response(b"abc"))
    _use(monkeypatch, opener)
    http.fetch_to_file(_URL, target, max_bytes=10)
    assert target.read_bytes() == b"abc"
    assert not opener.requests[0].has_header("Range")


@pytest.mark.parametrize(
    "url", ["http://example.test/x", "ftp://example.test/x", "file:///etc/x"]
)
def test_a_download_requires_https(tmp_path, url):
    with pytest.raises(errors.FetchError, match="HTTPS"):
        http.fetch_to_file(url, tmp_path / "x", max_bytes=10)


@pytest.mark.parametrize(
    "error, expected",
    [
        (
            urllib.error.HTTPError(_URL, 404, "m", {}, None),
            errors.NotFoundError,
        ),
        (urllib.error.HTTPError(_URL, 503, "m", {}, None), errors.FetchError),
        (urllib.error.URLError("down"), errors.FetchError),
        (TimeoutError("slow"), errors.FetchError),
    ],
)
def test_download_errors_are_fetch_errors(
    tmp_path, monkeypatch, error, expected
):
    _use(monkeypatch, _Opener(error=error))
    with pytest.raises(expected):
        http.fetch_to_file(_URL, tmp_path / "x", max_bytes=10)


def test_a_slow_download_stops_at_the_deadline_and_can_be_continued(
    tmp_path, monkeypatch
):
    ticks = iter(range(0, 1000, 10))
    target = tmp_path / "a.part"
    _use(monkeypatch, _Opener(_Response(b"abcdef")))
    monkeypatch.setattr(http, "_CHUNK", 2)
    with pytest.raises(errors.FetchError, match="too long"):
        http.fetch_to_file(
            _URL,
            target,
            max_bytes=100,
            deadline_seconds=15,
            clock=lambda: next(ticks),
        )
    assert target.exists() and 0 < target.stat().st_size < 6  # kept
    _use(monkeypatch, _Opener(_Response(b"abcdef")))
    http.fetch_to_file(_URL, target, max_bytes=100)  # default deadline
    assert target.read_bytes() == b"abcdef"


def test_old_partial_downloads_are_deleted_when_a_new_one_starts(tmp_path):
    from patchtrain.domain import enums  # pylint: disable=import-outside-toplevel
    from patchtrain.store import snapshots  # pylint: disable=import-outside-toplevel

    feed = enums.FeedName.REDHAT_CSAF
    old = snapshots.download_path(tmp_path, feed, "csaf_vex_2026-11-01.tar.zst")
    old.write_bytes(b"partial")
    new = snapshots.download_path(tmp_path, feed, "csaf_vex_2026-11-22.tar.zst")
    new.write_bytes(b"newer")
    again = snapshots.download_path(
        tmp_path, feed, "csaf_vex_2026-11-22.tar.zst"
    )
    assert not old.exists() and again == new and new.read_bytes() == b"newer"


def test_the_hash_of_a_file_is_read_in_chunks(tmp_path):
    from patchtrain.store import snapshots  # pylint: disable=import-outside-toplevel

    path = tmp_path / "f"
    path.write_bytes(b"abc" * 1000)
    assert (
        snapshots.file_sha256(path) == hashlib.sha256(b"abc" * 1000).hexdigest()
    )
