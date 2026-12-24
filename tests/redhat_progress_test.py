"""Progress output of the Red Hat mirror, with fakes.

The mirror reports each phase and the counters the code has, never a CVE ID
or any feed content. All data here is synthetic.
"""

import io
import threading

import feed_fakes
import pytest
import redhat_sync_test as base
from typer import testing

from patchtrain import cli
from patchtrain.services import errors
from patchtrain.services import feed_progress
from patchtrain.services import feeds as feed_service
from patchtrain.services import redhat_mirror
from patchtrain.store import db

# pylint: disable=protected-access,redefined-outer-name


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


@pytest.fixture(name="directory")
def _directory(tmp_path):
    return tmp_path / "vr.duckdb.snapshots"


@pytest.fixture(autouse=True)
def _no_throttle(monkeypatch):
    """Report every counter and poll the download at once."""
    monkeypatch.setattr(redhat_mirror, "_TICK_SECONDS", 0.0)
    monkeypatch.setattr(redhat_mirror, "_POLL_SECONDS", 0.005)


class _Collect:
    """A progress sink that keeps every `(text, update)` it is given."""

    def __init__(self):
        self.lines = []

    def __call__(self, text, update):
        self.lines.append((text, update))

    def phases(self):
        """The lines that start a phase."""
        return [text for text, update in self.lines if not update]

    def ticks(self):
        """The counter lines."""
        return [text for text, update in self.lines if update]


class _SlowDownloader(feed_fakes.Downloader):
    """Writes half the file, waits for a counter to be shown, then the rest."""

    def __init__(self, content, seen):
        super().__init__(content)
        self.seen = seen

    def __call__(self, url, destination, max_bytes):
        half = len(self.content) // 2
        with destination.open("wb") as handle:
            handle.write(self.content[:half])
        assert self.seen.wait(5), "no download counter was shown"
        with destination.open("ab") as handle:
            handle.write(self.content[half:])


def _sync(con, directory, fetcher, downloader, progress, **kwargs):
    return base._sync(
        con, directory, fetcher, downloader, progress=progress, **kwargs
    )


def test_the_seed_shows_each_phase_and_real_counters(con, directory):
    seen = threading.Event()
    collect = _Collect()

    def progress(text, update):
        collect(text, update)
        if update and "downloading" in text:
            seen.set()

    archive = feed_fakes.archive_for(base._ARCHIVED)
    fetcher = feed_fakes.Fetcher(vex_cves=(), archive=archive)
    _sync(con, directory, fetcher, _SlowDownloader(archive, seen), progress)
    assert collect.phases() == [
        "Red Hat: looking up the latest archive",
        "Red Hat: downloading the bulk archive",
        "Red Hat: checking the download",
        "Red Hat: unpacking and checking the files",
        "Red Hat: seed done, 3 files",
        "Red Hat: reading the changes list",
        "Red Hat: no changed files",
    ]
    assert any(
        t.startswith("Red Hat: downloading the bulk archive, ")
        and t.endswith(" bytes so far")
        for t in collect.ticks()
    )
    assert collect.ticks()[-1] == (
        "Red Hat: unpacking and checking the files, 3 so far"
    )


def test_changed_files_show_n_of_total(con, directory):
    base._sync(con, directory, *base._network())
    fetcher, downloader = base._network()
    fetcher.vex_cves = {"CVE-2099-30001", "CVE-2099-30002"}
    fetcher.overrides["changes.csv"] = base._changes(
        base._row("CVE-2099-30001", "2099-01-02T00:00:00+00:00"),
        base._row("CVE-2099-30002", "2099-01-03T00:00:00+00:00"),
    )
    collect = _Collect()
    _sync(con, directory, fetcher, downloader, collect, now=base._T2)
    assert collect.phases() == [
        "Red Hat: reading the changes list",
        "Red Hat: fetching 2 changed files",
        "Red Hat: 2 changed files done",
    ]
    assert collect.ticks() == [
        "Red Hat: changed files 1 of 2",
        "Red Hat: changed files 2 of 2",
    ]


def test_no_line_holds_a_cve_id_a_url_or_feed_content(con, directory):
    collect = _Collect()
    _sync(con, directory, *base._network(), collect)
    text = " ".join(t for t, _ in collect.lines)
    assert "CVE-" not in text
    assert "http" not in text
    assert "/" not in text


def test_a_sync_without_a_sink_prints_nothing_and_still_works(con, directory):
    result = base._redhat(_sync(con, directory, *base._network(), None))
    assert result.record_count == len(base._ARCHIVED)


def test_the_command_shows_the_phases_on_stderr_and_keeps_stdout_clean(
    tmp_path, monkeypatch
):
    archive = feed_fakes.archive_for(base._ARCHIVED)
    monkeypatch.setattr(cli, "_now", lambda: base._T1)
    monkeypatch.setattr(
        feed_service, "default_fetcher", lambda: feed_fakes.Fetcher((), archive)
    )
    monkeypatch.setattr(
        feed_service,
        "default_downloader",
        lambda: feed_fakes.Downloader(archive),
    )
    monkeypatch.setattr(feed_service.time, "sleep", base._no_sleep)
    result = testing.CliRunner().invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "sync-feeds", "--redhat-mirror"]
        + ["--no-debian", "--no-alpine", "--no-ubuntu", "--no-registry"],
    )
    assert result.exit_code == 0, result.output
    assert "Red Hat: downloading the bulk archive" in result.stderr
    assert "Red Hat: seed done, 3 files" in result.stderr
    assert "bytes so far" not in result.stderr  # Not a terminal.
    assert "Red Hat:" not in result.stdout


def test_offline_shows_no_progress(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: base._T1)
    result = testing.CliRunner().invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "sync-feeds", "--offline"],
    )
    assert "Red Hat:" not in result.stderr


def test_the_terminal_rewrites_one_line_and_ends_each_phase_with_a_newline():
    stream = io.StringIO()
    write = feed_progress.ProgressWriter(stream, terminal=True)
    write("Red Hat: downloading", False)
    write("Red Hat: downloading, 10 bytes so far", True)
    write("Red Hat: downloading, 20 bytes so far", True)
    write("Red Hat: checking", False)
    assert stream.getvalue() == (
        "Red Hat: downloading\n"
        "\rRed Hat: downloading, 10 bytes so far"
        "\rRed Hat: downloading, 20 bytes so far\n"
        "Red Hat: checking\n"
    )


def test_finish_ends_an_open_counter_line_once():
    stream = io.StringIO()
    write = feed_progress.ProgressWriter(stream, terminal=True)
    write("Red Hat: downloading, 10 bytes so far", True)
    write.finish()
    write.finish()
    stream.write("warning: something\n")
    assert stream.getvalue() == (
        "\rRed Hat: downloading, 10 bytes so far\nwarning: something\n"
    )


def test_finish_writes_nothing_when_no_counter_is_open():
    stream = io.StringIO()
    write = feed_progress.ProgressWriter(stream, terminal=True)
    write("Red Hat: checking", False)
    write.finish()
    assert stream.getvalue() == "Red Hat: checking\n"


def test_a_pipe_gets_one_short_line_per_phase_and_no_counters():
    stream = io.StringIO()
    write = feed_progress.ProgressWriter(stream, terminal=False)
    write("Red Hat: downloading", False)
    write("Red Hat: downloading, 10 bytes so far", True)
    write("Red Hat: checking", False)
    assert stream.getvalue() == "Red Hat: downloading\nRed Hat: checking\n"


def test_a_shorter_counter_blanks_the_rest_of_the_line_on_a_terminal():
    stream = io.StringIO()
    write = feed_progress.ProgressWriter(stream, terminal=True)
    write("a longer counter line", True)
    write("short", True)
    assert stream.getvalue() == "\ra longer counter line\rshort" + " " * 16


_WRITER = feed_progress.ProgressWriter


def _terminal_writer(stream, terminal):
    """A `ProgressWriter` that behaves as on a terminal under the runner."""
    del terminal
    return _WRITER(stream, terminal=True)


@pytest.mark.parametrize("warn_first", [False, True])
def test_an_error_after_an_open_counter_starts_on_a_new_line(
    tmp_path, monkeypatch, warn_first
):
    def failing_sync(*args, progress, warn, **kwargs):
        del args, kwargs
        progress("Red Hat: downloading, 10 bytes so far", True)
        if warn_first:
            warn("a feed was skipped")
        raise errors.UserError("the download failed", code="FEED_SYNC_FAILED")

    monkeypatch.setattr(cli, "_now", lambda: base._T1)
    monkeypatch.setattr(cli.feed_progress, "ProgressWriter", _terminal_writer)
    monkeypatch.setattr(feed_service, "sync_feeds", failing_sync)
    result = testing.CliRunner().invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "sync-feeds", "--redhat-mirror"]
        + ["--no-debian", "--no-alpine", "--no-ubuntu", "--no-registry"],
    )
    assert result.exit_code == 1
    counter = "\rRed Hat: downloading, 10 bytes so far\n"
    if warn_first:
        expected = counter + "warning: a feed was skipped\n"
    else:
        expected = counter
    assert result.stderr.endswith(expected + "error: the download failed\n")
