"""Mirrors the Red Hat VEX files: one bulk seed, then every listed change.

No request names a CVE of the user's findings. The seed is one archive
download. Later runs fetch every file `changes.csv` lists since the last
run, whatever CVE it is for. Files are validated and staged as they arrive;
the caller moves them into place and writes the manifest only if this module
returns, so a failed seed stores nothing. A change file that fails after good
ones raises `MirrorStopped`, which carries the manifest of the good files.
"""

import contextlib
import dataclasses
import datetime
import logging
import pathlib
import threading
import time
from collections.abc import Callable, Iterator

from patchtrain.domain import enums
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import http
from patchtrain.feeds import redhat_archive
from patchtrain.feeds import redhat_csaf
from patchtrain.services import feed_progress
from patchtrain.store import snapshots

_LOGGER = logging.getLogger(__name__)
_FEED = enums.FeedName.REDHAT_CSAF
_TICK_SECONDS = 1.0  # Least time between two counter lines.
_POLL_SECONDS = 0.5  # How often the size of the download is read.


@dataclasses.dataclass(frozen=True)
class Network:
    """The injected network, so tests use fakes and `--offline` uses none.

    Attributes:
        fetch: Downloads a small file into memory with a byte limit.
        download: Downloads a large file to disk, continuing a partial one.
        sleep: Pauses between requests.
    """

    fetch: http.Fetcher
    download: http.FileDownloader
    sleep: Callable[[float], None]


class _Paced:
    """Network calls, with a pause before every one but the first."""

    def __init__(self, network: Network) -> None:
        self._network = network
        self._requests = 0

    def _wait(self) -> None:
        if self._requests:
            self._network.sleep(redhat_csaf.REQUEST_DELAY_SECONDS)
        self._requests += 1

    def fetch(self, url: str, max_bytes: int) -> bytes:
        """Fetches a small file, after the pause."""
        self._wait()
        return self._network.fetch(url, max_bytes)

    def download(
        self, url: str, destination: pathlib.Path, max_bytes: int
    ) -> None:
        """Downloads a large file, after the pause."""
        self._wait()
        self._network.download(url, destination, max_bytes)


def _files(count: int) -> str:
    """Returns `count` with `file` or `files`."""
    return f"{count} file" if count == 1 else f"{count} files"


class _Reporter:
    """Shows the mirror's phases and counters, if a sink was given.

     The text holds counts only: never a CVE ID, a URL or file content.
    Counter lines are spaced `_TICK_SECONDS` apart.
    """

    def __init__(
        self,
        progress: feed_progress.Progress | None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._progress = progress
        self._clock = clock
        self._last = float("-inf")
        self._lock = threading.Lock()

    def phase(self, text: str) -> None:
        """Starts a phase."""
        if self._progress is not None:
            with self._lock:
                self._progress(f"Red Hat: {text}", False)

    def tick(self, text: str) -> None:
        """Shows a counter, unless one was shown a moment ago."""
        if self._progress is None:
            return
        with self._lock:
            now = self._clock()
            if now - self._last >= _TICK_SECONDS:
                self._last = now
                self._progress(f"Red Hat: {text}", True)

    @contextlib.contextmanager
    def watching(self, path: pathlib.Path, text: str) -> Iterator[None]:
        """Shows the size of `path` while its download runs."""
        finished = threading.Event()

        def watch() -> None:
            while not finished.wait(_POLL_SECONDS):
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                self.tick(f"{text}, {size} bytes so far")

        thread = threading.Thread(target=watch, daemon=True)
        if self._progress is not None:
            thread.start()
        try:
            yield
        finally:
            finished.set()
            if thread.is_alive():
                thread.join()


def _stage(
    directory: pathlib.Path,
    files: dict[str, str],
    cve_id: str,
    raw: bytes,
) -> None:
    """Validates one VEX file and stages its gzipped copy."""
    redhat_csaf.parse(raw, cve_id)
    digest = snapshots.sha256_hex(raw)
    snapshots.write_blob(
        directory, _FEED, digest, redhat_csaf.compress(raw), staged=True
    )
    files[cve_id] = digest


def _seed(
    directory: pathlib.Path,
    files: dict[str, str],
    network: _Paced,
    reporter: _Reporter,
) -> datetime.datetime:
    """Loads the bulk archive into `files`.

    Returns:
        The time the archive covers (the start of its date).

    Raises:
        FeedError: The download, checksum, or any file is not valid.
    """
    reporter.phase("looking up the latest archive")
    name, covers = redhat_archive.parse_latest(
        network.fetch(redhat_archive.LATEST_URL, redhat_archive.MAX_SMALL_BYTES)
    )
    url = redhat_archive.archive_url(name)
    expected = redhat_archive.parse_checksum(
        network.fetch(f"{url}.sha256", redhat_archive.MAX_SMALL_BYTES), name
    )
    path = snapshots.download_path(directory, _FEED, name)
    reporter.phase("downloading the bulk archive")
    with reporter.watching(path, "downloading the bulk archive"):
        network.download(url, path, redhat_archive.MAX_ARCHIVE_BYTES)
    try:
        reporter.phase("checking the download")
        if snapshots.file_sha256(path) != expected:
            raise feed_errors.FeedFormatError(
                "archive download does not match its checksum"
            )
        reporter.phase("unpacking and checking the files")
        for staged, (cve_id, raw) in enumerate(
            redhat_archive.iter_files(path), start=1
        ):
            _stage(directory, files, cve_id, raw)
            reporter.tick(f"unpacking and checking the files, {staged} so far")
    except feed_errors.FeedFormatError:
        path.unlink(missing_ok=True)  # Bad content: fetch it again next time.
        raise
    path.unlink(missing_ok=True)
    _LOGGER.info("redhat seed loaded %d files", len(files))
    reporter.phase(f"seed done, {_files(len(files))}")
    return covers


class MirrorStopped(feed_errors.FeedError):
    """A mirror run failed after it had staged good files.

    Attributes:
        manifest: What the good files give: they are valid, so the caller
            keeps them and stores this manifest. Its `as_of` is the newest
            change time before the failed file, so the next run continues
            there instead of fetching everything again.
    """

    def __init__(
        self, cause: feed_errors.FeedError, manifest: redhat_csaf.Manifest
    ) -> None:
        super().__init__(str(cause))
        self.manifest = manifest


def _named(error: feed_errors.FeedError, cve_id: str) -> feed_errors.FeedError:
    """Names the CVE ID of the Red Hat file that failed.

    A file that always fails blocks every later change on each run, so an
    operator needs to know which one it is. The ID is Red Hat's own list
    entry (checked against a strict pattern when `changes.csv` is read), not
    one of the user's findings.

    Args:
        error: What the fetch or the validation raised.
        cve_id: The CVE ID whose file failed.

    Returns:
        An error of the same type whose message starts with the CVE ID.
    """
    return type(error)(f"{cve_id}: {error}")


def _mirror_changes(
    directory: pathlib.Path,
    files: dict[str, str],
    since: datetime.datetime,
    network: _Paced,
    reporter: _Reporter,
    *,
    seeded: bool,
) -> tuple[datetime.datetime, feed_errors.FeedError | None]:
    """Fetches every file `changes.csv` lists after `since`.

    A file that fails stops the run. If good files were staged before it (or
    the seed just ran), they are kept and the failure is returned, not raised.

    Args:
        directory: Where snapshot files live.
        files: CVE ID to file hash; updated in place.
        since: Only changes after this time are fetched.
        network: The paced network.
        reporter: Shows the phases and counters.
        seeded: The seed ran in this run, so its files are worth keeping.

    Returns:
        The newest change time to record, and the failure that stopped the
        run (None if it finished). After a failure the time is the newest
        one before the failed file's, so that file is fetched again.

    Raises:
        FeedError: `changes.csv` or the first file failed and nothing good
            was staged in this run.
    """
    reporter.phase("reading the changes list")
    try:
        changed = redhat_csaf.parse_changes(
            network.fetch(
                redhat_csaf.CHANGES_URL, redhat_csaf.MAX_CHANGES_BYTES
            )
        )
    except feed_errors.FeedError as error:
        if not seeded:
            raise
        # The seed is good and was costly (one large download): keep it, and
        # let the next run continue from the seed's date.
        _LOGGER.info("redhat changes.csv failed after the seed was loaded")
        return since, error
    due = sorted(
        (when, cve_id) for cve_id, when in changed.items() if when > since
    )
    total = 0
    done: list[datetime.datetime] = []
    noun = "changed file" if len(due) == 1 else "changed files"
    reporter.phase(f"fetching {len(due)} {noun}" if due else "no changed files")
    for when, cve_id in due:
        try:
            try:
                raw = network.fetch(
                    redhat_csaf.vex_url(cve_id), redhat_csaf.MAX_BYTES
                )
            except feed_errors.NotFoundError:
                files.pop(cve_id, None)  # Listed, then withdrawn.
            else:
                total += len(raw)
                if total > redhat_csaf.MAX_SYNC_BYTES:
                    raise feed_errors.FetchError(
                        "sync exceeds the total size limit"
                    )
                _stage(directory, files, cve_id, raw)
        except feed_errors.FeedError as error:
            named = _named(error, cve_id)
            if not (seeded or done):
                raise named from error
            _LOGGER.info("redhat mirror stopped after %d files", len(done))
            # Changes at the failed file's own time are fetched again.
            return max((t for t in done if t < when), default=since), named
        done.append(when)
        reporter.tick(f"changed files {len(done)} of {len(due)}")
    if due:
        reporter.phase(f"{len(due)} {noun} done")
    _LOGGER.info("redhat mirror handled %d changed files", len(due))
    return max(done, default=since), None


def mirror(
    directory: pathlib.Path,
    old: redhat_csaf.Manifest,
    network: Network,
    progress: feed_progress.Progress | None = None,
) -> redhat_csaf.Manifest:
    """Brings a manifest up to date with Red Hat.

    Seeds from the bulk archive if the manifest has never been mirrored (no
    `as_of`: empty, or written by the first per-CVE lookup),
    then mirrors every change listed since. Files are staged; the caller
    commits them after this returns.

    Args:
        directory: Where snapshot files live.
        old: The newest manifest, or an empty one.
        network: The injected network.
        progress: Shows each phase and its counters, or None for
            no output.

    Returns:
        The new manifest. Its `as_of` moves only when files were handled,
        so a sync with no changes gives the same manifest as before.

    Raises:
        MirrorStopped: The seed worked, or some changes did, then a file
            failed. Its `manifest` covers the good files, which are staged.
        FeedError: Anything else downloaded was not valid. Staged files are
            left for the caller to discard.
    """
    paced = _Paced(network)
    reporter = _Reporter(progress)
    files = dict(old.files)
    as_of = old.as_of
    seeded = as_of is None
    if as_of is None:
        as_of = _seed(directory, files, paced, reporter)
    as_of, failure = _mirror_changes(
        directory, files, as_of, paced, reporter, seeded=seeded
    )
    manifest = redhat_csaf.Manifest(files, old.no_record, as_of)
    if failure is not None:
        raise MirrorStopped(failure, manifest) from failure
    return manifest
