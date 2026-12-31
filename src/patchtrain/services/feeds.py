"""Feed synchronization and loading use cases."""

import contextlib
import contextvars
import dataclasses
import datetime
import functools
import logging
import os
import pathlib
import tempfile
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from typing import Any, Final

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.domain import text as domain_text
from patchtrain.domain import versions
from patchtrain.feeds import alpine
from patchtrain.feeds import amazon
from patchtrain.feeds import cisa_kev
from patchtrain.feeds import debian
from patchtrain.feeds import debian_cve_list
from patchtrain.feeds import debian_osv
from patchtrain.feeds import endoflife
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import first_epss
from patchtrain.feeds import http
from patchtrain.feeds import osv
from patchtrain.feeds import redhat_csaf
from patchtrain.feeds import registry
from patchtrain.feeds import ubuntu
from patchtrain.feeds import ubuntu_vex
from patchtrain.policy import osv as osv_policy
from patchtrain.policy import pep440_version
from patchtrain.policy import upgrade_warnings
from patchtrain.os_providers import PROVIDERS as _OS_PROVIDERS
from patchtrain.services import errors
from patchtrain.services import feed_progress
from patchtrain.services import redhat_mirror
from patchtrain.store import feed_attempts
from patchtrain.store import repository
from patchtrain.store import snapshots

_LOGGER = logging.getLogger(__name__)


class MissingSnapshotError(errors.UserError):
    """A required feed has no snapshot. Run `sync-feeds` first."""

    default_code = "FEED_MISSING"


class PartialSyncError(errors.UserError):
    """The Red Hat mirror or an Amazon Linux feed stopped after others.

    The snapshots of the feeds before it (KEV, EPSS, endoflife.date and the
    Red Hat manifest) are already on disk, so their results are carried here
    for the caller to show with the failure.

    Attributes:
        results: The stored feeds' results, in feed order.
    """

    default_code = "SYNC_INCOMPLETE"

    def __init__(self, message: str, results: list["FeedSyncResult"]) -> None:
        super().__init__(message)
        self.results = results


_ATTEMPTS: contextvars.ContextVar[
    dict[enums.FeedName, tuple[str, str | None]] | None
] = contextvars.ContextVar("feed_attempts", default=None)
"""The outcome of each feed tried while `recording_attempts` is open."""
_FAILED_CODE: Final = "FEED_SYNC_FAILED"


def _note(
    feed: enums.FeedName, error: Exception | None = None, code: str = ""
) -> None:
    """Notes that a feed was tried, and how it went (OS-D27).

    Args:
        feed: The feed.
        error: The failure, or None when the download was stored.
        code: The error code to note instead of the failure's own.
    """
    seen = _ATTEMPTS.get()
    if seen is None:
        return
    if error is None and not code:
        seen[feed] = ("ok", None)
        return
    seen[feed] = ("failed", code or getattr(error, "code", _FAILED_CODE))


@contextlib.contextmanager
def recording_attempts(
    con: duckdb.DuckDBPyConnection, now: datetime.datetime
) -> Iterator[None]:
    """Stores the outcome of each feed a sync inside it tries (OS-D27).

    The outcomes are stored when the block ends, also when it fails, so a
    failed download is remembered until the next sync tries the feed.

    Args:
        con: The sync's open, writable connection.
        now: The sync time, stored as each attempt's time.

    Yields:
        Nothing.
    """
    seen: dict[enums.FeedName, tuple[str, str | None]] = {}
    token = _ATTEMPTS.set(seen)
    try:
        yield
    finally:
        _ATTEMPTS.reset(token)
        feed_attempts.record(con, seen, now)


def default_downloader() -> http.FileDownloader:
    """Returns the real file downloader. Tests replace this."""
    return http.download_file


def default_fetcher() -> http.Fetcher:
    """Returns the real downloader. Tests replace this to avoid the network."""
    return http.download


def default_conditional_fetcher() -> http.ConditionalFetcher | None:
    """Returns the real "only if changed" downloader for OSV.

    When a test has replaced `default_fetcher`, there is none, so OSV is
    downloaded through that replacement as before.

    Returns:
        A conditional fetcher, or None.
    """
    if default_fetcher() is not http.download:
        return None
    return http.conditional_fetcher_for()


def bundle_fetchers(ca_bundle: pathlib.Path | None) -> dict[str, Any]:
    """`sync_feeds`' downloaders for `--ca-bundle`, by argument name.

    Args:
        ca_bundle: The CA bundle, or None for the defaults.

    Returns:
        `fetcher`, `gzip_fetcher`, `registry_fetcher`,
        `conditional_fetcher` and `downloader`, each trusting only the
        bundle; empty without one.
    """
    if not ca_bundle:
        return {}
    return {
        "fetcher": bundle_fetcher(ca_bundle),
        "gzip_fetcher": bundle_gzip_fetcher(ca_bundle),
        "registry_fetcher": bundle_accepting_fetcher(ca_bundle),
        "conditional_fetcher": bundle_conditional_fetcher(ca_bundle),
        "downloader": bundle_downloader(ca_bundle),
    }


def bundle_conditional_fetcher(
    ca_bundle: pathlib.Path,
) -> http.ConditionalFetcher:
    """Returns an "only if changed" downloader trusting only a CA bundle.

    Args:
        ca_bundle: The CA bundle (`sync-feeds --ca-bundle`).

    Returns:
        A function from (URL, byte limit, stored validators) to the answer.
    """
    return http.conditional_fetcher_for(ca_bundle)


def default_gzip_fetcher() -> http.Fetcher:
    """Returns the downloader for a file the server can send gzipped.

    The real one asks for gzip. When a test has replaced `default_fetcher`,
    that replacement is returned instead, so replacing the one function
    keeps every request off the network.

    Returns:
        A function from (URL, byte limit) to the body.
    """
    fetch = default_fetcher()
    return http.gzip_download if fetch is http.download else fetch


def bundle_fetcher(ca_bundle: pathlib.Path) -> http.Fetcher:
    """Returns a fetcher that trusts only the given CA bundle file.

    Args:
        ca_bundle: The CA bundle (`sync-feeds --ca-bundle`).

    Returns:
        A function from (URL, byte limit) to response bytes. The file is read
        when the first request is made, and an unreadable one stops the run
        without printing its path.
    """
    return http.fetcher_for(ca_bundle)


def bundle_downloader(ca_bundle: pathlib.Path) -> http.FileDownloader:
    """Returns a file downloader that trusts only the given CA bundle file.

    Args:
        ca_bundle: The CA bundle (`sync-feeds --ca-bundle`).

    Returns:
        A function from (URL, file path, byte limit) that downloads to a file.
    """
    return http.downloader_for(ca_bundle)


MAVEN_LINES: Final = registry.MAX_LINES
"""The default of `sync-feeds --maven-lines` (V4-D26)."""
MAX_MAVEN_LINES: Final = registry.MAX_MAVEN_LINES
"""Its upper bound."""

_EndOfLife = endoflife.EndOfLife
"""The module's type, named here because `LoadedFeeds.endoflife` shadows the
module inside that class."""


@dataclasses.dataclass(frozen=True)
class _FeedSpec:
    """How to download, validate, and store one feed."""

    name: enums.FeedName
    url: str
    max_bytes: int
    extension: str
    parse: Callable[[bytes], Any]
    count: Callable[[Any], int]
    required: bool = True
    """False for a feed added later (Node.js dates): an offline sync and a
    run without it carry on, and no warning that needs it is given."""


def endoflife_java_feeds() -> dict[enums.JavaVendor, enums.FeedName]:
    """The snapshot of each JDK vendor's end-of-life list (V4-D30).

    Returns:
        Vendor to its feed name.
    """
    return {
        enums.JavaVendor.TEMURIN: enums.FeedName.ENDOFLIFE_JAVA_TEMURIN,
        enums.JavaVendor.CORRETTO: enums.FeedName.ENDOFLIFE_JAVA_CORRETTO,
        enums.JavaVendor.REDHAT: enums.FeedName.ENDOFLIFE_JAVA_REDHAT,
        enums.JavaVendor.ORACLE: enums.FeedName.ENDOFLIFE_JAVA_ORACLE,
    }


# Adding a feed means adding one row here and a parser module.
_FEEDS: tuple[_FeedSpec, ...] = (
    _FeedSpec(
        enums.FeedName.CISA_KEV,
        cisa_kev.URL,
        cisa_kev.MAX_BYTES,
        "json",
        cisa_kev.parse,
        lambda catalog: len(catalog.cve_ids),
    ),
    _FeedSpec(
        enums.FeedName.FIRST_EPSS,
        first_epss.URL,
        first_epss.MAX_COMPRESSED_BYTES,
        "csv.gz",
        first_epss.parse,
        lambda epss: len(epss.scores),
    ),
    _FeedSpec(
        enums.FeedName.ENDOFLIFE,
        endoflife.URL,
        endoflife.MAX_BYTES,
        "json",
        endoflife.parse,
        lambda eol: len(eol.releases),
    ),
    _FeedSpec(
        enums.FeedName.ENDOFLIFE_NODEJS,
        endoflife.NODEJS_URL,
        endoflife.MAX_BYTES,
        "json",
        endoflife.parse_nodejs,
        lambda eol: len(eol.releases),
        required=False,
    ),
    *(
        _FeedSpec(
            feed,
            endoflife.JAVA_URLS[vendor],
            endoflife.MAX_BYTES,
            "json",
            endoflife.parse_java,
            lambda eol: len(eol.releases),
            required=False,
        )
        for vendor, feed in endoflife_java_feeds().items()
    ),
    *(
        _FeedSpec(
            feed,
            url,
            endoflife.MAX_BYTES,
            "json",
            endoflife.parse,
            lambda eol: len(eol.releases),
            required=False,
        )
        for feed, url in endoflife.OS_URLS.items()
    ),
)


_SPECS = {spec.name: spec for spec in _FEEDS}


@dataclasses.dataclass(frozen=True)
class FeedSyncResult:
    """The outcome of syncing one feed.

    Attributes:
        feed: Which feed.
        snapshot: The snapshot now in use.
        changed: True if new content was stored.
        record_count: Entries in the feed (CVEs for KEV, Red Hat and Amazon
            Linux, scores for EPSS, releases for endoflife.date, CVE entries
            for the Debian tracker, fixes for Alpine SecDB, CVEs naming a
            package for an Ubuntu release, CVE documents for the Ubuntu VEX
            archive).
        not_fetched: True when the stored snapshot already holds today's
            data, so nothing was downloaded (EPSS).
    """

    feed: enums.FeedName
    snapshot: records.SnapshotRecord
    changed: bool
    record_count: int
    not_fetched: bool = False


@dataclasses.dataclass(frozen=True)
class LoadedFeeds:
    """Parsed snapshots ready for evaluation."""

    kev_snapshot: records.SnapshotRecord
    kev: cisa_kev.KevCatalog
    epss_snapshot: records.SnapshotRecord
    epss: first_epss.EpssScores
    redhat: "RedHatData"
    endoflife_snapshot: records.SnapshotRecord
    endoflife: endoflife.EndOfLife
    amazon: Mapping[
        enums.FeedName,
        tuple[records.SnapshotRecord, amazon.AmazonAdvisories],
    ] = dataclasses.field(default_factory=dict)
    debian: tuple[records.SnapshotRecord, debian.DebianTracker] | None = None
    alpine: tuple[records.SnapshotRecord, alpine.AlpineSecdb] | None = None
    osv: Mapping[
        enums.FeedName,
        tuple[records.SnapshotRecord, Mapping[str, tuple[osv.Advisory, ...]]],
    ] = dataclasses.field(default_factory=dict)
    registry: Mapping[
        enums.PackageEcosystem,
        tuple[records.SnapshotRecord, dict[str, registry.Entry]],
    ] = dataclasses.field(default_factory=dict)
    ubuntu: Mapping[
        enums.FeedName,
        tuple[records.SnapshotRecord, ubuntu.UbuntuOval],
    ] = dataclasses.field(default_factory=dict)
    ubuntu_vex: (
        tuple[records.SnapshotRecord, ubuntu_vex.UbuntuTriage] | None
    ) = None
    nodejs: tuple[records.SnapshotRecord, _EndOfLife] | None = None
    """endoflife.date's Node.js lines (V4-D25), or None when never
    synced."""
    java: Mapping[
        enums.JavaVendor, tuple[records.SnapshotRecord, _EndOfLife]
    ] = dataclasses.field(default_factory=dict)
    """endoflife.date's JDK lines per vendor (V4-D30), read only when an
    asset has a Java runtime; a vendor never synced is absent."""
    os_support: Mapping[
        enums.FeedName, tuple[records.SnapshotRecord, _EndOfLife]
    ] = dataclasses.field(default_factory=dict)
    """endoflife.date's Debian, Ubuntu and Alpine releases (V4-D72), read
    only when a finding is on that OS; a list never synced is absent."""
    debian_old: (
        tuple[records.SnapshotRecord, debian_osv.DebianOldFixes] | None
    ) = None
    """The DSA and DLA fixes of Debian 9 to 11 from OSV (V4-D70), read only
    when an asset is on one of them, or None."""
    debian_list: (
        tuple[records.SnapshotRecord, debian_cve_list.DebianCveList] | None
    ) = None
    """The tracker CVE list's Debian 9 to 11 fixes (V4-D76), read only when
    an asset is on one of them, or None."""
    installed: Mapping[str, Mapping[tuple[str, str], tuple[str, ...]]] = (
        dataclasses.field(default_factory=dict)
    )
    """Not a feed: each asset's installed packages from its newest scan
    that listed any (`repository.installed_packages`), read beside the
    feeds for the npm peer warning."""
    references: Mapping[tuple[str, str], records.AdvisoryReferences] = (
        dataclasses.field(default_factory=dict)
    )
    """Not a feed: the stored reference URLs of the findings' advisory IDs,
    per asset and ID (`repository.advisory_references`, V4-D77), read
    beside the feeds to pair an ID OSV lacks with one OSV has that cites
    the same report."""
    bundles: Mapping[str, tuple[str, ...]] = dataclasses.field(
        default_factory=dict
    )
    """Not a feed: each Maven artifact with findings to the artifacts whose
    code it bundles (V4-D79), so their OSV advisories are read for it."""
    osv_named: Mapping[enums.FeedName, Mapping[str, tuple[str, ...]]] = (
        dataclasses.field(default_factory=dict)
    )
    """For each OSV snapshot read, the packages it names for each of the
    findings' advisory IDs (upper case), so that an advisory in OSV only for
    other packages is told apart from one not in OSV."""

    @property
    def snapshot_ids(self) -> list[str]:
        """IDs of the snapshots used, for the evaluation run record.

        The Amazon Linux, Debian, Alpine, Ubuntu, OSV and registry snapshots
        are listed only when they were read, so a run on a database that never
        downloaded them records what it always did.
        """
        return [
            self.kev_snapshot.snapshot_id,
            self.epss_snapshot.snapshot_id,
            self.redhat.snapshot.snapshot_id,
            self.endoflife_snapshot.snapshot_id,
            *(snapshot.snapshot_id for snapshot, _ in self.amazon.values()),
            *(
                held[0].snapshot_id
                for held in (self.debian, self.alpine)
                if held is not None
            ),
            *(snapshot.snapshot_id for snapshot, _ in self.ubuntu.values()),
            *(
                held[0].snapshot_id
                for held in (self.ubuntu_vex, self.nodejs)
                if held is not None
            ),
            *(snapshot.snapshot_id for snapshot, _ in self.osv.values()),
            *(snapshot.snapshot_id for snapshot, _ in self.registry.values()),
            *(snapshot.snapshot_id for snapshot, _ in self.java.values()),
            *(snapshot.snapshot_id for snapshot, _ in self.os_support.values()),
            *((self.debian_old[0].snapshot_id,) if self.debian_old else ()),
            *((self.debian_list[0].snapshot_id,) if self.debian_list else ()),
        ]


def snapshot_directory(db_path: str | os.PathLike[str]) -> pathlib.Path:
    """Returns the snapshot directory that belongs to a database file."""
    return pathlib.Path(f"{os.fspath(db_path)}.snapshots")


def _download_valid(spec: _FeedSpec, fetch: http.Fetcher) -> bytes:
    """Downloads a feed and validates it before anything is stored."""
    try:
        content = fetch(spec.url, spec.max_bytes)
        spec.parse(content)
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{spec.name.value}: {error}", code="FEED_SYNC_FAILED"
        ) from error
    return content


def _read(directory: pathlib.Path, snapshot: records.SnapshotRecord) -> bytes:
    """Reads a snapshot, turning storage problems into user errors."""
    try:
        return snapshots.read_snapshot(directory, snapshot)
    except snapshots.SnapshotCorruptError as error:
        raise errors.UserError(str(error), code="FEED_INVALID") from error


def _todays_epss(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    now: datetime.datetime,
) -> tuple[records.SnapshotRecord, first_epss.EpssScores] | None:
    """Returns the stored EPSS snapshot when it already holds today's scores.

    FIRST publishes the scores once a day and asks batch users to fetch the
    file once a day, so a snapshot whose score date is today (UTC) is not
    fetched again: nothing newer can exist. A run before FIRST
    publishes today's file still downloads it.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        now: The current time (aware).

    Returns:
        The snapshot and its parsed scores, or None to download.
    """
    snapshot = snapshots.latest_snapshot(con, enums.FeedName.FIRST_EPSS)
    if snapshot is None:
        return None
    try:
        scores = first_epss.parse(snapshots.read_snapshot(directory, snapshot))
    except (snapshots.SnapshotCorruptError, feed_errors.FeedFormatError):
        return None  # A missing or damaged file is fetched again.
    today = now.astimezone(datetime.timezone.utc).date().isoformat()
    if scores.score_date[:10] != today:
        return None
    return snapshot, scores


def sync_feeds(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    *,
    now: datetime.datetime,
    offline: bool = False,
    fetcher: http.Fetcher | None = None,
    downloader: http.FileDownloader | None = None,
    sleep: Callable[[float], None] = time.sleep,
    redhat_mirror_enabled: bool = False,
    amazon_enabled: bool = True,
    registry_enabled: bool = False,
    registry_fetcher: http.AcceptingFetcher | None = None,
    registry_exclude: tuple[str, ...] | None = None,
    planned_registry: RegistryPlan | None = None,
    warn: Callable[[str], None] | None = None,
    osv_feeds: Collection[enums.FeedName] = (),
    debian_enabled: bool = True,
    alpine_enabled: bool = True,
    gzip_fetcher: http.Fetcher | None = None,
    conditional_fetcher: http.ConditionalFetcher | None = None,
    ubuntu_enabled: bool = True,
    ubuntu_vex_enabled: bool = False,
    progress: feed_progress.Progress | None = None,
) -> list[FeedSyncResult]:
    """Downloads, validates, and snapshots every feed.

    Data is validated before it is stored, so an invalid download never
    becomes a snapshot. With `offline`, nothing is downloaded and the newest
    existing snapshots are reported.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        now: Current time, passed in so callers and tests control it.
        offline: Skip the network.
        fetcher: Downloads a URL with a byte limit. Tests pass a fake.
        downloader: Downloads a large file to disk, continuing a partial
            one. Tests pass a fake.
        sleep: Pauses between Red Hat requests. Tests pass a no-op.
        redhat_mirror_enabled: Seed and mirror the Red Hat VEX files. Off by
            default: nothing is requested from Red Hat.
        registry_enabled: Ask npm, PyPI and Maven Central for the published
            versions of the packages in the stored findings. Off by default:
            the package names are sent to those registries, so nothing is
            requested unless this is set (decision 0023). Never done offline.
        registry_fetcher: Downloads a URL with a byte limit and an `Accept`
            header. Tests pass a fake.
        registry_exclude: The user's exclusion rules (`registry.
            parse_exclusions`); a package whose name matches one is never
            sent. Required, even if empty, when `registry_enabled` is set
            and not offline: with no list the sync refuses to send anything
            (owner decision 2026-11-29).
        planned_registry: The plan from `registry_plan` that the caller
            showed the user; exactly its names are requested, and the plan
            is not built again. None builds it here.
        progress: Shows the phase and counters of the Red Hat mirror, which
            is the longest feed. Counts only. None shows nothing.
        warn: Shows a warning line to the user, such as a stored registry
            file that fails its check and is not used. None
            logs it.
        osv_feeds: The OSV ecosystems to download (`osv.FEEDS`). Empty by
            default: nothing is requested from OSV, because the files are
            large (the five together are about 290 MB). Stored snapshots of
            the others are reported, never requested.
        amazon_enabled: Download the Amazon Linux advisories (AL2 and
            AL2023). On by default (V2B-D12); pass False to request
            nothing from Amazon.
        debian_enabled: Download the Debian Security Tracker file, and,
            when `osv_feeds` names `OSV_DEBIAN`, OSV's Debian file (95 MB)
            and the tracker's CVE list (71 MB) for the fixes of Debian 9 to
            11 (V4-D70, V4-D76). On by default
            (V2B-D17); pass False to request nothing for Debian.
        alpine_enabled: Download Alpine SecDB for every branch. On by
            default (V2B-D17); pass False to request nothing from Alpine.
        gzip_fetcher: Downloads a URL asking for a gzipped body, for the
            Debian file. Defaults to `fetcher` when one is given (tests),
            else `default_gzip_fetcher()`.
        conditional_fetcher: Downloads an OSV archive only if it changed
            since the newest snapshot. Defaults to none when
            `fetcher` is given (tests), else `default_conditional_fetcher()`.
        ubuntu_enabled: Download Canonical's OVAL file of each Ubuntu
            release read (`ubuntu.RELEASES`). On by default, as every newly
            supported OS is (V2B-D17, V2B-D24); pass False to request
            nothing from Canonical.
        ubuntu_vex_enabled: Download Canonical's VEX archive (88.6 MB, about
            6 minutes to read) to tell an Ubuntu CVE not yet evaluated from
            one that needs a fix (V4-D22). Off by default. Nothing of
            the user's is sent: the address is the same for every user.

    Returns:
        One result per feed. The Amazon releases, Debian, Alpine and the
        Ubuntu releases appear only when they have a snapshot (just stored,
        or kept from an earlier run).

    Raises:
        MissingSnapshotError: `offline` is set and a required feed has no
            snapshot (the Amazon snapshots are never required).
        PartialSyncError: The Red Hat mirror or an optional feed failed
            after the earlier feeds were stored; it carries their results.
        UserError: A download failed or did not validate, or the registry
            lookup is on and there is no exclusion list.
    """
    if registry_enabled and not offline and registry_exclude is None:
        raise errors.UsageError(
            "Registry lookups send package names to public registries, so"
            " an exclusion list is required: give --registry-exclude with"
            " a file naming the internal and private packages to keep off"
            " the wire (an empty file means none)."
        )
    fetch = fetcher or default_fetcher()
    say = warn or _log_warning
    results = []
    for spec in _FEEDS:
        synced = _sync_listed(
            con,
            directory,
            spec,
            now=now,
            offline=offline,
            fetch=fetch,
            warn=say,
        )
        if synced is not None:
            results.append(_log(synced))
    try:
        results.append(
            _sync_redhat(
                con,
                directory,
                now=now,
                offline=offline,
                mirror=redhat_mirror_enabled,
                network=redhat_mirror.Network(
                    fetch, downloader or default_downloader(), sleep
                ),
                progress=progress,
            )
        )
        _sync_amazon(
            con,
            directory,
            results,
            now=now,
            download=amazon_enabled and not offline,
            fetch=fetch,
        )
        _sync_provider_feeds(
            con,
            directory,
            results,
            now=now,
            feed_enabled={
                "alpine_enabled": alpine_enabled,
                "debian_enabled": debian_enabled,
                "ubuntu_enabled": ubuntu_enabled,
            },
            offline=offline,
            fetch=fetch,
            gzip_fetch=gzip_fetcher
            or (fetcher if fetcher is not None else default_gzip_fetcher()),
            sleep=sleep,
        )
        ensure_ubuntu_extracts(con, directory, now=now)
        _sync_ubuntu_vex(
            con,
            directory,
            results,
            now=now,
            download=ubuntu_vex_enabled and not offline,
            build_missing=offline,
            fetch=fetch,
        )
        conditional = (
            conditional_fetcher
            if conditional_fetcher is not None
            else (default_conditional_fetcher() if fetcher is None else None)
        )
        _sync_debian_osv(
            con,
            directory,
            results,
            now=now,
            download=debian_enabled
            and enums.FeedName.OSV_DEBIAN in osv_feeds
            and not offline,
            build_missing=offline,
            fetch=fetch,
            conditional=conditional,
            list_fetch=gzip_fetcher
            or (fetcher if fetcher is not None else default_gzip_fetcher()),
        )
        _sync_registry(
            con,
            directory,
            results,
            now=now,
            enabled=registry_enabled and not offline,
            fetch=registry_fetcher or http.accepting_fetcher_for(),
            sleep=sleep,
            exclude=registry_exclude or (),
            plan=planned_registry,
            warn=warn,
        )
        _sync_osv(
            con,
            directory,
            results,
            now=now,
            requested=() if offline else osv_feeds,
            fetch=fetch,
            warn=say,
            conditional=conditional,
        )
    except MissingSnapshotError:
        raise
    except errors.UserError as error:
        raise PartialSyncError(str(error), results) from error
    return results


def _read_amazon(
    directory: pathlib.Path,
    snapshot: records.SnapshotRecord,
) -> amazon.AmazonAdvisories:
    """Reads and parses a stored Amazon Linux snapshot as user errors.

    Args:
        directory: Where snapshot files live.
        snapshot: The snapshot to read.

    Returns:
        The parsed advisories.

    Raises:
        UserError: The file fails its hash check or validation.
    """
    try:
        return amazon.parse(_read(directory, snapshot), snapshot.feed_name)
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{snapshot.feed_name.value}: {error}", code="FEED_INVALID"
        ) from error


def _sync_amazon(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    *,
    now: datetime.datetime,
    download: bool,
    fetch: http.Fetcher,
) -> None:
    """Snapshots the Amazon Linux advisories, if they are switched on.

    Amazon is optional, so a release with no snapshot is skipped, never an
    error: a database from an earlier version has none, and `evaluate` does
    not need one. With `download` off nothing is requested and each stored
    snapshot is reported. With it on, each release is downloaded, checked
    against the checksum Amazon gives, parsed, and only then stored. A
    failure stops the run after the releases before it were stored.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        results: The sync's results so far. One is appended for each release
            that has a snapshot, as soon as it is stored, so a failure on the
            next release still leaves the earlier ones reported.
        now: The fetch time.
        download: True to request the files.
        fetch: Downloads a URL with a byte limit.

    Raises:
        UserError: A download or a stored file failed validation.
    """
    for feed in amazon.FEEDS:
        if download:
            try:
                content = amazon.download(fetch, feed)
                parsed = amazon.parse(content, feed)
            except feed_errors.FeedError as error:
                _note(feed, error)
                raise errors.UserError(
                    f"{feed.value}: {error}", code="FEED_SYNC_FAILED"
                ) from error
            _note(feed)
            snapshot, changed = snapshots.write_snapshot(
                con,
                directory,
                feed,
                content,
                fetched_at=now,
                extension="xml.gz",
            )
        else:
            held = snapshots.latest_snapshot(con, feed)
            if held is None:
                continue
            snapshot, changed = held, False
            parsed = _read_amazon(directory, snapshot)
        results.append(
            _log(FeedSyncResult(feed, snapshot, changed, parsed.cve_count))
        )


@dataclasses.dataclass(frozen=True)
class ParentRead:
    """What to read of a PyPI parent's releases (V4-D56).

    Attributes:
        children: The normalised names of the packages with findings it
            brings in.
        floor: The lowest version of the parent the findings show, or None
            when none can be read; the releases read start at its major.minor
            line.
    """

    children: frozenset[str]
    floor: str | None = None


@dataclasses.dataclass(frozen=True)
class RegistryPlan:
    """What a registry sync would send, worked out before anything is sent.

    Attributes:
        names: For each ecosystem, the package names that would be requested
            now: valid names in the stored findings with no stored answer
            younger than a day, at most `registry.MAX_PACKAGES_PER_SYNC`.
        refused: Names in the findings that are not valid package names for
            their registry; they are never sent.
        excluded: Distinct names kept back by the user's exclusion list.
        wanted: For each ecosystem, every valid name in the findings that
            the exclusion list lets through, sent now or not; the sync keeps
            their stored answers and drops the rest.
        stored: For each ecosystem, the answers in the newest snapshot,
            decoded once for the plan and the sync.
        damaged: Registries whose stored file failed its hash check or
            validation; their answers are not used and every name is asked
            again.
        mod_requests: For a registry that keeps each version's floor in a
            file of its own (Go, Maven), the most such files this sync would
            ask for, over every package it asks about (V4-D19 b, V4-D26).
        later_line: Maven names with a finding that may move to a later
            line, the only ones whose Java levels are asked for (V4-D26).
        maven_lines: How many of each Maven package's newest lines have
            their first release's Java level asked for.
        children: The npm names with findings; the npm snapshot keeps each
            version's dependency ranges on these names only (ADR 0028).
        relocate: Maven names with a finding that has no fix whose newest
            release's POM may be read now for a `<relocation>`: those not
            read for their newest release, and those whose version list is
            asked again (it is read only when that list names a newer
            release); at most `registry.MAX_RELOCATIONS_PER_SYNC` (V4-D49).
        parents: PyPI direct parents of a finding's package, each with the
            names of the packages with findings it brings in and the lowest
            version found; the requirements of the releases from the start of
            its major.minor line on those names are read (V4-D56).
        parent_reads: The most release documents this sync would ask for
            to read them.
    """

    names: Mapping[enums.PackageEcosystem, tuple[str, ...]]
    refused: int
    excluded: int = 0
    wanted: Mapping[enums.PackageEcosystem, frozenset[str]] = dataclasses.field(
        default_factory=dict, repr=False
    )
    stored: Mapping[enums.PackageEcosystem, Mapping[str, registry.Entry]] = (
        dataclasses.field(default_factory=dict, repr=False)
    )
    damaged: tuple[enums.FeedName, ...] = ()
    mod_requests: Mapping[enums.PackageEcosystem, int] = dataclasses.field(
        default_factory=dict
    )
    later_line: frozenset[str] = frozenset()
    maven_lines: int = registry.MAX_LINES
    children: frozenset[str] = frozenset()
    relocate: frozenset[str] = frozenset()
    parents: Mapping[str, ParentRead] = dataclasses.field(default_factory=dict)
    parent_reads: int = 0

    @property
    def total(self) -> int:
        """How many names would be sent in all."""
        return sum(len(names) for names in self.names.values())

    def notice(self) -> str:
        """Says what would be sent, and to whom.

        Returns:
            One line naming each registry host and its count, and what is
            not sent. Names are never listed.
        """
        parts = [
            f"{len(names)} to {registry.REGISTRIES[eco].host}"
            for eco, names in self.names.items()
            if names
        ]
        where = ", ".join(parts)
        count = domain_text.plural(self.total, "package name")
        notice = (
            f"Sending {count} ({where}), one at"
            " a time. Only the names are sent: no host, image, repository,"
            " version or CVE of yours."
        )
        mods = sum(self.mod_requests.values())
        maven = self.mod_requests.get(enums.PackageEcosystem.MAVEN, 0)
        if maven:
            notice += (
                " Maven also asks for the Gradle module file (else the POM)"
                " of the first release of each of the newest"
                f" {self.maven_lines} lines of each package with a fix on a"
                " later line, whichever version you run, to read its Java"
                f" level, and keeps them for good: up to {2 * maven} more"
                " requests."
            )
        if mods - maven:
            requests = self.total + mods - maven
            minutes = domain_text.plural(max(1, round(requests / 60)), "minute")
            notice += (
                " Go also asks for the go.mod of the newest"
                f" {registry.MAX_MOD_VERSIONS} listed versions of each module,"
                " whichever you run, and keeps them for good: up to"
                f" {requests} requests in all, about"
                f" {minutes} at one a second."
            )
        if self.parent_reads:
            more = domain_text.plural(self.parent_reads, "more request")
            notice += (
                " PyPI also asks for the document of each of"
                f" {registry.MAX_LINE_RELEASES} releases, from the first one"
                " of the major.minor line you run, of each package that"
                " brings in a package with a finding, to read what it"
                " requires (only a published release number is sent; the"
                " first names your line, such as 3.2.0, not your version),"
                " and keeps them until a newer release appears: up to"
                f" {more}."
            )
        if self.relocate:
            poms = domain_text.plural(len(self.relocate), "more request")
            notice += (
                " Maven also asks for the POM of the newest release of each"
                " package with a finding that has no fix, to read where it"
                " moved, and keeps it until a newer release appears: up to"
                f" {poms}."
            )
        return notice


_EXCLUSION_FILE_MODE = 0o600
"""Who may read the exclusion list: its owner only, as for the database."""

_EXCLUSION_TEMPLATE = """\
# Package names that must never be sent to the public registries
# (registry.npmjs.org, pypi.org, repo1.maven.org, index.crates.io,
# proxy.golang.org) by `sync-feeds`.
#
# One rule per line, with no space in it. A rule matches every package name
# that starts with it, ignoring case. Lines starting with # and blank lines
# are ignored; a comment must be on its own line, never after a rule (a rule
# with a space or a # in it is refused).
#
# List your INTERNAL and PRIVATE packages here, for example:
#   @acme/            every package of the npm scope @acme
#   com.acme.         every Maven group under com.acme.
#   acme-internal-    PyPI packages named acme-internal-...
#
# The first `sync-feeds` creates this file empty and sends the names of ALL
# your npm, PyPI, Maven, Cargo, Go and Ruby packages in that run, before
# anything is listed
# here. From the next run on, a name that starts with a rule below is never
# sent. An empty file (just these comments) holds nothing back.
"""


def default_exclusion_path(db_path: str | os.PathLike[str]) -> pathlib.Path:
    """Returns where a database's registry exclusion list lives by default.

    Args:
        db_path: The database file.

    Returns:
        The file next to the database, `<db>.registry-exclude.txt`.
    """
    return pathlib.Path(f"{os.fspath(db_path)}.registry-exclude.txt")


def create_exclusion_template(path: pathlib.Path) -> bool:
    """Writes a commented, empty exclusion list if there is none yet.

    The file will hold the names of the user's private packages, so it is
    created readable by its owner only (mode 0600, as the database files
    are), and never over an existing file or link.

    Args:
        path: Where the list belongs.

    Returns:
        True if the file was created now, False if it already existed.

    Raises:
        UserError: The file could not be written.
    """
    try:
        descriptor = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _EXCLUSION_FILE_MODE
        )
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(_EXCLUSION_TEMPLATE)
    except FileExistsError:
        return False
    except OSError:
        raise errors.UserError(
            "The registry exclusion list could not be created.",
            code="FILE_UNWRITABLE",
        ) from None
    return True


def load_registry_exclusions(path: pathlib.Path) -> tuple[str, ...]:
    """Reads the registry exclusion list a user keeps.

    Args:
        path: The list file; it may be empty.

    Returns:
        The rules (see `registry.parse_exclusions`).

    Raises:
        UserError: The file cannot be read, or fails validation. The message
            never repeats its text.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(registry.MAX_EXCLUDE_BYTES + 1)
    except OSError:
        raise errors.UserError(
            "The registry exclusion list could not be read.",
            code="FILE_UNREADABLE",
        ) from None
    try:
        return registry.parse_exclusions(data)
    except feed_errors.FeedFormatError as error:
        raise errors.UserError(str(error), code="SETTINGS_INVALID") from None


def _registry_names(
    con: duckdb.DuckDBPyConnection, exclude: tuple[str, ...] = ()
) -> tuple[dict[enums.PackageEcosystem, set[str]], int, int, set[str]]:
    """Collects the package names of the stored findings, by registry.

    The exclusion rules are prepared once and each distinct name is tested
    once, however many findings name it. An npm finding's
    dependents (the packages that list it, from the scanner's dependency
    graph) are asked for too, so their peer ranges can be read, and
    so are its direct parents, for parent bumps (ADR
    0028); they pass the same name check and exclusion list.

    Args:
        con: An open connection.
        exclude: Rules from the exclusion list; a matching name is left out.

    Returns:
        The names by ecosystem, how many finding rows had a name that is
        not valid, how many distinct names the exclusion list kept back,
        and the npm names that have findings of their own or depend on one
        (whose dependency ranges a snapshot keeps, ADR 0028, V4-D33).
    """
    wanted: dict[enums.PackageEcosystem, set[str]] = {
        eco: set() for eco in registry.REGISTRIES
    }
    refused = 0
    excluded: set[tuple[enums.PackageEcosystem, str]] = set()
    matches = registry.exclusion_matcher(exclude)
    seen: dict[tuple[enums.PackageEcosystem, str], bool] = {}
    children: set[str] = set()
    for stored in repository.latest_findings(con):
        finding = stored.finding
        eco = finding.package_ecosystem
        if eco not in registry.REGISTRIES or not finding.package_name:
            continue
        if eco == enums.PackageEcosystem.NPM:
            # A dependent may be the middle of a chain (V4-D33), so the
            # direct parent's ranges on it are kept too.
            children.add(finding.package_name)
            children.update(package_name(d) for d in finding.dependents)
        names = (
            finding.package_name,
            *(package_name(dependent) for dependent in finding.dependents),
            *(
                package_name(parent)
                for parent in finding.direct_parents
                if eco
                in (enums.PackageEcosystem.NPM, enums.PackageEcosystem.PYPI)
            ),
        )
        for name in names:
            if not registry.is_valid_name(eco, name):
                refused += 1
                continue
            if (eco, name) not in seen:
                seen[(eco, name)] = matches(name)
            if seen[(eco, name)]:
                excluded.add((eco, name))
                continue
            key = (
                registry.pypi_key(name)
                if eco == enums.PackageEcosystem.PYPI
                else name
            )
            wanted[eco].add(key)
    if any(
        item.finding.package_ecosystem == enums.PackageEcosystem.MAVEN
        and (item.finding.package_name or "").startswith(
            "org.springframework.boot:"
        )
        for item in repository.latest_findings(con)
    ):
        if matches(registry.BOOT_BOM):
            excluded.add((enums.PackageEcosystem.MAVEN, registry.BOOT_BOM))
        else:
            wanted[enums.PackageEcosystem.MAVEN].add(registry.BOOT_BOM)
    return wanted, refused, len(excluded), children


def package_name(package_id: str) -> str:
    """The name in a scanner package ID such as `@scope/pkg@1.2.3`.

    Args:
        package_id: The ID, `name@version`.

    Returns:
        The part before the last `@` (the whole ID when there is none to
        split on, which the name check then refuses).
    """
    name, _, _ = package_id.rpartition("@")
    return name or package_id


def _stamp(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _is_fresh(entry: registry.Entry, now: datetime.datetime) -> bool:
    fetched = datetime.datetime.strptime(
        entry.fetched, "%Y-%m-%dT%H:%M:%SZ"
    ).replace(tzinfo=datetime.timezone.utc)
    return (now - fetched).total_seconds() < registry.STALE_AFTER_SECONDS


def _stored_registry(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    eco: enums.PackageEcosystem,
) -> dict[str, registry.Entry]:
    held = snapshots.latest_snapshot(con, registry.REGISTRIES[eco].feed)
    if held is None:
        return {}
    try:
        return registry.decode_snapshot(_read(directory, held), eco)
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{held.feed_name.value}: {error}", code="FEED_INVALID"
        ) from error


def _log_warning(message: str) -> None:
    """Logs a warning when the caller shows none to the user."""
    _LOGGER.warning("%s", message)


def _usable_registry(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    eco: enums.PackageEcosystem,
) -> dict[str, registry.Entry] | None:
    """Reads the stored answers of one registry for a sync.

    Returns:
        The answers, or None when the stored file fails its hash check or
        validation. A sync then treats that registry as never asked, so
        one damaged file does not stop the sync of the other feeds.
    """
    try:
        return _stored_registry(con, directory, eco)
    except errors.UserError:
        return None


def _newest_versions(
    eco: enums.PackageEcosystem, listed: Sequence[str], limit: int
) -> list[str]:
    """Picks the newest versions of a package, newest first.

    Args:
        eco: The ecosystem, whose comparator orders the versions.
        listed: The registry's versions.
        limit: How many to keep.

    Returns:
        At most `limit` versions the comparator can read, newest first.
    """
    rules = osv_policy.ECOSYSTEMS[eco]
    readable = []
    for version in listed:
        try:
            readable.append((version, rules.prepare(version)))
        except versions.InvalidVersionError:
            continue

    def by_version(left: tuple[str, str], right: tuple[str, str]) -> int:
        try:
            return rules.compare(right[1], left[1])
        except versions.InvalidVersionError:
            return 0

    ordered = sorted(readable, key=functools.cmp_to_key(by_version))
    return [version for version, _ in ordered[:limit]]


def _mods_missing(
    eco: enums.PackageEcosystem,
    entry: registry.Entry | None,
    needed: bool = True,
    lines: int = registry.MAX_LINES,
    name: str = "",
) -> list[str]:
    """Lists the version files still to ask for.

    Args:
        eco: The ecosystem.
        entry: The stored answer for the package, or None.
        needed: For a registry read by line (Maven), False when no finding
            of the package may move to a later line, so no Java level is
            needed (V4-D26).
        lines: How many of a Maven package's newest lines are read.
        name: The package; for the Spring Boot BOM the newest
            `registry.MAX_BOM_RELEASES` releases are read.

    Returns:
        The versions with no stored floor: the newest ones (Go, at most
        `registry.MAX_MOD_VERSIONS`), or the first release of each of the
        newest `lines` lines (Maven), whichever version the
        fleet runs; empty for a registry without version files, or a
        package the registry does not know.
    """
    source = registry.REGISTRIES[eco]
    if source.mod_url is None or entry is None:
        return []
    if not entry.found or entry.published.runtime is None:
        return []
    if name == registry.BOOT_BOM:
        chosen = _newest_versions(
            eco, entry.published.versions, registry.MAX_BOM_RELEASES
        )
    elif source.mod_by_line:
        if not needed:
            return []
        chosen = list(
            upgrade_warnings.line_starts(
                entry.published.versions, lines
            ).values()
        )
    else:
        chosen = _newest_versions(
            eco, entry.published.versions, registry.MAX_MOD_VERSIONS
        )
    # `chosen` is already capped: by `lines` for Maven, by
    # MAX_MOD_VERSIONS otherwise.
    runtime = entry.published.runtime
    return [
        v
        for v in chosen
        if v not in runtime
        or (
            name == registry.BOOT_BOM
            and registry.bom_before_security(runtime[v])
        )
    ]


def _new_mods(
    source: registry.Registry, name: str, later: bool, maven_lines: int
) -> int:
    """How many version files a name not yet stored will be asked for."""
    if name == registry.BOOT_BOM:
        return registry.MAX_BOM_RELEASES
    if source.mod_by_line:
        return maven_lines if later else 0
    return registry.MAX_MOD_VERSIONS


def registry_plan(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    now: datetime.datetime,
    exclude: tuple[str, ...] = (),
    maven_lines: int = registry.MAX_LINES,
) -> RegistryPlan:
    """Works out which package names a registry sync would send.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        now: The sync's time.
        exclude: Rules from the exclusion list; a matching name is never
            sent.
        maven_lines: How many of each Maven package's newest lines have
            their Java level read (`sync-feeds --maven-lines`, V4-D26).

    Returns:
        The names to request, by ecosystem, and how many names were refused
        or excluded.

        A registry whose stored file fails its hash check or validation is
        listed in `damaged` and planned as if never asked: every name is
        asked again, up to the cap.
    """
    wanted, refused, excluded, children = _registry_names(con, exclude)
    parents = _pypi_parents(con, wanted[enums.PackageEcosystem.PYPI])
    later = _later_line(con)
    no_fix = _no_fix(con) & wanted[enums.PackageEcosystem.MAVEN]
    names = {}
    stored = {}
    damaged = []
    mods: dict[enums.PackageEcosystem, int] = {}
    relocate: frozenset[str] = frozenset()
    for eco, source in registry.REGISTRIES.items():
        usable = _usable_registry(con, directory, eco)
        if usable is None:
            damaged.append(source.feed)
        stored[eco] = usable or {}
        if eco == enums.PackageEcosystem.MAVEN:
            relocate = frozenset(
                sorted(
                    name
                    for name in no_fix
                    if _relocation_due(stored[eco].get(name))
                    or not _is_fresh(stored[eco][name], now)
                )[: registry.MAX_RELOCATIONS_PER_SYNC]
            )
        pending = [
            name
            for name in sorted(wanted[eco])
            if name not in stored[eco]
            or not _is_fresh(stored[eco][name], now)
            or _mods_missing(
                eco, stored[eco][name], name in later, maven_lines, name
            )
            or name in relocate
            or _reads_due(eco, parents.get(name), stored[eco].get(name))
        ]
        names[eco] = tuple(pending[: registry.MAX_PACKAGES_PER_SYNC])
        if source.mod_url is not None:
            mods[eco] = sum(
                len(
                    _mods_missing(
                        eco,
                        stored[eco].get(name),
                        name in later,
                        maven_lines,
                        name,
                    )
                )
                if name in stored[eco]
                else _new_mods(source, name, name in later, maven_lines)
                for name in names[eco]
            )
    return RegistryPlan(
        names,
        refused,
        excluded,
        wanted={eco: frozenset(found) for eco, found in wanted.items()},
        stored=stored,
        damaged=tuple(damaged),
        mod_requests=mods,
        later_line=later,
        maven_lines=maven_lines,
        children=frozenset(children),
        relocate=relocate,
        parents=parents,
        parent_reads=_parent_reads(
            names[enums.PackageEcosystem.PYPI],
            parents,
            stored[enums.PackageEcosystem.PYPI],
        ),
    )


def _reads_due(
    eco: enums.PackageEcosystem,
    read: ParentRead | None,
    entry: registry.Entry | None,
) -> bool:
    """Whether a PyPI parent still has releases to read (V4-D56)."""
    return (
        eco == enums.PackageEcosystem.PYPI
        and read is not None
        and bool(_releases_missing(entry, read.floor))
    )


def _parent_reads(
    names: Collection[str],
    parents: Mapping[str, ParentRead],
    stored: Mapping[str, registry.Entry],
) -> int:
    """The most release documents a sync would ask for (V4-D56)."""
    return sum(
        len(_releases_missing(stored.get(n), parents[n].floor))
        for n in names
        if n in parents
    )


def _pypi_parents(
    con: duckdb.DuckDBPyConnection, wanted: Collection[str]
) -> dict[str, ParentRead]:
    """The PyPI parents of packages with findings (V4-D56).

    Args:
        con: An open connection.
        wanted: The normalised PyPI names the registry sync may ask about
            (valid, and not on the exclusion list).

    Returns:
        Each direct parent in `wanted`, by normalised name, with the
        normalised names of the packages with findings it brings in and
        the lowest installed version of it.
    """
    found: dict[str, set[str]] = {}
    floors: dict[str, str] = {}
    for stored in repository.latest_findings(con):
        finding = stored.finding
        if (
            finding.package_ecosystem != enums.PackageEcosystem.PYPI
            or not finding.package_name
        ):
            continue
        child = registry.pypi_key(finding.package_name)
        for parent in finding.direct_parents:
            key = registry.pypi_key(package_name(parent))
            if key in wanted and child in wanted:
                found.setdefault(key, set()).add(child)
                floors[key] = _lower(floors.get(key), parent.rpartition("@")[2])
    return {
        key: ParentRead(frozenset(children), floors.get(key) or None)
        for key, children in found.items()
    }


def _lower(held: str | None, found: str) -> str:
    """The lower of two PyPI versions; one that cannot be read is dropped."""
    try:
        parsed = pep440_version.parse(found)
    except ValueError:
        return held or ""
    if not held:
        return found
    return found if parsed < pep440_version.parse(held) else held


def _releases_wanted(
    entry: registry.Entry | None, floor: str | None = None
) -> list[str]:
    """The releases of a PyPI parent whose requirements are read.

    Args:
        entry: The parent's answer, or None.
        floor: The lowest installed version. The window is the 40 releases
            from the first one of its major.minor line (epoch included), so
            the first request names the line, not the installed version.
            None reads the newest 20.

    Returns:
        The versions, oldest first, never a pre-release or withdrawn one;
        empty when the floor cannot be read.
    """
    if entry is None or not entry.found:
        return []
    published = entry.published
    rules = osv_policy.ECOSYSTEMS[enums.PackageEcosystem.PYPI]
    finals = [
        v
        for v in published.versions
        if v not in published.withdrawn and not _pre_release(rules, v)
    ]
    if floor is None:
        newest = _newest_versions(
            enums.PackageEcosystem.PYPI, finals, registry.MAX_PARENT_RELEASES
        )
        return newest[::-1]
    try:
        line = pep440_version.line(floor)
    except ValueError:
        return []
    window = [v for v in finals if _in_or_after(v, line)]
    window.sort(key=pep440_version.parse)
    return window[: registry.MAX_LINE_RELEASES]


def _in_or_after(version: str, line: tuple[int, int, int]) -> bool:
    """Whether a PyPI version is in a line or later; one unreadable is not."""
    try:
        return pep440_version.line(version) >= line
    except ValueError:
        return False


def _pre_release(rules: osv_policy._Rules, version: str) -> bool:
    try:
        return rules.is_pre_release(version)
    except versions.InvalidVersionError:
        return True


def _releases_missing(
    entry: registry.Entry | None, floor: str | None = None
) -> list[str]:
    """The releases still to ask for; 40 when nothing is stored."""
    if entry is None:
        return [""] * registry.MAX_LINE_RELEASES
    held = entry.published.dependencies or {}
    return [v for v in _releases_wanted(entry, floor) if v not in held]


def _no_fix(con: duckdb.DuckDBPyConnection) -> frozenset[str]:
    """The Maven packages with a finding whose scanner gives no fix (V4-D49).

    Their newest release's POM is read for a `<relocation>`, since an
    artifact with no fix may have moved to new coordinates.

    Args:
        con: An open connection.

    Returns:
        The package names, as the findings give them.
    """
    return frozenset(
        stored.finding.package_name
        for stored in repository.latest_findings(con)
        if stored.finding.package_ecosystem == enums.PackageEcosystem.MAVEN
        and stored.finding.package_name
        and not (stored.finding.scanner_fixed_ver or "").strip()
    )


def _newest_release(
    eco: enums.PackageEcosystem, listed: Sequence[str]
) -> str | None:
    """The newest listed version that is not a pre-release, or None.

    A date-stamped release (`20040902.021138`) only looks newer than the
    numbered ones, so it is passed over while any numbered release is
    listed; a package numbered only by date keeps its newest.
    """
    rules = osv_policy.ECOSYSTEMS[eco]
    stable = [
        version
        for version in _newest_versions(eco, listed, len(listed))
        if not rules.is_pre_release(rules.prepare(version))
    ]
    numbered = [
        version
        for version in stable
        if not osv_policy.is_date_stamped(rules.prepare(version))
    ]
    found = numbered or stable
    return found[0] if found else None


def _relocation_due(entry: registry.Entry | None) -> bool:
    """Whether a Maven package's newest release POM is still to be read.

    Args:
        entry: The stored answer, or None when there is none yet.

    Returns:
        True with no answer yet, or when the newest release is not the
        one whose POM was read; False for a package Maven does not know.
    """
    if entry is None:
        return True
    if not entry.found:
        return False
    newest = _newest_release(
        enums.PackageEcosystem.MAVEN, entry.published.versions
    )
    held = entry.published.relocation
    return newest is not None and (held is None or held[0] != newest)


def _later_line(con: duckdb.DuckDBPyConnection) -> frozenset[str]:
    """The Maven packages with a finding that may move to a later line.

    A fix on the installed line keeps that line's Java level, so only these
    need one (V4-D26). Only the scanner's stated fixed versions are read: a
    finding that names none does not count.

    Args:
        con: An open connection.

    Returns:
        The package names, as the findings give them.
    """
    found = set()
    for stored in repository.latest_findings(con):
        finding = stored.finding
        if (
            finding.package_ecosystem != enums.PackageEcosystem.MAVEN
            or not finding.package_name
            or not finding.installed_version
        ):
            continue
        line = upgrade_warnings.maven_line(finding.installed_version)
        fixes = [
            part.strip()
            for part in (finding.scanner_fixed_ver or "").split(",")
            if part.strip()
        ]
        if any(upgrade_warnings.maven_line(fix) != line for fix in fixes):
            found.add(finding.package_name)
    return frozenset(found)


def _pacer(sleep: Callable[[float], None]) -> Callable[[], None]:
    """Pauses before every request but the first of a registry's run."""
    started = False

    def pace() -> None:
        nonlocal started
        if started:
            sleep(registry.MIN_INTERVAL_SECONDS)
        started = True

    return pace


def _ask_registry(
    eco: enums.PackageEcosystem,
    source: registry.Registry,
    name: str,
    previous: registry.Entry | None,
    now: datetime.datetime,
    fetch: http.AcceptingFetcher,
    pace: Callable[[], None],
    needed: bool = True,
    lines: int = registry.MAX_LINES,
    *,
    relocate: bool = False,
    parent_of: ParentRead | None = None,
) -> tuple[registry.Entry | None, feed_errors.FeedError | None]:
    """Asks a registry about one package, as far as the answers it holds allow.

    The version list is asked for when the stored one is missing or older
    than a day; for a registry with a file per version (Go), each of the
    newest versions with no stored floor is then asked for too, and a floor
    once stored is never asked for again (V4-D19 b).

    Args:
        eco: The ecosystem.
        source: Its registry.
        name: A valid package name.
        previous: The stored answer for it, or None.
        now: The sync's time.
        fetch: Downloads a URL with a byte limit and an `Accept` header.
        pace: Pauses before a request when one went before.
        needed: As `_mods_missing`.
        lines: As `_mods_missing`.
        relocate: Read the newest release's POM for a `<relocation>` when
            it was not read yet (Maven, V4-D49).
        parent_of: For a PyPI parent, what to read of its releases
            (V4-D56).

    Returns:
        The entry to store, and the error that stopped the asking, or None.
        After an error the entry holds what was learned before it; it is None
        when nothing was learned (the list itself failed), so the stored answer
        stays as it was.
    """
    entry = previous
    if entry is None or not entry.found or not _is_fresh(entry, now):
        url, _ = registry.request(eco, name)
        pace()
        try:
            published = source.parse(
                fetch(url, source.max_bytes, source.accept)
            )
        except feed_errors.NotFoundError:
            return (
                registry.Entry(
                    _stamp(now), False, registry.Published((), frozenset())
                ),
                None,
            )
        except feed_errors.FeedError as error:
            return None, error
        if previous is not None:
            published = _carry_over(previous.published, published)
        entry = registry.Entry(_stamp(now), True, published)
    if relocate and _relocation_due(entry):
        try:
            entry = _read_relocation(entry, name, fetch, pace)
        except feed_errors.FeedError as error:
            return entry, error
    if parent_of:
        entry, failed = _read_releases(entry, name, parent_of, fetch, pace)
        if failed is not None:
            return entry, failed
    if source.mod_url is None or source.parse_mod is None:
        return entry, None
    runtime = dict(entry.published.runtime or {})
    for version in _mods_missing(eco, entry, needed, lines, name):
        try:
            text = _version_floor(source, name, version, fetch, pace)
        except feed_errors.FeedError as error:
            return _with_runtime(entry, runtime), error
        runtime[version] = text
    return _with_runtime(entry, runtime), None


def _ask_planned(
    which: tuple[enums.PackageEcosystem, registry.Registry, str],
    previous: registry.Entry | None,
    plan: RegistryPlan,
    now: datetime.datetime,
    fetch: http.AcceptingFetcher,
    pace: Callable[[], None],
) -> tuple[registry.Entry | None, feed_errors.FeedError | None]:
    """Asks about one planned name, with what the plan says to read.

    Args:
        which: The ecosystem, its registry and the package name.
        previous: The stored answer, or None.
        plan: The plan the sync follows.
        now: The sync's time.
        fetch: Downloads a URL with a byte limit and an `Accept` header.
        pace: Pauses before a request when one went before.

    Returns:
        As `_ask_registry`.
    """
    eco, source, name = which
    return _ask_registry(
        eco,
        source,
        name,
        previous,
        now,
        fetch,
        pace,
        name in plan.later_line,
        plan.maven_lines,
        relocate=name in plan.relocate,
        parent_of=plan.parents.get(name)
        if eco == enums.PackageEcosystem.PYPI
        else None,
    )


def _carry_over(
    previous: registry.Published, published: registry.Published
) -> registry.Published:
    """Keeps what an earlier answer learned about versions still listed.

    Args:
        previous: The stored answer.
        published: The new version list.

    Returns:
        The new list with the stored runtime floors, PyPI release
        requirements and Maven relocation that still apply.
    """
    listed = set(published.versions)
    if previous.runtime:
        published = dataclasses.replace(
            published,
            runtime={v: t for v, t in previous.runtime.items() if v in listed},
        )
    if previous.dependencies:
        published = dataclasses.replace(
            published,
            dependencies={
                v: r for v, r in previous.dependencies.items() if v in listed
            },
        )
    if previous.relocation and previous.relocation[0] in listed:
        published = dataclasses.replace(
            published, relocation=previous.relocation
        )
    return published


def _read_releases(
    entry: registry.Entry,
    name: str,
    read: ParentRead,
    fetch: http.AcceptingFetcher,
    pace: Callable[[], None],
) -> tuple[registry.Entry, feed_errors.FeedError | None]:
    """Reads what the next releases of a PyPI parent require (V4-D56).

    Args:
        entry: The parent's registry answer.
        name: The parent.
        read: The packages it brings in and the lowest installed version.
        fetch: Downloads a URL with a byte limit and an `Accept` header.
        pace: Pauses before a request when one went before.

    Returns:
        The entry with `dependencies` holding each release read, and the
        error that stopped the reading, or None. A release is read once.
    """
    held = dict(entry.published.dependencies or {})
    error: feed_errors.FeedError | None = None
    for version in _releases_wanted(entry, read.floor):
        if version in held:
            continue
        pace()
        try:
            data = fetch(
                registry.pypi_release_url(name, version),
                registry.MAX_PYPI_RELEASE_BYTES,
                "application/json",
            )
            held[version] = registry.parse_pypi_release(data, read.children)
        except feed_errors.NotFoundError:
            held[version] = {registry.PARENT_DROPPED: "-"}
        except feed_errors.FeedError as failure:
            error = failure
            break
    published = dataclasses.replace(entry.published, dependencies=held)
    return dataclasses.replace(entry, published=published), error


def _read_relocation(
    entry: registry.Entry,
    name: str,
    fetch: http.AcceptingFetcher,
    pace: Callable[[], None],
) -> registry.Entry:
    """Reads where the newest release's POM says a package moved (V4-D49).

    Args:
        entry: The package's answer, found, with its versions.
        name: A valid Maven name.
        fetch: Downloads a URL with a byte limit and an `Accept` header.
        pace: Pauses before a request when one went before.

    Returns:
        The entry with `relocation` set to the release read and its target;
        the target is empty when the POM is missing, says nothing, or is
        not usable (counted, never guessed).

    Raises:
        FeedError: The request failed for a reason other than not found.
    """
    newest = _newest_release(
        enums.PackageEcosystem.MAVEN, entry.published.versions
    )
    if newest is None:
        return entry
    source = registry.REGISTRIES[enums.PackageEcosystem.MAVEN]
    pace()
    try:
        data = fetch(
            registry.maven_pom_url(name, newest),
            registry.MAX_MOD_BYTES,
            source.accept,
        )
        target = registry.parse_pom_relocation(data, name)
    except feed_errors.NotFoundError:
        target = ""
    except feed_errors.FeedFormatError:
        target = ""
    return dataclasses.replace(
        entry,
        published=dataclasses.replace(
            entry.published, relocation=(newest, target)
        ),
    )


def _version_floor(
    source: registry.Registry,
    name: str,
    version: str,
    fetch: http.AcceptingFetcher,
    pace: Callable[[], None],
) -> str:
    """Asks for one version's file, and its fallback when it is not found.

    Args:
        source: The registry, with a version file.
        name: A valid package name.
        version: A published version.
        fetch: Downloads a URL with a byte limit and an `Accept` header.
        pace: Pauses before a request when one went before.

    Returns:
        The runtime text; an empty string when it is stated nowhere or is
        not usable (counted, never guessed).

    Raises:
        FeedError: A request failed for a reason other than not found.
    """
    files = [(source.mod_url, source.parse_mod)]
    if source.fallback_url is not None:
        files.append((source.fallback_url, source.parse_fallback))
    limit = registry.MAX_MOD_BYTES
    if name == registry.BOOT_BOM:
        # The Boot BOM's POM states the Framework version it manages.
        files = [(registry.maven_pom_url, registry.parse_boot_bom)]
        limit = registry.MAX_BOM_BYTES
    for url, parse in files:
        if url is None or parse is None:
            continue
        pace()
        try:
            return parse(fetch(url(name, version), limit, source.accept))
        except feed_errors.NotFoundError:
            continue
        except feed_errors.FeedFormatError:
            return ""
    return ""


def _with_runtime(
    entry: registry.Entry, runtime: Mapping[str, str]
) -> registry.Entry:
    return dataclasses.replace(
        entry, published=dataclasses.replace(entry.published, runtime=runtime)
    )


def _sync_single(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    spec: _FeedSpec,
    *,
    now: datetime.datetime,
    offline: bool,
    fetch: http.Fetcher,
) -> FeedSyncResult | None:
    """Syncs one single-file feed of `_FEEDS`.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        spec: The feed.
        now: The sync time.
        offline: Read the stored snapshot instead of downloading.
        fetch: Downloads a URL.

    Returns:
        The outcome, or None for a feed that is not required and has no
        stored snapshot when offline.

    Raises:
        MissingSnapshotError: `offline` is set and a required feed has no
            stored snapshot.
    """
    today = None
    if not offline and spec.name == enums.FeedName.FIRST_EPSS:
        today = _todays_epss(con, directory, now)
    if today is not None:
        stored, scores = today
        _note(spec.name)
        return FeedSyncResult(
            spec.name, stored, False, spec.count(scores), not_fetched=True
        )
    if offline:
        snapshot = snapshots.latest_snapshot(con, spec.name)
        if snapshot is None and not spec.required:
            return None
        if snapshot is None:
            raise MissingSnapshotError(
                f"no {spec.name.value} snapshot; run sync-feeds online"
            )
        content, changed = _read(directory, snapshot), False
    else:
        try:
            content = _download_valid(spec, fetch)
        except errors.UserError as error:
            _note(spec.name, error)
            raise
        snapshot, changed = snapshots.write_snapshot(
            con,
            directory,
            spec.name,
            content,
            fetched_at=now,
            extension=spec.extension,
        )
        _note(spec.name)
    return FeedSyncResult(
        spec.name, snapshot, changed, spec.count(spec.parse(content))
    )


def _sync_listed(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    spec: _FeedSpec,
    *,
    now: datetime.datetime,
    offline: bool,
    fetch: http.Fetcher,
    warn: Callable[[str], None],
) -> FeedSyncResult | None:
    """Syncs one feed of `_FEEDS`; an optional one that fails is skipped.

    A feed that is not required (the Node.js and JDK end dates) only adds
    detail to a warning, so its failure does not stop the sync:
    the warning says so, and its newest stored snapshot, if any,
    stands.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        spec: The feed.
        now: The sync time.
        offline: Read the stored snapshot instead of downloading.
        fetch: Downloads a URL.
        warn: Shows a warning line to the user.

    Returns:
        The outcome; for an optional feed that failed, its newest stored
        snapshot, unchanged, or None when there is none.

    Raises:
        UserError: A required feed failed.
        MissingSnapshotError: `offline` is set and a required feed has no
            stored snapshot.
    """
    try:
        return _sync_single(
            con, directory, spec, now=now, offline=offline, fetch=fetch
        )
    except MissingSnapshotError:
        raise
    except errors.UserError as error:
        if spec.required:
            raise
        failure = str(error)
    held, count = snapshots.latest_snapshot(con, spec.name), 0
    if held is not None:
        try:
            count = spec.count(spec.parse(_read(directory, held)))
        except (errors.UserError, feed_errors.FeedError):
            held = None
    if held is None:
        warn(f"warning: {failure}; not updated, and no stored copy is used")
        return None
    warn(f"warning: {failure}; not updated, so {held.snapshot_id} is used")
    return FeedSyncResult(spec.name, held, False, count)


def _report_stored_registry(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    eco: enums.PackageEcosystem,
    warn: Callable[[str], None],
) -> None:
    """Reports one ecosystem's stored registry answers, asking for nothing.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        results: The sync's results so far; one is appended when the
            ecosystem has a usable snapshot.
        eco: The ecosystem.
        warn: Shows a warning line to the user.
    """
    source = registry.REGISTRIES[eco]
    usable = _usable_registry(con, directory, eco)
    held = snapshots.latest_snapshot(con, source.feed)
    if usable is None:
        warn(
            f"{source.feed.value}: the stored answers fail their"
            " check and are not used; a sync with the registry"
            " lookups on asks again"
        )
    elif held is not None:
        results.append(
            _log(FeedSyncResult(source.feed, held, False, len(usable)))
        )


def _cut(
    eco: enums.PackageEcosystem,
    packages: Mapping[str, registry.Entry],
    children: Collection[str],
) -> dict[str, registry.Entry]:
    """Keeps an npm snapshot's dependency ranges on packages with findings.

    Args:
        eco: The registry.
        packages: Its answers.
        children: The npm names with findings (ADR 0028).

    Returns:
        The answers, each npm version's ranges cut to those names.
    """
    if eco != enums.PackageEcosystem.NPM:
        return dict(packages)
    return {
        name: dataclasses.replace(
            entry,
            published=registry.keep_dependencies(entry.published, children),
        )
        for name, entry in packages.items()
    }


def _sync_registry(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    *,
    now: datetime.datetime,
    enabled: bool,
    fetch: http.AcceptingFetcher,
    sleep: Callable[[float], None],
    exclude: tuple[str, ...] = (),
    plan: RegistryPlan | None = None,
    warn: Callable[[str], None] | None = None,
) -> None:
    """Snapshots the published versions of the packages in the findings.

     With `enabled` off nothing is requested: each stored snapshot is
     reported as it is, and an ecosystem with none is skipped. With it on,
     only the names `registry_plan` lists are requested, one at a time with a
     pause; a name a registry does not know is recorded as not found. A
     failed request stops the run after storing the answers so far.

     A stored file that fails its hash check or validation is never used.
    With `enabled` on, every name of that registry is asked
     again and the new answers replace it; with it off, that registry is
     left out of the results. Either way `warn` says so, and the other
     feeds carry on.

     Args:
         con: An open connection.
         directory: Where snapshot files live.
         results: The sync's results so far; one is appended per ecosystem
             that has a usable snapshot.
         now: The sync's time.
         enabled: True to send requests.
         fetch: Downloads a URL with a byte limit and an `Accept` header.
         sleep: Pauses between requests. Tests pass a no-op.
         exclude: Rules from the exclusion list; a matching name is never
             requested and leaves the stored snapshot.
         plan: The plan the user was shown, or None to build it here.
         warn: Shows a warning line to the user; None logs it.

     Raises:
         UserError: A request failed or an answer was not usable.
    """
    if warn is None:
        warn = _log_warning
    if enabled and plan is None:
        plan = registry_plan(con, directory, now, exclude)
    for eco, source in registry.REGISTRIES.items():
        if plan is None or not enabled:
            _report_stored_registry(con, directory, results, eco, warn)
            continue
        damaged = source.feed in plan.damaged
        if damaged:
            warn(
                f"{source.feed.value}: the stored answers fail their check"
                " and are not used; asking again for every name"
            )
        stored = dict(plan.stored.get(eco, {}))
        wanted = plan.wanted.get(eco, frozenset())
        packages = {n: stored[n] for n in sorted(wanted) if n in stored}
        pending = plan.names.get(eco, ())
        if not pending and not stored and not damaged:
            continue
        failure: str | None = None
        pace = _pacer(sleep)
        for name in pending:
            entry, error = _ask_planned(
                (eco, source, name), stored.get(name), plan, now, fetch, pace
            )
            if entry is not None:
                packages[name] = entry
            if error is not None:
                failure = f"{source.feed.value}: {error}"
                break
        snapshot, changed = snapshots.write_snapshot(
            con,
            directory,
            source.feed,
            registry.encode_snapshot(eco, _cut(eco, packages, plan.children)),
            fetched_at=now,
            extension="json",
        )
        results.append(
            _log(FeedSyncResult(source.feed, snapshot, changed, len(packages)))
        )
        _note(source.feed, None, "SYNC_INCOMPLETE" if failure else "")
        if failure is not None:
            raise errors.UserError(
                f"{failure}. The answers received are kept; run sync-feeds"
                " again to continue",
                code="SYNC_INCOMPLETE",
            )


def parse_osv_names(text: str | None) -> list[enums.FeedName]:
    """Reads the ecosystems named for `sync-feeds --osv`.

    OSV is on by default for every ecosystem; `none` turns it off (owner,
    2026-12-21).

    Args:
        text: A comma-separated list such as `pypi,npm`, `none`, or None.
            Names are `pypi`, `npm`, `maven`, `go`, `crates.io` (or
            `cargo`), `rubygems` (or `ruby`) and `debian` (the DSA and DLA
            fixes of Debian 9 to 11, V4-D70), in any case.

    Returns:
        The ecosystems, once each, in the order OSV is synced: every one
        when `text` is None or blank, none for `none`.

    Raises:
        UserError: A name is not one of those, or `none` is given with
            another name. The message does not repeat the text.
    """
    if not text or not text.strip():
        return list(_OSV_SOURCES)
    if text.strip().lower() == "none":
        return []
    found = set()
    for part in text.split(","):
        name = part.strip().lower()
        feed = (
            enums.FeedName.OSV_DEBIAN
            if name == "debian"
            else osv.NAMES.get(name)
        )
        if feed is None:
            raise errors.UsageError(
                "unknown OSV ecosystem; choose "
                + ", ".join(
                    sorted(
                        {
                            "pypi",
                            "npm",
                            "maven",
                            "go",
                            "crates.io",
                            "rubygems",
                            "debian",
                        }
                    )
                )
                + "; or none"
            )
        found.add(feed)
    return [feed for feed in _OSV_SOURCES if feed in found]


_OSV_SOURCES: Final[Mapping[enums.FeedName, osv.Source]] = {
    **osv.SOURCES,
    enums.FeedName.OSV_DEBIAN: debian_osv.SOURCE,
}
"""Every OSV file `--osv` can name, in the order they are synced."""


def parse_operating_systems(
    values: Sequence[str] | None,
) -> frozenset[enums.OperatingSystem] | None:
    """Reads the families named with `--operating-system` (V2B-D27).

    Args:
        values: The option's values, each one family or a comma-separated
            list (as `PATCHTRAIN_OPERATING_SYSTEMS` may give), in any case.
            Families are `rhel`, `amazon-linux`, `debian`, `alpine` and
            `ubuntu`. None, or only blank values, means every family.

    Returns:
        The families selected, or None for every family (the default).

    Raises:
        UserError: A name is not one of those. The message does not repeat
            the text.
    """
    names = [
        part.strip().lower()
        for value in values or ()
        for part in value.split(",")
        if part.strip()
    ]
    if not names:
        return None
    known = {family.value: family for family in enums.OperatingSystem}
    unknown = [name for name in names if name not in known]
    if unknown:
        raise errors.UsageError(
            "unknown operating system; choose "
            + ", ".join(family.value for family in enums.OperatingSystem)
        )
    return frozenset(known[name] for name in names)


def osv_notice(feeds: Collection[enums.FeedName]) -> str:
    """Says what an OSV download is about to fetch.

    Args:
        feeds: The ecosystems to download.

    Returns:
        A line naming each and the approximate total size.
    """
    names = ", ".join(s.osv_name for f, s in _OSV_SOURCES.items() if f in feeds)
    total = sum(_OSV_SOURCES[f].approx_megabytes for f in feeds)
    return (
        f"Downloading OSV data for {names} (about {total} MB). The same files"
        " go to every user: no package or CVE of yours is sent."
    )


@dataclasses.dataclass(frozen=True)
class _OptionalFeed:
    """How to download, store and count one optional bulk feed.

    Attributes:
        feed: Its snapshot name.
        download: Requests the data and returns the bytes to store, already
            checked.
        count: Counts the records of stored bytes, checking them again.
        extension: The snapshot file's extension.
        enabled_key: When set, the name of the boolean kwarg in
            ``sync_feeds`` that gates this feed.  ``None`` means always
            enabled.
    """

    feed: enums.FeedName
    download: Callable[[http.Fetcher, Callable[[float], None]], bytes]
    count: Callable[[bytes], int]
    extension: str
    enabled_key: str | None = None
    use_gzip: bool = False


def _download_debian_list(
    fetch: http.Fetcher, _: Callable[[float], None]
) -> bytes:
    """Downloads the tracker's CVE list and packs it the stored way.

    It is checked by `_DEBIAN_LIST.count` before anything is stored.
    """
    return debian_cve_list.normalise(
        fetch(debian_cve_list.URL, debian_cve_list.MAX_DOWNLOAD_BYTES)
    )


_DEBIAN_LIST = _OptionalFeed(
    enums.FeedName.DEBIAN_CVE_LIST,
    _download_debian_list,
    lambda data: debian_cve_list.parse(data).entries,
    "txt.gz",
)
_PROVIDER_FEEDS: tuple[_OptionalFeed, ...] = tuple(
    _OptionalFeed(
        spec.feed_name,
        spec.download,
        spec.count,
        spec.extension,
        spec.enabled_key,
        spec.use_gzip,
    )
    for provider in _OS_PROVIDERS
    for spec in provider.feed_specs
)


def _sync_provider_feeds(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    *,
    now: datetime.datetime,
    feed_enabled: dict[str, bool],
    offline: bool,
    fetch: http.Fetcher,
    gzip_fetch: http.Fetcher,
    sleep: Callable[[float], None],
) -> None:
    """Syncs every optional feed registered by the OS provider registry."""
    for feed in _PROVIDER_FEEDS:
        enabled = (
            feed_enabled.get(feed.enabled_key, True)
            if feed.enabled_key is not None
            else True
        ) and not offline
        _sync_optional(
            con,
            directory,
            results,
            feed,
            now=now,
            download=enabled,
            fetch=gzip_fetch if feed.use_gzip else fetch,
            sleep=sleep,
        )


def _sync_optional(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    spec: _OptionalFeed,
    *,
    now: datetime.datetime,
    download: bool,
    fetch: http.Fetcher,
    sleep: Callable[[float], None],
) -> None:
    """Snapshots one optional bulk feed (Debian, Alpine, Ubuntu), if on.

    As for Amazon Linux: a feed with no snapshot is skipped, never an
    error, because `evaluate` does not need it. With `download` off nothing
    is requested and a stored snapshot is reported. With it on, the data is
    checked and only then stored.

    The count runs before the data is stored, so it is the check that
    keeps a bad download from becoming a snapshot.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        results: The sync's results so far; one is appended when the feed
            has a snapshot.
        spec: Which feed.
        now: The fetch time.
        download: True to request the data.
        fetch: Downloads a URL with a byte limit.
        sleep: Pauses between requests.

    Raises:
        UserError: A download or a stored file failed validation.
    """
    try:
        if download:
            content = spec.download(fetch, sleep)
            count = spec.count(content)
            snapshot, changed = snapshots.write_snapshot(
                con,
                directory,
                spec.feed,
                content,
                fetched_at=now,
                extension=spec.extension,
            )
        else:
            held = snapshots.latest_snapshot(con, spec.feed)
            if held is None:
                return
            snapshot, changed = held, False
            count = spec.count(_read(directory, held))
    except feed_errors.FeedError as error:
        if download:
            _note(spec.feed, error)
        raise errors.UserError(
            f"{spec.feed.value}: {error}", code="FEED_SYNC_FAILED"
        ) from error
    if download:
        _note(spec.feed)
    results.append(_log(FeedSyncResult(spec.feed, snapshot, changed, count)))


def load_debian(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    packages: Collection[str],
) -> tuple[records.SnapshotRecord, debian.DebianTracker] | None:
    """Reads the tracker's entries for the named packages.

    Never touches the network. The package names stay on this machine.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        packages: The `deb` package names of the stored findings.

    Returns:
        The snapshot and the entries, or None when Debian was never synced.

    Raises:
        UserError: The stored file fails its hash check or validation.
    """
    held = snapshots.latest_snapshot(con, enums.FeedName.DEBIAN_TRACKER)
    if held is None:
        return None
    try:
        return held, debian.index(_read(directory, held), packages)
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{held.feed_name.value}: {error}", code="FEED_INVALID"
        ) from error


def load_ubuntu(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    binaries: Mapping[enums.FeedName, Collection[str]],
) -> dict[enums.FeedName, tuple[records.SnapshotRecord, ubuntu.UbuntuOval]]:
    """Reads each Ubuntu release's statements about the named binaries.

    Never touches the network. The names stay on this machine. A release is
    read only when a binary is named for it, because reading one file takes
    a few seconds.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        binaries: For each release's feed, the `deb` binary names of the
            stored findings on assets of that release.

    Returns:
        The snapshot and statements of each named release that was synced;
        empty when no binary is named.

    Raises:
        UserError: A stored file fails its hash check or validation.
    """
    loaded = {}
    for feed in ubuntu.FEEDS:
        if not binaries.get(feed):
            continue
        held = snapshots.latest_snapshot(con, feed)
        if held is None:
            continue
        try:
            stored = snapshots.read_extract(
                con, directory, held, format_version=ubuntu.EXTRACT_FORMAT
            )
        except snapshots.SnapshotCorruptError as error:
            raise errors.UserError(
                f"{error}; {rebuild_advice(con)}", code="FEED_INVALID"
            ) from error
        try:
            loaded[feed] = (
                held,
                (
                    ubuntu.index(_read(directory, held), feed, binaries[feed])
                    if stored is None
                    else ubuntu.from_extract(stored, feed, binaries[feed])
                ),
            )
        except feed_errors.FeedError as error:
            raise errors.UserError(
                f"{feed.value}: {error}", code="FEED_INVALID"
            ) from error
    return loaded


def ensure_ubuntu_extracts(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    *,
    now: datetime.datetime,
) -> int:
    """Builds the extract of each Ubuntu release's newest snapshot.

    `evaluate` reads the extract instead of the whole OVAL file. A missing
    extract, one of an older format, or one that fails its hash check is
    built again from the snapshot, which is read and checked as `evaluate`
    would. Never touches the network, so `--offline` builds them too.

    Args:
        con: An open, writable connection.
        directory: Where snapshot files live.
        now: The build time to record.

    Returns:
        How many extracts were built.
    """
    built = 0
    for feed in ubuntu.FEEDS:
        held = snapshots.latest_snapshot(con, feed)
        if held is None:
            continue
        try:
            if (
                snapshots.read_extract(
                    con, directory, held, format_version=ubuntu.EXTRACT_FORMAT
                )
                is not None
            ):
                continue
        except snapshots.SnapshotCorruptError:
            _LOGGER.info("%s: rebuilding an unreadable extract", feed.value)
        try:
            content = ubuntu.extract(_read(directory, held), feed)
        except (errors.UserError, feed_errors.FeedError):
            # `evaluate` reads the snapshot itself and reports the problem.
            _LOGGER.info(
                "%s: no extract, the snapshot is unreadable", feed.value
            )
            continue
        snapshots.write_extract(
            con,
            directory,
            held,
            content,
            format_version=ubuntu.EXTRACT_FORMAT,
            built_at=now,
        )
        built += 1
    return built


def rebuild_advice(con: duckdb.DuckDBPyConnection) -> str:
    """Says how to rebuild a changed or missing extract.

    An offline sync rebuilds extracts, but it first needs a stored snapshot
    of every core feed (KEV, EPSS) and stops without one.

    Args:
        con: An open connection.

    Returns:
        `run sync-feeds --offline to rebuild it` when every core feed has a
        stored snapshot, otherwise `run sync-feeds to rebuild it`.
    """
    stored = all(
        snapshots.latest_snapshot(con, spec.name) is not None
        for spec in _FEEDS
        if spec.required
    )
    return (
        "run sync-feeds --offline to rebuild it"
        if stored
        else "run sync-feeds to rebuild it"
    )


def _vex_extract(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    held: records.SnapshotRecord,
) -> ubuntu_vex.UbuntuTriage | None:
    """Reads the extract of a stored VEX snapshot; None when there is none."""
    try:
        stored = snapshots.read_extract(
            con, directory, held, format_version=ubuntu_vex.EXTRACT_FORMAT
        )
        return None if stored is None else ubuntu_vex.from_extract(stored)
    except snapshots.SnapshotCorruptError as error:
        raise errors.UserError(
            f"{error}; {rebuild_advice(con)}", code="FEED_INVALID"
        ) from error
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{held.feed_name.value}: {error}; {rebuild_advice(con)}",
            code="FEED_INVALID",
        ) from error


def _vex_extract_of(content: bytes) -> bytes:
    """Reads the whole VEX archive once into its compact extract.

    Raises:
        FeedFormatError: The archive is unreadable, unsafe or over a cap.
    """
    return ubuntu_vex.extract(
        content, [release.codename for release in ubuntu.RELEASES.values()]
    )


def _store_vex_extract(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    snapshot: records.SnapshotRecord,
    extract: bytes,
    now: datetime.datetime,
) -> ubuntu_vex.UbuntuTriage:
    """Stores the extract of a snapshot and returns it read back."""
    triage = ubuntu_vex.from_extract(extract)
    snapshots.write_extract(
        con,
        directory,
        snapshot,
        extract,
        format_version=ubuntu_vex.EXTRACT_FORMAT,
        built_at=now,
    )
    return triage


def _sync_ubuntu_vex(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    *,
    now: datetime.datetime,
    download: bool,
    build_missing: bool,
    fetch: http.Fetcher,
) -> None:
    """Snapshots Canonical's VEX archive and its extract, if asked (V4-D22).

    The archive is unpacked and read once, which takes minutes, so it is done
    before anything is stored (a bad archive never becomes a snapshot) and
    not again for an archive whose bytes match the newest snapshot. Without
    `download`, a stored snapshot is reported and nothing is requested;
    `build_missing` (offline) builds an extract that is missing.

    Args:
        con: An open, writable connection.
        directory: Where snapshot files live.
        results: The sync's results so far; one is appended when the feed
            has a snapshot.
        now: The fetch and build time.
        download: True to request the archive.
        build_missing: True to build a stored snapshot's missing extract.
        fetch: Downloads a URL with a byte limit.

    Raises:
        UserError: The download or a stored file failed validation.
    """
    feed = enums.FeedName.UBUNTU_VEX
    try:
        if download:
            content = fetch(ubuntu_vex.URL, ubuntu_vex.MAX_DOWNLOAD_BYTES)
            newest = snapshots.latest_snapshot(con, feed)
            triage = None
            if (
                newest is not None
                and newest.content_sha256 == snapshots.sha256_hex(content)
            ):
                triage = _vex_extract(con, directory, newest)
            if triage is not None and newest is not None:
                snapshot, changed = newest, False
            else:
                extract = _vex_extract_of(content)
                snapshot, changed = snapshots.write_snapshot(
                    con,
                    directory,
                    feed,
                    content,
                    fetched_at=now,
                    extension="tar.xz",
                )
                triage = _store_vex_extract(
                    con, directory, snapshot, extract, now
                )
        else:
            held = snapshots.latest_snapshot(con, feed)
            if held is None:
                return
            snapshot, changed = held, False
            triage = _vex_extract(con, directory, snapshot)
            if triage is None and build_missing:
                triage = _store_vex_extract(
                    con,
                    directory,
                    snapshot,
                    _vex_extract_of(_read(directory, snapshot)),
                    now,
                )
    except feed_errors.FeedError as error:
        if download:
            _note(feed, error)
        raise errors.UserError(
            f"{feed.value}: {error}", code="FEED_SYNC_FAILED"
        ) from error
    if download:
        _note(feed)
    results.append(
        _log(
            FeedSyncResult(
                feed, snapshot, changed, triage.documents if triage else 0
            )
        )
    )


def _debian_osv_extract(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    held: records.SnapshotRecord,
) -> debian_osv.DebianOldFixes | None:
    """Reads the extract of a stored OSV Debian snapshot, or None."""
    try:
        stored = snapshots.read_extract(
            con, directory, held, format_version=debian_osv.EXTRACT_FORMAT
        )
        return None if stored is None else debian_osv.from_extract(stored)
    except snapshots.SnapshotCorruptError as error:
        raise errors.UserError(
            f"{error}; {rebuild_advice(con)}", code="FEED_INVALID"
        ) from error
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{held.feed_name.value}: {error}; {rebuild_advice(con)}",
            code="FEED_INVALID",
        ) from error


def _store_debian_osv_extract(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    snapshot: records.SnapshotRecord,
    extract: bytes,
    now: datetime.datetime,
) -> debian_osv.DebianOldFixes:
    """Stores the extract of a snapshot and returns it read back."""
    fixes = debian_osv.from_extract(extract)
    snapshots.write_extract(
        con,
        directory,
        snapshot,
        extract,
        format_version=debian_osv.EXTRACT_FORMAT,
        built_at=now,
    )
    return fixes


def _sync_debian_osv(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    *,
    now: datetime.datetime,
    download: bool,
    build_missing: bool,
    fetch: http.Fetcher,
    list_fetch: http.Fetcher,
    conditional: http.ConditionalFetcher | None = None,
) -> None:
    """Snapshots the Debian 9 to 11 sources: OSV's file, then the CVE list.

    The tracker's CVE list completes OSV's fixes (V4-D76), so it is
    downloaded with that file and not otherwise.

    Args:
        con: An open, writable connection.
        directory: Where snapshot files live.
        results: The sync's results so far; one is appended for each source
            that has a snapshot.
        now: The fetch and build time.
        download: True to request both files.
        build_missing: True to build a stored OSV snapshot's missing extract.
        fetch: Downloads a URL with a byte limit.
        list_fetch: Downloads the CVE list, asking for a gzipped body.
        conditional: Downloads OSV's file so that an interrupted download
            is continued (OS-D39), or None to use `fetch`.

    Raises:
        UserError: A download or a stored file failed validation.
    """
    _sync_osv_debian_file(
        con,
        directory,
        results,
        now=now,
        download=download,
        build_missing=build_missing,
        fetch=fetch,
        conditional=conditional,
    )
    _sync_optional(
        con,
        directory,
        results,
        _DEBIAN_LIST,
        now=now,
        download=download,
        fetch=list_fetch,
        sleep=lambda _: None,
    )


def _sync_osv_debian_file(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    *,
    now: datetime.datetime,
    download: bool,
    build_missing: bool,
    fetch: http.Fetcher,
    conditional: http.ConditionalFetcher | None = None,
) -> None:
    """Snapshots OSV's Debian file and its extract (V4-D70).

    As for Ubuntu's VEX archive: the zip is read once before anything is
    stored, and not again for bytes that match the newest snapshot.
    Without `download`, a stored snapshot is reported and nothing is
    requested; `build_missing` (offline) builds an extract that is missing.

    Args:
        con: An open, writable connection.
        directory: Where snapshot files live.
        results: The sync's results so far; one is appended when the feed
            has a snapshot.
        now: The fetch and build time.
        download: True to request the file.
        build_missing: True to build a stored snapshot's missing extract.
        fetch: Downloads a URL with a byte limit.

    Raises:
        UserError: The download or a stored file failed validation.
    """
    feed = enums.FeedName.OSV_DEBIAN
    downloaded = False
    try:
        if download:
            content = _osv_whole_file(
                directory, debian_osv.SOURCE, fetch, conditional
            )
            downloaded = conditional is not None
            newest = snapshots.latest_snapshot(con, feed)
            fixes = None
            if (
                newest is not None
                and newest.content_sha256 == snapshots.sha256_hex(content)
            ):
                fixes = _debian_osv_extract(con, directory, newest)
            if fixes is not None and newest is not None:
                snapshot, changed = newest, False
            else:
                extract = debian_osv.extract(content)
                snapshot, changed = snapshots.write_snapshot(
                    con,
                    directory,
                    feed,
                    content,
                    fetched_at=now,
                    extension="zip",
                )
                fixes = _store_debian_osv_extract(
                    con, directory, snapshot, extract, now
                )
        else:
            held = snapshots.latest_snapshot(con, feed)
            if held is None:
                return
            snapshot, changed = held, False
            fixes = _debian_osv_extract(con, directory, snapshot)
            if fixes is None and build_missing:
                fixes = _store_debian_osv_extract(
                    con,
                    directory,
                    snapshot,
                    debian_osv.extract(_read(directory, snapshot)),
                    now,
                )
    except feed_errors.FeedError as error:
        if downloaded:
            _osv_clear(directory, feed)  # A whole file that is bad.
        if download:
            _note(feed, error)
        raise errors.UserError(
            f"{feed.value}: {error}", code="FEED_SYNC_FAILED"
        ) from error
    if downloaded:
        _osv_clear(directory, feed)  # Stored: the download is done.
    if download:
        _note(feed)
    results.append(
        _log(
            FeedSyncResult(
                feed, snapshot, changed, fixes.advisories if fixes else 0
            )
        )
    )


def load_debian_osv(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> tuple[records.SnapshotRecord, debian_osv.DebianOldFixes] | None:
    """Reads the extract of the newest OSV Debian snapshot (V4-D70).

    Never touches the network.

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        The snapshot and its fixes, or None when the file was never synced.

    Raises:
        UserError: The snapshot has no readable extract; the message says to
            run `sync-feeds --offline`, which builds it.
    """
    held = snapshots.latest_snapshot(con, enums.FeedName.OSV_DEBIAN)
    if held is None:
        return None
    fixes = _debian_osv_extract(con, directory, held)
    if fixes is None:
        raise errors.UserError(
            f"{held.feed_name.value}: the snapshot has no extract; run"
            " sync-feeds --offline to build it",
            code="FEED_EXTRACT_MISSING",
        )
    return held, fixes


def load_debian_cve_list(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    packages: Collection[str],
) -> tuple[records.SnapshotRecord, debian_cve_list.DebianCveList] | None:
    """Reads the tracker CVE list's entries for the named packages (V4-D76).

    Never touches the network. The package names stay on this machine.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        packages: The source package names of the stored `deb` findings.

    Returns:
        The snapshot and the entries, or None when the list was never
        synced.

    Raises:
        UserError: The stored file fails its hash check or validation.
    """
    held = snapshots.latest_snapshot(con, enums.FeedName.DEBIAN_CVE_LIST)
    if held is None:
        return None
    try:
        return held, debian_cve_list.parse(_read(directory, held), packages)
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{held.feed_name.value}: {error}", code="FEED_INVALID"
        ) from error


def load_ubuntu_vex(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> tuple[records.SnapshotRecord, ubuntu_vex.UbuntuTriage] | None:
    """Reads the extract of the newest Ubuntu VEX snapshot.

    Never touches the network.

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        The snapshot and its triage lookup, or None when the archive was
        never synced.

    Raises:
        UserError: The snapshot has no readable extract; the message says to
            run `sync-feeds --offline`, which builds it.
    """
    held = snapshots.latest_snapshot(con, enums.FeedName.UBUNTU_VEX)
    if held is None:
        return None
    triage = _vex_extract(con, directory, held)
    if triage is None:
        raise errors.UserError(
            f"{held.feed_name.value}: the snapshot has no extract; run"
            " sync-feeds --offline to build it",
            code="FEED_EXTRACT_MISSING",
        )
    return held, triage


def load_alpine(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> tuple[records.SnapshotRecord, alpine.AlpineSecdb] | None:
    """Reads the stored Alpine SecDB snapshot.

    Never touches the network.

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        The snapshot and its fixes, or None when Alpine was never synced.

    Raises:
        UserError: The stored file fails its hash check or validation.
    """
    held = snapshots.latest_snapshot(con, enums.FeedName.ALPINE_SECDB)
    if held is None:
        return None
    try:
        return held, alpine.parse(_read(directory, held))
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{held.feed_name.value}: {error}", code="FEED_INVALID"
        ) from error


def bundle_gzip_fetcher(ca_bundle: pathlib.Path) -> http.Fetcher:
    """Returns a gzip-asking fetcher that trusts only the given CA bundle.

    Args:
        ca_bundle: The CA bundle (`sync-feeds --ca-bundle`).

    Returns:
        A function from (URL, byte limit) to the body.
    """
    return http.gzip_fetcher_for(ca_bundle)


def _sync_osv(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    results: list[FeedSyncResult],
    *,
    now: datetime.datetime,
    requested: Collection[enums.FeedName],
    fetch: http.Fetcher,
    conditional: http.ConditionalFetcher | None = None,
    warn: Callable[[str], None] = _log_warning,
) -> None:
    """Snapshots the OSV ecosystems that were asked for.

    OSV is optional, so an ecosystem with no snapshot that was not asked for
    is skipped, never an error. Each requested one is downloaded, validated
    (see `feeds.osv.validate`) and only then stored; a stored snapshot that
    was not requested is reported as it is, with no request. A download
    that fails is a warning, and the ecosystem's newest stored snapshot, if
    any, stands, so one ecosystem never stops the others.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        results: The sync's results so far; one is appended per ecosystem
            that has a snapshot, as soon as it is stored.
        now: The fetch time.
        requested: The ecosystems to download now.
        fetch: Downloads a URL with a byte limit.
        conditional: Downloads only when the file changed since the newest
            snapshot's validators; on 304 Not Modified that
            snapshot is reused. None downloads with `fetch` every time.
        warn: Shows a warning line to the user.

    Raises:
        UserError: A stored file failed validation.
    """
    for feed in osv.FEEDS:
        failed = False
        if feed in requested:
            try:
                fetched = _osv_fetch(con, directory, feed, fetch, conditional)
                if isinstance(fetched, FeedSyncResult):
                    _note(feed)
                    results.append(_log(fetched))
                    continue
                content, sent = fetched
                try:
                    summary = osv.validate(content, feed)
                except feed_errors.FeedError:
                    if conditional is not None:
                        _osv_clear(
                            directory, feed
                        )  # Bad: never offer it again.
                    raise
            except (feed_errors.FeedError, errors.UserError) as error:
                failed = True
                _note(feed, error)
                warn(f"warning: {feed.value}: {error}; not updated")
        if feed in requested and not failed:
            snapshot, changed = snapshots.write_snapshot(
                con,
                directory,
                feed,
                content,
                fetched_at=now,
                extension="zip",
            )
            if sent is not None:
                snapshots.set_validators(
                    con, snapshot, sent.etag, sent.last_modified
                )
            if conditional is not None:
                _osv_clear(directory, feed)  # Stored: the download is done.
            _note(feed)
            count = summary.records
        else:
            held = snapshots.latest_snapshot(con, feed)
            if held is None:
                continue
            snapshot, changed = held, False
            try:
                count = osv.count_entries(_read(directory, held), feed)
            except (feed_errors.FeedError, errors.UserError) as error:
                if failed:
                    # Already warned: the stored copy is not used either.
                    continue
                if isinstance(error, errors.UserError):
                    raise
                raise errors.UserError(
                    f"{feed.value}: {error}", code="FEED_SYNC_FAILED"
                ) from error
        results.append(_log(FeedSyncResult(feed, snapshot, changed, count)))


def _osv_whole_file(
    directory: pathlib.Path,
    source: osv.Source,
    fetch: http.Fetcher,
    conditional: http.ConditionalFetcher | None,
) -> bytes:
    """Downloads an OSV file in full, continuing an interrupted download.

    Used for OSV's Debian file, which is downloaded on every sync: the
    conditional downloader is asked with no stored validators, so it never
    answers 304, and only continues a partial download (OS-D39).

    Args:
        directory: Where snapshot files live.
        source: The OSV file.
        fetch: The plain downloader, used without a conditional one.
        conditional: The conditional downloader, or None.

    Returns:
        The file's bytes, not yet validated.

    Raises:
        FeedError: The download failed.
    """
    if conditional is None:
        return fetch(source.url, source.max_zip_bytes)
    with _osv_partial(directory, source.feed) as partial:
        answer = conditional(source.url, source.max_zip_bytes, None, partial)
    if answer.body is None:
        raise feed_errors.FeedError("the server sent no body")
    return answer.body


def _osv_clear(directory: pathlib.Path, feed: enums.FeedName) -> None:
    """Deletes a finished OSV download once its copy is stored or refused.

    Until then the file, its ETag and its finished mark stay, so a stop
    while the file is checked and stored loses nothing: the next sync
    checks the same file again instead of downloading it (OS-D39). A
    linked folder was never written to, so nothing is deleted there.

    Args:
        directory: Where snapshot files live.
        feed: The OSV feed.
    """
    try:
        partial = snapshots.download_path(
            directory, feed, _OSV_PARTIAL, keep=http.partial_names(_OSV_PARTIAL)
        )
    except snapshots.LinkedFolderError:
        return
    http.drop_partial(partial)


_OSV_PARTIAL: Final = "all.zip"
"""The name an OSV download has while it arrives, in the feed's `download`
folder."""


def _osv_fetch(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    feed: enums.FeedName,
    fetch: http.Fetcher,
    conditional: http.ConditionalFetcher | None,
) -> FeedSyncResult | tuple[bytes, http.Validators | None]:
    """Downloads an OSV archive, or reuses the newest one if unchanged.

    With a conditional downloader and validators stored for the newest
    snapshot, the server is asked for the file only if it changed; on 304
    Not Modified that snapshot is reused. The conditional downloader writes
    to the feed's private `download` folder, so a download that is
    interrupted is continued by the next sync rather than started again.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        feed: The OSV feed.
        fetch: The plain downloader, used without a conditional one.
        conditional: The conditional downloader, or None.

    Returns:
        The reused snapshot's result, or the downloaded archive and the
        validators to store with it (None without a conditional
        downloader).

    Raises:
        FeedError: The download failed, or the stored file fails its hash
            check or validation.
    """
    source = osv.SOURCES[feed]
    if conditional is None:
        return fetch(source.url, source.max_zip_bytes), None
    with _osv_partial(directory, feed) as partial:
        return _osv_ask(con, directory, feed, conditional, partial)


@contextlib.contextmanager
def _osv_partial(
    directory: pathlib.Path, feed: enums.FeedName
) -> Iterator[pathlib.Path]:
    """Gives the file an OSV download is written to while it arrives.

    It is in the feed's private `download` folder, where an interrupted
    download waits for the next sync. When that folder or the feed's own
    folder is a symbolic link, nothing is written through it: the download
    goes to a temporary folder that is removed afterwards, so it works as
    before but is not continued.

    Args:
        directory: Where snapshot files live.
        feed: The OSV feed.

    Yields:
        The path to download to.
    """
    try:
        partial = snapshots.download_path(
            directory,
            feed,
            _OSV_PARTIAL,
            keep=http.partial_names(_OSV_PARTIAL),
        )
    except snapshots.LinkedFolderError as error:
        _LOGGER.warning(
            "%s: %s; an interrupted download is started again",
            feed.value,
            error,
        )
    else:
        yield partial
        return
    with tempfile.TemporaryDirectory() as spare:
        yield pathlib.Path(spare) / _OSV_PARTIAL


def _osv_ask(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    feed: enums.FeedName,
    conditional: http.ConditionalFetcher,
    partial: pathlib.Path,
) -> FeedSyncResult | tuple[bytes, http.Validators]:
    """Asks for an OSV archive only if it changed (see `_osv_fetch`).

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        feed: The OSV feed.
        conditional: The conditional downloader.
        partial: The file the download is written to while it arrives.

    Returns:
        The reused snapshot's result, or the downloaded archive and the
        validators to store with it.

    Raises:
        FeedError: The download failed, or the stored file fails its hash
            check or validation.
    """
    source = osv.SOURCES[feed]
    held = snapshots.latest_snapshot(con, feed)
    stored = None if held is None else snapshots.validators(con, held)
    asked = None if stored is None else http.Validators(*stored)
    answer = conditional(source.url, source.max_zip_bytes, asked, partial)
    if answer.body is not None:
        return answer.body, answer.validators
    if held is None or asked is None:
        raise feed_errors.FeedError("the server sent no body")
    try:
        count = osv.count_entries(_read(directory, held), feed)
    except (errors.UserError, feed_errors.FeedFormatError) as error:
        # The held file fails its check, so a 304 for it would repeat until
        # OSV publishes a new file: ask once more for the whole file.
        # It is validated like any download before storing.
        _LOGGER.warning(
            "%s: the stored file fails its check (%s); downloading it again",
            feed.value,
            error,
        )
        again = conditional(source.url, source.max_zip_bytes, None, partial)
        if again.body is None:
            raise feed_errors.FeedError("the server sent no body") from error
        return again.body, again.validators
    return FeedSyncResult(feed, held, False, count)


def load_registry(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    ecosystem: enums.PackageEcosystem,
) -> tuple[records.SnapshotRecord, dict[str, registry.Entry]] | None:
    """Loads the newest registry snapshot of one ecosystem.

    Never touches the network.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        ecosystem: `npm`, `pypi` or `maven`.

    Returns:
        The snapshot and its entries by name (PyPI names are normalised), or
        None when it was never downloaded.

    Raises:
        UserError: The stored file fails its hash check or validation.
    """
    held = snapshots.latest_snapshot(con, registry.REGISTRIES[ecosystem].feed)
    if held is None:
        return None
    return held, _stored_registry(con, directory, ecosystem)


def load_osv(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    feed: enums.FeedName,
    packages: Collection[str],
) -> (
    tuple[records.SnapshotRecord, Mapping[str, tuple[osv.Advisory, ...]]] | None
):
    """Reads the advisories of the named packages from one OSV snapshot.

    Never touches the network. The package names stay on this machine.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        feed: Which ecosystem.
        packages: The package names to read, as OSV writes them.

    Returns:
        The snapshot and the advisories of each package that has any, or
        None when that ecosystem was never downloaded.

    Raises:
        UserError: The stored file fails its hash check or validation.
    """
    found = load_osv_named(con, directory, feed, packages, ())
    return None if found is None else (found[0], found[1])


def load_osv_named(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    feed: enums.FeedName,
    packages: Collection[str],
    ids: Collection[str],
) -> (
    tuple[
        records.SnapshotRecord,
        Mapping[str, tuple[osv.Advisory, ...]],
        Mapping[str, tuple[str, ...]],
    ]
    | None
):
    """Reads `load_osv`'s advisories, and the packages named for some IDs.

    Never touches the network. The names and IDs stay on this machine.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        feed: Which ecosystem.
        packages: As `load_osv`.
        ids: Advisory IDs to find, upper case (`osv.index_named`).

    Returns:
        The snapshot, the advisories of each named package, and the
        packages each found ID is about; None when that ecosystem was never
        downloaded.

    Raises:
        UserError: The stored file fails its hash check or validation.
    """
    held = snapshots.latest_snapshot(con, feed)
    if held is None:
        return None
    try:
        by_package, by_id = osv.index_named(
            _read(directory, held), feed, packages, ids
        )
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"{feed.value}: {error}", code="FEED_INVALID"
        ) from error
    return held, by_package, by_id


def bundle_accepting_fetcher(
    ca_bundle: pathlib.Path,
) -> http.AcceptingFetcher:
    """Returns a registry fetcher that trusts only the given CA bundle.

    Args:
        ca_bundle: The CA bundle (`sync-feeds --ca-bundle`).

    Returns:
        A function from (URL, byte limit, `Accept` value) to response bytes.
    """
    return http.accepting_fetcher_for(ca_bundle)


def load_amazon(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> dict[
    enums.FeedName, tuple[records.SnapshotRecord, amazon.AmazonAdvisories]
]:
    """Loads the newest snapshot of each Amazon Linux release that has one.

    Never touches the network, and never fails for a missing snapshot.

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        For each release with a snapshot, the snapshot and its advisories.
        Empty when Amazon was never synced.

    Raises:
        UserError: A stored file fails its hash check or validation.
    """
    loaded = {}
    for feed in amazon.FEEDS:
        held = snapshots.latest_snapshot(con, feed)
        if held is not None:
            loaded[feed] = (held, _read_amazon(directory, held))
    return loaded


def _log(result: FeedSyncResult) -> FeedSyncResult:
    """Logs counts and IDs only, then returns the result."""
    _LOGGER.info(
        "feed %s snapshot %s changed=%s records=%d",
        result.feed.value,
        result.snapshot.snapshot_id,
        result.changed,
        result.record_count,
    )
    return result


def _read_manifest(
    directory: pathlib.Path, snapshot: records.SnapshotRecord
) -> redhat_csaf.Manifest:
    """Reads a Red Hat manifest snapshot as user errors."""
    try:
        return redhat_csaf.parse_manifest(_read(directory, snapshot))
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"redhat_csaf: {error}", code="FEED_INVALID"
        ) from error


def remove_orphaned_redhat_files(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> int:
    """Deletes stored Red Hat files that no manifest snapshot lists.

    A crash between moving the files into place and writing the manifest
    leaves files nothing refers to, and nothing else would ever remove them.
    Every stored manifest counts, not only the newest, because an older run
    must stay reproducible. If any manifest cannot be read, nothing is
    deleted.

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        How many files were deleted.
    """
    name = enums.FeedName.REDHAT_CSAF
    referenced: set[str] = set()
    try:
        for snapshot in snapshots.all_snapshots(con, name):
            manifest = redhat_csaf.parse_manifest(
                snapshots.read_snapshot(directory, snapshot)
            )
            referenced.update(manifest.files.values())
    except (snapshots.SnapshotCorruptError, feed_errors.FeedError):
        _LOGGER.info("redhat cleanup skipped: a stored manifest is unreadable")
        return 0
    removed = snapshots.remove_unreferenced_blobs(directory, name, referenced)
    if removed:
        _LOGGER.info("redhat cleanup removed %d unreferenced files", removed)
    return removed


def _sync_redhat(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    *,
    now: datetime.datetime,
    offline: bool,
    mirror: bool,
    network: redhat_mirror.Network,
    progress: feed_progress.Progress | None = None,
) -> FeedSyncResult:
    """Snapshots the Red Hat VEX files, if the mirror is switched on.

    Always writes a snapshot, so `evaluate` has one to read. With `mirror`
    off nothing is requested: the newest snapshot is kept, or an empty one
    is written if there is none. With it on, the files are seeded and
    mirrored (see `redhat_mirror`), validated and staged first, moved into
    place after, and the manifest is written last. A failed seed stores
    nothing, and nor does a linked staging folder. A change file that fails
    after good ones keeps the good files and a manifest up to the last good
    change, then reports the failure, so the next run continues there.
    `offline` never requests anything and reports the newest snapshot.
    """
    name = enums.FeedName.REDHAT_CSAF
    previous = snapshots.latest_snapshot(con, name)
    if offline:
        if previous is None:
            raise MissingSnapshotError(
                f"no {name.value} snapshot; run sync-feeds online"
            )
        held = _read_manifest(directory, previous)
        return _log(FeedSyncResult(name, previous, False, len(held.files)))
    manifest = (
        _read_manifest(directory, previous)
        if previous
        else redhat_csaf.Manifest()
    )
    stopped: redhat_mirror.MirrorStopped | None = None
    if mirror:
        try:
            try:
                manifest = redhat_mirror.mirror(
                    directory, manifest, network, progress
                )
            except redhat_mirror.MirrorStopped as error:
                # The good files are valid: keep them, then report the failure.
                manifest, stopped = error.manifest, error
            snapshots.commit_staged(directory, name)
        except feed_errors.FeedError as error:
            _note(name, error)
            raise errors.UserError(
                f"{name.value}: {error}", code="FEED_SYNC_FAILED"
            ) from error
        except snapshots.LinkedFolderError as error:
            _note(name, error, "PATH_REFUSED")
            raise errors.UserError(str(error), code="PATH_REFUSED") from error
        finally:
            snapshots.discard_staged(directory, name)
        _note(name, stopped, "SYNC_INCOMPLETE" if stopped else "")
    snapshot, changed = snapshots.write_snapshot(
        con,
        directory,
        name,
        redhat_csaf.encode_manifest(manifest),
        fetched_at=now,
        extension="json",
    )
    result = _log(FeedSyncResult(name, snapshot, changed, len(manifest.files)))
    if mirror:
        remove_orphaned_redhat_files(con, directory)
    if stopped is not None:
        raise errors.UserError(
            f"{name.value}: {stopped}. The files fetched before it are kept;"
            " run sync-feeds again to continue",
            code="SYNC_INCOMPLETE",
        ) from stopped
    return result


@dataclasses.dataclass(frozen=True)
class RedHatData:
    """A Red Hat snapshot: which CVEs it holds, and a way to read them.

    A CVE is in `files` (a record), in `no_record` (a 404 recorded by the
    first per-CVE lookup), or in neither: Red Hat has no record,
    or the mirror is off or not up to date. `missing_reason` tells which.

    Attributes:
        snapshot: The manifest snapshot.
        files: CVE ID to the SHA-256 of its stored VEX file.
        no_record: CVE ID to the date Red Hat had no file for it.
        as_of: When the mirror was last current, or None before the first
            mirror run.
    """

    snapshot: records.SnapshotRecord
    files: Mapping[str, str]
    no_record: Mapping[str, datetime.date]
    as_of: datetime.datetime | None
    _directory: pathlib.Path

    def missing_reason(
        self, cve_id: str, first_seen: datetime.datetime | None = None
    ) -> enums.LifecycleReason:
        """Says why a CVE has no stored file (V1B-D18, V1B-D30).

        Args:
            cve_id: The CVE ID, in any letter case.
            first_seen: When a scan first reported the CVE (time-zone
                aware), or None when unknown.

        Returns:
            `LOOKUP_OFF` for an empty snapshot and `NO_RECORD` for a CVE
            recorded as a 404. After a mirror run, a CVE first seen after
            the mirror's `as_of` is `NOT_FETCHED` (it may be newer than the
            last sync); any other is `NO_RECORD`. Else `NOT_FETCHED`.
        """
        if cve_id.upper() in self.no_record:
            return enums.LifecycleReason.NO_RECORD
        if not self.files and not self.no_record:
            return enums.LifecycleReason.LOOKUP_OFF
        if self.as_of is not None:
            if first_seen is not None and first_seen > self.as_of:
                return enums.LifecycleReason.NOT_FETCHED
            return enums.LifecycleReason.NO_RECORD
        return enums.LifecycleReason.NOT_FETCHED

    def document(self, cve_id: str) -> redhat_csaf.VexDocument | None:
        """Returns the parsed VEX file for a CVE.

        Args:
            cve_id: The CVE ID, in any case.

        Returns:
            None if there is no stored file: see `no_record` to tell "Red
            Hat has no record" from "not fetched yet".

        Raises:
            UserError: The stored file is missing, altered, or invalid.
        """
        digest = self.files.get(cve_id.upper())
        if digest is None:
            return None
        try:
            raw = redhat_csaf.decompress(
                snapshots.read_blob(
                    self._directory, enums.FeedName.REDHAT_CSAF, digest
                )
            )
            if snapshots.sha256_hex(raw) != digest:
                raise errors.UserError(
                    f"redhat_csaf: stored file for {cve_id} does not match"
                    " its hash",
                    code="FEED_INVALID",
                )
            return redhat_csaf.parse(raw, cve_id)
        except (snapshots.SnapshotCorruptError, feed_errors.FeedError) as error:
            raise errors.UserError(
                f"redhat_csaf: {error}", code="FEED_INVALID"
            ) from error


def load_redhat(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> RedHatData:
    """Loads the newest Red Hat snapshot.

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        The snapshot, its manifest and the means to read each CVE's file.

    Raises:
        MissingSnapshotError: There is no Red Hat snapshot.
        UserError: The manifest is missing, altered, or invalid.
    """
    snapshot = snapshots.latest_snapshot(con, enums.FeedName.REDHAT_CSAF)
    if snapshot is None:
        raise MissingSnapshotError(
            "no redhat_csaf snapshot; run sync-feeds first"
        )
    manifest = _read_manifest(directory, snapshot)
    return RedHatData(
        snapshot, manifest.files, manifest.no_record, manifest.as_of, directory
    )


def load_endoflife(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> tuple[records.SnapshotRecord, endoflife.EndOfLife]:
    """Loads the newest endoflife.date snapshot.

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        The snapshot and its parsed support dates.

    Raises:
        MissingSnapshotError: There is no snapshot.
        UserError: The stored file fails its hash check or validation.
    """
    snapshot = snapshots.latest_snapshot(con, enums.FeedName.ENDOFLIFE)
    if snapshot is None:
        raise MissingSnapshotError(
            "no endoflife snapshot; run sync-feeds first"
        )
    try:
        return snapshot, endoflife.parse(_read(directory, snapshot))
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"endoflife: {error}", code="FEED_INVALID"
        ) from error


def _load_parsed(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    name: enums.FeedName,
) -> tuple[records.SnapshotRecord, Any]:
    """Loads and parses the newest snapshot of a single-file feed."""
    spec = _SPECS[name]
    snapshot = snapshots.latest_snapshot(con, name)
    if snapshot is None:
        raise MissingSnapshotError(
            f"no {name.value} snapshot; run sync-feeds first"
        )
    return snapshot, spec.parse(_read(directory, snapshot))


def load_feeds(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    debian_packages: Collection[str] = (),
    osv_packages: Mapping[enums.FeedName, Collection[str]] | None = None,
    registry_ecosystems: Collection[enums.PackageEcosystem] = (),
    ubuntu_binaries: Mapping[enums.FeedName, Collection[str]] | None = None,
    osv_ids: Mapping[enums.FeedName, Collection[str]] | None = None,
) -> LoadedFeeds:
    """Loads the newest snapshot of every feed `evaluate` needs.

    Never touches the network.

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        debian_packages: The `deb` package names to read from the Debian
            tracker; only those are kept in memory.
        osv_packages: For each OSV ecosystem, the package names to read
            (`osv.package_key` form). An ecosystem not named, or named with
            no packages, is not read.
        registry_ecosystems: The npm, PyPI and Maven ecosystems whose
            registry snapshot to read, for the upgrade ceiling; one with no
            snapshot is left out.
        ubuntu_binaries: For each Ubuntu release's feed, the `deb` binary
            names on assets of that release to read from its OVAL file; a
            release not named is not read.
        osv_ids: For each OSV ecosystem read, the findings' advisory IDs
            (upper case) whose packages to note (`LoadedFeeds.osv_named`).

    Returns:
        The parsed KEV, EPSS, Red Hat, and endoflife.date snapshots, and the
        Amazon Linux, Debian, Alpine, Ubuntu and OSV ones that exist (none
        is required).

    Raises:
        MissingSnapshotError: A required snapshot does not exist.
        UserError: A stored file fails its hash check or validation.
    """
    kev_snapshot, kev = _load_parsed(con, directory, enums.FeedName.CISA_KEV)
    epss_snapshot, epss = _load_parsed(
        con, directory, enums.FeedName.FIRST_EPSS
    )
    redhat = load_redhat(con, directory)
    eol_snapshot, eol = load_endoflife(con, directory)
    osv_read = {
        feed: loaded
        for feed, packages in (osv_packages or {}).items()
        if packages
        and (
            loaded := load_osv_named(
                con, directory, feed, packages, (osv_ids or {}).get(feed, ())
            )
        )
        is not None
    }
    return LoadedFeeds(
        kev_snapshot,
        kev,
        epss_snapshot,
        epss,
        redhat,
        eol_snapshot,
        eol,
        load_amazon(con, directory),
        load_debian(con, directory, debian_packages),
        load_alpine(con, directory),
        {feed: (held[0], held[1]) for feed, held in osv_read.items()},
        {
            eco: held
            for eco in registry.REGISTRIES
            if eco in registry_ecosystems
            and (held := load_registry(con, directory, eco)) is not None
        },
        load_ubuntu(con, directory, ubuntu_binaries or {}),
        load_ubuntu_vex(con, directory)
        if any((ubuntu_binaries or {}).values())
        else None,
        # Node.js dates only annotate npm warnings, so a run with no npm
        # finding neither reads nor records them.
        load_nodejs(con, directory)
        if enums.PackageEcosystem.NPM in registry_ecosystems
        else None,
        osv_named={feed: held[2] for feed, held in osv_read.items()},
    )


def load_os_support(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    wanted: Collection[enums.FeedName],
) -> dict[enums.FeedName, tuple[records.SnapshotRecord, _EndOfLife]]:
    """Loads the newest Debian, Ubuntu and Alpine support dates (V4-D72).

    Args:
        con: An open connection.
        directory: Where snapshot files live.
        wanted: The lists to read, from `endoflife.OS_URLS`: those of the
            OSes the findings are on.

    Returns:
        Feed to its snapshot and releases. A list never synced is absent,
        and so is one whose stored file no longer validates: it is logged,
        and the findings it would date get the reason that names the
        missing data, so one small optional list never stops the run.

    Raises:
        UserError: A stored file fails its hash check, as for every
            snapshot.
    """
    found = {}
    for feed in endoflife.OS_URLS:
        snapshot = snapshots.latest_snapshot(con, feed)
        if feed not in wanted or snapshot is None:
            continue
        data = _read(directory, snapshot)
        try:
            found[feed] = snapshot, endoflife.parse(data)
        except feed_errors.FeedError:
            _LOGGER.warning(
                "%s: the stored list does not validate and is not used",
                feed.value,
            )
    return found


def load_java(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> dict[enums.JavaVendor, tuple[records.SnapshotRecord, _EndOfLife]]:
    """Loads the newest endoflife.date JDK snapshot of each vendor (V4-D30).

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        Vendor to its snapshot and lines; a vendor never synced is absent.

    Raises:
        UserError: A stored file fails its hash check or validation.
    """
    found = {}
    for vendor, feed in endoflife_java_feeds().items():
        snapshot = snapshots.latest_snapshot(con, feed)
        if snapshot is None:
            continue
        try:
            found[vendor] = snapshot, endoflife.parse_java(
                _read(directory, snapshot)
            )
        except feed_errors.FeedError as error:
            raise errors.UserError(
                f"{feed.value}: {error}", code="FEED_INVALID"
            ) from error
    return found


def load_nodejs(
    con: duckdb.DuckDBPyConnection, directory: pathlib.Path
) -> tuple[records.SnapshotRecord, endoflife.EndOfLife] | None:
    """Loads the newest endoflife.date Node.js snapshot, if there is one.

    Args:
        con: An open connection.
        directory: Where snapshot files live.

    Returns:
        The snapshot and its lines, or None when it was never synced (a
        database from before V4-D25); the warning then names no end date.

    Raises:
        UserError: The stored file fails its hash check or validation.
    """
    snapshot = snapshots.latest_snapshot(con, enums.FeedName.ENDOFLIFE_NODEJS)
    if snapshot is None:
        return None
    try:
        return snapshot, endoflife.parse_nodejs(_read(directory, snapshot))
    except feed_errors.FeedError as error:
        raise errors.UserError(
            f"endoflife_nodejs: {error}", code="FEED_INVALID"
        ) from error
