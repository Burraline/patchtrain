"""Evaluation use case: classify stored findings against feed snapshots."""

import collections
import dataclasses
import datetime
import functools
import pathlib
import re
import uuid
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from typing import Final, NamedTuple

import duckdb

from patchtrain.domain import domains
from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import ranking
from patchtrain.domain import records
from patchtrain.domain import teams as team_types
from patchtrain.domain import text as domain_text
from patchtrain.domain import trace
from patchtrain.domain import versions
from patchtrain.feeds import debian as debian_feed
from patchtrain.feeds import debian_osv
from patchtrain.feeds import osv as osv_feed
from patchtrain.feeds import registry as registry_feed
from patchtrain.feeds import ubuntu as ubuntu_feed
from patchtrain.policy import bundles as bundles_policy
from patchtrain.policy import ceiling
from patchtrain.policy import domain as remediation_domain
from patchtrain.policy import evaluation
from patchtrain.policy import fleet_context
from patchtrain.policy import java_runtime
from patchtrain.policy import lifecycle
from patchtrain.policy import osv as osv_policy
from patchtrain.policy import report_links
from patchtrain.policy import parent_bump
from patchtrain.policy import priority
from patchtrain.policy import sla
from patchtrain.policy import trains as trains_policy
from patchtrain.policy import successors as successors_policy
from patchtrain.policy import upgrade_warnings
from patchtrain.policy import vex as vex_policy
from patchtrain.services import domains as domain_service
from patchtrain.services import errors
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules
from patchtrain.services import teams as team_service
from patchtrain.store import clock_links
from patchtrain.store import exceptions as exception_store
from patchtrain.store import links
from patchtrain.store import lockfiles as lockfile_store
from patchtrain.store import repository
from patchtrain.store import runs
from patchtrain.store import source_facts
from patchtrain.store import vex as vex_store

NO_FLEET_RULES = "none"


class NothingToEvaluateError(errors.UserError):
    """No finding has ever been stored. Ingest a scan first."""

    default_code = "NO_FINDINGS"


@dataclasses.dataclass(frozen=True)
class EvaluationResult:
    """What an evaluation produced.

    Attributes:
        run: The run record (stored unless `stored` is False).
        decisions: One decision per finding.
        rows: Report rows, already sorted for display.
        stored: False for a dry run, which writes nothing.
        owner_mismatches: How many findings kept an owner a person chose in
            `asset_overrides` although its team does not accept the domain,
            as (team, domain, count) in a fixed order. Counts only.
        runtimes: Each asset's own Java line (V4-D31), as (asset ID, line,
            ended), by asset ID.
        assets: Each evaluated asset's own context (OS-D4): the exposure
            and environment the run decided for it, and its own owner,
            which a finding's owner can differ from.
    """

    run: records.EvaluationRun
    decisions: list[records.DecisionRecord]
    rows: list[records.ReportRow]
    stored: bool
    owner_mismatches: tuple[tuple[str, str, int], ...] = ()
    runtimes: tuple[tuple[str, str, bool], ...] = ()
    assets: Mapping[str, fleet.FleetContext] = dataclasses.field(
        default_factory=dict
    )


_AMAZON_FEEDS = {
    "amazon-2": enums.FeedName.AMAZON_AL2,
    "amazon-2023": enums.FeedName.AMAZON_AL2023,
}


def _amazon_fixes(
    finding: records.FindingRecord,
    os_facts: records.AssetOs,
    feeds: feed_service.LoadedFeeds,
) -> lifecycle.Amazon | None:
    """Reads the Amazon Linux fixes for one finding of an Amazon Linux asset.

    Args:
        finding: The finding.
        os_facts: Its asset's OS.
        feeds: The loaded snapshots.

    Returns:
        None when the asset is not Amazon Linux (or the finding is not an RPM
        with a CVE and a package), so Stage 1 does not look; otherwise the
        fixes the snapshot of the asset's own release lists for the CVE and
        package, or the reason there is no snapshot.
    """
    feed = _AMAZON_FEEDS.get(os_facts.branch or "")
    if (
        feed is None
        or finding.package_ecosystem != enums.PackageEcosystem.RPM
        or not finding.cve_id
        or not finding.package_name
    ):
        return None
    loaded = feeds.amazon.get(feed)
    if loaded is None:
        return lifecycle.Amazon(
            missing=enums.LifecycleReason.AMAZON_NOT_DOWNLOADED
        )
    return lifecycle.Amazon(
        tuple(
            lifecycle.AmazonFix(
                fix.advisory_id, fix.package.evr, fix.package.arch
            )
            for fix in loaded[1].fixes(
                finding.cve_id.upper(), finding.package_name
            )
        )
    )


def _facts(
    finding: records.FindingRecord, os_facts: records.AssetOs
) -> lifecycle.Facts:
    """What Stage 1 reads about one finding.

    Args:
        finding: The finding.
        os_facts: Its asset's OS.

    Returns:
        The finding's facts, with its source package when the scanner gave
        one (V2B-D18).
    """
    return lifecycle.Facts(
        ecosystem=finding.package_ecosystem,
        cve_id=finding.cve_id,
        package=finding.package_name,
        arch=finding.arch,
        installed=finding.installed_version,
        os=os_facts,
        source=finding.source_component,
        source_version=finding.source_version,
        advisory_id=finding.advisory_id,
        scanner_fixes=finding.scanner_fixed_ver,
    )


def _source_or_name(finding: records.FindingRecord) -> str | None:
    """The name a Debian or Alpine source lists a finding under.

    Args:
        finding: The finding.

    Returns:
        `lifecycle.distro_package` of the finding (the OS is not needed).
    """
    return lifecycle.distro_package(_facts(finding, records.AssetOs()))


def _debian_entry(
    facts: lifecycle.Facts,
    feeds: feed_service.LoadedFeeds,
    today: datetime.date | None = None,
) -> lifecycle.Debian:
    """Reads the Debian tracker's entry for one `deb` finding.

    For Debian 9 to 11, which the tracker no longer covers, the DSA and DLA
    fixes come from OSV, with the tracker's `sid` entry and, with support
    dates, the release's standing and its target's entry (V4-D70, V4-D72).

    Args:
        facts: The finding and its asset's OS.
        feeds: The loaded snapshots.
        today: The run's date, for the release's support; None reads none.

    Returns:
        The entry for the finding's package (its source package when known,
        `lifecycle.distro_package`), CVE and release, or why there
        is none to read (not downloaded, or the release is not covered).
        Stage 1 checks the branch itself, so a finding on another OS gets
        an empty answer here and its own reason there.
    """
    if feeds.debian is None:
        return lifecycle.Debian(
            missing=enums.LifecycleReason.DEBIAN_NOT_DOWNLOADED
        )
    tracker = feeds.debian[1]
    major = lifecycle.debian_major(facts.os.branch)
    codename = debian_feed.CODENAMES.get(major) if major else None
    if major is None:
        return lifecycle.Debian()
    name = lifecycle.distro_package(facts)
    if (codename is None or codename not in tracker.releases) and (
        major in debian_osv.MAJORS
    ):
        return _debian_old_entry(facts, feeds, major, name, today)
    if codename is None or codename not in tracker.releases:
        return lifecycle.Debian(
            missing=enums.LifecycleReason.DEBIAN_RELEASE_NOT_COVERED
        )
    found = (
        tracker.status(name, facts.cve_id.upper(), codename)
        if name and facts.cve_id
        else None
    )
    return lifecycle.Debian(
        lifecycle.DebianStatement(
            found.status, found.fixed_version, found.urgency
        )
        if found
        else None
    )


def _debian_old_entry(
    facts: lifecycle.Facts,
    feeds: feed_service.LoadedFeeds,
    major: int,
    name: str | None,
    today: datetime.date | None,
) -> lifecycle.Debian:
    """Reads what decides a finding on Debian 9 to 11 (V4-D70, V4-D72)."""
    if feeds.debian_old is None or feeds.debian is None:
        return lifecycle.Debian(
            missing=enums.LifecycleReason.DEBIAN_OLD_NOT_DOWNLOADED
        )
    tracker = feeds.debian[1]
    cve = (facts.cve_id or "").upper()
    if not name or not cve:
        return lifecycle.Debian(old_fixes=())
    dates = feeds.os_support.get(enums.FeedName.ENDOFLIFE_DEBIAN)
    support = (
        lifecycle.os_support(dates[1].releases, str(major), today)
        if dates is not None and today is not None
        else None
    )
    target_code = (
        debian_feed.CODENAMES.get(int(support.target))
        if support is not None
        and support.target is not None
        and support.target.isdigit()
        else None
    )
    return lifecycle.Debian(
        old_fixes=feeds.debian_old[1].fixes(name, cve, major),
        list_fixes=(
            feeds.debian_list[1].fixes(name, cve, major)
            if feeds.debian_list
            else None
        ),
        list_not_affected=bool(
            feeds.debian_list
            and feeds.debian_list[1].not_affected(name, cve, major)
        ),
        sid=_debian_statement(tracker.status(name, cve, "sid")),
        fixed_elsewhere=feeds.debian_old[1].fixed_on_any_release(name, cve),
        support=support,
        target=_debian_statement(tracker.status(name, cve, target_code))
        if target_code
        else None,
        target_covered=target_code in tracker.releases,
    )


def _debian_statement(
    found: debian_feed.Status | None,
) -> lifecycle.DebianStatement | None:
    """A tracker entry in the form the lifecycle reads."""
    if found is None:
        return None
    return lifecycle.DebianStatement(
        found.status, found.fixed_version, found.urgency
    )


def _ubuntu_entry(
    facts: lifecycle.Facts,
    feeds: feed_service.LoadedFeeds,
    today: datetime.date | None = None,
) -> lifecycle.Ubuntu | None:
    """Reads Ubuntu's statements for one `deb` finding on Ubuntu (V2B-D24).

    With support dates (V4-D72), the release's standing and, for a binary
    that is not a kernel, the statements in its target release are read
    too.

    Args:
        facts: The finding and its asset's OS.
        feeds: The loaded snapshots.
        today: The run's date, for the release's support; None reads none.

    Returns:
        None when the asset is not Ubuntu. Otherwise the statements about
        the finding's binary and CVE in its release, or why there are none
        to read: the release is not one read (`ubuntu.RELEASES`), or its
        file was not downloaded. A kernel binary (`ubuntu.kernel_key`) gets
        the statements of its series and flavour, and is compared by the
        ABI in its name.
    """
    release = lifecycle.ubuntu_release(facts.os.branch)
    if release is None:
        return None
    feed = ubuntu_feed.BY_VERSION.get(release)
    if feed is None:
        return lifecycle.Ubuntu(
            missing=enums.LifecycleReason.UBUNTU_RELEASE_NOT_COVERED
        )
    held = feeds.ubuntu.get(feed)
    if held is None:
        return lifecycle.Ubuntu(
            missing=enums.LifecycleReason.UBUNTU_NOT_DOWNLOADED
        )
    if not (facts.package and facts.cve_id):
        return lifecycle.Ubuntu()
    kernel = ubuntu_feed.kernel_key(facts.package, facts.arch)
    cve = facts.cve_id.upper()
    found = held[1].statements(kernel[0] if kernel else facts.package, cve)
    support = _ubuntu_support(release, feeds, today) if not kernel else None
    target = None
    if support is not None and support.target is not None:
        target_feed = ubuntu_feed.BY_VERSION.get(support.target)
        target_held = feeds.ubuntu.get(target_feed) if target_feed else None
        if target_held is not None:
            target = _ubuntu_statements(
                target_held[1].statements(facts.package, cve)
            )
    return lifecycle.Ubuntu(
        _ubuntu_statements(found),
        installed=kernel[1] if kernel else None,
        triage=_ubuntu_triage(facts, feed, cve, feeds) if not kernel else None,
        support=support,
        target_statements=target,
    )


def _ubuntu_statements(
    found: Iterable[ubuntu_feed.Statement],
) -> tuple[lifecycle.UbuntuStatement, ...]:
    """Ubuntu OVAL statements in the form the lifecycle reads."""
    return tuple(
        lifecycle.UbuntuStatement(s.fixed_version, s.needs_pro) for s in found
    )


def _ubuntu_support(
    release: str,
    feeds: feed_service.LoadedFeeds,
    today: datetime.date | None,
) -> lifecycle.OsSupport | None:
    """An Ubuntu release's standing (V4-D72), or None with no dates."""
    dates = feeds.os_support.get(enums.FeedName.ENDOFLIFE_UBUNTU)
    if dates is None or today is None:
        return None
    return lifecycle.os_support(dates[1].releases, release, today)


def _ubuntu_triage(
    facts: lifecycle.Facts,
    feed: enums.FeedName,
    cve: str,
    feeds: feed_service.LoadedFeeds,
) -> str | None:
    """Reads what Canonical's VEX says of a binary and CVE (V4-D22).

    Returns:
        `under_investigation` when the VEX extract lists the binary so for
        the finding's release; None when VEX was not downloaded or says
        anything else, which leaves the OVAL answer as it is.
    """
    if feeds.ubuntu_vex is None or not facts.package:
        return None
    codename = ubuntu_feed.RELEASES[feed].codename
    if feeds.ubuntu_vex[1].under_investigation(cve, codename, facts.package):
        return "under_investigation"
    return None


def _alpine_fixes(
    facts: lifecycle.Facts,
    feeds: feed_service.LoadedFeeds,
    today: datetime.date,
) -> lifecycle.Alpine:
    """Reads the Alpine SecDB fixes for one `apk` finding.

    Args:
        facts: The finding and its asset's OS.
        feeds: The loaded snapshots.
        today: The run's date, for the branch's support (V4-D72).

    Returns:
        The fixed versions for the finding's package (its origin package
        when known, `lifecycle.distro_package`), CVE and branch, or
        why there are none to read (not downloaded, branch not published);
        with support dates, the branch's standing and the fixes in its
        target branch.
    """
    if feeds.alpine is None:
        return lifecycle.Alpine(
            missing=enums.LifecycleReason.ALPINE_NOT_DOWNLOADED
        )
    secdb = feeds.alpine[1]
    branch = lifecycle.alpine_branch(facts.os.branch)
    if branch is None:
        return lifecycle.Alpine()
    if branch not in secdb.branches:
        return lifecycle.Alpine(
            missing=enums.LifecycleReason.ALPINE_BRANCH_NOT_PUBLISHED
        )
    name = lifecycle.distro_package(facts)
    if not name or not facts.cve_id:
        return lifecycle.Alpine()
    cve = facts.cve_id.upper()
    dates = feeds.os_support.get(enums.FeedName.ENDOFLIFE_ALPINE)
    support = (
        lifecycle.os_support(dates[1].releases, branch[1:], today)
        if dates is not None
        else None
    )
    target = None
    if support is not None and support.target is not None:
        if f"v{support.target}" in secdb.branches:
            target = secdb.fixes(f"v{support.target}", name, cve)
    return lifecycle.Alpine(
        secdb.fixes(branch, name, cve), support=support, target_fixed=target
    )


OSV_FEEDS: Mapping[enums.PackageEcosystem, enums.FeedName] = {
    enums.PackageEcosystem.PYPI: enums.FeedName.OSV_PYPI,
    enums.PackageEcosystem.NPM: enums.FeedName.OSV_NPM,
    enums.PackageEcosystem.MAVEN: enums.FeedName.OSV_MAVEN,
    enums.PackageEcosystem.GO: enums.FeedName.OSV_GO,
    enums.PackageEcosystem.CARGO: enums.FeedName.OSV_CRATES,
    enums.PackageEcosystem.RUBYGEMS: enums.FeedName.OSV_RUBYGEMS,
}
"""The OSV snapshot each language ecosystem is read from (V2B-D19)."""


def osv_packages(
    stored: Sequence[records.StoredFinding],
    bundles: Mapping[str, tuple[str, ...]] | None = None,
) -> dict[enums.FeedName, set[str]]:
    """The package names Stage 1 looks up in each OSV snapshot.

    Args:
        stored: The findings to evaluate.
        bundles: Each Maven artifact to the artifacts whose code it
            bundles (V4-D79); their advisories are read too.

    Returns:
        For each OSV ecosystem with findings, their package names in
        `osv.package_key` form.
    """
    found: dict[enums.FeedName, set[str]] = {}
    for item in stored:
        ecosystem = item.finding.package_ecosystem
        feed = OSV_FEEDS.get(ecosystem) if ecosystem else None
        name = item.finding.package_name
        if feed is not None and name:
            held = found.setdefault(feed, set())
            held.add(osv_feed.package_key(feed, name))
            if ecosystem == enums.PackageEcosystem.MAVEN:
                held.update((bundles or {}).get(name, ()))
    return found


def run_bundles(
    stored: Sequence[records.StoredFinding],
) -> dict[str, tuple[str, ...]]:
    """The bundle list entries of the run's Maven artifacts (V4-D79).

    Args:
        stored: The findings to evaluate.

    Returns:
        Each Maven artifact with findings and an entry, to the artifacts
        whose code it bundles.
    """
    return {
        name: held
        for item in stored
        if item.finding.package_ecosystem == enums.PackageEcosystem.MAVEN
        and (name := item.finding.package_name)
        and (held := bundles_policy.bundled(name))
    }


def osv_ids(
    stored: Sequence[records.StoredFinding],
) -> dict[enums.FeedName, set[str]]:
    """The findings' advisory IDs to find in each OSV snapshot.

    Args:
        stored: The findings to evaluate.

    Returns:
        For each OSV ecosystem with findings, their advisory IDs (or CVE
        IDs), upper case, so that one in OSV only for other packages can
        be named as such.
    """
    found: dict[enums.FeedName, set[str]] = {}
    for item in stored:
        ecosystem = item.finding.package_ecosystem
        feed = OSV_FEEDS.get(ecosystem) if ecosystem else None
        name = item.finding.advisory_id or item.finding.cve_id
        if feed is not None and name:
            found.setdefault(feed, set()).add(name.upper())
    return found


def ubuntu_binaries(
    stored: Sequence[records.StoredFinding],
    asset_os: Mapping[str, records.AssetOs],
) -> dict[enums.FeedName, set[str]]:
    """The binary names Stage 1 looks up in each Ubuntu OVAL snapshot.

    Args:
        stored: The findings to evaluate.
        asset_os: Each asset's OS facts.

    Returns:
        For the feed of each Ubuntu release read, the `deb` package names
        of the findings on assets of that release, and on assets of an
        earlier release, whose target check may read a later one (V4-D72).
        A release with no such finding, or not read, is absent, so its
        file is not read.
    """
    found: dict[enums.FeedName, set[str]] = {}
    for item in stored:
        finding = item.finding
        if (
            finding.package_ecosystem != enums.PackageEcosystem.DEB
            or not finding.package_name
        ):
            continue
        branch = asset_os.get(finding.asset_id, records.AssetOs()).branch
        release = lifecycle.ubuntu_release(branch)
        if release is None or release not in ubuntu_feed.BY_VERSION:
            continue
        for version, feed in ubuntu_feed.BY_VERSION.items():
            if _release_key(version) >= _release_key(release):
                found.setdefault(feed, set()).add(finding.package_name)
    return found


def _release_key(version: str) -> tuple[int, ...]:
    """`20.04` as (20, 4), to order Ubuntu releases."""
    return tuple(int(part) for part in version.split("."))


def _osv_advisories(
    finding: records.FindingRecord,
    feeds: feed_service.LoadedFeeds,
) -> lifecycle.Osv | None:
    """Reads the OSV advisories of one language-package finding.

    Args:
        finding: The finding.
        feeds: The loaded snapshots.

    Returns:
        None when the finding is not in an OSV ecosystem; otherwise what
        each advisory of its package says about that package (the ranges
        and versions of every `affected` entry that names it), or the
        reason there is nothing to read (not downloaded). The registry's
        versions are read either way, so a fix the scanner gives still gets
        its ceiling when OSV was not downloaded.
    """
    ecosystem = finding.package_ecosystem
    feed = OSV_FEEDS.get(ecosystem) if ecosystem else None
    if feed is None or ecosystem is None:
        return None
    # A finding with no package name is not looked up (`osv_packages`), so
    # its snapshot may not be loaded: it has no entry to read, which is not
    # the same as "not downloaded".
    if not finding.package_name:
        return lifecycle.Osv()
    published, published_missing = _published(
        ecosystem, finding.package_name, feeds
    )
    floors = _floors(ecosystem, finding.package_name, feeds)
    beside = _installed_beside(finding, feeds)
    dependents = _dependent_peers(finding, feeds)
    loaded = feeds.osv.get(feed)
    if loaded is None:
        return lifecycle.Osv(
            missing=lifecycle.OSV_NOT_DOWNLOADED[ecosystem],
            published=published,
            published_missing=published_missing,
            floors=floors,
            installed=beside,
            dependent_peers=dependents,
        )
    keys = (
        osv_feed.package_key(feed, finding.package_name),
        *feeds.bundles.get(finding.package_name, ()),
    )
    advisories = {
        advisory.osv_id: advisory
        for key in keys
        for advisory in loaded[1].get(key, ())
    }
    return lifecycle.Osv(
        tuple(
            osv_policy.Advisory(
                advisory.osv_id,
                advisory.aliases,
                tuple(
                    osv_policy.Range(r.events, r.known_end)
                    for r in affected.ranges
                ),
                affected.versions,
            )
            for advisory in advisories.values()
            for affected in advisory.affected
            if osv_feed.package_key(feed, affected.name) in keys
        ),
        published=published,
        published_missing=published_missing,
        floors=floors,
        installed=beside,
        dependent_peers=dependents,
    )


def _with_node_ended(
    data: lifecycle.Osv | None,
    feeds: feed_service.LoadedFeeds,
    today: datetime.date,
) -> lifecycle.Osv | None:
    """Adds the Node.js lines that have ended by today (V4-D25).

    Args:
        data: What was read for an OSV finding, or None.
        feeds: The loaded feeds, with endoflife.date's Node.js lines.
        today: The evaluation date.

    Returns:
        The data with each ended line's end date, or the data unchanged
        when there is none or no Node.js snapshot.
    """
    if data is None or feeds.nodejs is None:
        return data
    lines = feeds.nodejs[1]
    ended: dict[str, datetime.date | None] = {
        cycle: support.eol
        for cycle, support in lines.releases.items()
        if support.eol is not None and support.eol <= today
    }
    ended.update(dict.fromkeys(lines.ended_undated))
    return dataclasses.replace(data, node_ended=ended)


def _dependent_peers(
    finding: records.FindingRecord,
    feeds: feed_service.LoadedFeeds,
) -> tuple[tuple[str, str], ...]:
    """The peer range each npm dependent states for a finding's package.

    Args:
        finding: The finding, with its dependents from the scan.
        feeds: The loaded feeds, with the npm registry snapshot.

    Returns:
        Each dependent's scanner ID with the range its registry entry
        gives at its installed version; a dependent
        not in the snapshot, or naming the package as no peer, is left
        out.
    """
    loaded = feeds.registry.get(enums.PackageEcosystem.NPM)
    name = finding.package_name
    if (
        loaded is None
        or not name
        or finding.package_ecosystem != enums.PackageEcosystem.NPM
    ):
        return ()
    found = []
    for dependent in finding.dependents:
        entry = loaded[1].get(feed_service.package_name(dependent))
        peers = None if entry is None else entry.published.peers
        if not peers:
            continue
        stated = peers.get(dependent.rpartition("@")[2], {}).get(name)
        if stated is not None:
            found.append((dependent, stated))
    return tuple(found)


def _installed_beside(
    finding: records.FindingRecord,
    feeds: feed_service.LoadedFeeds,
) -> Mapping[str, tuple[str, ...]]:
    """The packages installed on a finding's asset, in its ecosystem.

    Args:
        finding: The finding.
        feeds: The loaded feeds, with the installed packages.

    Returns:
        Package name to its installed versions; empty when no scan of the
        asset listed packages of the finding's ecosystem.
    """
    ecosystem = finding.package_ecosystem
    if ecosystem is None:
        return {}
    return {
        name: versions
        for (kind, name), versions in feeds.installed.get(
            finding.asset_id, {}
        ).items()
        if kind == ecosystem.value
    }


def _floors(
    ecosystem: enums.PackageEcosystem,
    name: str,
    feeds: feed_service.LoadedFeeds,
) -> ceiling.Published | None:
    """Reads what a floor-only registry publishes for one package (V4-D18).

    Args:
        ecosystem: The finding's ecosystem.
        name: Its package name.
        feeds: The loaded snapshots.

    Returns:
        The versions and runtime requirements from the snapshot, for the
        runtime warning only; None for an ecosystem whose registry gives a
        ceiling (`_published` reads those), or when the snapshot is missing
        or has no such package.
    """
    if (
        ecosystem in registry_feed.CEILING_ECOSYSTEMS
        or ecosystem not in registry_feed.REGISTRIES
    ):
        return None
    loaded = feeds.registry.get(ecosystem)
    if loaded is None:
        return None
    snapshot, entries = loaded
    entry = entries.get(name)
    if entry is None or not entry.found:
        return None
    return ceiling.Published(
        entry.published.versions,
        entry.published.withdrawn,
        snapshot.snapshot_id,
        entry.published.runtime,
    )


def _published(
    ecosystem: enums.PackageEcosystem,
    name: str,
    feeds: feed_service.LoadedFeeds,
) -> tuple[ceiling.Published | None, ceiling.Missing | None]:
    """Reads what the registry publishes for one package (V2B-D7).

    Args:
        ecosystem: The finding's ecosystem.
        name: Its package name.
        feeds: The loaded snapshots.

    Returns:
        The published versions and the snapshot they came from, or None and
        the reason: no registry for the ecosystem (Go, Cargo), no snapshot,
        the name not in it, or the registry does not know the package.
    """
    if ecosystem not in registry_feed.CEILING_ECOSYSTEMS:
        return None, ceiling.Missing.NO_REGISTRY
    loaded = feeds.registry.get(ecosystem)
    if loaded is None:
        return None, ceiling.Missing.NOT_DOWNLOADED
    snapshot, entries = loaded
    key = (
        registry_feed.pypi_key(name)
        if ecosystem == enums.PackageEcosystem.PYPI
        else name
    )
    entry = entries.get(key)
    if entry is None:
        return None, ceiling.Missing.NOT_ASKED
    if not entry.found:
        return None, ceiling.Missing.NOT_FOUND
    return (
        ceiling.Published(
            entry.published.versions,
            entry.published.withdrawn,
            snapshot.snapshot_id,
            entry.published.runtime,
            entry.published.peers,
        ),
        None,
    )


def _runtime_note(
    result: lifecycle.Result, note: str | None
) -> lifecycle.Result:
    """Adds the asset's ended Java (V4-D31) beside any class.

    Args:
        result: The Stage 1 result.
        note: The asset's runtime line when its Java has ended, else None.

    Returns:
        The result with the line added to its warnings; unchanged without a
        note. A warning only (UE-D4).
    """
    if note is None:
        return result
    return dataclasses.replace(
        result,
        upgrade_warnings=(*result.upgrade_warnings, note),
        ceiling_note=(
            f"{result.ceiling_note}, warning: {note}"
            if result.ceiling_note
            else f"warning: {note}"
        ),
    )


def _with_java(
    con: duckdb.DuckDBPyConnection,
    snapshot_dir: pathlib.Path,
    stored: Sequence[records.StoredFinding],
    inputs: _RunInputs,
    rules: fleet.FleetRules,
    now: datetime.datetime,
) -> tuple[_RunInputs, dict[str, tuple[str, bool]]]:
    """Works out each asset's Java line (V4-D29 to V4-D31).

    The JDK lists are read only when some asset has a Java reading, so a
    run without one records what it always did.

    Args:
        con: The database connection.
        snapshot_dir: Where the feed snapshots are kept.
        stored: The findings, for each asset's owner.
        inputs: The run's inputs.
        rules: The fleet rules, for `java_vendors`.
        now: The run's frozen time.

    Returns:
        The inputs with the JDK lists and the notes of ended Java, and each
        asset's line and whether it has ended.
    """
    runtimes = repository.java_runtimes(con)
    if not runtimes:
        return inputs, {}
    java = feed_service.load_java(con, snapshot_dir)
    dates = {vendor: eol.releases for vendor, (_, eol) in java.items()}
    owners: dict[str, str] = {}
    for item in stored:
        owners.setdefault(
            item.finding.asset_id,
            inputs.resolved[item.finding_id].context.owner,
        )
    statuses = {}
    for asset_id, runtime in runtimes.items():
        vendor = java_runtime.vendor_for(
            runtime,
            asset_id,
            owners.get(asset_id),
            rules.java_vendors_by_asset,
            rules.java_vendors_by_team,
        )
        found = java_runtime.status(runtime, vendor, dates, now.date())
        if found is not None:
            statuses[asset_id] = (found.text, found.ended)
    return (
        dataclasses.replace(
            inputs,
            feeds=dataclasses.replace(inputs.feeds, java=java),
            runtime_notes={
                asset: text
                for asset, (text, ended) in statuses.items()
                if ended
            },
        ),
        statuses,
    )


def _listed(
    result: lifecycle.Result,
    finding: records.FindingRecord,
    added: frozenset[tuple[enums.PackageEcosystem, str]],
) -> lifecycle.Result:
    """Adds the listed warning (UE-D2) to a same-branch Stage 1 result.

    Args:
        result: The Stage 1 result.
        finding: Its finding.
        added: The fleet rules' own `minor_releases_may_break` entries.

    Returns:
        The result, with a warning when the package is on the list.
    """
    if not finding.package_ecosystem or not finding.package_name:
        return result
    return lifecycle.with_warning(
        result,
        upgrade_warnings.listed_reason(
            finding.package_ecosystem, finding.package_name, added
        ),
    )


def _with_vex(
    result: lifecycle.Result,
    finding: records.FindingRecord,
    statements: vex_policy.Index,
    kev_ids: Collection[str],
) -> lifecycle.Result:
    """Applies the user VEX statement about a finding, if one decides it.

    A `not_affected` statement makes the finding `VENDOR_NOT_AFFECTED`
    (V4-D44), unless its advisory is on the KEV list: then the result
    stands and the note says the statement was not applied, for a person
    to check (V4-D45). Any other status only adds the note.

    Args:
        result: The Stage 1 result.
        finding: Its finding.
        statements: The stored statements, indexed.
        kev_ids: The KEV list's CVEs.

    Returns:
        The result, changed or noted as above.
    """
    said = vex_policy.decide(
        statements,
        finding.package_ecosystem,
        finding.package_name,
        finding.installed_version,
        (finding.advisory_id, finding.cve_id or ""),
    )
    if said is None:
        return result
    note = vex_policy.evidence(said)
    if said.statement.status != "not_affected":
        return dataclasses.replace(result, vex_note=note)
    on_kev = finding.cve_id is not None and finding.cve_id.upper() in kev_ids
    if on_kev:
        return dataclasses.replace(
            result,
            vex_note=note + "; not applied: the advisory is on the KEV list,"
            " so a person should check it",  # V4-D45
        )
    return lifecycle.Result(
        enums.LifecycleState.VENDOR_NOT_AFFECTED,
        enums.LifecycleReason.VEX_NOT_AFFECTED,
        asset_eol_warning=result.asset_eol_warning,
        vex_note=note,
    )


def _stage1(
    item: records.StoredFinding,
    os_facts: records.AssetOs,
    feeds: feed_service.LoadedFeeds,
    redhat_cache: dict[str, lifecycle.RedHat],
    today: datetime.date,
    fleet_packages: frozenset[str],
    first_seen: Mapping[str, datetime.datetime],
    enabled: Collection[enums.OperatingSystem] | None = None,
) -> lifecycle.Result:
    """Runs Stage 1 for one finding, reading each CVE's VEX file once."""
    finding = item.finding
    redhat = lifecycle.RedHat()
    if (
        finding.package_ecosystem == enums.PackageEcosystem.RPM
        and finding.cve_id
    ):
        cve = finding.cve_id.upper()
        if cve not in redhat_cache:
            document = feeds.redhat.document(cve)
            redhat_cache[cve] = (
                lifecycle.RedHat(
                    tuple(
                        e
                        for e in document.statuses
                        if lifecycle.keep_entry(e, fleet_packages)
                    )
                )
                if document
                else lifecycle.RedHat(
                    missing=feeds.redhat.missing_reason(
                        cve, first_seen.get(cve)
                    )
                )
            )
        redhat = redhat_cache[cve]
    amazon = _amazon_fixes(finding, os_facts, feeds)
    ecosystem = finding.package_ecosystem
    facts = _facts(finding, os_facts)
    return lifecycle.classify(
        facts,
        redhat,
        feeds.endoflife.releases,
        today,
        amazon,
        debian=(
            _debian_entry(facts, feeds, today)
            if ecosystem == enums.PackageEcosystem.DEB
            else None
        ),
        alpine=(
            _alpine_fixes(facts, feeds, today)
            if ecosystem == enums.PackageEcosystem.APK
            else None
        ),
        osv_data=_with_node_ended(
            _osv_advisories(finding, feeds), feeds, today
        ),
        ubuntu=(
            _ubuntu_entry(facts, feeds, today)
            if ecosystem == enums.PackageEcosystem.DEB
            else None
        ),
        enabled=enabled,
    )


_TARGETED = frozenset(
    {
        enums.LifecycleState.PATCH_AVAILABLE,
        enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
        enums.LifecycleState.UPSTREAM_UNPATCHED,
    }
)
"""The states of a finding whose advisories a package target must clear:
the open ones that hold the installed version (V4-D2)."""


def _package_groups(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
) -> dict[tuple[str, str, str, str], list[int]]:
    """Groups findings by asset, ecosystem, package and installed version.

    Args:
        stored: The findings, in the order of `decisions`.
        decisions: Their decisions.

    Returns:
        The indexes of each group's findings. Only a readable installed
        version of a targeted lifecycle state is grouped (V4-D2).
    """
    groups: dict[tuple[str, str, str, str], list[int]] = {}
    for index, (item, decision) in enumerate(zip(stored, decisions)):
        finding = item.finding
        ecosystem = finding.package_ecosystem
        installed = decision.evaluated_installed_version
        if (
            ecosystem not in osv_policy.ECOSYSTEMS
            or ecosystem is None
            or not finding.package_name
            or not installed
            or decision.lifecycle_state not in _TARGETED
            or not osv_policy.readable(ecosystem, installed)
        ):
            continue
        key = (
            finding.asset_id,
            ecosystem.value,
            osv_feed.package_key(OSV_FEEDS[ecosystem], finding.package_name),
            installed,
        )
        groups.setdefault(key, []).append(index)
    return groups


def with_package_targets(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    feeds: feed_service.LoadedFeeds,
    documents: Mapping[str, Mapping[str, frozenset[str]]] | None = None,
    successors: Mapping[tuple[enums.PackageEcosystem, str], str] | None = None,
    retired: Mapping[tuple[enums.PackageEcosystem, str], str] | None = None,
) -> list[records.DecisionRecord]:
    """Adds the one version per package that clears its advisories (V4-D2).

    Findings are grouped by asset, ecosystem, package and the installed
    version Stage 1 compared. A group's target weighs the OSV advisories
    of each of its findings that is `PATCH_AVAILABLE`,
    `MAJOR_UPGRADE_REQUIRED` or `UPSTREAM_UNPATCHED`, and is never below
    any of their `min_safe_version`. Every decision in the group gets the
    same target and reason; any other decision is unchanged. When a
    weighed finding's advisory is not in OSV, the group has no target and
    the reason names that advisory: a version cannot be said to clear an
    advisory it was never checked against.
    Groups on one shipped release train at one installed version on one
    asset are then given one common target (`_align_trains`, V4-D8). When
    the asset's stored graph puts members installed at different versions
    in one document (one module), those are given one too (V4-D36
    (c)). A train left with more than one target on one asset gets a
    warning naming them (`_split_trains`, V4-D28 (a)); those targets do
    not change.

    Args:
        stored: The findings, in the order of `decisions`.
        decisions: Their decisions.
        feeds: The loaded snapshots.
        documents: Per asset, the documents that list each package ID
            (`store.lockfiles.documents`); None or empty for no graph.
        successors: The team's own renames of artifacts with no fix (fleet
            rules, V4-D15), added to the shipped list.
        retired: The team's decisions on retired projects: accept Patchtrain's
            suggestion, or its own alternative (fleet rules).

    Returns:
        The decisions, in the same order. Each `UPSTREAM_UNPATCHED` one
        whose package has a successor carries a warning naming it; its
        lifecycle does not change.
    """
    groups = _package_groups(stored, decisions)
    targets: dict[tuple[str, str, str, str], osv_policy.PackageTarget] = {}
    for key, members in groups.items():
        target = _group_target(stored, decisions, members, feeds)
        if target is not None:
            targets[key] = target
    # Each group's own target, before the trains and pairing move it.
    own = {key: target.version for key, target in targets.items()}
    targets = _align_trains(stored, decisions, groups, targets, feeds)
    if documents:
        targets = _align_trains(
            stored,
            decisions,
            groups,
            targets,
            feeds,
            _modules(targets, documents),
        )
    targets, split = _pair_and_split(
        stored, decisions, groups, targets, feeds, documents or {}
    )
    result = list(decisions)
    for key, target in targets.items():
        warning = split.get(key)
        path = _group_path(stored, decisions, groups[key], feeds, target)
        bumps = _group_bumps(stored, groups[key], feeds, target)
        for index in groups[key]:
            result[index] = dataclasses.replace(
                result[index],
                package_target=target.version,
                target_evidence=dataclasses.replace(
                    target.evidence, own_target=own.get(key)
                ),
                upgrade_path=path,
                parent_bumps=bumps,
                package_target_reason=(
                    f"{target.reason}; warning: {warning}"
                    if warning
                    else target.reason
                ),
                upgrade_warnings=_with_target_breaks(
                    result[index], key, target, warning
                ),
            )
    return _with_successors(
        stored,
        _with_likely_unaffected(result),
        successors,
        retired,
        _relocations(feeds) if feeds else None,
    )


_LIKELY = enums.LifecycleReason.OSV_PAST_KNOWN_END.value


def _with_likely_unaffected(
    decisions: Sequence[records.DecisionRecord],
) -> list[records.DecisionRecord]:
    """Gives a likely-not-affected finding with no target its reason.

    A finding past GitHub's last known affected version (V4-D80) has no
    fix, so no package target; the plan and brief then show its target
    reason, which must say why (owner, 2027-01-01: "Always include the
    why").

    Args:
        decisions: The decisions, after the package targets.

    Returns:
        The decisions; each one with no target and no target reason whose
        rationale holds the likely-not-affected reason gets that part of
        its rationale, with GitHub's range, as its target reason.
    """
    return [
        (
            dataclasses.replace(
                d,
                package_target_reason=d.rationale[d.rationale.index(_LIKELY) :],
            )
            if d.package_target is None
            and d.package_target_reason is None
            and _LIKELY in d.rationale
            else d
        )
        for d in decisions
    ]


def _relocations(
    feeds: feed_service.LoadedFeeds,
) -> dict[str, tuple[str, str]]:
    """Each Maven package's relocation read from Central (V4-D49).

    Args:
        feeds: The loaded snapshots.

    Returns:
        Package name to the release read and its target, for the packages
        whose newest POM names a move.
    """
    loaded = feeds.registry.get(enums.PackageEcosystem.MAVEN)
    if loaded is None:
        return {}
    return {
        name: entry.published.relocation
        for name, entry in loaded[1].items()
        if entry.published.relocation and entry.published.relocation[1]
    }


def _with_successors(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    added: Mapping[tuple[enums.PackageEcosystem, str], str] | None,
    retired: Mapping[tuple[enums.PackageEcosystem, str], str] | None = None,
    relocated: Mapping[str, tuple[str, str]] | None = None,
) -> list[records.DecisionRecord]:
    """Adds the successor warning of an artifact with no fix (V4-D15).

    Args:
        stored: The findings, in the order of `decisions`.
        decisions: Their decisions.
        added: The team's own renames (fleet rules).
        retired: The team's decisions on retired projects (fleet rules).
        relocated: Maven name to the release whose POM was read and where
            it says the artifact moved (V4-D49).

    Returns:
        The decisions; each `UPSTREAM_UNPATCHED` one whose package has a
        successor, or was retired, carries the warning once.
    """
    result = list(decisions)
    for index, (item, decision) in enumerate(zip(stored, decisions)):
        finding = item.finding
        if (
            decision.lifecycle_state != enums.LifecycleState.UPSTREAM_UNPATCHED
            or finding.package_ecosystem is None
            or not finding.package_name
        ):
            continue
        text = successors_policy.warning(
            finding.package_ecosystem,
            finding.package_name,
            added,
            retired,
            (relocated or {}).get(finding.package_name),
        )
        if text and text not in decision.upgrade_warnings:
            result[index] = dataclasses.replace(
                decision, upgrade_warnings=(*decision.upgrade_warnings, text)
            )
    return result


def _with_target_breaks(
    decision: records.DecisionRecord,
    key: _Key,
    target: osv_policy.PackageTarget,
    warning: str | None,
) -> tuple[str, ...]:
    """A decision's warnings with the known breaks its target crosses.

    The fix a finding names may stop short of a break the package target
    crosses (a Boot target raised to 4.0 by V4-D40 while the fix is 3.5);
    each such break is added once, then the train or pairing warning.

    Args:
        decision: The decision, with its warnings so far.
        key: The package group.
        target: The group's target.
        warning: The train or pairing warning of the group, if any.

    Returns:
        The warnings.
    """
    found = list(decision.upgrade_warnings)
    if target.version is not None:
        _, ecosystem, name, installed = key
        found.extend(
            text
            for text in upgrade_warnings.known_breaks(
                enums.PackageEcosystem(ecosystem),
                name,
                installed,
                target.version,
            )
            if text not in found
        )
    if warning:
        found.append(warning)
    return tuple(found)


def _modules(
    targets: Mapping[tuple[str, str, str, str], osv_policy.PackageTarget],
    documents: Mapping[str, Mapping[str, frozenset[str]]],
) -> dict[tuple[str, str, str, str], str]:
    """Places each package group in the module the graph puts it in.

    A module is one lockfile or SBOM document (V4-D36 point 1). A group a
    document lists is in that document; one that several list is in each,
    so those documents are one module for the train: a shared dependency
    version is listed by every module that uses it. A group the
    graph does not list has no module. The documents of one train and asset
    are joined this way, never across trains.

    Args:
        targets: The package targets.
        documents: Per asset, the documents that list each package ID.

    Returns:
        Each placed group's module, named by its first document.
    """
    held: dict[tuple[str, str, str], dict[_Key, frozenset[str]]] = {}
    for key in targets:
        asset, ecosystem, name, installed = key
        train = trains_policy.train_of(enums.PackageEcosystem(ecosystem), name)
        docs = documents.get(asset, {}).get(f"{name}@{installed}")
        if train is not None and docs:
            held.setdefault((asset, ecosystem, train), {})[key] = docs
    placed: dict[_Key, str] = {}
    for members in held.values():
        label = _components(members.values())
        for key, docs in members.items():
            placed[key] = label[min(docs)]
    return placed


def _components(groups: Iterable[frozenset[str]]) -> dict[str, str]:
    """Joins documents that share a package, and names each join.

    Args:
        groups: For each package, the documents that list it.

    Returns:
        Each document to the first document of the join it is in.
    """
    parent: dict[str, str] = {}

    def find(doc: str) -> str:
        while parent.setdefault(doc, doc) != doc:
            parent[doc] = parent[parent[doc]]
            doc = parent[doc]
        return doc

    for docs in groups:
        first, *rest = sorted(docs)
        for other in rest:
            parent[find(other)] = find(first)
        find(first)
    names: dict[str, str] = {}
    for doc in sorted(parent):
        names.setdefault(find(doc), doc)
    return {doc: names[find(doc)] for doc in parent}


def _split_trains(
    targets: Mapping[tuple[str, str, str, str], osv_policy.PackageTarget],
) -> dict[tuple[str, str, str, str], str]:
    """Names a release train left with more than one target on an asset.

    Following such targets leaves the asset on two lines of one train
    (V4-D28 (a)). A warning only: the targets do not
    change (UE-D4).

    Args:
        targets: The package targets, after `_align_trains`.

    Returns:
        For each target of such a train, the warning, such as
        `train org.springframework: 6.2.19 and 7.0.9`.
    """
    trains: dict[tuple[str, str, str], list[tuple[str, str, str, str]]] = {}
    for key, target in targets.items():
        asset, ecosystem, name, _ = key
        train = trains_policy.train_of(enums.PackageEcosystem(ecosystem), name)
        if train is not None and target.version is not None:
            trains.setdefault((asset, ecosystem, train), []).append(key)
    warnings = {}
    for (_, ecosystem, train), keys in trains.items():
        found = {targets[key].version or "" for key in keys}
        if len(found) < 2:
            continue
        rules = osv_policy.rules_for(enums.PackageEcosystem(ecosystem))
        assert rules is not None  # trains are in OSV ecosystems
        ordered = sorted(found, key=functools.cmp_to_key(rules.compare))
        named = ", ".join(ordered[:-1]) + f" and {ordered[-1]}"
        for key in keys:
            warnings[key] = f"train {train}: {named}"
    return warnings


def _group_target(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    members: Sequence[int],
    feeds: feed_service.LoadedFeeds,
    floor: str | None = None,
) -> osv_policy.PackageTarget | None:
    """Finds the target of one group of findings on one package.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        members: The indexes of the group's findings.
        feeds: The loaded snapshots.
        floor: A further version the target must reach (a train's).

    Returns:
        The target, or None when the package is not in an OSV ecosystem.
        When the OSV data was not downloaded, a target with no version and
        the reason, so the plan says why it has none.
    """
    first = stored[members[0]].finding
    ecosystem = first.package_ecosystem
    installed = decisions[members[0]].evaluated_installed_version
    if ecosystem is None or installed is None:
        return None
    data = _osv_advisories(first, feeds)
    if data is None:
        return None
    if data.missing is not None:
        return osv_policy.PackageTarget(
            None,
            f"{data.missing.value}, so no version can be checked against it;"
            " run it, then evaluate again",
        )
    names = [
        stored[index].finding.advisory_id or stored[index].finding.cve_id or ""
        for index in members
    ]
    weighed = [
        (name, osv_policy.matching(data.advisories, name)) for name in names
    ]
    findings = [matched for _, matched in weighed if matched]
    if not findings:
        return None
    missing = sorted({name for name, matched in weighed if not matched})
    paired = _same_reports(
        missing, [stored[index].finding for index in members], weighed, feeds
    )
    unpaired = [name for name in missing if name not in paired]
    if unpaired:
        return osv_policy.PackageTarget(
            None, _not_weighed(unpaired[0], first, feeds)
        )
    floors = [
        fix for index in members if (fix := decisions[index].min_safe_version)
    ]
    target = osv_policy.package_target(
        ecosystem,
        installed,
        findings,
        [*floors, floor] if floor else floors,
        data.published.versions if data.published else None,
        data.published.withdrawn if data.published else frozenset(),
        data.advisories,
    )
    return _with_pairs(ecosystem, target, paired, first, feeds)


_FIX_PREFIX: Final = re.compile(r"^\s*(?:>=|=|v)?\s*")
"""What a scanner may write before a fixed version (`>=0.5.1`)."""


def _same_reports(
    missing: Sequence[str],
    findings: Sequence[records.FindingRecord],
    weighed: Sequence[tuple[str, Sequence[osv_policy.Advisory]]],
    feeds: feed_service.LoadedFeeds | None,
) -> dict[str, tuple[str, str | None]]:
    """Pairs each ID OSV lacks with one OSV has that cites its report.

    V4-D77: the scanner's primary URL for the missing ID is among the
    reference URLs it gives, on the same asset, for exactly one ID of the
    same group that OSV has, and that URL names one report
    (`report_links.names_one_report`). A link two listed IDs cite pairs
    nothing.

    Args:
        missing: The group's IDs that OSV lacks.
        findings: The group's findings.
        weighed: Each finding's ID and the OSV advisories that match it.
        feeds: The loaded snapshots, with `references`, or None.

    Returns:
        Each paired missing ID to the OSV-listed ID it pairs with and the
        scanner's fixed version for the missing ID.
    """
    cited = feeds.references if feeds is not None else {}
    asset = findings[0].asset_id if findings else ""
    listed = sorted({name for name, matched in weighed if matched and name})
    paired: dict[str, tuple[str, str | None]] = {}
    for name in missing:
        own = cited.get((asset, name.upper()))
        if (
            not name
            or own is None
            or not report_links.names_one_report(own.primary)
        ):
            continue
        partners = [
            other
            for other in listed
            if (held := cited.get((asset, other.upper()))) is not None
            and own.primary in (held.primary, *held.urls)
        ]
        if len(partners) == 1:
            partner = partners[0]
            fix = next(
                (
                    f.scanner_fixed_ver
                    for f in findings
                    if (f.advisory_id or f.cve_id or "") == name
                ),
                None,
            )
            paired[name] = (partner, fix)
    return paired


def _with_pairs(
    ecosystem: enums.PackageEcosystem,
    target: osv_policy.PackageTarget,
    paired: Mapping[str, tuple[str, str | None]],
    first: records.FindingRecord,
    feeds: feed_service.LoadedFeeds,
) -> osv_policy.PackageTarget:
    """Keeps a target only when each paired ID's fix is at or below it.

    Args:
        ecosystem: The package's ecosystem.
        target: The target from the OSV-listed advisories.
        paired: Each paired missing ID to its partner and scanner fix.
        first: A finding of the group, for the reason without a pair.
        feeds: The loaded snapshots.

    Returns:
        The target with the pairs named in its reason; or, when a paired
        ID has no readable scanner fix at or below the target, no target
        and the reason that the ID is not in OSV.
    """
    if not paired or target.version is None:
        return target
    rules = osv_policy.rules_for(ecosystem)
    for name, (_, fix) in sorted(paired.items()):
        if rules is None or not _fix_at_or_below(rules, fix, target.version):
            return osv_policy.PackageTarget(
                None, _not_weighed(name, first, feeds)
            )
    pairs = "; ".join(
        f"{name} is the same report as {partner}"
        for name, (partner, _) in sorted(paired.items())
    )
    return dataclasses.replace(target, reason=f"{target.reason}; {pairs}")


def _fix_at_or_below(
    rules: osv_policy.Rules, fix: str | None, target: str
) -> bool:
    """Says whether a scanner's fixed version is at or below a target."""
    text = _FIX_PREFIX.sub("", fix or "")
    try:
        return bool(text) and (
            rules.compare(rules.prepare(text), rules.prepare(target)) <= 0
        )
    except versions.InvalidVersionError:
        return False


_NAMED_SHOWN: Final = 3
"""How many of the other packages an advisory names are shown."""


def _not_weighed(
    name: str,
    finding: records.FindingRecord,
    feeds: feed_service.LoadedFeeds | None,
) -> str:
    """Why a package has no target: an advisory it cannot be checked on.

    Args:
        name: The finding's advisory ID, or "" when it has none.
        finding: A finding of the package.
        feeds: The loaded snapshots, with `osv_named`, or None.

    Returns:
        "… is not in OSV …", or, when OSV has the advisory for other
        packages only, the reason that names up to three of them.
    """
    ecosystem = finding.package_ecosystem
    feed = OSV_FEEDS.get(ecosystem) if ecosystem else None
    named = feeds.osv_named.get(feed, {}) if feeds and feed else {}
    others = []
    if feed is not None and name:
        own = osv_feed.package_key(feed, finding.package_name or "")
        others = [
            package
            for package in named.get(name.upper(), ())
            if osv_feed.package_key(feed, package) != own
        ]
    if not others:
        return (
            f"{name or "an advisory"} is not in OSV, so no single version can"
            " be checked against it"
        )
    shown = ", ".join(others[:_NAMED_SHOWN])
    if len(others) > _NAMED_SHOWN:
        shown += " and " + domain_text.plural(
            len(others) - _NAMED_SHOWN, "other"
        )
    return (
        f"{name} is in OSV only for other packages ({shown}), so no single"
        " version of this one can be checked against it"
    )


def _group_path(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    members: Sequence[int],
    feeds: feed_service.LoadedFeeds,
    target: osv_policy.PackageTarget,
) -> tuple[records.PathStep, ...]:
    """The release lines a group's target crosses (V4-D6).

    Args:
        stored: Every finding.
        decisions: Their decisions.
        members: The indexes of the group's findings.
        feeds: The loaded snapshots.
        target: The group's target, after `_align_trains`.

    Returns:
        The path, or empty without a target, a registry snapshot or OSV
        data (`osv_policy.upgrade_path`).
    """
    first = stored[members[0]].finding
    ecosystem = first.package_ecosystem
    installed = decisions[members[0]].evaluated_installed_version
    if target.version is None or ecosystem is None or installed is None:
        return ()
    data = _osv_advisories(first, feeds)
    if data is None or data.missing is not None or data.published is None:
        return ()
    names = [
        stored[index].finding.advisory_id or stored[index].finding.cve_id or ""
        for index in members
    ]
    findings = [
        matched
        for name in names
        if (matched := osv_policy.matching(data.advisories, name))
    ]
    return osv_policy.upgrade_path(
        ecosystem,
        osv_feed.package_key(OSV_FEEDS[ecosystem], first.package_name or ""),
        installed,
        target.version,
        data.published.versions,
        data.published.withdrawn,
        findings,
        data.advisories,
    )


def _group_bumps(
    stored: Sequence[records.StoredFinding],
    members: Sequence[int],
    feeds: feed_service.LoadedFeeds | None,
    target: osv_policy.PackageTarget,
) -> tuple[records.ParentBump, ...]:
    """Each direct parent's bump for an npm group's target (V4-D11).

    Args:
        stored: Every finding.
        members: The indexes of the group's findings.
        feeds: The loaded snapshots.
        target: The group's target.

    Returns:
        One bump per direct parent, by name (ADR 0028); for a Maven
        package, the parent that manages it, with no release (V4-D57);
        empty for another ecosystem, a direct package, or no npm snapshot
        or OSV data.
    """
    first = stored[members[0]].finding
    npm = enums.PackageEcosystem.NPM
    if first.package_ecosystem == enums.PackageEcosystem.PYPI:
        return _pypi_bumps(stored, members, feeds, target)
    if (
        first.package_ecosystem == enums.PackageEcosystem.MAVEN
        and target.version is not None
        and first.package_name
    ):
        return tuple(
            parent_bump.managed_by(parent, first.package_name)
            for parent in sorted(
                {p for i in members for p in stored[i].finding.direct_parents}
            )
        )
    if (
        first.package_ecosystem != npm
        or target.version is None
        or feeds is None
        or not first.package_name
        or (loaded := feeds.registry.get(npm)) is None
        or (data := _osv_advisories(first, feeds)) is None
        or (child := loaded[1].get(first.package_name)) is None
    ):
        return ()
    advisories = data.advisories
    parents = sorted(
        {p for i in members for p in stored[i].finding.direct_parents}
    )
    found = []
    for parent_id in parents:
        name = feed_service.package_name(parent_id)
        installed = parent_id.rpartition("@")[2]
        entry = loaded[1].get(name)
        if entry is None or not entry.found:
            # Said, not skipped, as for a parent whose ranges are missing.
            found.append(
                records.ParentBump(
                    name,
                    installed,
                    None,
                    parent_bump.NO_NPM_PARENT,
                )
            )
            continue
        middle = _middle(
            entry, installed, first.package_name, members, stored, loaded[1]
        )
        if middle is not None:
            found.append(
                parent_bump.chain_bump(
                    (
                        name,
                        installed,
                        _versions(entry),
                        entry.published.dependencies,
                    ),
                    middle,
                    first.package_name,
                    target.version,
                    _versions(child),
                    lambda v: osv_policy.affected(npm, v, advisories),
                )
            )
            continue
        found.append(
            parent_bump.parent_bump(
                name,
                installed,
                first.package_name,
                target.version,
                (entry.published.versions, entry.published.withdrawn),
                entry.published.dependencies,
                (child.published.versions, child.published.withdrawn),
                lambda v: osv_policy.affected(npm, v, advisories),
            )
        )
    return tuple(found)


def _pypi_bumps(
    stored: Sequence[records.StoredFinding],
    members: Sequence[int],
    feeds: feed_service.LoadedFeeds | None,
    target: osv_policy.PackageTarget,
) -> tuple[records.ParentBump, ...]:
    """Each direct parent's bump for a PyPI group's target (V4-D56).

    Args:
        stored: Every finding.
        members: The indexes of the group's findings.
        feeds: The loaded snapshots.
        target: The group's target.

    Returns:
        One bump per direct parent, by name; empty for a direct package, no
        target, or no PyPI snapshot or OSV data.
    """
    first = stored[members[0]].finding
    pypi = enums.PackageEcosystem.PYPI
    if (
        target.version is None
        or feeds is None
        or not first.package_name
        or (loaded := feeds.registry.get(pypi)) is None
        or (data := _osv_advisories(first, feeds)) is None
        or (child := loaded[1].get(registry_feed.pypi_key(first.package_name)))
        is None
    ):
        return ()
    advisories = data.advisories
    found = []
    for parent_id in sorted(
        {p for i in members for p in stored[i].finding.direct_parents}
    ):
        name = feed_service.package_name(parent_id)
        installed = parent_id.rpartition("@")[2]
        entry = loaded[1].get(registry_feed.pypi_key(name))
        if entry is None or not entry.found:
            found.append(
                records.ParentBump(
                    name,
                    installed,
                    None,
                    parent_bump.NO_PYPI_PARENT,
                )
            )
            continue
        found.append(
            parent_bump.pypi_bump(
                name,
                installed,
                registry_feed.pypi_key(first.package_name),
                target.version,
                _versions(entry),
                entry.published.dependencies,
                _versions(child),
                lambda v: osv_policy.affected(pypi, v, advisories),
            )
        )
    return tuple(found)


def _versions(entry: registry_feed.Entry) -> parent_bump.Published:
    """An entry's published and deprecated versions."""
    return entry.published.versions, entry.published.withdrawn


def _middle(
    entry: registry_feed.Entry,
    installed: str,
    child: str,
    members: Sequence[int],
    stored: Sequence[records.StoredFinding],
    answers: Mapping[str, registry_feed.Entry],
) -> tuple[str, str, parent_bump.Published, parent_bump.Ranges] | None:
    """The package between a direct parent and a finding's package (V4-D33).

    Args:
        entry: The direct parent's registry answer.
        installed: Its installed version.
        child: The finding's package.
        members: The group's findings.
        stored: Every finding.
        answers: The npm registry answers.

    Returns:
        The first dependent of the package (by ID) that the parent names
        in its own dependencies at the installed version, with its
        versions and ranges; None when the parent names the package
        itself, its ranges were not recorded, or no dependent fits.
    """
    ranges = (entry.published.dependencies or {}).get(installed)
    if entry.published.dependencies is None or child in (ranges or {}):
        return None
    for dependent in sorted(
        {d for i in members for d in stored[i].finding.dependents}
    ):
        name = feed_service.package_name(dependent)
        found = answers.get(name)
        if name in (ranges or {}) and found is not None and found.found:
            return (
                name,
                dependent.rpartition("@")[2],
                _versions(found),
                found.published.dependencies,
            )
    return None


def _raised(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    members: Sequence[int],
    feeds: feed_service.LoadedFeeds,
    common: str,
) -> osv_policy.PackageTarget | None:
    """Finds a train member's target at or above the train's version.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        members: The indexes of the member's findings.
        feeds: The loaded snapshots.
        common: The train's version so far.

    Returns:
        The target, or None when the package has no OSV data to weigh. With
        no clean release at or above `common`, the reason says so.
    """
    found = _group_target(stored, decisions, members, feeds, common)
    if found is not None and found.version is None:
        return osv_policy.PackageTarget(
            None, f"no clean release at or above {common}"
        )
    return found


def _train_groups(
    targets: Mapping[tuple[str, str, str, str], osv_policy.PackageTarget],
    modules: Mapping[tuple[str, str, str, str], str] | None,
) -> dict[tuple[str, str, str, str], list[tuple[str, str, str, str]]]:
    """Groups the train members of each asset that move together.

    Args:
        targets: The package targets.
        modules: The module of each placed group, or None to group by
            installed version.

    Returns:
        The members of each (asset, ecosystem, train, installed version or
        module).
    """
    trains: dict[tuple[str, str, str, str], list[tuple[str, str, str, str]]]
    trains = {}
    for key in targets:
        asset, ecosystem, name, installed = key
        train = trains_policy.train_of(enums.PackageEcosystem(ecosystem), name)
        if train is None:
            continue
        if modules is None:
            trains.setdefault((asset, ecosystem, train, installed), []).append(
                key
            )
        elif key in modules:
            trains.setdefault(
                (asset, ecosystem, train, modules[key]), []
            ).append(key)
    return trains


def _settle(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    groups: Mapping[tuple[str, str, str, str], Sequence[int]],
    targets: Mapping[tuple[str, str, str, str], osv_policy.PackageTarget],
    feeds: feed_service.LoadedFeeds,
    ecosystem: str,
    keys: Sequence[tuple[str, str, str, str]],
) -> dict[tuple[str, str, str, str], osv_policy.PackageTarget]:
    """Raises a train's members to the highest target until they agree.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        groups: The package groups and their findings' indexes.
        targets: Each group's own target.
        feeds: The loaded snapshots.
        ecosystem: The members' ecosystem value.
        keys: The members.

    Returns:
        Each member's target at the end: all one version when it settled,
        or a member with no version when it could not.
    """
    rules = osv_policy.rules_for(enums.PackageEcosystem(ecosystem))
    assert rules is not None  # trains are in OSV ecosystems
    order = functools.cmp_to_key(rules.compare)
    current = {key: targets[key] for key in keys}
    for _ in range(len(keys) + 1):
        if any(current[k].version is None for k in keys):
            break
        common = max((current[k].version or "" for k in keys), key=order)
        raised = {
            k: _raised(stored, decisions, groups[k], feeds, common)
            or current[k]
            for k in keys
        }
        current = raised
        if all(raised[k].version == common for k in keys):
            break
    return current


_Key = tuple[str, str, str, str]


@dataclasses.dataclass(frozen=True)
class _Partner:
    """A project Spring Boot's BOM pairs with (V4-D40, V4-D75).

    Attributes:
        group: The partner's Maven group.
        name: Its name in reasons and warnings.
        pairs: Each Boot line to the partner line it manages.
        bom_part: Which part of the stored BOM text holds its release.
        warn_partner: Whether the partner's packages get the warning too.
    """

    group: str
    name: str
    pairs: Mapping[str, str]
    bom_part: int
    warn_partner: bool


_FRAMEWORK = _Partner(
    trains_policy.FRAMEWORK_GROUP,
    "Spring Framework",
    trains_policy.BOOT_PAIRS,
    0,
    False,
)
_SECURITY = _Partner(
    trains_policy.SECURITY_GROUP,
    "Spring Security",
    trains_policy.BOOT_SECURITY_PAIRS,
    1,
    True,
)


def _pair_and_split(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    groups: Mapping[_Key, Sequence[int]],
    targets: Mapping[_Key, osv_policy.PackageTarget],
    feeds: feed_service.LoadedFeeds,
    documents: Mapping[str, Mapping[str, frozenset[str]]],
) -> tuple[dict[_Key, osv_policy.PackageTarget], dict[_Key, str]]:
    """Pairs Boot with Framework and Security, then names each split train.

    Framework first (V4-D40), then Security (V4-D75). A Boot target that
    Security would raise off the Framework targets' line is left as it is,
    with a warning.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        groups: The package groups and their findings' indexes.
        targets: Each group's target.
        feeds: The loaded snapshots.
        documents: Per asset, the documents that list each package ID.

    Returns:
        The targets, and each group's warning (a split train's, and a Boot
        that does not pair, joined).
    """
    paired, pairing = _pair_boot(
        stored, decisions, groups, targets, feeds, documents, _FRAMEWORK
    )
    secured, guarded = _pair_boot(
        stored, decisions, groups, paired, feeds, documents, _SECURITY
    )
    paired, guarded = _keep_framework_pairs(paired, secured, guarded, documents)
    for key, text in [
        *guarded.items(),
        *_security_without_boot(paired).items(),
    ]:
        pairing[key] = f"{pairing[key]}; {text}" if key in pairing else text
    split = _split_trains(paired)
    for key, text in pairing.items():
        split[key] = f"{split[key]}; {text}" if key in split else text
    return paired, split


def _security_without_boot(
    targets: Mapping[_Key, osv_policy.PackageTarget],
) -> dict[_Key, str]:
    """Warns when Security and Framework targets do not pair (V4-D78).

    Only on an asset with no Spring Boot group: there Boot's pairing
    (V4-D40, V4-D75) compares nothing, as in a source scan whose parent POM
    sets Boot. The shipped Boot line tables give the Framework lines that
    the highest Security target's line goes with. Targets do not change.

    Args:
        targets: Each group's target, after the Boot pairing.

    Returns:
        The warning of each Security and Framework group on an asset whose
        Framework targets include a line the Security target does not go
        with.
    """
    found: dict[str, dict[str, list[_Key]]] = {}
    for key, target in targets.items():
        train = trains_policy.train_of(enums.PackageEcosystem(key[1]), key[2])
        held = found.setdefault(key[0], {})
        if train == trains_policy.BOOT_GROUP:
            held["boot"] = [key]
        elif target.version and train in (
            trains_policy.SECURITY_GROUP,
            trains_policy.FRAMEWORK_GROUP,
        ):
            held.setdefault(train, []).append(key)
    warnings: dict[_Key, str] = {}
    for held in found.values():
        security = held.get(trains_policy.SECURITY_GROUP, [])
        framework = held.get(trains_policy.FRAMEWORK_GROUP, [])
        if "boot" in held or not security or not framework:
            continue
        version = max(
            (targets[k].version or "" for k in security),
            key=lambda text: _line_order(
                trains_policy.framework_line(text) or "0"
            ),
        )
        line = trains_policy.framework_line(version) or ""
        needed = sorted(
            {
                trains_policy.BOOT_PAIRS[boot]
                for boot in trains_policy.boot_lines_pairing(
                    line, trains_policy.BOOT_SECURITY_PAIRS
                )
            },
            key=_line_order,
        )
        others = sorted(
            {
                targets[k].version or ""
                for k in framework
                if trains_policy.framework_line(targets[k].version or "")
                not in needed
            }
        )
        if not needed or not others:
            continue
        listed = ", ".join(others)
        here = (
            f"the Spring Framework target here is {listed}"
            if len(others) == 1
            else f"the Spring Framework targets here include {listed}"
        )
        text = (
            f"Spring Security {version} needs Spring Framework"
            f" {" or ".join(needed)}; {here}"
        )
        for key in [*security, *framework]:
            warnings[key] = text
    return warnings


def _line_order(line: str) -> tuple[int, ...]:
    """Orders `major.minor` lines."""
    return tuple(int(part) for part in line.split("."))


def _framework_scope(
    keys: Sequence[_Key],
    frameworks: Sequence[_Key],
    documents: Mapping[str, Mapping[str, frozenset[str]]],
) -> list[_Key]:
    """The Framework groups a Boot group is judged against (V4-D40).

    The Framework groups that share a stored document with the Boot groups
    (their modules), when the graph lists the Boot groups and any Framework
    group in them; else every one on the asset.
    """
    asset = keys[0][0]
    held = documents.get(asset, {})

    def docs(key: _Key) -> frozenset[str]:
        return held.get(f"{key[2]}@{key[3]}", frozenset())

    boot_docs = frozenset().union(*(docs(key) for key in keys))
    inside = [key for key in frameworks if docs(key) & boot_docs]
    return inside or list(frameworks)


def _keep_framework_pairs(
    paired: Mapping[_Key, osv_policy.PackageTarget],
    secured: Mapping[_Key, osv_policy.PackageTarget],
    warnings: Mapping[_Key, str],
    documents: Mapping[str, Mapping[str, frozenset[str]]],
) -> tuple[dict[_Key, osv_policy.PackageTarget], dict[_Key, str]]:
    """Undoes a Security pairing that moves Boot off its Framework line.

    Args:
        paired: The targets after the Framework pairing.
        secured: The targets after the Security pairing.
        warnings: The Security pairing's warnings.
        documents: Per asset, the documents that list each package ID.

    Returns:
        The targets, and the warnings with one for each Boot group whose
        Security move was undone.
    """
    result = dict(secured)
    kept = dict(warnings)
    frameworks: dict[str, list[_Key]] = {}
    for key, target in paired.items():
        train = trains_policy.train_of(enums.PackageEcosystem(key[1]), key[2])
        if train == trains_policy.FRAMEWORK_GROUP and target.version:
            frameworks.setdefault(key[0], []).append(key)
    moved_boots = [
        key
        for key, target in secured.items()
        if target.version != paired[key].version
        and trains_policy.train_of(enums.PackageEcosystem(key[1]), key[2])
        == trains_policy.BOOT_GROUP
    ]
    for key in moved_boots:
        scope = _framework_scope([key], frameworks.get(key[0], []), documents)
        lines = {
            trains_policy.framework_line(paired[k].version or "") for k in scope
        }
        boot = secured[key].version or ""
        if not scope or trains_policy.boot_framework_line(boot) in lines:
            continue
        for other in secured:
            if secured[other] != paired[other] and other[0] == key[0]:
                result[other] = paired[other]
        listed = ", ".join(sorted(str(line) for line in lines))
        kept[key] = (
            f"Spring Boot {boot} would pair with the Spring Security targets"
            f" here but not with the Spring Framework targets ({listed})"
        )
    return result, kept


def _pair_boot(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    groups: Mapping[_Key, Sequence[int]],
    targets: Mapping[_Key, osv_policy.PackageTarget],
    feeds: feed_service.LoadedFeeds,
    documents: Mapping[str, Mapping[str, frozenset[str]]],
    partner: _Partner,
) -> tuple[dict[_Key, osv_policy.PackageTarget], dict[_Key, str]]:
    """Pairs each Spring Boot target with a partner's targets.

    A Boot target whose partner line (`partner.pairs`) is none of the
    partner targets it is judged against is raised to the lowest Boot
    release of a line that pairs with the highest partner target and
    clears Boot's advisories (V4-D40 for Framework, V4-D75 for Security).
    When that cannot be done, or the Boot target pairs with only some of
    them, the targets stay and the Boot packages get a warning, and for
    Security the Security packages too.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        groups: The package groups and their findings' indexes.
        targets: Each group's target.
        feeds: The loaded snapshots.
        documents: Per asset, the documents that list each package ID.
        partner: The project to pair with.

    Returns:
        The targets, and the warning of each group left unpaired.
    """
    boots: dict[tuple[str, str], list[_Key]] = {}
    frameworks: dict[str, list[_Key]] = {}
    for key, target in targets.items():
        asset, ecosystem, name, installed = key
        train = trains_policy.train_of(enums.PackageEcosystem(ecosystem), name)
        if target.version is None:
            continue
        if train == trains_policy.BOOT_GROUP:
            boots.setdefault((asset, installed), []).append(key)
        elif train == partner.group:
            frameworks.setdefault(asset, []).append(key)
    result = dict(targets)
    warnings: dict[_Key, str] = {}
    for (asset, _), keys in boots.items():
        scope = _framework_scope(keys, frameworks.get(asset, []), documents)
        moved, warning = _pair_one(
            stored, decisions, groups, targets, feeds, keys, scope, partner
        )
        result.update(moved)
        warned = [*keys, *scope] if partner.warn_partner else keys
        for key in warned if warning else ():
            held = warnings.get(key)
            warnings[key] = (
                warning if not held or warning in held else f"{held}; {warning}"
            )
    return result, warnings


def _pair_line(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    groups: Mapping[_Key, Sequence[int]],
    targets: Mapping[_Key, osv_policy.PackageTarget],
    feeds: feed_service.LoadedFeeds,
    keys: Sequence[_Key],
    scope: Sequence[_Key],
    partner: _Partner,
) -> tuple[dict[_Key, osv_policy.PackageTarget], str]:
    """Pairs one Boot version's groups by line, or says why they do not.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        groups: The package groups and their findings' indexes.
        targets: Each group's target.
        feeds: The loaded snapshots.
        keys: The Boot groups at one installed version.
        scope: The partner groups to pair with.
        partner: The project to pair with.

    Returns:
        The Boot groups' new targets (empty when none moves) and a warning
        (empty when none is needed).
    """
    boot = max(
        (targets[k].version or "" for k in keys),
        key=lambda text: _line_order(trains_policy.framework_line(text) or "0"),
    )
    paired = trains_policy.boot_framework_line(boot, partner.pairs)
    versions_by_line: dict[str, list[str]] = {}
    for key in scope:
        version = targets[key].version or ""
        line = trains_policy.framework_line(version)
        if line:
            versions_by_line.setdefault(line, []).append(version)
    if paired is None or not versions_by_line:
        return {}, ""
    if set(versions_by_line) == {paired}:
        return {}, ""
    others = sorted(
        {
            v
            for line, found in versions_by_line.items()
            if line != paired
            for v in found
        }
    )
    listed = ", ".join(others)
    name = partner.name
    warning = (
        f"Spring Boot {boot} pairs with {name} {paired}; the"
        f" {name} targets here include {listed}"
    )
    if paired in versions_by_line:
        return {}, warning
    wanted = max(versions_by_line, key=_line_order)
    lines = trains_policy.boot_lines_pairing(wanted, partner.pairs)
    moved = _boot_on_line(
        stored, decisions, groups, feeds, keys, lines, wanted, partner
    )
    if moved is None:
        return {}, warning
    framework = max(versions_by_line[wanted], key=_line_order)
    return {
        key: osv_policy.PackageTarget(
            new.version,
            f"{targets[key].reason}; Spring Boot target raised to pair with"
            f" {name} {framework} (Spring Boot"
            f" {trains_policy.framework_line(new.version or str())} pairs with"
            f" {name} {wanted}; own target {targets[key].version})",
            dataclasses.replace(targets[key].evidence, aligned=True),
        )
        for key, new in moved.items()
    }, ""


def _boot_requires(
    feeds: feed_service.LoadedFeeds | None, version: str, part: int = 0
) -> str | None:
    """The Framework or Security release a Spring Boot release manages.

    Args:
        feeds: The loaded snapshots, or None.
        version: A Spring Boot release.
        part: 0 for Spring Framework, 1 for Spring Security
            (V4-D75): the parts of `registry.parse_boot_bom`'s text.

    Returns:
        The release its BOM states, or None when the BOM was not read for
        that release or did not state it.
    """
    if feeds is None:
        return None
    published, _ = _published(
        enums.PackageEcosystem.MAVEN, registry_feed.BOOT_BOM, feeds
    )
    if published is None or not published.runtime:
        return None
    parts = (published.runtime.get(version) or "").split(";")
    return parts[part] or None if part < len(parts) else None


def _pair_one(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    groups: Mapping[_Key, Sequence[int]],
    targets: Mapping[_Key, osv_policy.PackageTarget],
    feeds: feed_service.LoadedFeeds,
    keys: Sequence[_Key],
    scope: Sequence[_Key],
    partner: _Partner,
) -> tuple[dict[_Key, osv_policy.PackageTarget], str]:
    """Pairs one Boot version's groups, then follows Boot's minimum.

    The partner groups of the scope on the Boot target's line are raised
    to the release the Boot target's BOM manages, when it is known
    (V4-D75). If a clean release cannot reach it, nothing moves and the
    groups get the warning.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        groups: The package groups and their findings' indexes.
        targets: Each group's target.
        feeds: The loaded snapshots.
        keys: The Boot groups at one installed version.
        scope: The partner groups to pair with.
        partner: The project to pair with.

    Returns:
        The groups' new targets (Boot and partner) and a warning.
    """
    moved, warning = _pair_line(
        stored, decisions, groups, targets, feeds, keys, scope, partner
    )
    if warning:
        return {}, warning
    boot = moved[keys[0]].version if moved else targets[keys[0]].version
    required = _boot_requires(feeds, boot or "", partner.bom_part)
    paired = trains_policy.boot_framework_line(boot or "", partner.pairs)
    if required is None or paired is None:
        return moved, ""
    raised = _framework_minimum(
        stored, decisions, groups, targets, feeds, scope, required, paired
    )
    if raised is None:
        return {}, (
            f"Spring Boot {boot} needs {partner.name} {required}, which no"
            " clean release reaches"
        )
    return {
        **moved,
        **{
            key: osv_policy.PackageTarget(
                new.version,
                f"{targets[key].reason}; Spring Boot {boot} needs"
                f" {partner.name} {required} (own target"
                f" {targets[key].version})",
                dataclasses.replace(targets[key].evidence, aligned=True),
            )
            for key, new in raised.items()
        },
    }, ""


def _framework_minimum(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    groups: Mapping[_Key, Sequence[int]],
    targets: Mapping[_Key, osv_policy.PackageTarget],
    feeds: feed_service.LoadedFeeds,
    scope: Sequence[_Key],
    required: str,
    line: str,
) -> dict[_Key, osv_policy.PackageTarget] | None:
    """Raises the Framework targets of a line to a Boot release's minimum.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        groups: The package groups and their findings' indexes.
        targets: Each group's target.
        feeds: The loaded snapshots.
        scope: The Framework groups to pair with.
        required: The Framework release the Boot target manages.
        line: The Framework line the Boot target pairs with.

    Returns:
        The targets of the groups that were below `required`, each
        installed version's groups on one version; empty when none was;
        None when a clean release at or above `required` does not exist.
    """
    rules = osv_policy.rules_for(enums.PackageEcosystem.MAVEN)
    assert rules is not None  # Maven is an OSV ecosystem
    below = [
        key
        for key in scope
        if trains_policy.framework_line(targets[key].version or "") == line
        and rules.compare(targets[key].version or "", required) < 0
    ]
    result: dict[_Key, osv_policy.PackageTarget] = {}
    for installed in sorted({key[3] for key in below}):
        members = [key for key in below if key[3] == installed]
        seed = {
            key: _raised(stored, decisions, groups[key], feeds, required)
            for key in members
        }
        if any(item is None or item.version is None for item in seed.values()):
            return None
        current = _settle(
            stored,
            decisions,
            groups,
            {k: item for k, item in seed.items() if item is not None},
            feeds,
            "maven",
            members,
        )
        if len({item.version for item in current.values()}) != 1:
            return None
        if None in {item.version for item in current.values()}:
            return None
        result.update(current)
    return result


def _boot_on_line(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    groups: Mapping[_Key, Sequence[int]],
    feeds: feed_service.LoadedFeeds,
    keys: Sequence[_Key],
    lines: Sequence[str],
    wanted: str,
    partner: _Partner = _FRAMEWORK,
) -> dict[_Key, osv_policy.PackageTarget] | None:
    """Finds Boot targets, one version, on a line that pairs with `wanted`.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        groups: The package groups and their findings' indexes.
        feeds: The loaded snapshots.
        keys: The Boot groups at one installed version.
        lines: The Boot lines that pair with the partner line.
        wanted: The partner line.
        partner: The project to pair with.

    Returns:
        Each group's raised target, or None when no release of those lines
        clears every group's advisories at one version.
    """
    if not lines:
        return None
    seed = {
        key: _raised(stored, decisions, groups[key], feeds, f"{lines[0]}.0")
        for key in keys
    }
    if any(item is None or item.version is None for item in seed.values()):
        return None
    current = _settle(
        stored,
        decisions,
        groups,
        {k: item for k, item in seed.items() if item is not None},
        feeds,
        "maven",
        keys,
    )
    found = {item.version for item in current.values()}
    if len(found) != 1 or None in found:
        return None
    (version,) = found
    if (
        trains_policy.boot_framework_line(version or "", partner.pairs)
        != wanted
    ):
        return None
    return current


def _align_trains(
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
    groups: Mapping[tuple[str, str, str, str], Sequence[int]],
    targets: Mapping[tuple[str, str, str, str], osv_policy.PackageTarget],
    feeds: feed_service.LoadedFeeds,
    modules: Mapping[tuple[str, str, str, str], str] | None = None,
) -> dict[tuple[str, str, str, str], osv_policy.PackageTarget]:
    """Gives the packages of one release train one target (V4-D8).

    Packages of a shipped train (`policy.trains`) at one installed version
    on one asset share a target: the highest of their own targets, raised
    again while some member's next clean release is higher still. A member
    whose own target is None leaves the whole train without one, and the
    reason names it.

    Args:
        stored: Every finding.
        decisions: Their decisions.
        groups: The package groups and their findings' indexes.
        targets: Each group's own target.
        feeds: The loaded snapshots.
        modules: With it, members are grouped by the module it names and
            not by installed version (V4-D36 (c)): a group with no
            module is left alone, and one that cannot settle keeps each
            member's own target instead of leaving the train without one.

    Returns:
        The targets, with every train member's replaced.
    """
    result = dict(targets)
    for (_, ecosystem, train, _), keys in _train_groups(
        targets, modules
    ).items():
        if len(keys) < 2:
            continue
        if modules is not None and len({targets[k].version for k in keys}) < 2:
            continue
        current = _settle(
            stored, decisions, groups, targets, feeds, ecosystem, keys
        )
        stuck = sorted(k for k in keys if current[k].version is None)
        if modules is not None and (
            stuck or len({current[k].version for k in keys}) != 1
        ):
            why = (
                f"{stuck[0][2]}: {current[stuck[0]].reason}"
                if stuck
                else "no common version settled"
            )
            for key in keys:
                result[key] = osv_policy.PackageTarget(
                    targets[key].version,
                    f"{targets[key].reason}; the {train} release train in"
                    f" one module could not move together ({why}), so each"
                    " keeps its own target",
                )
            continue
        if stuck:
            first = stuck[0]
            for key in keys:
                result[key] = (
                    current[key]
                    if key == first
                    else osv_policy.PackageTarget(
                        None,
                        f"{first[2]} on the {train} release train has no"
                        f" target: {current[first].reason}",
                    )
                )
            continue
        if len({current[k].version for k in keys}) != 1:
            # Did not settle: each keeps its own target, and says why the
            # train did not move together.
            for key in keys:
                result[key] = osv_policy.PackageTarget(
                    targets[key].version,
                    f"{targets[key].reason}; the {train} release train of"
                    f" {len(keys)} packages did not settle on one version,"
                    " so each keeps its own target",
                )
            continue
        where = " in one module" if modules is not None else ""
        for key in keys:
            own = targets[key]
            result[key] = osv_policy.PackageTarget(
                current[key].version,
                f"{own.reason}; the {train} release train of {len(keys)}"
                f" packages{where} moves together (own target {own.version})",
                dataclasses.replace(own.evidence, aligned=True),
            )
    return result


def _prior(
    prior: records.PriorTier | None, reopened_at: datetime.datetime | None
) -> records.PriorTier | None:
    """Drops a prior tier from before the finding was reopened.

    A finding that came back after being fixed is not flapping, so it starts
    from today's tier (V1B-D27).
    """
    if prior and reopened_at and prior.decided_at < reopened_at:
        return None
    return prior


class FindingContext(NamedTuple):
    """What decides a finding's route: its domain and its fleet context.

    Attributes:
        domain: The remediation domain and its evidence.
        context: The fleet context (environment, exposure, owner, cluster)
            resolved for the finding's asset, ecosystem and domain, and
            with the team registry applied.
        pinned_mismatch: True when an owner a person chose for the asset
            does not accept the finding's domain (kept, and warned about).
    """

    domain: remediation_domain.Result
    context: fleet.FleetContext
    pinned_mismatch: bool = False


def resolve_finding_contexts(
    stored: Sequence[records.StoredFinding],
    assets: Mapping[str, fleet.AssetFacts],
    rules: fleet.FleetRules,
    formats: Mapping[str, enums.SourceFormat],
    registered: team_types.Teams | None = None,
    table: domains.DomainTable = domains.DEFAULT,
) -> dict[uuid.UUID, FindingContext]:
    """Resolves the domain and fleet context of every finding.

    `evaluate` and the context coverage report both call this, so the report
    cannot count an owner `evaluate` does not give. The owner
    depends on the finding's domain and ecosystem as well as its asset (spec
    v0.2 V2-D6), so a context is resolved once per combination.

    Args:
        stored: The findings to resolve.
        assets: Facts per asset ID; an asset not listed is all unknown.
        rules: The fleet rules, or `FleetRules()` for none.
        formats: The source format of each scan, by scan ID.
        registered: The registered teams, or None for no registry. With one,
            a finding whose owner's team does not accept its domain gets
            the owner `unassigned` and the reason in its evidence.
        table: The remediation domains and the rules that place a finding
            in one (the shipped table unless a `domains.yaml` was given).

    Returns:
        The domain and context of each finding, by finding ID.
    """
    cpe_rules = {
        asset_id: fleet_context.matching_cpe_rule(
            rules.asset_ownership_rules, facts
        )
        for asset_id, facts in assets.items()
    }
    placed = {
        item.finding_id: remediation_domain.with_parent(
            remediation_domain.classify(
                remediation_domain.Inputs(
                    assets.get(
                        item.finding.asset_id, fleet.AssetFacts()
                    ).asset_type,
                    item.finding.package_ecosystem,
                    cpe_rules.get(item.finding.asset_id),
                    formats.get(item.scan_id),
                ),
                table,
            ),
            item.finding.parent_component,
        )
        for item in stored
    }
    contexts: dict[
        tuple[str, enums.PackageEcosystem | None, enums.RemediationDomain],
        fleet.FleetContext,
    ] = {}
    for item in stored:
        key = _context_key(item, placed[item.finding_id])
        if key not in contexts:
            contexts[key] = fleet_context.resolve(
                rules,
                assets.get(item.finding.asset_id, fleet.AssetFacts()),
                ecosystem=item.finding.package_ecosystem,
                domain=placed[item.finding_id].domain,
            )
    resolved = {}
    for item in stored:
        domain = placed[item.finding_id]
        context = contexts[_context_key(item, domain)]
        assigned = fleet_context.assign_team(context, domain.domain, registered)
        if assigned.note:
            domain = remediation_domain.Result(
                domain.domain, f"{domain.evidence}; {assigned.note}"
            )
        resolved[item.finding_id] = FindingContext(
            domain, assigned.context, assigned.pinned_mismatch
        )
    return resolved


def _context_key(
    item: records.StoredFinding, placed: remediation_domain.Result
) -> tuple[str, enums.PackageEcosystem | None, enums.RemediationDomain]:
    """Returns what a finding's fleet context depends on.

    Args:
        item: The stored finding.
        placed: Its remediation domain.

    Returns:
        The asset, the package ecosystem and the domain, which together
        decide the owner.
    """
    return (
        item.finding.asset_id,
        item.finding.package_ecosystem,
        placed.domain,
    )


def new_run_id() -> str:
    """Returns a short random run ID such as `run-88f1a2c4`."""
    return f"run-{uuid.uuid4().hex[:8]}"


@dataclasses.dataclass(frozen=True)
class _RunInputs:
    """What the decisions of one run are made from, read before deciding.

    Attributes:
        feeds: The loaded feed snapshots.
        asset_os: Each asset's OS facts.
        roots: Each finding's root after merges.
        baselines: Each finding's SLA baseline.
        priors: Each finding's previous tier.
        exceptions: Every stored exception.
        first_seen: When each CVE was first seen.
        fleet_packages: The package names in the fleet.
        products: Each asset's appliance product.
        resolved: Each finding's context and remediation domain.
        assets: Each asset's own context, from `fleet_context.resolve`
            with no domain or ecosystem (OS-D4).
        runtime_notes: Each asset whose own Java has ended, to its line.
        code_scans: The IDs of the SARIF scans (V4-D46).
        code_levels: Each SARIF finding's level, by finding and scan.
    """

    feeds: feed_service.LoadedFeeds
    asset_os: dict[str, records.AssetOs]
    roots: dict[str, str]
    baselines: dict[str, records.SlaBaseline]
    priors: dict[str, records.PriorTier]
    exceptions: list[records.ExceptionRecord]
    first_seen: dict[str, datetime.datetime]
    fleet_packages: frozenset[str]
    products: dict[str, str | None]
    resolved: dict[uuid.UUID, FindingContext]
    assets: Mapping[str, fleet.FleetContext] = dataclasses.field(
        default_factory=dict
    )
    runtime_notes: Mapping[str, str] = dataclasses.field(default_factory=dict)
    vex: vex_policy.Index = dataclasses.field(default_factory=dict)
    vex_sha256s: tuple[str, ...] = ()
    code_scans: frozenset[str] = frozenset()
    code_levels: Mapping[tuple[str, str], enums.SourceSeverity] = (
        dataclasses.field(default_factory=dict)
    )
    """Each asset whose own Java has ended, to its line (V4-D31)."""
    documents: Mapping[str, Mapping[str, frozenset[str]]] = dataclasses.field(
        default_factory=dict
    )
    """Per asset, the stored documents that list each package (V4-D36)."""


def _load_run_feeds(
    con: duckdb.DuckDBPyConnection,
    snapshot_dir: pathlib.Path,
    stored: Sequence[records.StoredFinding],
    asset_os: Mapping[str, records.AssetOs],
) -> feed_service.LoadedFeeds:
    """Loads the feed snapshots a run needs, reading only the fleet's names.

    Args:
        con: The database connection.
        snapshot_dir: Where the feed snapshots are kept.
        stored: The findings to evaluate.
        asset_os: Each asset's OS facts.

    Returns:
        The loaded feeds, with each asset's installed packages.
    """
    # The names Stage 1 will look up: a source package when known.
    debian_names = {
        name
        for i in stored
        if i.finding.package_ecosystem == enums.PackageEcosystem.DEB
        and (name := _source_or_name(i.finding))
    }
    bundles = run_bundles(stored)
    loaded = feed_service.load_feeds(
        con,
        snapshot_dir,
        debian_packages=debian_names,
        osv_packages=osv_packages(stored, bundles),
        osv_ids=osv_ids(stored),
        # The ceiling reads the registries of the ecosystems with findings.
        registry_ecosystems={
            i.finding.package_ecosystem
            for i in stored
            if i.finding.package_ecosystem in registry_feed.REGISTRIES
        },
        # Ubuntu's data names binaries, so the binary names are read.
        ubuntu_binaries=ubuntu_binaries(stored, asset_os),
    )
    branches = {
        held.branch
        for i in stored
        if (held := asset_os.get(i.finding.asset_id)) is not None
    }
    old_debian = loaded.debian is not None and any(
        lifecycle.debian_major(b) in debian_osv.MAJORS for b in branches
    )
    return dataclasses.replace(
        loaded,
        installed=repository.installed_packages(con),
        references=repository.advisory_references(
            con,
            {
                (s.finding.asset_id, name.upper())
                for s in stored
                if (name := s.finding.advisory_id or s.finding.cve_id)
            },
        ),
        bundles=bundles,
        os_support=feed_service.load_os_support(
            con,
            snapshot_dir,
            {
                feed
                for feed, release, data in _OS_SUPPORT_FEEDS
                if data(loaded) and any(release(b) for b in branches)
            },
        ),
        # Debian 9 to 11 are read from OSV (V4-D70) and the tracker's CVE
        # list (V4-D76), only for such assets.
        debian_old=feed_service.load_debian_osv(con, snapshot_dir)
        if old_debian
        else None,
        debian_list=feed_service.load_debian_cve_list(
            con, snapshot_dir, debian_names
        )
        if old_debian
        else None,
    )


# Which support-date list an asset's OS branch needs (V4-D72), and the
# loaded OS data it is used with: a run without that data reads none.
_OS_SUPPORT_FEEDS: Final[
    tuple[
        tuple[
            enums.FeedName,
            Callable[[str | None], object],
            Callable[[feed_service.LoadedFeeds], object],
        ],
        ...,
    ]
] = (
    (
        enums.FeedName.ENDOFLIFE_ALPINE,
        lifecycle.alpine_branch,
        lambda feeds: feeds.alpine,
    ),
    (
        enums.FeedName.ENDOFLIFE_DEBIAN,
        lifecycle.debian_major,
        lambda feeds: feeds.debian,
    ),
    (
        enums.FeedName.ENDOFLIFE_UBUNTU,
        lifecycle.ubuntu_release,
        lambda feeds: feeds.ubuntu,
    ),
)


def _read_inputs(
    con: duckdb.DuckDBPyConnection,
    stored: Sequence[records.StoredFinding],
    feeds: feed_service.LoadedFeeds,
    asset_os: dict[str, records.AssetOs],
    rules: fleet.FleetRules,
    registered: team_types.Teams | None,
    loaded_domains: domain_service.LoadedDomains | None,
    apply_vex: bool = True,
) -> _RunInputs:
    """Reads the stored facts the decisions are made from.

    Args:
        con: The database connection.
        stored: The findings to evaluate.
        feeds: The loaded feeds.
        asset_os: Each asset's OS facts.
        rules: The fleet rules, or none.
        registered: The registered teams, or None.
        loaded_domains: The `domains.yaml` the caller read, or None.
        apply_vex: Read the stored user VEX statements (V4-D42).

    Returns:
        The inputs.
    """
    assets = repository.asset_facts(con)
    formats = repository.scan_formats(con)
    roots = exception_store.finding_roots(con)
    # A finding whose version slot changed keeps its clock, also
    # after its new finding was merged into another.
    baselines = clock_links.carry_over(
        runs.baselines(con), clock_links.links(con), roots
    )
    return _RunInputs(
        feeds=feeds,
        asset_os=asset_os,
        roots=roots,
        baselines=baselines,
        priors=runs.prior_tiers(con),
        exceptions=exception_store.all_exceptions(con),
        first_seen=repository.cve_first_seen(con),
        documents=lockfile_store.load_documents(con),
        vex=vex_policy.index(vex_store.statements(con)) if apply_vex else {},
        vex_sha256s=tuple(vex_store.hashes(con)) if apply_vex else (),
        code_scans=frozenset(
            scan
            for scan, kind in formats.items()
            if kind == enums.SourceFormat.SARIF_JSON
        ),
        code_levels=source_facts.code_levels(con),
        fleet_packages=frozenset(
            i.finding.package_name for i in stored if i.finding.package_name
        ),
        products={
            asset_id: remediation_domain.appliance_product(facts.cpes)
            for asset_id, facts in assets.items()
        },
        assets={
            asset_id: fleet_context.resolve(
                rules, assets.get(asset_id, fleet.AssetFacts())
            )
            for asset_id in sorted({i.finding.asset_id for i in stored})
        },
        resolved=resolve_finding_contexts(
            stored,
            assets,
            rules,
            formats,
            registered,
            loaded_domains.table if loaded_domains else domains.DEFAULT,
        ),
    )


_CODE_FIX: Final = lifecycle.Result(
    enums.LifecycleState.PATCH_AVAILABLE, enums.LifecycleReason.CODE_FIX
)
"""Stage 1 of a code scanner's finding (V4-D48): the fix is a change to the
code, which the team ships as it ships a patch, so it goes to `PATCH`."""


def _decide_all(
    stored: Sequence[records.StoredFinding],
    inputs: _RunInputs,
    run_id: str,
    now: datetime.datetime,
    rules: fleet.FleetRules,
    operating_systems: Collection[enums.OperatingSystem] | None,
) -> list[records.DecisionRecord]:
    """Decides every finding (Stages 1 to 4), then sets the package targets.

    Args:
        stored: The findings to evaluate.
        inputs: What the decisions are made from.
        run_id: The run's ID.
        now: The run's frozen time.
        rules: The fleet rules.
        operating_systems: The OS families to read, or None for every family.

    Returns:
        One decision per finding.
    """
    feeds = inputs.feeds
    redhat_cache: dict[str, lifecycle.RedHat] = {}
    decisions = [
        evaluation.decide(
            item,
            run_id=run_id,
            kev_ids=feeds.kev.cve_ids,
            epss_scores=feeds.epss.scores,
            context=inputs.resolved[item.finding_id].context,
            finding_root_id=inputs.roots.get(
                str(item.finding_id), str(item.finding_id)
            ),
            exceptions=inputs.exceptions,
            prior=_prior(
                inputs.priors.get(str(item.finding_id)), item.reopened_at
            ),
            epss_margin=rules.epss_hysteresis,
            clock=sla.Clock(
                now,
                inputs.baselines.get(str(item.finding_id)),
                item.reopened_at,
            ),
            stage1=(
                _CODE_FIX
                if item.scan_id in inputs.code_scans
                else _runtime_note(
                    _with_vex(
                        _listed(
                            _stage1(
                                item,
                                inputs.asset_os.get(
                                    item.finding.asset_id, records.AssetOs()
                                ),
                                feeds,
                                redhat_cache,
                                now.date(),
                                inputs.fleet_packages,
                                inputs.first_seen,
                                operating_systems,
                            ),
                            item.finding,
                            rules.minor_releases_may_break,
                        ),
                        item.finding,
                        inputs.vex,
                        feeds.kev.cve_ids,
                    ),
                    inputs.runtime_notes.get(item.finding.asset_id),
                )
            ),
            domain=inputs.resolved[item.finding_id].domain,
            appliance_product=inputs.products.get(item.finding.asset_id),
            code=(
                (inputs.code_levels.get((str(item.finding_id), item.scan_id)),)
                if item.scan_id in inputs.code_scans
                else None
            ),
        )
        for item in stored
    ]
    return with_package_targets(
        stored,
        decisions,
        feeds,
        inputs.documents,
        rules.successors,
        rules.retired_alternatives,
    )


def _report_rows(
    con: duckdb.DuckDBPyConnection,
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
) -> list[records.ReportRow]:
    """The rows of a dry run, sorted, with the link counts (V4-D59)."""
    rows = _dry_rows(con, stored, decisions)
    return trace.reach(
        rows, links.live_sources(con, {r.asset_id for r in rows})
    )


def _dry_rows(
    con: duckdb.DuckDBPyConnection,
    stored: Sequence[records.StoredFinding],
    decisions: Sequence[records.DecisionRecord],
) -> list[records.ReportRow]:
    """Builds the report row of each decision, in report order.

    Args:
        con: The database connection.
        stored: The findings that were evaluated.
        decisions: Their decisions.

    Returns:
        The rows, sorted for the report.
    """
    by_finding = {item.finding_id: item.finding for item in stored}
    names = runs.asset_names(
        con, (finding.asset_id for finding in by_finding.values())
    )
    hosts = links.hosts_running(
        con, (finding.asset_id for finding in by_finding.values())
    )
    ids = [finding.asset_id for finding in by_finding.values()]
    built_into, built_from = links.built_counts(con, ids)
    deployed_to, deployed_from = links.deployed_counts(con, ids)
    seen = runs.first_seen(con, (d.finding_id for d in decisions))
    return sorted(
        (
            records.ReportRow(
                finding_id=d.finding_id,
                priority_tier=d.priority_tier,
                priority_rule=d.priority_rule,
                lifecycle_state=d.lifecycle_state,
                primary_queue=d.primary_queue,
                sla_due_at=d.sla_due_at,
                exception_id=d.exception_id,
                requires_compensating_control=d.requires_compensating_control,
                rationale=d.rationale,
                hysteresis_held=d.hysteresis_held,
                advisory_id=by_finding[d.finding_id].advisory_id,
                title=by_finding[d.finding_id].title,
                asset_id=by_finding[d.finding_id].asset_id,
                package_key=by_finding[d.finding_id].package_key,
                package_ecosystem=by_finding[d.finding_id].package_ecosystem,
                kev=d.evaluated_kev,
                epss=d.evaluated_epss,
                cvss=d.evaluated_cvss,
                owner=d.evaluated_owner,
                min_safe_version=d.min_safe_version,
                upgrade_ceiling=d.upgrade_ceiling,
                upgrade_class=d.upgrade_class,
                upgrade_warnings=d.upgrade_warnings,
                installed_version=d.evaluated_installed_version,
                package_target=d.package_target,
                package_target_reason=d.package_target_reason,
                upgrade_path=d.upgrade_path,
                parent_bumps=d.parent_bumps,
                target_evidence=d.target_evidence,
                remediation_domain=d.remediation_domain,
                domain_evidence=d.domain_evidence,
                owner_source=d.owner_source,
                first_seen_at=seen.get(str(d.finding_id)),
                locations=by_finding[d.finding_id].locations,
                asset_name=names.get(by_finding[d.finding_id].asset_id, ""),
                runs_on_hosts=hosts.get(by_finding[d.finding_id].asset_id, 0),
                built_into_images=built_into.get(
                    by_finding[d.finding_id].asset_id, 0
                ),
                built_from_repos=built_from.get(
                    by_finding[d.finding_id].asset_id, 0
                ),
                deployed_to_hosts=deployed_to.get(
                    by_finding[d.finding_id].asset_id, 0
                ),
                deployed_from_repos=deployed_from.get(
                    by_finding[d.finding_id].asset_id, 0
                ),
            )
            for d in decisions
        ),
        key=ranking.report_sort_key,
    )


def _owner_mismatches(
    stored: Sequence[records.StoredFinding],
    resolved: Mapping[uuid.UUID, FindingContext],
) -> tuple[tuple[str, str, int], ...]:
    """Counts the findings whose pinned owner does not accept their domain.

    Args:
        stored: The findings that were evaluated.
        resolved: Each finding's context and remediation domain.

    Returns:
        The team, domain and count of each mismatch, sorted.
    """
    mismatches = collections.Counter(
        (
            resolved[item.finding_id].context.owner,
            resolved[item.finding_id].domain.domain.value,
        )
        for item in stored
        if resolved[item.finding_id].pinned_mismatch
    )
    return tuple(
        (team, domain, count)
        for (team, domain), count in sorted(mismatches.items())
    )


def _run_record(
    run_id: str,
    now: datetime.datetime,
    stored: Sequence[records.StoredFinding],
    feeds: feed_service.LoadedFeeds,
    loaded: fleet_rules.LoadedRules | None,
    loaded_teams: team_service.LoadedTeams | None,
    loaded_domains: domain_service.LoadedDomains | None,
    operating_systems: Collection[enums.OperatingSystem] | None,
    vex_sha256s: tuple[str, ...] = (),
) -> records.EvaluationRun:
    """Builds the run record: what the run read, by ID and hash.

    Args:
        run_id: The run's ID.
        now: The run's frozen time.
        stored: The findings that were evaluated.
        feeds: The loaded feeds.
        loaded: The fleet rules, or None.
        loaded_teams: The registered teams, or None.
        loaded_domains: The domains the caller read, or None.
        operating_systems: The OS families read, or None for every family.
        vex_sha256s: The user VEX files read.

    Returns:
        The run.
    """
    return records.EvaluationRun(
        run_id=run_id,
        started_at=now,
        rule_version=priority.RULE_VERSION,
        fleet_rules_hash=loaded.file_hash if loaded else NO_FLEET_RULES,
        included_scan_ids=tuple(sorted({item.scan_id for item in stored})),
        feed_snapshot_ids=tuple(feeds.snapshot_ids),
        vex_sha256s=vex_sha256s,
        teams_hash=(
            loaded_teams.file_hash if loaded_teams else team_service.NO_TEAMS
        ),
        domains_hash=(
            loaded_domains.file_hash
            if loaded_domains
            else domain_service.NO_DOMAINS
        ),
        operating_systems=(
            None
            if operating_systems is None
            else tuple(sorted(o.value for o in operating_systems))
        ),
    )


def evaluate(
    con: duckdb.DuckDBPyConnection,
    snapshot_dir: pathlib.Path,
    *,
    now: datetime.datetime,
    dry_run: bool = False,
    run_id: str | None = None,
    fleet_rules_path: pathlib.Path | None = None,
    loaded_rules: fleet_rules.LoadedRules | None = None,
    loaded_teams: team_service.LoadedTeams | None = None,
    loaded_domains: domain_service.LoadedDomains | None = None,
    operating_systems: Collection[enums.OperatingSystem] | None = None,
    apply_vex: bool = True,
) -> EvaluationResult:
    """Evaluates every stored finding and records the run.

    `now` becomes the run's frozen time. With `dry_run`, nothing is written,
    so a read-only connection works. With rules, each decision freezes the
    context those rules give its asset, and the run records the file's hash.
    Without them, every context is unknown.

    Args:
        con: The database connection.
        snapshot_dir: Where the feed snapshots are kept.
        now: The run's frozen time.
        dry_run: Write nothing.
        run_id: A fixed run ID, for tests.
        fleet_rules_path: A rules file to read. Ignored when `loaded_rules`
            is given.
        loaded_rules: Rules the caller has already read, so the file is
            read once.
        loaded_teams: The registered teams (`teams.yaml`), already read, or
            None. With teams, every owner in the rules must be registered,
            and a finding whose team does not accept its domain is
            `unassigned` (V2-D10).
        loaded_domains: The `domains.yaml` the caller read, or None for the
            shipped domains and rules (V2B-D10). The same table
            must have been used to read the rules and teams.
        operating_systems: The OS families to read (`--operating-system`),
            or None for every family. An OS-package finding of another
            family is `UNKNOWN`, "OS family not enabled", and still goes
            through Stages 2 to 4 (V2B-D27).
        apply_vex: Apply the stored user VEX statements (V4-D42).

    Returns:
        The run, its decisions, and the report rows.

    Raises:
        FleetRulesError: The fleet rules file is missing or invalid.
        TeamsError: An owner in the fleet rules is not a registered team.
        MissingSnapshotError: A KEV or EPSS snapshot does not exist.
        NothingToEvaluateError: No scan has ever been stored. When every
            stored scan is clean or every stored finding is fixed, the run
            is written with no decisions (V1B-D39).
    """
    loaded = loaded_rules or (
        fleet_rules.load(fleet_rules_path) if fleet_rules_path else None
    )
    rules = loaded.rules if loaded else fleet.FleetRules()
    registered = loaded_teams.teams if loaded_teams else None
    # The settings files are checked before anything is read from the
    # database or the feeds, so a dry run reports a bad owner even with no
    # findings or snapshots.
    if registered is not None:
        team_service.check_owners(rules, registered)
    stored = repository.latest_findings(con)
    asset_os = repository.asset_os(con)
    feeds = _load_run_feeds(con, snapshot_dir, stored, asset_os)
    if not stored and not repository.has_scans(con):
        raise NothingToEvaluateError("no scan stored; ingest a scan first")
    read = (rules, registered, loaded_domains, apply_vex)
    inputs = _read_inputs(con, stored, feeds, asset_os, *read)
    inputs, statuses = _with_java(con, snapshot_dir, stored, inputs, rules, now)
    chosen_id = run_id or new_run_id()
    decisions = _decide_all(
        stored, inputs, chosen_id, now, rules, operating_systems
    )
    run = _run_record(
        chosen_id,
        now,
        stored,
        inputs.feeds,
        loaded,
        loaded_teams,
        loaded_domains,
        operating_systems,
        inputs.vex_sha256s,
    )
    if not dry_run:
        runs.save_run(con, run, decisions, inputs.assets)
        repository.save_runtime_status(con, chosen_id, statuses)
    return EvaluationResult(
        run,
        decisions,
        _report_rows(con, stored, decisions),
        stored=not dry_run,
        owner_mismatches=_owner_mismatches(stored, inputs.resolved),
        runtimes=_runtimes(statuses),
        assets=inputs.assets,
    )


def _runtimes(
    statuses: Mapping[str, tuple[str, bool]],
) -> tuple[tuple[str, str, bool], ...]:
    """Each asset's own Java line as (asset ID, line, ended), by asset ID."""
    return tuple(
        (asset, text, ended)
        for asset, (text, ended) in sorted(statuses.items())
    )
