"""Stage 1 lifecycle engine (design section 5.3, V1B-D7 to V1B-D9).

Decides what can be done about one RPM finding, from the Red Hat VEX entries
of its CVE and the endoflife.date support dates, or from Amazon's advisories
for Amazon Linux (V2B-D14); about one `deb` or `apk` finding
from the Debian Security Tracker or Alpine SecDB (V2B-D17), or on Ubuntu
from Canonical's OVAL data (V2B-D24); and about one
PyPI, npm, Maven, Go or Cargo finding from OSV (V2B-D19, `policy.osv`).
Pure functions: the entries, the dates, and today's date are passed in, so
there is no file, clock, or network access here.

Order of the outcomes: `VENDOR_NOT_AFFECTED`, `SCANNER_FALSE_POSITIVE`,
`PATCH_AVAILABLE` (wins over OS end of life), the target-major check
(`MAJOR_UPGRADE_REQUIRED` or `UPSTREAM_UNPATCHED`), then `UNKNOWN`. The
branches are tables (`_GATES`, `_HANDLERS`, `_TARGET_OUTCOMES`), not chains of
conditions.

shortcut: the scanner's "Should be" version is not used, since Red Hat data
outranks it (design 5.2). Component rows (no version) match only by exact
package name, and Red Hat names those by source package, so a binary name that
differs from its source (for example `openssl-libs`) gets `UNKNOWN` unless a
versioned stream row names it. Revisit if real exports show many of these.
"""

import calendar
import dataclasses
import datetime
import functools
import re
from collections.abc import Callable, Collection, Mapping, Sequence

from patchtrain.domain import enums
from patchtrain.domain import nevra
from patchtrain.domain import nswg_fixes
from patchtrain.domain import nswg_spans
from patchtrain.domain import records
from patchtrain.domain import versions
from patchtrain.policy import apk_version
from patchtrain.policy import ceiling
from patchtrain.policy import dpkg_version
from patchtrain.policy import osv
from patchtrain.policy import rpm_version
from patchtrain.policy import upgrade_warnings

MIN_SUPPORT_MONTHS = 12
"""A target release needs at least this much support left (design 5.3)."""

# Only the Red Hat families have a Red Hat major release. `amazon-2` is not
# "release 2" of anything Red Hat ships, so the Amazon family is left out here.
_RED_HAT_FAMILIES = (
    enums.OsFamily.RHEL,
    enums.OsFamily.ROCKY,
    enums.OsFamily.ALMA,
)
_BRANCH = re.compile(
    r"^(?:" + "|".join(f.value for f in _RED_HAT_FAMILIES) + r")-(\d+)$"
)
_AMAZON_BRANCH = re.compile(r"amazon-(2|2023)")
_DEBIAN_BRANCH = re.compile(r"debian-([1-9][0-9]?)")
_ALPINE_BRANCH = re.compile(r"alpine-(3\.(?:0|[1-9][0-9]{0,2}))")
_UBUNTU_BRANCH = re.compile(r"ubuntu-([1-9][0-9]\.(?:04|10))")
# Red Hat names the main stream of a minor that also carries EUS
# `...Z.MAIN.EUS` (8.10 and 9.8 in the 2026-12-13 data); it is that minor's
# main stream. Plain EUS, E4S, AUS, TUS and EUS.EXTENSION are not.
_MAIN_STREAM = re.compile(r"-(\d+)\.(\d+)\.\d+\.Z\.MAIN(?:\.EUS)?$")
_MAIN_EUS = re.compile(r"\.Z\.MAIN\.EUS$")
_PRODUCT = re.compile(r"^red_hat_enterprise_linux_(\d+)$")
_DIST_TAG = re.compile(r"\.el(\d+)(?:_(\d+))?")
_EXPLICIT_EPOCH = re.compile(r"^\s*\d+:")

# When one stream lists a package more than once, the entry that can hide a
# vulnerable host comes last: not-affected loses to everything else.
_STATUS_ORDER = (
    enums.VexStatus.FIXED,
    enums.VexStatus.KNOWN_AFFECTED,
    enums.VexStatus.UNDER_INVESTIGATION,
    enums.VexStatus.KNOWN_NOT_AFFECTED,
)


@dataclasses.dataclass(frozen=True)
class Facts:
    """What Stage 1 reads about one finding.

    Attributes:
        ecosystem: The finding's package ecosystem. `rpm`, `deb`, `apk`
            and the OSV ecosystems have a lifecycle source; any other
            ecosystem gets a reason that names it.
        cve_id: The CVE, or None.
        package: Binary package name, or None.
        arch: Package architecture; empty when the scanner gave none.
        installed: Installed `[epoch:]version-release`, or None.
        os: The asset's OS branch and derivative flag.
        source: The source package the binary was built from, as the
            scanner reported it, or None. Read for `deb` and `apk` only
            (V2B-D18).
        source_version: That source package's version, or None. The
            scanner gives both or neither.
        advisory_id: The finding's advisory (a CVE, or the scanner's GHSA,
            PYSEC or GO ID when there is no CVE), or None, which means the
            CVE. Read for the OSV ecosystems only (V2B-D19).
        scanner_fixes: The scanner's own fixed versions, one or more
            separated by `,`, `;` or `|`, or None. Read for the OSV
            ecosystems and `product` only when no vendor or OSV data
            decides (V2B-D29).
    """

    ecosystem: enums.PackageEcosystem | None
    cve_id: str | None
    package: str | None
    arch: str
    installed: str | None
    os: records.AssetOs
    source: str | None = None
    source_version: str | None = None
    advisory_id: str | None = None
    scanner_fixes: str | None = None


@dataclasses.dataclass(frozen=True)
class RedHat:
    """What the Red Hat snapshot holds for one CVE.

    Attributes:
        statuses: The CVE's VEX package entries (any package; Stage 1
            picks the finding's own).
        missing: Why there is no VEX file for the CVE, or None when there is
            one. Set by the caller, which knows the snapshot.
    """

    statuses: Sequence[records.VexPackageStatus] = ()
    missing: enums.LifecycleReason | None = None


@dataclasses.dataclass(frozen=True)
class AmazonFix:
    """One build an Amazon Linux advisory lists as fixing a CVE in a package.

    Attributes:
        advisory_id: The advisory, as the file writes it.
        evr: The fixed build, as `epoch:version-release`.
        arch: Its architecture (`x86_64`, `aarch64`, `i686`, `noarch`).
    """

    advisory_id: str
    evr: str
    arch: str


@dataclasses.dataclass(frozen=True)
class Amazon:
    """What the Amazon Linux snapshot holds for one finding.

    Attributes:
        fixes: The fixed builds of the finding's CVE and package, from the
            snapshot of its release. Matching is by CVE and package, never by
            advisory ID.
        missing: Why there is no snapshot, or None when there is one. Set by
            the caller, which knows what was downloaded.
    """

    fixes: Sequence[AmazonFix] = ()
    missing: enums.LifecycleReason | None = None


@dataclasses.dataclass(frozen=True)
class DebianStatement:
    """What the Debian Security Tracker says about one finding's release.

    Attributes:
        status: `resolved`, `open`, `undetermined`, or another word, which
            is not usable.
        fixed_version: The fixed version, `0` for never affected, or None.
        urgency: The tracker's urgency (`end-of-life`, ...), or None.
    """

    status: str
    fixed_version: str | None = None
    urgency: str | None = None


@dataclasses.dataclass(frozen=True)
class Debian:
    """What the Debian snapshot holds for one finding.

    Attributes:
        statement: The tracker's entry for the finding's package, CVE and
            release, or None when it has none.
        missing: Why there is nothing to read (not downloaded, release not
            covered), or None. Set by the caller, which knows the snapshot.
    """

    statement: DebianStatement | None = None
    missing: enums.LifecycleReason | None = None
    old_fixes: Sequence[str] | None = None
    """For Debian 9 to 11 (V4-D70): the DSA and DLA fixed versions of the
    package and CVE in the release, from OSV; None for a release the
    tracker covers."""
    list_fixes: Sequence[str] | None = None
    """For Debian 9 to 11 (V4-D76): the release's fixed versions in the
    tracker's CVE list; None when the list was not downloaded."""
    list_not_affected: bool = False
    """Whether the tracker's CVE list marks the release `<not-affected>`."""
    sid: DebianStatement | None = None
    """The tracker's `sid` entry, read for Debian 9 to 11."""
    fixed_elsewhere: bool = False
    """Whether a DSA or DLA in OSV's file fixes the package and CVE on any
    release (V4-D74): then a `sid` "never affected" may only mean the code
    was not in unstable."""
    support: "OsSupport | None" = None
    """Where the release stands (V4-D72), or None with no support dates."""
    target: DebianStatement | None = None
    """The tracker's entry in `support.target`, when it covers it."""
    target_covered: bool = False
    """Whether the tracker's file covers `support.target`."""


@dataclasses.dataclass(frozen=True)
class Alpine:
    """What the Alpine snapshot holds for one finding.

    Attributes:
        fixed: The versions SecDB lists as fixing the finding's CVE in its
            package and branch; `0` means never affected. Empty when none.
        missing: Why there is nothing to read (not downloaded, branch not
            published), or None. Set by the caller.
    """

    fixed: Sequence[str] = ()
    missing: enums.LifecycleReason | None = None
    support: "OsSupport | None" = None
    """Where the branch stands (V4-D72), or None with no support dates."""
    target_fixed: Sequence[str] | None = None
    """The SecDB versions for the CVE in `support.target`'s branch; None
    when that branch is not in the snapshot."""


@dataclasses.dataclass(frozen=True)
class OsSupport:
    """Where a Debian, Ubuntu or Alpine release stands (V4-D72).

    Attributes:
        free_ended: Its free support (`eol`) has passed, so a release with
            no free fix gets the target check.
        all_ended: Its paid support too, or `eol` when there is none, so
            the asset is past its end of life.
        target: The nearest later release with at least
            `MIN_SUPPORT_MONTHS` of free support left (`3.24`, `12`,
            `24.04`), or None: it is the way out for a team without paid
            support.
    """

    free_ended: bool
    all_ended: bool
    target: str | None


def _cycle_key(cycle: str) -> tuple[int, ...] | None:
    """`3.24` as (3, 24); None for a cycle that is not dotted numbers."""
    parts = cycle.split(".")
    if not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def os_support(
    releases: Mapping[str, records.ReleaseSupport],
    cycle: str,
    today: datetime.date,
) -> OsSupport | None:
    """Says where a Debian, Ubuntu or Alpine release stands (V4-D72).

    Paid support (`extended_support_end`: Debian ELTS, Ubuntu Pro) counts
    as support, but a release past its free support (`eol`) with no free
    fix still gets the target check (owner, 2026-12-23).

    Args:
        releases: The OS's endoflife.date releases, by cycle.
        cycle: The installed release (`3.17`, `11`, `20.04`).
        today: The run's date.

    Returns:
        Its standing and target, or None when the list does not name it
        or it has no `eol`.
    """
    release = releases.get(cycle)
    key = _cycle_key(cycle)
    if release is None or release.eol is None or key is None:
        return None
    last = release.extended_support_end or release.eol
    needed = add_months(today, MIN_SUPPORT_MONTHS)
    later = []
    for other in releases.values():
        other_key = _cycle_key(other.cycle)
        if (
            other_key is not None
            and other_key > key
            and other.release_date is not None
            and other.release_date <= today
            and (other.eol is None or other.eol >= needed)
        ):
            later.append((other_key, other.cycle))
    return OsSupport(
        release.eol <= today, last <= today, min(later, default=(None, None))[1]
    )


@dataclasses.dataclass(frozen=True)
class UbuntuStatement:
    """What Ubuntu's OVAL data says about one binary and CVE (V2B-D24).

    Attributes:
        fixed_version: The fixed binary version, or None for "might be
            affected and may need fixing".
        needs_pro: True when the fix is published only in an Ubuntu Pro
            (ESM) pocket.
    """

    fixed_version: str | None = None
    needs_pro: bool = False


@dataclasses.dataclass(frozen=True)
class Ubuntu:
    """What the Ubuntu snapshot of the finding's release holds for it.

    Attributes:
        statements: Every statement about the finding's binary and CVE.
            Empty when there is none.
        missing: Why there is nothing to read (release not covered, not
            downloaded), or None. Set by the caller.
        installed: The version to compare with the fixes, when it is not
            the finding's own: a kernel is judged by the series and ABI in
            its name (`5.15.0-52`), as the data checks the running kernel's
            ABI (V2B-D24 (i)). None means the finding's own version.
        triage: The OpenVEX status Canonical gives the finding's binary and
            CVE in its release (`under_investigation`, `affected`, ...), or
            None when VEX was not read or does not name it (V4-D22). OVAL
            words "not yet evaluated" and "needed" alike; this tells them
            apart.
    """

    statements: Sequence[UbuntuStatement] = ()
    missing: enums.LifecycleReason | None = None
    installed: str | None = None
    triage: str | None = None
    support: "OsSupport | None" = None
    """Where the release stands (V4-D72), or None with no support dates
    or for a kernel, whose series differs from release to release."""
    target_statements: Sequence[UbuntuStatement] | None = None
    """The statements about the same binary and CVE in `support.target`,
    or None when that release is not read or not downloaded."""


@dataclasses.dataclass(frozen=True)
class Osv:
    """What the OSV snapshot holds for one finding.

    Attributes:
        advisories: The advisories of the finding's package (any ID; Stage 1
            keeps the ones about the finding's advisory).
        missing: Why there is nothing to read (the ecosystem's snapshot was
            not downloaded), or None. Set by the caller.
        published: What the registry publishes for the package, for the
            upgrade ceiling (V2B-D7), or None.
        published_missing: Why `published` is None, or None.
        floors: What a floor-only registry (crates.io) publishes for the
            package, for the runtime warning (V4-D18); it never gives a
            ceiling. None for an ecosystem with a ceiling, or no data.
        installed: The packages installed beside the finding's on its asset
            (name to versions), for the npm peer warning;
            empty when no scan listed them.
        dependent_peers: Each npm dependent of the finding's package (its
            scanner ID) with the peer range its registry entry states for
            the package; empty when none is known.
        node_ended: Each Node.js line (`14`) that endoflife.date says has
            ended by the evaluation date, with its end date, or None when
            the date is not given (V4-D25); empty
            when not synced.
    """

    advisories: Sequence[osv.Advisory] = ()
    missing: enums.LifecycleReason | None = None
    published: ceiling.Published | None = None
    published_missing: ceiling.Missing | None = None
    floors: ceiling.Published | None = None
    installed: Mapping[str, tuple[str, ...]] = dataclasses.field(
        default_factory=dict
    )
    dependent_peers: tuple[tuple[str, str], ...] = ()
    node_ended: Mapping[str, datetime.date | None] = dataclasses.field(
        default_factory=dict
    )


@dataclasses.dataclass(frozen=True)
class Result:
    """The Stage 1 outcome for one finding.

    Attributes:
        state: The lifecycle state.
        reason: Why this state was chosen.
        upgrade_target: Product to move to, for `MAJOR_UPGRADE_REQUIRED`.
        asset_eol_warning: True when the asset's OS release is past its end
            of life, whatever the state.
        unsupported_component_flag: True when Red Hat plans no fix for the
            package and the target-major check found no record.
        fixed_version: The Red Hat fix compared against, when there is one.
        approximate: True when Red Hat data stands in for Rocky or Alma.
        via_source: The source component the binary package was matched
            through: Red Hat's, when it had no entry of its own (V1B-D30),
            or the Debian or Alpine source package the scanner named
            (V2B-D18).
        assumed_epoch: The epoch assumed for an installed version the scanner
            gave without one, when a fix was compared (V1B-D22, V1B-D30).
        min_safe_version: The fix to move to, for an OSV finding with one.
        upgrade_ceiling: The newest release on the installed branch, when
            computed (V2B-D7).
        upgrade_class: How hard the move to `min_safe_version` is.
        ceiling_note: The ceiling's part of the rationale, or None.
        upgrade_warnings: Evidence beside the class that the move may break
            (UE-D1, UE-D4); it never changes the class.
        evidence: What an OSV result was read from: the advisory IDs and the
            range that holds the installed version (V2B-D19), or None.
        scanner_note: What a result taken from the scanner's fixed versions
            was read from, and the reason it stands in for (V2B-D29), or
            None.
        vex_note: The user VEX statement that decided the result, or that
            was read and not applied, or None (V4-D44, V4-D45).
    """

    state: enums.LifecycleState
    reason: enums.LifecycleReason
    upgrade_target: str | None = None
    asset_eol_warning: bool = False
    unsupported_component_flag: bool = False
    fixed_version: str | None = None
    approximate: bool = False
    via_source: str | None = None
    assumed_epoch: str | None = None
    evidence: str | None = None
    min_safe_version: str | None = None
    upgrade_ceiling: str | None = None
    upgrade_class: enums.UpgradeClass | None = None
    ceiling_note: str | None = None
    scanner_note: str | None = None
    upgrade_warnings: tuple[str, ...] = ()
    vex_note: str | None = None

    def describe(self) -> str:
        """Formats the lifecycle part of `decisions.rationale`.

        Returns:
            `lifecycle <STATE>: <reason>` plus the fix, upgrade target, and
            approximation notes that apply.
        """
        text = f"lifecycle {self.state.value}: {self.reason.value}"
        if self.fixed_version:
            text += f" (fix {self.fixed_version})"
        if self.upgrade_target:
            text += f" (upgrade to {self.upgrade_target})"
        if self.via_source:
            text += f"; matched through source component {self.via_source}"
        if self.assumed_epoch is not None:
            text += (
                "; installed epoch not reported, assumed "
                f"{self.assumed_epoch}"
            )
        if self.approximate:
            text += "; Rocky/Alma use Red Hat data as an approximation"
        if self.evidence:
            text += f"; OSV {self.evidence}"
        if self.scanner_note:
            text += f"; {self.scanner_note}"
        if self.ceiling_note:
            text += f"; {self.ceiling_note}"
        if self.vex_note:
            text += f"; {self.vex_note}"
        return text


@dataclasses.dataclass(frozen=True)
class _Installed:
    """The installed version, ready to compare."""

    evr: nevra.Evr
    has_epoch: bool
    minor: int | None


@dataclasses.dataclass(frozen=True)
class _Case:
    """Everything the handlers share for one finding."""

    facts: Facts
    major: int
    installed: _Installed
    groups: Mapping[
        int, Mapping[int | None, Sequence[records.VexPackageStatus]]
    ]
    releases: Mapping[str, records.ReleaseSupport]
    today: datetime.date
    eol: bool
    stream_minor: int | None = None
    source: str | None = None


def _major(branch: str | None) -> int | None:
    found = _BRANCH.match(branch or "")
    return int(found.group(1)) if found else None


def _read_installed(facts: Facts, major: int) -> _Installed | None:
    """Parses the installed version; None if missing or unreadable.

    Rocky and Alma release tags are stripped first, so they compare like Red
    Hat builds. The minor comes from the dist tag (`el8_9` is 8.9).
    """
    if not facts.installed:
        return None
    try:
        evr = nevra.parse_evr(facts.installed)
    except ValueError:
        return None
    release = evr.release
    if release is not None:
        release = rpm_version.strip_derivative_tag(release)
        evr = dataclasses.replace(evr, release=release)
    tag = _DIST_TAG.search(release or "")
    minor = int(tag.group(2)) if tag and tag.group(2) else None
    if tag and int(tag.group(1)) != major:
        minor = None
    return _Installed(evr, bool(_EXPLICIT_EPOCH.match(facts.installed)), minor)


# The reason for each package ecosystem that has no lifecycle source yet (spec
# v0.2 V2-D8). RPM, deb, apk and the OSV ecosystems have one. A new ecosystem
# must be added here or given a source: a test checks that none is left out.
_NO_SOURCE: dict[enums.PackageEcosystem, enums.LifecycleReason] = {
    enums.PackageEcosystem.PRODUCT: enums.LifecycleReason.NO_SOURCE_PRODUCT,
    enums.PackageEcosystem.APPLIANCE: enums.LifecycleReason.NO_SOURCE_APPLIANCE,
}


def _not_rpm(facts: Facts, _: RedHat) -> enums.LifecycleReason | None:
    if facts.ecosystem is not None and facts.ecosystem in _NO_SOURCE:
        return _NO_SOURCE[facts.ecosystem]
    if facts.ecosystem != enums.PackageEcosystem.RPM or not facts.package:
        return enums.LifecycleReason.NOT_RPM
    return None


def _no_cve(facts: Facts, _: RedHat) -> enums.LifecycleReason | None:
    return None if facts.cve_id else enums.LifecycleReason.NO_CVE


def _no_branch(facts: Facts, _: RedHat) -> enums.LifecycleReason | None:
    if _major(facts.os.branch) is None:
        if (facts.os.operating_system or "").strip():
            return enums.LifecycleReason.OS_NOT_RECOGNISED
        return enums.LifecycleReason.NO_OS_BRANCH
    return None


def _bad_version(facts: Facts, _: RedHat) -> enums.LifecycleReason | None:
    major = _major(facts.os.branch)
    if major is None or _read_installed(facts, major) is None:
        return enums.LifecycleReason.UNREADABLE_VERSION
    return None


def _no_file(_: Facts, redhat: RedHat) -> enums.LifecycleReason | None:
    return redhat.missing


# Checked in order; the first that returns a reason ends the run (V1B-D9 is
# `_no_branch`: with no branch the scanner's fixed version is not used).
_GATES: tuple[Callable[[Facts, RedHat], enums.LifecycleReason | None], ...] = (
    _not_rpm,
    _no_cve,
    _no_branch,
    _bad_version,
    _no_file,
)


def _stream(stream: str) -> tuple[int, int | None] | None:
    """Returns (major, minor) of a `MAIN` stream or a RHEL product ID.

    A `MAIN.EUS` stream counts as `MAIN`.

    The minor is None for the product-level ID `red_hat_enterprise_linux_8`.
    Any other stream (EUS, E4S, AUS, TUS, ELS) is None and is ignored.
    """
    main = _MAIN_STREAM.search(stream)
    if main:
        return int(main.group(1)), int(main.group(2))
    product = _PRODUCT.match(stream)
    return (int(product.group(1)), None) if product else None


def _group(
    facts: Facts, statuses: Sequence[records.VexPackageStatus]
) -> dict[int, dict[int | None, list[records.VexPackageStatus]]]:
    """Groups the finding's own entries by major and minor."""
    groups: dict[int, dict[int | None, list[records.VexPackageStatus]]] = {}
    for entry in statuses:
        if entry.name != facts.package or entry.arch == "src":
            continue
        if entry.arch and facts.arch and entry.arch != facts.arch:
            continue
        key = _stream(entry.stream)
        if key is not None:
            groups.setdefault(key[0], {}).setdefault(key[1], []).append(entry)
    return groups


def keep_entry(
    entry: records.VexPackageStatus, packages: frozenset[str]
) -> bool:
    """Says whether a VEX entry can matter to a fleet's packages.

    Args:
        entry: One `product_status` entry.
        packages: The binary package names the fleet has.

    Returns:
        True for an entry named like a fleet package, a source row, or a
        bare component row (no version): the rows `_source_component` and
        the component match need (V1B-D30).
    """
    return (
        entry.name in packages
        or entry.arch == "src"
        or entry.version_release is None
    )


def _source_component(
    facts: Facts, statuses: Sequence[records.VexPackageStatus]
) -> tuple[str | None, enums.LifecycleReason | None]:
    """Finds the source component of a binary package (V1B-D30).

    Within one stream, each of the binary's versioned rows is matched to
    `.src` rows with the same epoch and version-release. Every row must have
    a partner, the source is the one name all of them agree on, and the
    binary's name must equal it or start with `<source>-`.

    Args:
        facts: The finding; only its package and architecture are read.
        statuses: The CVE's VEX entries.

    Returns:
        (source name, None) when exactly one source matches. (None, reason)
        when it is ambiguous, any versioned row has no `.src` match, the
        name does not fit the source, or the package has no versioned row
        at all (`NOT_LISTED`).
    """
    own = [
        e
        for e in statuses
        if e.name == facts.package
        and e.arch != "src"
        and e.version_release is not None
        and not (e.arch and facts.arch and e.arch != facts.arch)
    ]
    if not own:
        return None, enums.LifecycleReason.NOT_LISTED
    sources: dict[tuple[str, str, str], set[str]] = {}
    for e in statuses:
        if e.arch == "src" and e.version_release is not None:
            key = (e.stream, e.epoch or "0", e.version_release)
            sources.setdefault(key, set()).add(e.name)
    found: set[str] = set()
    for e in own:
        names = sources.get(
            (e.stream, e.epoch or "0", e.version_release or ""), set()
        )
        if not names:
            # A row with no `.src` partner could belong to another
            # component, so the whole match is unsafe (V1B-D30).
            return None, enums.LifecycleReason.NO_SOURCE_MATCH
        if len(names) > 1:
            return None, enums.LifecycleReason.SOURCE_AMBIGUOUS
        found |= names
    if len(found) > 1:
        return None, enums.LifecycleReason.SOURCE_AMBIGUOUS
    source = next(iter(found))
    # The VEX has no binary-to-source link, so a `.src` row of an unrelated
    # component with the same release could be taken by mistake. Accept a
    # source only when the binary is named after it (`openssl` for
    # `openssl-libs`); a false UNKNOWN is the safe side (V1B-D8, V1B-D30).
    if facts.package != source and not (facts.package or "").startswith(
        f"{source}-"
    ):
        return None, enums.LifecycleReason.NO_SOURCE_MATCH
    return source, None


def _component_groups(
    source: str, statuses: Sequence[records.VexPackageStatus]
) -> dict[int, dict[int | None, list[records.VexPackageStatus]]]:
    """Groups the bare component rows of a source by major and minor."""
    groups: dict[int, dict[int | None, list[records.VexPackageStatus]]] = {}
    for entry in statuses:
        if (
            entry.name == source
            and entry.version_release is None
            and entry.arch in (None, "src")
        ):
            key = _stream(entry.stream)
            if key is not None:
                groups.setdefault(key[0], {}).setdefault(key[1], []).append(
                    entry
                )
    return groups


def _evr(entry: records.VexPackageStatus) -> nevra.Evr | None:
    if entry.version_release is None:
        return None
    try:
        return nevra.parse_evr(f"{entry.epoch or 0}:{entry.version_release}")
    except ValueError:
        return None


def _newest_fix(entries: Sequence[records.VexPackageStatus]) -> int:
    """Index of the entry with the newest fixed version (`-1` if none)."""

    def compare(left: int, right: int) -> int:
        first, second = _evr(entries[left]), _evr(entries[right])
        if first is None or second is None:
            return (first is not None) - (second is not None)
        return rpm_version.compare_evr(first, second)

    ranked = sorted(range(len(entries)), key=functools.cmp_to_key(compare))
    return ranked[-1] if ranked else -1


def _pick(
    entries: Sequence[records.VexPackageStatus],
) -> records.VexPackageStatus:
    """Picks one entry for a stream (see `_STATUS_ORDER`).

    Among fixed entries the newest fix wins, which can only over-report a
    patch (design 5.3).
    """
    for status in _STATUS_ORDER:
        same = [e for e in entries if e.status == status]
        if same:
            return same[_newest_fix(same)]
    return entries[0]


def _choose_minor(
    minors: Sequence[int | None],
    installed: int | None,
    extended: Collection[int] = (),
) -> int | None:
    """Chooses the stream for the installed minor (V1B-D8).

    The lowest `MAIN` minor at or above the installed one, else the highest.
    A host below a `MAIN.EUS` minor and a plain `MAIN` one takes the plain
    one, so it is not shown a fix only extended support ships (owner,
    2026-12-13); a host on the `MAIN.EUS` minor itself, or with no
    plain `MAIN` above it (RHEL 8.10), keeps it. With no installed minor,
    the highest. If there are no `MAIN` streams, the product-level entry
    (None).

    Args:
        minors: The minors of the major's streams; None is the product row.
        installed: The host's minor release, from the dist tag, if known.
        extended: The minors whose stream is `MAIN.EUS`.

    Returns:
        The chosen minor, or None for the product-level entry.
    """
    mains = sorted(m for m in minors if m is not None)
    if not mains:
        return None
    if installed is not None:
        above = [m for m in mains if m >= installed]
        if above:
            if above[0] == installed:
                return above[0]
            plain = [m for m in above if m not in extended]
            return plain[0] if plain else above[0]
    return mains[-1]


def _extended(
    by_minor: Mapping[int | None, Sequence[records.VexPackageStatus]],
) -> frozenset[int]:
    """Returns the minors whose entries all come from `MAIN.EUS` streams."""
    return frozenset(
        minor
        for minor, entries in by_minor.items()
        if minor is not None
        and all(_MAIN_EUS.search(e.stream) for e in entries)
    )


def _result(
    case: _Case,
    state: enums.LifecycleState,
    reason: enums.LifecycleReason,
    *,
    upgrade_target: str | None = None,
    unsupported_component_flag: bool = False,
    fixed_version: str | None = None,
    assumed_epoch: str | None = None,
) -> Result:
    return Result(
        state,
        reason,
        upgrade_target=upgrade_target,
        asset_eol_warning=case.eol,
        unsupported_component_flag=unsupported_component_flag,
        fixed_version=fixed_version,
        approximate=case.facts.os.is_derivative_approx,
        via_source=case.source,
        assumed_epoch=assumed_epoch,
    )


def _unknown(
    case: _Case,
    reason: enums.LifecycleReason,
    *,
    unsupported_component_flag: bool = False,
) -> Result:
    return _result(
        case,
        enums.LifecycleState.UNKNOWN,
        reason,
        unsupported_component_flag=unsupported_component_flag,
    )


def _fixed(case: _Case, entry: records.VexPackageStatus) -> Result:
    """Compares the installed version with the Red Hat fix."""
    fix = _evr(entry)
    if fix is None:
        return _unknown(case, enums.LifecycleReason.UNUSABLE_STATUS)
    installed = case.installed.evr
    assumed = None
    if not case.installed.has_epoch:
        # The scanner usually omits the epoch; assume the fix's, and say so.
        installed = dataclasses.replace(installed, epoch=fix.epoch)
        assumed = str(fix.epoch)
    text = f"{entry.epoch or 0}:{entry.version_release}"
    if rpm_version.compare_evr(installed, fix) >= 0:
        return _result(
            case,
            enums.LifecycleState.SCANNER_FALSE_POSITIVE,
            enums.LifecycleReason.FIXED_INSTALLED,
            fixed_version=text,
            assumed_epoch=assumed,
        )
    return _result(
        case,
        enums.LifecycleState.PATCH_AVAILABLE,
        enums.LifecycleReason.FIX_AVAILABLE,
        fixed_version=text,
        assumed_epoch=assumed,
    )


def _no_minor(case: _Case) -> enums.LifecycleReason | None:
    if case.installed.minor is None:
        return enums.LifecycleReason.NO_MINOR
    return None


def _stream_below(case: _Case) -> enums.LifecycleReason | None:
    """A stream below the installed minor says nothing about it (V1B-D8)."""
    installed, stream = case.installed.minor, case.stream_minor
    if installed is not None and stream is not None and stream < installed:
        return enums.LifecycleReason.STREAM_BELOW_MINOR
    return None


# Checked in order; any reason makes "not affected" unconfirmed.
_NOT_AFFECTED_CHECKS: tuple[
    Callable[[_Case], enums.LifecycleReason | None], ...
] = (_no_minor, _stream_below)


def _not_affected(case: _Case, _: records.VexPackageStatus) -> Result:
    """Not affected needs a known minor and a stream at or above it (V1B-D8)."""
    for check in _NOT_AFFECTED_CHECKS:
        reason = check(case)
        if reason is not None:
            return _unknown(case, reason)
    return _result(
        case,
        enums.LifecycleState.VENDOR_NOT_AFFECTED,
        enums.LifecycleReason.NOT_AFFECTED,
    )


def _unusable(case: _Case, _: records.VexPackageStatus) -> Result:
    return _unknown(case, enums.LifecycleReason.UNUSABLE_STATUS)


def _affected_no_fix(case: _Case, entry: records.VexPackageStatus) -> Result:
    """Affected with no fix: a past-EOL OS has no patch coming, so it gets
    the target-major check; a supported one waits for a fix."""
    if case.eol:
        return _target_check(case, entry)
    return _result(
        case,
        enums.LifecycleState.UPSTREAM_UNPATCHED,
        enums.LifecycleReason.NO_FIX_YET,
    )


def _nearest_target(
    releases: Mapping[str, records.ReleaseSupport],
    major: int,
    today: datetime.date,
) -> int | None:
    """The nearest later release with enough support left, or None."""
    needed = add_months(today, MIN_SUPPORT_MONTHS)
    found = [
        int(r.cycle)
        for r in releases.values()
        if r.cycle.isdigit()
        and int(r.cycle) > major
        and r.release_date is not None
        and r.release_date <= today
        and (r.eol is None or r.eol >= needed)
    ]
    return min(found, default=None)


def add_months(day: datetime.date, months: int) -> datetime.date:
    """Adds calendar months, clamping to the end of a shorter month.

    Args:
        day: The starting date.
        months: Whole months to add; not negative.

    Returns:
        The date `months` later, or the last day of that month when it is
        shorter than `day.day`.
    """
    year, month = divmod(day.year * 12 + day.month - 1 + months, 12)
    month += 1
    last = calendar.monthrange(year, month)[1]
    return datetime.date(year, month, min(day.day, last))


# Target-release status -> (state, reason). Anything else gives no record.
_TARGET_OUTCOMES: Mapping[
    enums.VexStatus, tuple[enums.LifecycleState, enums.LifecycleReason]
] = {
    enums.VexStatus.FIXED: (
        enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
        enums.LifecycleReason.UPGRADE_FIXED,
    ),
    enums.VexStatus.KNOWN_NOT_AFFECTED: (
        enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
        enums.LifecycleReason.UPGRADE_NOT_AFFECTED,
    ),
    enums.VexStatus.KNOWN_AFFECTED: (
        enums.LifecycleState.UPSTREAM_UNPATCHED,
        enums.LifecycleReason.TARGET_UNPATCHED,
    ),
}


def _target_check(case: _Case, entry: records.VexPackageStatus) -> Result:
    """Looks for a fix in the nearest supported later release (design 5.3).

    The flag marks Red Hat's "no fix planned" when the target has no record.
    """
    will_not_fix = entry.remediation == enums.VexRemediation.NO_FIX_PLANNED
    target = _nearest_target(case.releases, case.major, case.today)
    if target is None:
        return _unknown(case, enums.LifecycleReason.NO_TARGET)
    by_minor = case.groups.get(target, {})
    minor = _choose_minor(list(by_minor), None)
    outcome = None
    if minor in by_minor:
        outcome = _TARGET_OUTCOMES.get(_pick(by_minor[minor]).status)
    if outcome is None:
        return _unknown(
            case,
            enums.LifecycleReason.NO_TARGET_RECORD,
            unsupported_component_flag=will_not_fix,
        )
    state, reason = outcome
    upgrade = state == enums.LifecycleState.MAJOR_UPGRADE_REQUIRED
    return _result(
        case,
        state,
        reason,
        upgrade_target=f"RHEL {target}" if upgrade else None,
    )


_ANY_REMEDIATION: tuple[enums.VexRemediation | None, ...] = (
    *enums.VexRemediation,
    None,
)
# (VEX status, remediation) -> handler. A pair not listed is unusable, so a
# status the code does not know is never guessed (V1B-D7).
_HANDLERS: Mapping[
    tuple[enums.VexStatus, enums.VexRemediation | None],
    Callable[[_Case, records.VexPackageStatus], Result],
] = {
    **{(enums.VexStatus.FIXED, r): _fixed for r in _ANY_REMEDIATION},
    **{
        (enums.VexStatus.KNOWN_NOT_AFFECTED, r): _not_affected
        for r in _ANY_REMEDIATION
    },
    (enums.VexStatus.KNOWN_AFFECTED, enums.VexRemediation.NO_FIX_PLANNED): (
        _target_check
    ),
    **{
        (enums.VexStatus.KNOWN_AFFECTED, r): _affected_no_fix
        for r in (
            enums.VexRemediation.WORKAROUND,
            enums.VexRemediation.MITIGATION,
            enums.VexRemediation.NONE_AVAILABLE,
            None,
        )
    },
}


def _eol_passed(
    releases: Mapping[str, records.ReleaseSupport],
    major: int,
    today: datetime.date,
) -> bool:
    release = releases.get(str(major))
    return (
        release is not None
        and release.eol is not None
        and (release.eol <= today)
    )


def is_amazon(branch: str | None) -> bool:
    """Says whether an OS branch is Amazon Linux 2 or 2023.

    Args:
        branch: The asset's OS branch, or None.

    Returns:
        True for `amazon-2` and `amazon-2023`.
    """
    return branch is not None and _AMAZON_BRANCH.fullmatch(branch) is not None


def _amazon_unknown(reason: enums.LifecycleReason) -> Result:
    return Result(enums.LifecycleState.UNKNOWN, reason)


def classify_amazon(facts: Facts, amazon: Amazon) -> Result:
    """Decides the lifecycle state of an Amazon Linux RPM finding (V2B-D14).

    Amazon's advisories list the builds that fix a CVE, and nothing else. So
    the states are: `PATCH_AVAILABLE` (installed is below the newest fix),
    `SCANNER_FALSE_POSITIVE` (installed is at or above it), or `UNKNOWN` with
    the reason. A package with no advisory is never "not affected": the file
    saying nothing is not a statement. No upgrade target is offered.

    Args:
        facts: The finding and its asset's OS.
        amazon: The fixes the snapshot lists for the CVE and package.

    Returns:
        The state and reason; the fix compared against, when there is one.
    """
    for gate in (_not_rpm, _no_cve):
        reason = gate(facts, RedHat())
        if reason is not None:
            return _amazon_unknown(reason)
    installed = None
    if facts.installed:
        try:
            installed = nevra.parse_evr(facts.installed)
        except ValueError:
            installed = None
    if installed is None:
        return _amazon_unknown(enums.LifecycleReason.UNREADABLE_VERSION)
    if amazon.missing is not None:
        return _amazon_unknown(amazon.missing)
    if not amazon.fixes:
        return _amazon_unknown(enums.LifecycleReason.AMAZON_NO_ADVISORY)
    same_arch = [
        fix
        for fix in amazon.fixes
        if not facts.arch or fix.arch in (facts.arch, "noarch")
    ]
    if not same_arch:
        return _amazon_unknown(enums.LifecycleReason.AMAZON_OTHER_ARCH)
    fixes = [(nevra.parse_evr(fix.evr), fix.evr) for fix in same_arch]
    newest, text = fixes[0]
    for candidate, candidate_text in fixes[1:]:
        if rpm_version.compare_evr(candidate, newest) > 0:
            newest, text = candidate, candidate_text
    assumed = None
    if not _EXPLICIT_EPOCH.match(facts.installed or ""):
        # The scanner usually omits the epoch; assume the fix's, and say so.
        installed = dataclasses.replace(installed, epoch=newest.epoch)
        assumed = str(newest.epoch)
    if rpm_version.compare_evr(installed, newest) >= 0:
        return Result(
            enums.LifecycleState.SCANNER_FALSE_POSITIVE,
            enums.LifecycleReason.AMAZON_FIXED_INSTALLED,
            fixed_version=text,
            assumed_epoch=assumed,
        )
    return Result(
        enums.LifecycleState.PATCH_AVAILABLE,
        enums.LifecycleReason.AMAZON_FIX_AVAILABLE,
        fixed_version=text,
        assumed_epoch=assumed,
    )


def debian_major(branch: str | None) -> int | None:
    """Reads the Debian major release from an OS branch.

    Args:
        branch: The asset's OS branch, or None.

    Returns:
        12 for `debian-12`; None for any other branch.
    """
    found = _DEBIAN_BRANCH.fullmatch(branch or "")
    return int(found.group(1)) if found else None


def alpine_branch(branch: str | None) -> str | None:
    """Reads the Alpine SecDB branch name from an OS branch.

    Args:
        branch: The asset's OS branch, or None.

    Returns:
        `v3.20` for `alpine-3.20`; None for any other branch.
    """
    found = _ALPINE_BRANCH.fullmatch(branch or "")
    return f"v{found.group(1)}" if found else None


def _distro_unknown(reason: enums.LifecycleReason) -> Result:
    return Result(enums.LifecycleState.UNKNOWN, reason)


@dataclasses.dataclass(frozen=True)
class _Distro:
    """What differs between the Debian and Alpine sources.

    Attributes:
        branch: Recognises the asset's OS branch for this source.
        not_recognised: The reason when the OS is something else.
        compare: The ecosystem's version comparator.
        fixed_installed: The reason when the installed version is at or
            above the fix.
        fix_available: The reason when the fix is newer.
        not_affected: The reason when the source says never affected.
        unusable: The reason when the fix cannot be read.
        not_listed: The reason when the source has no entry.
    """

    branch: re.Pattern[str]
    not_recognised: enums.LifecycleReason
    compare: Callable[[str, str], int]
    fixed_installed: enums.LifecycleReason
    fix_available: enums.LifecycleReason
    not_affected: enums.LifecycleReason
    unusable: enums.LifecycleReason
    not_listed: enums.LifecycleReason


_R = enums.LifecycleReason
_NSWG = re.compile(r"NSWG-ECO-([0-9]{1,6})", re.IGNORECASE)
_DISTROS: Mapping[enums.PackageEcosystem, _Distro] = {
    enums.PackageEcosystem.DEB: _Distro(
        _DEBIAN_BRANCH,
        _R.DEBIAN_OS_NOT_RECOGNISED,
        dpkg_version.compare,
        _R.DEBIAN_FIXED_INSTALLED,
        _R.DEBIAN_FIX_AVAILABLE,
        _R.DEBIAN_NOT_AFFECTED,
        _R.DEBIAN_UNUSABLE,
        _R.DEBIAN_NOT_LISTED,
    ),
    enums.PackageEcosystem.APK: _Distro(
        _ALPINE_BRANCH,
        _R.ALPINE_OS_NOT_RECOGNISED,
        apk_version.compare,
        _R.ALPINE_FIXED_INSTALLED,
        _R.ALPINE_FIX_AVAILABLE,
        _R.ALPINE_NOT_AFFECTED,
        _R.ALPINE_UNUSABLE,
        _R.ALPINE_NOT_LISTED,
    ),
}
_NEVER_AFFECTED = "0"
"""The fixed version both trackers use for "this release was never
affected"."""


def distro_package(facts: Facts) -> str | None:
    """The name a Debian or Alpine source lists the finding under.

    Args:
        facts: The finding.

    Returns:
        The source package when the scanner gave one with its version, else
        the package's own name (which matches only when the binary is named
        like its source). The binary name is never tried as well as a known
        source: it could only hit a different source of that name.
    """
    if facts.source and facts.source_version:
        return facts.source
    return facts.package


def _compared(facts: Facts) -> str:
    """The version compared with a fix: the source's, when it is known.

    A Debian or Alpine fix is a source version, and a binary's own version
    can differ from its source's (`gcc` 4:12.2.0-3 from `gcc-defaults`
    1.203), so the binary's version is used only with no source.

    Args:
        facts: The finding.

    Returns:
        The source version when the source is known, else the installed
        version, else an empty string (which no comparator reads).
    """
    if facts.source and facts.source_version:
        return facts.source_version
    return facts.installed or ""


def _via(facts: Facts, result: Result) -> Result:
    """Names the source component a result was matched through, if any.

    Args:
        facts: The finding.
        result: The result reached through `distro_package(facts)`.

    Returns:
        The result with `via_source` set when that name is not the
        binary's own, else the result unchanged.
    """
    name = distro_package(facts)
    if name and name != facts.package:
        return dataclasses.replace(result, via_source=name)
    return result


def _distro_gate(facts: Facts, distro: _Distro) -> enums.LifecycleReason | None:
    """Checks what every Debian or Alpine finding needs, in order.

    A CVE, an OS branch of this source's distribution, and a version the
    ecosystem's comparator can read (the source's, when it is known).
    """
    if not facts.cve_id:
        return enums.LifecycleReason.NO_CVE
    if not distro.branch.fullmatch(facts.os.branch or ""):
        if (facts.os.operating_system or "").strip():
            return distro.not_recognised
        return enums.LifecycleReason.NO_OS_BRANCH
    try:
        distro.compare(_compared(facts), _compared(facts))
    except versions.InvalidVersionError:
        return enums.LifecycleReason.UNREADABLE_VERSION
    return None


def _against_fix(facts: Facts, distro: _Distro, fix: str) -> Result:
    """Compares the installed version with one fixed version."""
    try:
        order = distro.compare(_compared(facts), fix)
    except versions.InvalidVersionError:
        return _distro_unknown(distro.unusable)
    if order >= 0:
        return Result(
            enums.LifecycleState.SCANNER_FALSE_POSITIVE,
            distro.fixed_installed,
            fixed_version=fix,
        )
    return Result(
        enums.LifecycleState.PATCH_AVAILABLE,
        distro.fix_available,
        fixed_version=fix,
    )


def _never_affected(distro: _Distro) -> Result:
    # The source is the installed release's own data, never a lower stream,
    # so the stream rule of V2B-D5 (f) holds (V2B-D17).
    return Result(enums.LifecycleState.VENDOR_NOT_AFFECTED, distro.not_affected)


def _debian_resolved(
    facts: Facts, distro: _Distro, statement: DebianStatement
) -> Result:
    fixed = statement.fixed_version
    if fixed is None:
        return _distro_unknown(distro.unusable)
    if fixed == _NEVER_AFFECTED:
        return _never_affected(distro)
    return _against_fix(facts, distro, fixed)


# Urgency of an open entry -> reason. Any other urgency has no fix yet.
_DEBIAN_OPEN_REASONS: Mapping[str | None, enums.LifecycleReason] = {
    "end-of-life": _R.DEBIAN_PACKAGE_EOL,
}


def _debian_open(
    facts: Facts, distro: _Distro, statement: DebianStatement
) -> Result:
    del facts, distro  # the urgency alone decides
    return Result(
        enums.LifecycleState.UPSTREAM_UNPATCHED,
        _DEBIAN_OPEN_REASONS.get(statement.urgency, _R.DEBIAN_NO_FIX),
    )


def _debian_undetermined(
    facts: Facts, distro: _Distro, statement: DebianStatement
) -> Result:
    del facts, distro, statement  # nothing to compare yet
    return _distro_unknown(_R.DEBIAN_UNDETERMINED)


# Tracker status -> handler. A status not listed is unusable, never guessed.
_DEBIAN_HANDLERS: Mapping[
    str, Callable[[Facts, _Distro, DebianStatement], Result]
] = {
    "resolved": _debian_resolved,
    "open": _debian_open,
    "undetermined": _debian_undetermined,
}


def classify_debian(facts: Facts, debian: Debian) -> Result:
    """Decides the lifecycle state of a `deb` finding (V2B-D17).

    Args:
        facts: The finding and its asset's OS.
        debian: The tracker's entry for its package, CVE and release.

    Returns:
        `PATCH_AVAILABLE` or `SCANNER_FALSE_POSITIVE` against the fix,
        `VENDOR_NOT_AFFECTED` when the release was never affected,
        `UPSTREAM_UNPATCHED` for an open entry, or `UNKNOWN` with the reason.
    """
    distro = _DISTROS[enums.PackageEcosystem.DEB]
    reason = _distro_gate(facts, distro) or debian.missing
    if reason is not None:
        return _distro_unknown(reason)
    if debian.old_fixes is not None:
        return _past_eol(
            debian.support, _via(facts, _debian_old(facts, distro, debian))
        )
    statement = debian.statement
    if not distro_package(facts) or statement is None:
        return _via(facts, _distro_unknown(distro.not_listed))
    handler = _DEBIAN_HANDLERS.get(statement.status)
    if handler is None:
        return _via(facts, _distro_unknown(distro.unusable))
    return _via(facts, handler(facts, distro, statement))


def _debian_old(facts: Facts, distro: _Distro, debian: Debian) -> Result:
    """Debian 9 to 11: DSA or DLA, the CVE list, `sid`, then the target.

    A fix for the installed release decides as the tracker's would: first
    from OSV's DSA and DLA records (V4-D70), then from the tracker's CVE
    list, whose `<not-affected>` for the release is `VENDOR_NOT_AFFECTED`
    (V4-D76). With none, `sid` saying no release was ever affected, or a
    `sid` fix at or below the installed version, decides as the benchmark
    labels do (V4-D70). "Never affected" is not taken when a DSA or DLA
    fixes the CVE on another release: the code may have been only in a
    backport (V4-D74). Otherwise a release past free support gets the
    target check (V4-D72).
    """
    if not distro_package(facts):
        return _distro_unknown(distro.not_listed)
    newest = _debian_newest(debian.old_fixes or ())
    if debian.old_fixes and newest is None:
        return _distro_unknown(distro.unusable)
    if newest is not None:
        return _debian_resolved(
            facts, distro, DebianStatement("resolved", newest)
        )
    listed = _debian_newest(debian.list_fixes or ())
    if debian.list_fixes and listed is None:
        return _distro_unknown(distro.unusable)
    if listed is not None:
        return _debian_resolved(
            facts, distro, DebianStatement("resolved", listed)
        )
    if debian.list_not_affected:
        return Result(
            enums.LifecycleState.VENDOR_NOT_AFFECTED,
            _R.DEBIAN_RELEASE_NOT_AFFECTED,
        )
    sid = debian.sid
    if sid is not None and sid.status == "resolved" and sid.fixed_version:
        if sid.fixed_version == _NEVER_AFFECTED and debian.fixed_elsewhere:
            return _distro_unknown(_R.DEBIAN_SID_BACKPORT)
        if sid.fixed_version == _NEVER_AFFECTED:
            return Result(
                enums.LifecycleState.VENDOR_NOT_AFFECTED,
                _R.DEBIAN_SID_NOT_AFFECTED,
            )
        try:
            order = distro.compare(_compared(facts), sid.fixed_version)
        except versions.InvalidVersionError:
            order = -1
        if order >= 0:
            return Result(
                enums.LifecycleState.SCANNER_FALSE_POSITIVE,
                _R.DEBIAN_SID_FIXED_INSTALLED,
                fixed_version=sid.fixed_version,
            )
    if debian.support is not None and debian.support.free_ended:
        return _debian_target(debian)
    if debian.list_fixes is None:
        return _distro_unknown(_R.DEBIAN_LIST_NOT_DOWNLOADED)
    return _distro_unknown(_R.DEBIAN_OLD_NOT_LISTED)


def _debian_newest(fixes: Sequence[str]) -> str | None:
    """The newest fixed version, or None when there is none or one is
    unreadable (it could be the newest)."""
    try:
        return max(fixes, key=functools.cmp_to_key(dpkg_version.compare))
    except (ValueError, versions.InvalidVersionError):
        return None


def _debian_target(debian: Debian) -> Result:
    """The target-major check for Debian 9 to 11 past free LTS (V4-D72)."""
    support = debian.support
    if support is None or support.target is None:
        return _distro_unknown(_R.NO_TARGET)
    if not debian.target_covered:
        return _distro_unknown(_R.DEBIAN_TARGET_NOT_COVERED)
    target = debian.target
    upgrade = f"Debian {support.target}"
    if target is not None and target.status == "resolved":
        if target.fixed_version == _NEVER_AFFECTED:
            return Result(
                enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
                _R.UPGRADE_NOT_AFFECTED,
                upgrade_target=upgrade,
            )
        if target.fixed_version:
            return Result(
                enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
                _R.UPGRADE_FIXED,
                upgrade_target=upgrade,
            )
    if target is not None and target.status == "open":
        return Result(
            enums.LifecycleState.UPSTREAM_UNPATCHED, _R.TARGET_UNPATCHED
        )
    return _distro_unknown(_R.DEBIAN_TARGET_NOT_LISTED)


def is_ubuntu(branch: str | None) -> bool:
    """Says whether an OS branch is an Ubuntu release.

    Args:
        branch: The asset's OS branch, or None.

    Returns:
        True for `ubuntu-22.04` and the like.
    """
    return _UBUNTU_BRANCH.fullmatch(branch or "") is not None


def ubuntu_release(branch: str | None) -> str | None:
    """Reads the Ubuntu release from an OS branch.

    Args:
        branch: The asset's OS branch, or None.

    Returns:
        The release for any `ubuntu-YY.MM` branch (`22.04` for
        `ubuntu-22.04`, `24.04` for `ubuntu-24.04`), whether or not it is one
        read; None for any other branch.
    """
    found = _UBUNTU_BRANCH.fullmatch(branch or "")
    return found.group(1) if found else None


def _ubuntu_newest(
    fixes: Sequence[UbuntuStatement],
) -> UbuntuStatement | None:
    """The newest fix, or None when one cannot be read (it could be newest)."""

    def order(left: UbuntuStatement, right: UbuntuStatement) -> int:
        return dpkg_version.compare(
            left.fixed_version or "", right.fixed_version or ""
        )

    try:
        return max(fixes, key=functools.cmp_to_key(order))
    except versions.InvalidVersionError:
        return None


def classify_ubuntu(facts: Facts, ubuntu: Ubuntu) -> Result:
    """Decides the lifecycle state of a `deb` finding on Ubuntu.

    `_ubuntu_result` reads the release's own data; on a release past its
    free support (V4-D72), a Pro-only fix names the free way out and the
    asset's end-of-life warning is set once all support has ended.

    Args:
        facts: The finding and its asset's OS.
        ubuntu: The release's statements about its binary and CVE.

    Returns:
        As `_ubuntu_result`.
    """
    return _past_eol(
        ubuntu.support, _ubuntu_pro_only(ubuntu, _ubuntu_result(facts, ubuntu))
    )


def _ubuntu_result(facts: Facts, ubuntu: Ubuntu) -> Result:
    """Decides the lifecycle state of a `deb` finding on Ubuntu (V2B-D24).

    The OVAL data names binary packages, so the finding's own name and
    version are compared, never its source's. A newer fix in the release's
    own pocket wins over one only in Ubuntu Pro, but an installed own fix
    is still compared with the Pro fixes, since Pro can ship a later fix
    for the same CVE. Any fix wins over "may need fixing", since that can
    only over-report a patch. With several fixes of one kind, the newest
    is compared. The data never says "not affected",
    so `VENDOR_NOT_AFFECTED` is never given and the stream rule of V2B-D5
    (f) cannot apply.

    Args:
        facts: The finding and its asset's OS.
        ubuntu: The release's statements about its binary and CVE.

    Returns:
        `SCANNER_FALSE_POSITIVE` or `PATCH_AVAILABLE` against the fix,
        `UPSTREAM_UNPATCHED` with no fix, or `UNKNOWN` with the reason. With
        no fix and VEX saying `under_investigation` (Ubuntu's `needs-triage`;
        a `deferred` CVE is read apart and stays unpatched), `UNKNOWN` with
        `UBUNTU_NOT_TRIAGED` (V4-D22).
    """
    if not facts.cve_id:
        return _distro_unknown(_R.NO_CVE)
    if ubuntu.missing is not None:
        return _distro_unknown(ubuntu.missing)
    installed_version = ubuntu.installed or facts.installed or ""
    try:
        dpkg_version.compare(installed_version, installed_version)
    except versions.InvalidVersionError:
        return _distro_unknown(_R.UNREADABLE_VERSION)
    if not ubuntu.statements:
        if ubuntu.support is not None and ubuntu.support.free_ended:
            return _ubuntu_target(ubuntu)
        return _distro_unknown(_R.UBUNTU_NOT_LISTED)
    installed: Result | None = None
    for needs_pro, newer in _UBUNTU_FIX_KINDS:
        fixes = [
            s
            for s in ubuntu.statements
            if s.fixed_version and s.needs_pro == needs_pro
        ]
        if not fixes:
            continue
        result = _ubuntu_against(installed_version, fixes, newer)
        if result.reason is not _R.UBUNTU_FIXED_INSTALLED:
            return result
        installed = installed or result
    if installed is not None:
        return installed
    if ubuntu.triage == _UBUNTU_UNDER_INVESTIGATION:
        return _distro_unknown(_R.UBUNTU_NOT_TRIAGED)
    if ubuntu.support is not None and ubuntu.support.free_ended:
        return _ubuntu_target(ubuntu)
    return Result(enums.LifecycleState.UPSTREAM_UNPATCHED, _R.UBUNTU_NO_FIX)


def _ubuntu_free_fix(statements: Sequence[UbuntuStatement] | None) -> bool:
    """Whether a release's own pocket has a fix (no Ubuntu Pro needed)."""
    return any(s.fixed_version and not s.needs_pro for s in statements or ())


def _ubuntu_target(ubuntu: Ubuntu) -> Result:
    """The target-major check for a release past free support (V4-D72).

    Only a fix in the target's own pocket counts, as the way out for a team
    without Ubuntu Pro. The OVAL data never says "not affected", so a
    target that does not list the package is `UNKNOWN`.
    """
    support = ubuntu.support
    if support is None or support.target is None:
        return _distro_unknown(_R.NO_TARGET)
    if ubuntu.target_statements is None:
        return _distro_unknown(_R.UBUNTU_TARGET_NOT_READ)
    if _ubuntu_free_fix(ubuntu.target_statements):
        return Result(
            enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
            _R.UPGRADE_FIXED,
            upgrade_target=f"Ubuntu {support.target}",
        )
    if ubuntu.target_statements:
        return Result(
            enums.LifecycleState.UPSTREAM_UNPATCHED, _R.TARGET_UNPATCHED
        )
    return _distro_unknown(_R.UBUNTU_TARGET_NOT_LISTED)


def _ubuntu_pro_only(ubuntu: Ubuntu, result: Result) -> Result:
    """Names the free way out of a fix only Ubuntu Pro has (V4-D71, V4-D72).

    On a release past free support, a Pro-only fix stays `PATCH_AVAILABLE`
    (owner, 2026-12-23), and when the target release's own pocket is fixed
    the reason and `upgrade_target` say so, for a team without Pro.
    """
    support = ubuntu.support
    if (
        result.reason is not _R.UBUNTU_FIX_IN_PRO
        or support is None
        or not support.free_ended
        or support.target is None
        or not _ubuntu_free_fix(ubuntu.target_statements)
    ):
        return result
    return dataclasses.replace(
        result,
        reason=_R.UBUNTU_FIX_IN_PRO_ELSE_UPGRADE,
        upgrade_target=f"Ubuntu {support.target}",
    )


def _ubuntu_against(
    installed: str,
    fixes: Sequence[UbuntuStatement],
    newer: enums.LifecycleReason,
) -> Result:
    """Compares the installed version with the newest of some fixes."""
    newest = _ubuntu_newest(fixes)
    if newest is None or newest.fixed_version is None:
        return _distro_unknown(_R.UBUNTU_UNUSABLE)
    fix = newest.fixed_version
    try:
        order = dpkg_version.compare(installed, fix)
    except versions.InvalidVersionError:
        return _distro_unknown(_R.UBUNTU_UNUSABLE)
    if order >= 0:
        return Result(
            enums.LifecycleState.SCANNER_FALSE_POSITIVE,
            _R.UBUNTU_FIXED_INSTALLED,
            fixed_version=fix,
        )
    return Result(
        enums.LifecycleState.PATCH_AVAILABLE, newer, fixed_version=fix
    )


# Which fixes are compared, in order, and the reason when the fix is newer:
# the release's own pocket first, then Ubuntu Pro (ESM) only.
_UBUNTU_FIX_KINDS: Sequence[tuple[bool, enums.LifecycleReason]] = (
    (False, _R.UBUNTU_FIX_AVAILABLE),
    (True, _R.UBUNTU_FIX_IN_PRO),
)
# The OpenVEX status Canonical gives `needs-triage`.
_UBUNTU_UNDER_INVESTIGATION = "under_investigation"


def classify_alpine(facts: Facts, alpine: Alpine) -> Result:
    """Decides the lifecycle state of an `apk` finding (V2B-D17).

    SecDB lists fixes only. With several fixes for one CVE the newest is
    compared; a fix wins over "never affected" when both are listed, since
    that can only over-report a patch. Any unreadable fix makes the result
    `UNKNOWN`, because it could be the newest.

    Args:
        facts: The finding and its asset's OS.
        alpine: The fixed versions for its package, CVE and branch.

    Returns:
        The state and reason, and the fix compared against.
    """
    distro = _DISTROS[enums.PackageEcosystem.APK]
    reason = _distro_gate(facts, distro) or alpine.missing
    if reason is not None:
        return _distro_unknown(reason)
    if not distro_package(facts):
        return _distro_unknown(distro.not_listed)
    if not alpine.fixed:
        if alpine.support is not None and alpine.support.free_ended:
            return _past_eol(
                alpine.support, _via(facts, _alpine_target(alpine))
            )
        return _via(facts, _distro_unknown(distro.not_listed))
    fixes = [fix for fix in alpine.fixed if fix != _NEVER_AFFECTED]
    if not fixes:
        return _past_eol(alpine.support, _via(facts, _never_affected(distro)))
    if not all(apk_version.validate(fix) for fix in fixes):
        return _via(facts, _distro_unknown(distro.unusable))
    newest = max(fixes, key=functools.cmp_to_key(apk_version.compare))
    return _past_eol(
        alpine.support, _via(facts, _against_fix(facts, distro, newest))
    )


def _past_eol(support: OsSupport | None, result: Result) -> Result:
    """Marks a result whose release is past all its support (design 5.3)."""
    if support is not None and support.all_ended:
        return dataclasses.replace(result, asset_eol_warning=True)
    return result


def _alpine_target(alpine: Alpine) -> Result:
    """The target-major check for a past-support branch (V4-D72).

    SecDB lists fixes only, so a target branch with no entry is `UNKNOWN`,
    never `UPSTREAM_UNPATCHED`.
    """
    support = alpine.support
    if support is None or support.target is None:
        return _distro_unknown(_R.NO_TARGET)
    if alpine.target_fixed is None:
        return _distro_unknown(_R.ALPINE_TARGET_NOT_PUBLISHED)
    if not alpine.target_fixed:
        return _distro_unknown(_R.ALPINE_TARGET_NOT_LISTED)
    never = all(fix == _NEVER_AFFECTED for fix in alpine.target_fixed)
    return Result(
        enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
        _R.UPGRADE_NOT_AFFECTED if never else _R.UPGRADE_FIXED,
        upgrade_target=f"Alpine {support.target}",
    )


# The OSV ecosystems and the reason when that ecosystem's snapshot is missing.
OSV_NOT_DOWNLOADED: Mapping[enums.PackageEcosystem, enums.LifecycleReason] = {
    enums.PackageEcosystem.PYPI: _R.OSV_NOT_DOWNLOADED_PYPI,
    enums.PackageEcosystem.NPM: _R.OSV_NOT_DOWNLOADED_NPM,
    enums.PackageEcosystem.MAVEN: _R.OSV_NOT_DOWNLOADED_MAVEN,
    enums.PackageEcosystem.GO: _R.OSV_NOT_DOWNLOADED_GO,
    enums.PackageEcosystem.CARGO: _R.OSV_NOT_DOWNLOADED_CARGO,
    enums.PackageEcosystem.RUBYGEMS: _R.OSV_NOT_DOWNLOADED_RUBYGEMS,
}

_S = enums.LifecycleState
_E_RPM = enums.PackageEcosystem.RPM
# What the OSV data says -> the state and reason (V2B-D19).
_OSV_OUTCOMES: Mapping[
    osv.Outcome, tuple[enums.LifecycleState, enums.LifecycleReason]
] = {
    osv.Outcome.NOT_IN_RANGE: (_S.SCANNER_FALSE_POSITIVE, _R.OSV_NOT_IN_RANGE),
    osv.Outcome.PAST_KNOWN_END: (_S.UNKNOWN, _R.OSV_PAST_KNOWN_END),
    osv.Outcome.FIX_SAME_MAJOR: (_S.PATCH_AVAILABLE, _R.OSV_FIX_AVAILABLE),
    osv.Outcome.FIX_LATER_MAJOR: (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_LATER_MAJOR,
    ),
    osv.Outcome.NO_FIX: (_S.UPSTREAM_UNPATCHED, _R.OSV_NO_FIX),
    osv.Outcome.UNUSABLE: (_S.UNKNOWN, _R.OSV_UNUSABLE),
    osv.Outcome.NO_RANGE: (_S.UNKNOWN, _R.OSV_NO_RANGE),
}


def _classify_osv(facts: Facts, data: Osv) -> Result:
    """Decides the lifecycle state of a language-package finding (V2B-D19).

    Args:
        facts: The finding; its ecosystem is one of `OSV_NOT_DOWNLOADED`.
        data: The advisories of its package, or why there are none.

    Returns:
        `PATCH_AVAILABLE` with the lowest fix on the installed branch (the
        major release, or the minor below 1.0),
        `MAJOR_UPGRADE_REQUIRED` with the lowest fix on a later one,
        `UPSTREAM_UNPATCHED` with none, `SCANNER_FALSE_POSITIVE` when no
        advisory holds the installed version, or `UNKNOWN` with the reason.
        A fix is carried as `fixed_version` (same branch) or
        `upgrade_target` (later branch), with the evidence.
    """
    ecosystem = facts.ecosystem
    if ecosystem is None or ecosystem not in OSV_NOT_DOWNLOADED:
        return _distro_unknown(_R.NOT_RPM)  # unreachable from `classify`
    advisory_id = facts.advisory_id or facts.cve_id
    if not advisory_id:
        return _distro_unknown(_R.NO_CVE)
    if not facts.installed or not osv.readable(ecosystem, facts.installed):
        return _distro_unknown(_R.UNREADABLE_VERSION)
    if data.missing is not None:
        return _distro_unknown(data.missing)
    advisories = osv.matching(data.advisories, advisory_id)
    matched_by = None
    nswg = _NSWG.fullmatch(advisory_id)
    if not advisories and nswg and ecosystem == enums.PackageEcosystem.NPM:
        advisories, matched_by = _nswg_match(
            facts, facts.installed, int(nswg.group(1)), data
        )
    if not facts.package or not advisories:
        return _distro_unknown(
            _R.NSWG_NOT_MATCHED if nswg else _R.OSV_NOT_LISTED
        )
    found = osv.assess(
        ecosystem,
        facts.installed,
        advisories,
        data.published.versions if data.published is not None else None,
        data.published.withdrawn if data.published is not None else frozenset(),
    )
    state, reason = _OSV_OUTCOMES[found.outcome]
    later = found.outcome == osv.Outcome.FIX_LATER_MAJOR
    if later and (found.unpublished or found.published_only):
        reason = _R.OSV_PUBLISHED_LATER_MAJOR  # V4-D3, V4-D4
    elif found.open_ended:
        reason = _R.OSV_NO_FIX_KNOWN  # V4-D4
    elif reason == _R.OSV_NO_FIX and osv.KNOWN_END_TEXT in found.evidence:
        # The range ends only at GitHub's estimate (V4-D80).
        reason = _R.OSV_NO_FIX_KNOWN_END
    elif reason == _R.OSV_NO_FIX and osv.LISTED_TEXT in found.evidence:
        # Listed by name: nothing says later versions are not affected.
        reason = _R.OSV_NO_FIX_LISTED
    evidence = found.evidence
    if matched_by is not None:
        evidence += f", {advisory_id} matched by package and {matched_by}"
    result = Result(
        state,
        reason,
        upgrade_target=found.fix if later else None,
        fixed_version=None if later else found.fix,
        evidence=evidence or None,
    )
    if found.fix is None:
        return result
    result = _with_ceiling(
        result,
        ceiling.compute(
            ecosystem,
            facts.installed,
            found.fix,
            data.published,
            data.published_missing,
        ),
    )
    result = _with_node_ended(result, data)
    result = _with_floors(result, ecosystem, facts.installed, found.fix, data)
    result = _with_peers(result, ecosystem, found.fix, data)
    result = _with_known_breaks(result, facts, found.fix)
    result = _with_dependents(result, facts, found.fix, data)
    if found.way_out is None:
        return result
    # The owner, 2026-12-14: "There should be a path out of a deprecated
    # release line." A warning only: the fix and lifecycle stand.
    warning = (
        f"fix {found.fix} is deprecated in the registry; first release"
        f" that is not and also fixes this: {found.way_out}"
    )
    return dataclasses.replace(
        result,
        upgrade_warnings=(*result.upgrade_warnings, warning),
        ceiling_note=f"{result.ceiling_note}, warning: {warning}",
    )


def _with_floors(
    result: Result,
    ecosystem: enums.PackageEcosystem,
    installed: str,
    fix: str,
    data: Osv,
) -> Result:
    """Adds the runtime warning of a floor-only registry (V4-D18).

    Args:
        result: The Stage 1 result, with its ceiling.
        ecosystem: The finding's ecosystem.
        installed: The installed version.
        fix: The fix chosen.
        data: What was read for the finding.

    Returns:
        The result with the warning, and a count of requirements that could
        not be read, in the ceiling note; unchanged when there is no floor
        data. The state, the fix and the class never change (UE-D4).
    """
    if data.floors is None:
        return result
    warned = upgrade_warnings.runtime_warnings(
        ecosystem,
        installed,
        fix,
        data.floors.versions,
        data.floors.runtime,
    )
    note = "".join(f", warning: {reason}" for reason in warned.reasons)
    if warned.unreadable:
        plural = "s" if warned.unreadable > 1 else ""
        note += f", {warned.unreadable} runtime requirement{plural} unreadable"
    if not note:
        return result
    return dataclasses.replace(
        result,
        upgrade_warnings=(*result.upgrade_warnings, *warned.reasons),
        ceiling_note=f"{result.ceiling_note}{note}",
    )


def _with_node_ended(result: Result, data: Osv) -> Result:
    """Says when an `engines.node` warning's installed line has ended.

    Args:
        result: The Stage 1 result, with the ceiling's warnings.
        data: What was read for the finding, with the ended Node.js lines.

    Returns:
        The result with each `engines.node` warning (and its part of the
        ceiling note) followed by `(Node.js 14 ended 2023-04-30)` when the
        installed version's floor is on an ended line; unchanged
        otherwise (V4-D25). A warning only (UE-D4).
    """
    if not data.node_ended or not result.upgrade_warnings:
        return result
    note = result.ceiling_note or ""
    warnings = []
    for reason in result.upgrade_warnings:
        noted = upgrade_warnings.with_node_end(reason, data.node_ended)
        if noted != reason:
            note = note.replace(f"warning: {reason}", f"warning: {noted}", 1)
        warnings.append(noted)
    return dataclasses.replace(
        result,
        upgrade_warnings=tuple(warnings),
        ceiling_note=note if result.ceiling_note is not None else None,
    )


def _with_known_breaks(result: Result, facts: Facts, fix: str) -> Result:
    """Adds a shipped known break the fix crosses (V4-D26).

    Args:
        result: The Stage 1 result.
        facts: The finding, for its ecosystem, name and installed version.
        fix: The fix chosen.

    Returns:
        The result with the known break's warning beside the class; it is
        unchanged when none is crossed. A warning only (UE-D4).
    """
    reasons = upgrade_warnings.known_breaks(
        facts.ecosystem, facts.package, facts.installed, fix
    )
    if not reasons:
        return result
    note = "".join(f", warning: {reason}" for reason in reasons)
    return dataclasses.replace(
        result,
        upgrade_warnings=(*result.upgrade_warnings, *reasons),
        ceiling_note=f"{result.ceiling_note}{note}",
    )


def _with_peers(
    result: Result,
    ecosystem: enums.PackageEcosystem,
    fix: str,
    data: Osv,
) -> Result:
    """Adds the npm peer warning (V4-D14).

    Args:
        result: The Stage 1 result.
        ecosystem: The finding's ecosystem; only npm is checked.
        fix: The fix chosen.
        data: What was read for the finding, with the registry's peer
            ranges and the packages installed beside it.

    Returns:
        The result with one warning per installed peer that the fix's
        `peerDependencies` need newer; unchanged otherwise. The state, the
        fix and the class never change (UE-D4).
    """
    published = data.published
    if (
        ecosystem != enums.PackageEcosystem.NPM
        or published is None
        or not published.peers
        or not data.installed
    ):
        return result
    reasons = upgrade_warnings.peer_warnings(
        fix, published.versions, published.peers, data.installed
    )
    if not reasons:
        return result
    note = "".join(f", warning: {reason}" for reason in reasons)
    return dataclasses.replace(
        result,
        upgrade_warnings=(*result.upgrade_warnings, *reasons),
        ceiling_note=f"{result.ceiling_note}{note}",
    )


def _with_dependents(
    result: Result, facts: Facts, fix: str, data: Osv
) -> Result:
    """Adds the dependents' peer warning.

    Args:
        result: The Stage 1 result.
        facts: The finding, for its package and installed version.
        fix: The fix chosen.
        data: What was read for the finding, with its dependents' peer
            ranges.

    Returns:
        The result with one warning per dependent whose peer range holds
        the installed version but not the fix; unchanged otherwise. A
        warning only (UE-D4).
    """
    if (
        not data.dependent_peers
        or facts.ecosystem != enums.PackageEcosystem.NPM
        or not facts.package
        or not facts.installed
    ):
        return result
    reasons = upgrade_warnings.dependent_warnings(
        facts.package, facts.installed, fix, data.dependent_peers
    )
    if not reasons:
        return result
    note = "".join(f", warning: {reason}" for reason in reasons)
    return dataclasses.replace(
        result,
        upgrade_warnings=(*result.upgrade_warnings, *reasons),
        ceiling_note=f"{result.ceiling_note}{note}",
    )


def _nswg_match(
    facts: Facts, installed: str, number: int, data: Osv
) -> tuple[list[osv.Advisory], str | None]:
    """Finds the OSV advisories a Node Security WG record stands for.

     The record is matched by its fix when it names one plain fixed version,
    else by its affected span and fixes (V4-D21 c). Either
     needs the finding's package to be the record's own module.

     Args:
         facts: The finding's facts.
         installed: The installed version, already readable.
         number: The record's number (`NSWG-ECO-<number>`).
         data: What was read for the finding.

     Returns:
         The advisories and what they were matched by, such as `fixed version
         0.5.1` or `affected range <=1.0.1`; no advisories and None when the
         record is in neither table, is another package's, or nothing is
         equal.
    """
    ecosystem = enums.PackageEcosystem.NPM
    fix = nswg_fixes.NSWG_FIXES.get(number)
    if fix is not None and fix[0] == facts.package:
        found = osv.matching_fix(ecosystem, data.advisories, installed, fix[1])
        return found, f"fixed version {fix[1]}" if found else None
    span = nswg_spans.NSWG_SPANS.get(number)
    if span is not None and span[0] == facts.package:
        found = osv.matching_span(
            ecosystem, data.advisories, installed, span[1], span[2]
        )
        return found, f"affected range {span[1]}" if found else None
    return [], None


def _ceiling_note(found: ceiling.Ceiling) -> str:
    """The ceiling's part of the rationale (V2B-D22).

    Args:
        found: The computed ceiling.

    Returns:
        `ceiling X, <evidence>`, `ceiling X is still vulnerable, <evidence>`,
        or `ceiling not computed: <why>`; then `, warning: <reason>` for
        each warning beside the class (UE-D4).
    """
    if found.upgrade_ceiling is None:
        why = found.missing or ceiling.Missing.NOT_DOWNLOADED
        way = f", and {found.evidence}" if found.evidence else ""
        return f"ceiling not computed: {why.value}{way}"
    marked = " is still vulnerable" if found.still_vulnerable else ""
    warned = "".join(f", warning: {reason}" for reason in found.warnings)
    return f"ceiling {found.upgrade_ceiling}{marked}, {found.evidence}{warned}"


def _with_ceiling(result: Result, found: ceiling.Ceiling) -> Result:
    """Adds the ceiling to an OSV result that has a fix (V2B-D7).

    A fix on the installed branch that is past every published release on
    it cannot be reached without leaving the branch, so the result becomes
    `MAJOR_UPGRADE_REQUIRED` with its own reason.

    Args:
        result: The Stage 1 result, with a fix.
        found: Its ceiling.

    Returns:
        The result with the ceiling fields and note.
    """
    if (
        found.still_vulnerable
        and result.state == enums.LifecycleState.PATCH_AVAILABLE
    ):
        result = dataclasses.replace(
            result,
            state=enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
            reason=_R.OSV_FIX_NOT_PUBLISHED,
        )
    return dataclasses.replace(
        result,
        min_safe_version=found.min_safe_version,
        upgrade_ceiling=found.upgrade_ceiling,
        upgrade_class=found.upgrade_class,
        ceiling_note=_ceiling_note(found),
        upgrade_warnings=found.warnings,
    )


def with_warning(result: Result, reason: str | None) -> Result:
    """Adds a warning beside a same-branch class (UE-D2, UE-D4).

    Args:
        result: A Stage 1 result.
        reason: The warning, or None.

    Returns:
        The result with the reason added to `upgrade_warnings` and to the
        ceiling note, when the class is `SAME_BRANCH` and there is a
        reason; otherwise the result unchanged. Nothing else changes.
    """
    if reason is None or result.upgrade_class != enums.UpgradeClass.SAME_BRANCH:
        return result
    return dataclasses.replace(
        result,
        upgrade_warnings=(*result.upgrade_warnings, reason),
        ceiling_note=f"{result.ceiling_note}, warning: {reason}",
    )


_SCANNER_SPLIT = re.compile(r"[,;|]")
_REQUIREMENT = re.compile(r"(?:~>|>=|==|=)\s*(\S+)")
"""A fix written as a requirement, `~> 6.1.7.9` or `>= 7.0.8.5` (RubyGems)
or `>=0.5.1` (npm): its version is the fix. `>`, `<`, `^` and the
rest are not read."""
_LINE_START = re.compile(r"v?[0-9]+\.[0-9]+\.0")
"""An `X.Y.0` entry, which a padded list uses for a line's start."""
_LEADING_LINE = re.compile(r"v?([0-9]+)\.([0-9]+)")
_MAX_SCANNER_FIXES = 16
_SCANNER_MAY_DECIDE = frozenset(
    {
        _R.NO_CVE,
        _R.NO_SOURCE_PRODUCT,
        _R.OSV_NOT_LISTED,
        _R.NSWG_NOT_MATCHED,
        _R.OSV_NO_RANGE,
        _R.OSV_UNUSABLE,
        _R.OSV_PAST_KNOWN_END,
        *OSV_NOT_DOWNLOADED.values(),
    }
)
"""The UNKNOWN reasons that mean no vendor or OSV data decided, so the
scanner's fixed versions may (V2B-D29). An OSV "not in range" or "no fix"
did decide, and an unreadable installed version cannot be compared."""


def _scanner_candidates(
    rules: osv.Rules, installed: str, text: str
) -> tuple[list[str], int, int]:
    """Reads the scanner's fixed versions that are above the installed one.

    Args:
        rules: The ecosystem's version rules.
        installed: The installed version, readable by `rules`.
        text: The scanner's list.

    Returns:
        The readable candidates above the installed version, lowest first
        and without repeats, how many could not be read, and how many were
        skipped as release-line starts. A list with two or more `X.Y.0`
        entries is padded with the start of each affected line (Trivy's
        Packagist lists: `5.0.0, 5.1.0, ..., 5.4.46`), so every `X.Y.0`
        entry in it is skipped: one may be a real fix, but none can be
        told from a start, and a start names an affected version.
        Only the first `_MAX_SCANNER_FIXES` remaining entries are read;
        the rest count as unreadable.
    """
    entries = [e.strip() for e in _SCANNER_SPLIT.split(text) if e.strip()]
    starts = [e for e in entries if _LINE_START.fullmatch(e)]
    skipped = 0
    if len(starts) >= 2:
        entries = [e for e in entries if not _LINE_START.fullmatch(e)]
        skipped = len(starts)
    unreadable = max(0, len(entries) - _MAX_SCANNER_FIXES)
    current = rules.prepare(installed)
    found: dict[str, None] = {}
    required = False
    for entry in entries[:_MAX_SCANNER_FIXES]:
        bare = _REQUIREMENT.fullmatch(entry)
        required = required or bare is not None
        try:
            candidate = rules.prepare(bare.group(1) if bare else entry)
            if rules.compare(candidate, current) > 0:
                found.setdefault(candidate, None)
        except versions.InvalidVersionError:
            unreadable += 1
    ordered = sorted(found, key=functools.cmp_to_key(rules.compare))
    if required:
        ordered = _highest_per_line(ordered)
    return ordered, unreadable, skipped


def _highest_per_line(ordered: list[str]) -> list[str]:
    """Keeps the highest of the fixes that share a feature line.

    RubyGems writes one fix as several requirements joined by commas
    (`~> 7.0.8, >= 7.0.8.5` is 7.0.8.5), and the scanner joins separate
    fixes with commas too, so the two cannot be told apart. The highest
    on each line is the safe reading: it never names a version still
    affected.

    Args:
        ordered: Fix versions, lowest first.

    Returns:
        The highest version of each feature line (first two numbers),
        lowest first; a version whose line cannot be read is kept.
    """
    kept: dict[object, str] = {}
    for version in ordered:
        found = _LEADING_LINE.match(version)
        key: object = found.groups() if found else version
        kept[key] = version
    return [v for v in ordered if v in kept.values()]


def _scanner_fallback(facts: Facts, data: Osv | None, result: Result) -> Result:
    """Takes the scanner's fixed versions when nothing else decided (V2B-D29).

    Args:
        facts: The finding.
        data: Its OSV data, for the registry versions of the ceiling.
        result: What vendor and OSV data gave.

    Returns:
        `result` unless it is `UNKNOWN` for a reason in
        `_SCANNER_MAY_DECIDE` and the scanner lists a readable fix above the
        installed version. Then `PATCH_AVAILABLE` with the lowest fix on the
        installed branch, else `MAJOR_UPGRADE_REQUIRED` with the lowest fix
        on a later one, with the ceiling and a note that names the scanner
        and the reason it stands in for.
    """
    rules = osv.rules_for(facts.ecosystem)
    if (
        rules is None
        or facts.ecosystem is None
        or result.state != enums.LifecycleState.UNKNOWN
        or result.reason not in _SCANNER_MAY_DECIDE
        or not facts.scanner_fixes
        or not facts.installed
    ):
        return result
    candidates, unreadable, skipped = _scanner_candidates(
        rules, facts.installed, facts.scanner_fixes
    )
    if not candidates:
        return result
    current = rules.prepare(facts.installed)
    line = osv.line_for(rules, current, candidates)
    try:
        branch = line(current)
        if branch is None:
            return result
        finals = [c for c in candidates if not rules.is_pre_release(c)]
        pool = finals or candidates
        same = [c for c in pool if line(c) == branch]
    except versions.InvalidVersionError:
        return result
    fix = same[0] if same else pool[0]
    note = (
        "scanner fixed versions "
        + ", ".join(candidates)
        + (f" ({unreadable} unreadable skipped)" if unreadable else "")
        + (f" ({skipped} release-line starts skipped)" if skipped else "")
        + f", in place of: {result.reason.value}"
    )
    found = Result(
        _S.PATCH_AVAILABLE if same else _S.MAJOR_UPGRADE_REQUIRED,
        _R.SCANNER_FIX_AVAILABLE if same else _R.SCANNER_FIX_LATER_MAJOR,
        upgrade_target=None if same else fix,
        fixed_version=fix if same else None,
        asset_eol_warning=result.asset_eol_warning,
        approximate=result.approximate,
        scanner_note=note,
        # GitHub's range stays in the reason beside the scanner's fix
        # (V4-D80); the other reasons here have no OSV range to show.
        evidence=(
            result.evidence if result.reason == _R.OSV_PAST_KNOWN_END else None
        ),
    )
    data = data or Osv()
    published = data.published if facts.ecosystem in osv.ECOSYSTEMS else None
    missing = (
        data.published_missing
        if facts.ecosystem in osv.ECOSYSTEMS
        else ceiling.Missing.NO_REGISTRY
    )
    return _with_known_breaks(
        _with_node_ended(
            _with_ceiling(
                found,
                ceiling.compute(
                    facts.ecosystem, facts.installed, fix, published, missing
                ),
            ),
            data,
        ),
        facts,
        fix,
    )


def operating_system(facts: Facts) -> enums.OperatingSystem | None:
    """The OS family whose data decides an OS-package finding (V2B-D27).

    Args:
        facts: The finding and its asset's OS.

    Returns:
        The family for an `rpm`, `deb` or `apk` finding on a release that
        family's data covers the way Stage 1 reads it: a Red Hat family
        branch (Rocky and Alma included), Amazon Linux, Debian, Alpine or
        Ubuntu. None for any other finding, such as a language package or
        an OS that is not recognised, which keeps its own reason.
    """
    branch = facts.os.branch
    ecosystem = facts.ecosystem
    if ecosystem == enums.PackageEcosystem.DEB:
        if is_ubuntu(branch):
            return enums.OperatingSystem.UBUNTU
        if debian_major(branch) is not None:
            return enums.OperatingSystem.DEBIAN
        return None
    if ecosystem == enums.PackageEcosystem.APK:
        return (
            enums.OperatingSystem.ALPINE
            if alpine_branch(branch) is not None
            else None
        )
    if ecosystem != _E_RPM:
        return None
    if is_amazon(branch):
        return enums.OperatingSystem.AMAZON_LINUX
    return enums.OperatingSystem.RHEL if _major(branch) is not None else None


def classify(
    facts: Facts,
    redhat: RedHat,
    releases: Mapping[str, records.ReleaseSupport],
    today: datetime.date,
    amazon: Amazon | None = None,
    debian: Debian | None = None,
    alpine: Alpine | None = None,
    osv_data: Osv | None = None,
    ubuntu: Ubuntu | None = None,
    enabled: Collection[enums.OperatingSystem] | None = None,
) -> Result:
    """Decides the lifecycle state of one finding.

    Args:
        facts: The finding and its asset's OS.
        redhat: The CVE's VEX entries, or why there are none.
        releases: Support dates by major release (endoflife.date).
        today: The run's date, so the engine never reads a clock.
        amazon: The Amazon Linux fixes for the finding. Read only when the
            asset is Amazon Linux 2 or 2023; with none given, such a finding
            is `UNKNOWN`, "Amazon Linux advisories not downloaded".
        debian: The Debian tracker's entry for a `deb` finding. With none
            given, such a finding is `UNKNOWN`, "not downloaded".
        alpine: The Alpine SecDB fixes for an `apk` finding. With none
            given, such a finding is `UNKNOWN`, "not downloaded".
        osv_data: The OSV advisories of a PyPI, npm, Maven, Go or Cargo
            finding's package. With none given, such a finding is
            `UNKNOWN`, "OSV data for <ecosystem> not downloaded".
        ubuntu: Ubuntu's statements for a `deb` finding on an Ubuntu
            release. With none given, such a finding is `UNKNOWN`, "not
            downloaded".
        enabled: The OS families selected with `--operating-system`, or
            None for every family. A finding whose family
            (`operating_system`) is not in it is `UNKNOWN`, "OS family not
            enabled" (V2B-D27).

    Returns:
        The state, the reason, and the flags to record. A missing input
        gives `UNKNOWN` with the reason, never an error. When no vendor or
        OSV data decides, the scanner's own fixed versions may (spec v0.2b
        V2B-D29).
    """
    if enabled is not None:
        family = operating_system(facts)
        if family is not None and family not in enabled:
            return _distro_unknown(_R.OS_FAMILY_NOT_ENABLED)
    result = _classify(
        facts,
        redhat,
        releases,
        today,
        amazon,
        debian,
        alpine,
        osv_data,
        ubuntu,
    )
    return _line_wording(facts, _scanner_fallback(facts, osv_data, result))


# The reasons that say "major" and their words for an installed `0.x`
# version, where a minor is the release line.
_BELOW_ONE_REASONS: Mapping[enums.LifecycleReason, enums.LifecycleReason] = {
    _R.OSV_FIX_AVAILABLE: _R.OSV_FIX_AVAILABLE_BELOW_ONE,
    _R.OSV_FIX_LATER_MAJOR: _R.OSV_FIX_LATER_MINOR,
    _R.OSV_PUBLISHED_LATER_MAJOR: _R.OSV_PUBLISHED_LATER_MINOR,
    _R.SCANNER_FIX_AVAILABLE: _R.SCANNER_FIX_AVAILABLE_BELOW_ONE,
    _R.SCANNER_FIX_LATER_MAJOR: _R.SCANNER_FIX_LATER_MINOR,
}


def _line_wording(facts: Facts, result: Result) -> Result:
    """Words a reason by the installed version's release line.

    Args:
        facts: The finding.
        result: Its decided result.

    Returns:
        The result with a "minor release (below 1.0)" reason when the
        installed version is `0.x`, else unchanged.
    """
    wording = _BELOW_ONE_REASONS.get(result.reason)
    if wording is None or not osv.below_one(facts.ecosystem, facts.installed):
        return result
    return dataclasses.replace(result, reason=wording)


def _classify(
    facts: Facts,
    redhat: RedHat,
    releases: Mapping[str, records.ReleaseSupport],
    today: datetime.date,
    amazon: Amazon | None = None,
    debian: Debian | None = None,
    alpine: Alpine | None = None,
    osv_data: Osv | None = None,
    ubuntu: Ubuntu | None = None,
) -> Result:
    """`classify` before the scanner fallback."""
    if facts.ecosystem == enums.PackageEcosystem.DEB and is_ubuntu(
        facts.os.branch
    ):
        return classify_ubuntu(
            facts, ubuntu or Ubuntu(missing=_R.UBUNTU_NOT_DOWNLOADED)
        )
    if facts.ecosystem == enums.PackageEcosystem.DEB:
        return classify_debian(
            facts, debian or Debian(missing=_R.DEBIAN_NOT_DOWNLOADED)
        )
    if facts.ecosystem == enums.PackageEcosystem.APK:
        return classify_alpine(
            facts, alpine or Alpine(missing=_R.ALPINE_NOT_DOWNLOADED)
        )
    not_downloaded = OSV_NOT_DOWNLOADED.get(facts.ecosystem or _E_RPM)
    if not_downloaded is not None:
        return _classify_osv(facts, osv_data or Osv(missing=not_downloaded))
    if is_amazon(facts.os.branch):
        return classify_amazon(
            facts,
            amazon
            or Amazon(missing=enums.LifecycleReason.AMAZON_NOT_DOWNLOADED),
        )
    major = _major(facts.os.branch)
    eol = major is not None and _eol_passed(releases, major, today)
    approximate = facts.os.is_derivative_approx
    for gate in _GATES:
        reason = gate(facts, redhat)
        if reason is not None:
            return Result(
                enums.LifecycleState.UNKNOWN,
                reason,
                asset_eol_warning=eol,
                approximate=approximate,
            )
    installed = _read_installed(facts, major) if major is not None else None
    if major is None or installed is None:  # The gates make this unreachable.
        return Result(
            enums.LifecycleState.UNKNOWN,
            enums.LifecycleReason.UNREADABLE_VERSION,
            asset_eol_warning=eol,
            approximate=approximate,
        )
    case = _Case(
        facts,
        major,
        installed,
        _group(facts, redhat.statuses),
        releases,
        today,
        eol,
    )
    by_minor = case.groups.get(major, {})
    if not by_minor:
        # No entry of its own: try the bare rows of its source component.
        source, reason = _source_component(facts, redhat.statuses)
        if source is None:
            return _unknown(case, reason or enums.LifecycleReason.NOT_LISTED)
        component = _component_groups(source, redhat.statuses)
        if not component.get(major):
            return _unknown(case, enums.LifecycleReason.NOT_LISTED)
        # The target-major check reads the component rows of other majors
        # too, so merge them into the groups.
        merged = {
            m: {k: list(v) for k, v in minors.items()}
            for m, minors in case.groups.items()
        }
        for m, minors in component.items():
            for k, entries in minors.items():
                merged.setdefault(m, {}).setdefault(k, []).extend(entries)
        case = dataclasses.replace(case, groups=merged, source=source)
        by_minor = merged[major]
    minor = _choose_minor(list(by_minor), installed.minor, _extended(by_minor))
    case = dataclasses.replace(case, stream_minor=minor)
    entry = _pick(by_minor[minor])
    handler = _HANDLERS.get((entry.status, entry.remediation), _unusable)
    return handler(case, entry)
