"""Normalized records passed between layers.

Parsers produce these, the store persists them, and the policy engine never
sees raw scanner structures. All records are immutable and validate their
inputs on construction, so a bad value fails where it enters, not later.
"""

import dataclasses
import datetime
import uuid
from typing import Final

from patchtrain.domain import enums

_CVSS_MIN = 0.0
_CVSS_MAX = 10.0
_SHA256_HEX_LENGTH = 64


def _require_text(name: str, value: str) -> None:
    """Raises ValueError if `value` is empty or only whitespace."""
    if not value or not value.strip():
        raise ValueError(f"{name} must not be empty")


def _require_utc(name: str, value: datetime.datetime) -> None:
    """Raises ValueError unless `value` is timezone-aware."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


@dataclasses.dataclass(frozen=True)
class ScanRecord:
    """One ingested scan file.

    Attributes:
        scan_id: Stable ID derived from the file contents.
        source_format: Input format.
        source_filename: Base name only; never a path.
        scan_policy_name: Scanner policy name, if the format carries it.
        ingested_at: When ingestion ran.
        asset_count: Number of assets in the file.
        finding_count: Number of findings kept from the file.
        coverage_assumed: True if credentialed checks were assumed for assets
            the file does not report on (`--assume-credentialed`).
        scan_time: When the scan ran, from the file, or None when the file has
            none (then the ingest time stands in for it).
        image_digest: The `sha256:` digest of the image a Trivy scan covered
            (a repository digest), or None.
        image_id: Trivy's `ImageID`, the digest of the image configuration, or
            None.
        artifact_path_given: True when `ingest --artifact-path` gave the
            path of the scanned folder, in place of the report's relative
            `ArtifactName` (V4-D16).
    """

    scan_id: str
    source_format: enums.SourceFormat
    source_filename: str
    scan_policy_name: str | None
    ingested_at: datetime.datetime
    asset_count: int
    finding_count: int
    coverage_assumed: bool = False
    scan_time: datetime.datetime | None = None
    image_digest: str | None = None
    image_id: str | None = None
    artifact_path_given: bool = False

    def __post_init__(self) -> None:
        _require_text("scan_id", self.scan_id)
        _require_text("source_filename", self.source_filename)
        if "/" in self.source_filename or "\\" in self.source_filename:
            raise ValueError("source_filename must be a base name, not a path")
        _require_utc("ingested_at", self.ingested_at)
        if self.scan_time is not None:
            _require_utc("scan_time", self.scan_time)
        if self.asset_count < 0 or self.finding_count < 0:
            raise ValueError("counts must not be negative")


@dataclasses.dataclass(frozen=True)
class AssetRecord:
    """One host, appliance, container, or repository seen in a scan.

    Attributes:
        asset_id: The stable ID (design 4.1): `cloud:`, `agent:`, `fqdn:`,
            `host:` or `ip:` for a host, by the first that applies.
        asset_type: What kind of asset it is (host, appliance, container,
            repository).
        identity_confidence: How sure the identity is: high with an FQDN,
            lower with an address alone.
        hostname: The short host name, or None.
        fqdn: The fully qualified name, or None.
        ip_address: The address the scan used, or None.
        operating_system: The scanner's OS text as given, or None when the
            scan had none (a CSV export has no OS column).
        first_seen: When any scan first saw it (UTC).
        last_seen: When any scan last saw it (UTC); never before
            `first_seen`.
        os_major_branch: The normalized OS release (for example `rhel-8`),
            or None when the OS is not recognized.
        is_derivative_approx: True for rebuilds such as Rocky and Alma,
            which use Red Hat data as an approximation.
        cpe_list: Sorted lower-case CPE names, or None when the scan gave
            none. Deprecated as storage: CPEs live in `asset_cpes` (ADR
            0018); the field carries what one scan gave.
        cluster: The application or group name a source gives (the generic
            CSV adapter's application column), or None. It is stored exactly
            as given, because `match_application` compares it exactly, so any
            output path must neutralize it (`export.neutralize`) or clean it
            (`report.clean_text`) first.
        identities: Every (kind, value) identity the scan gave for the
            asset (ID-D3), kinds from `identity.IdentityKind`.
            Empty for an image, repository or filesystem.
        spelling: A repository's name as the scan typed it (V4-D52), or
            None.
    """

    asset_id: str
    asset_type: enums.AssetType
    identity_confidence: enums.IdentityConfidence
    hostname: str | None
    fqdn: str | None
    ip_address: str | None
    operating_system: str | None
    first_seen: datetime.datetime
    last_seen: datetime.datetime
    os_major_branch: str | None = None
    is_derivative_approx: bool = False
    cpe_list: tuple[str, ...] | None = None
    cluster: str | None = None
    identities: tuple[tuple[str, str], ...] = ()
    spelling: str | None = None

    def __post_init__(self) -> None:
        _require_text("asset_id", self.asset_id)
        _require_utc("first_seen", self.first_seen)
        _require_utc("last_seen", self.last_seen)
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must not be before first_seen")


@dataclasses.dataclass(frozen=True)
class SourceFacts:
    """What the source report said about one finding (V2-D4).

    Attributes:
        severity: The source's own severity, or None if absent or not one of
            the known words.
        sla_days: The source's SLA in days, or None if absent or invalid.
        sla_breached: True if the source says the SLA is breached, False if
            it says not, None if it does not say.
        status: The source's own status (a Trivy vulnerability's `Status`), or
            None if absent or not one of the known words. It is stored, and
            counted in `priority-vs-source`, but is not one of the three
            facts below that decide "no source data".

    Severity, SLA days and the breached flag all None means the source said
    nothing usable about the finding in that scan. The record is still
    stored, so the scan that said nothing replaces what an older scan said.
    """

    severity: enums.SourceSeverity | None = None
    sla_days: int | None = None
    sla_breached: bool | None = None
    status: enums.SourceStatus | None = None

    def __post_init__(self) -> None:
        if self.sla_days is not None and self.sla_days < 0:
            raise ValueError("sla_days must not be negative")


@dataclasses.dataclass(frozen=True)
class FindingRecord:
    """One advisory observed on one asset.

    `package_key`, `arch`, and `package_slot` complete the natural key. When
    no package can be extracted, `package_key` is the plugin ID.

    Attributes:
        asset_id: The asset this was observed on.
        advisory_id: `CVE-...`, or `NESSUS-<plugin>` when there is no CVE.
        cve_id: The CVE, if any.
        package_key: `coalesce(package_name, raw_plugin_id, 'host')`.
        raw_plugin_id: Scanner plugin ID, if any.
        title: Human-readable name, for example the plugin name.
        cvss_score: Base score from 0 to 10, or None.
        arch: Package architecture, or an empty string.
        package_slot: Kernel stream for multi-install packages, else empty.
        package_name: Extracted package name, or None.
        installed_version: Installed `[epoch:]version-release`, or None.
        scanner_fixed_ver: The scanner's fixed version (`Should be` for
            Nessus), or a list separated by `,`, `;` or `|` (Trivy, the
            generic `fixed_versions` column), or None.
        is_running_kernel: True when the scanner names this kernel as active.
        package_ecosystem: `rpm` when a package was extracted, else None.
        source_facts: What the source report said about the finding, or None.
            It is not part of the natural key. When the scan has several rows
            for the finding, this is the first row's.
        more_source_facts: The facts of the finding's other rows in the same
            scan, in file order (V2-D18); empty for one row. A blank row
            beside a row with facts is left out.
        source_component: The source package the binary was built from, as
            the scanner reports it (Trivy's `SrcName`), or None. Not part of
            the natural key (V2B-D18).
        source_version: That source package's version, `[epoch:]version
            [-release]`, or None.
        parent_component: The `vendor/product` the source names as the
            component that carries this finding's library, or None (spec
            v0.2e HI-D5). Not part of the natural key.
        parent_fixed_ver: That parent's fixed version, or None.
        direct_parents: For a transitive package, the direct dependencies
            that pull it in, as the scanner names them (Trivy's package ID,
            such as `express@4.17.1`), sorted; empty when the package is
            direct or the report has no dependency graph (V4-D24).
            Not part of the natural key.
        dependents: For an npm package, the packages that list it in their
            dependencies or peers, as the scanner names them (such as
            `vite-plugin-svelte@2.4.0`), sorted and capped; empty without a
            dependency graph. Not part of the natural key.
        locations: Where the scanner found the package (V4-D81), sorted,
            at most `MAX_LOCATIONS`; empty when the report does not say.
            Not part of the natural key.
    """

    asset_id: str
    advisory_id: str
    cve_id: str | None
    package_key: str
    raw_plugin_id: str | None
    title: str | None
    cvss_score: float | None
    arch: str = ""
    package_slot: str = ""
    package_name: str | None = None
    installed_version: str | None = None
    scanner_fixed_ver: str | None = None
    is_running_kernel: bool = False
    package_ecosystem: enums.PackageEcosystem | None = None
    source_facts: SourceFacts | None = None
    more_source_facts: tuple[SourceFacts, ...] = ()
    source_component: str | None = None
    source_version: str | None = None
    parent_component: str | None = None
    parent_fixed_ver: str | None = None
    direct_parents: tuple[str, ...] = ()
    dependents: tuple[str, ...] = ()
    locations: tuple[PackageLocation, ...] = ()

    def __post_init__(self) -> None:
        _require_text("asset_id", self.asset_id)
        _require_text("advisory_id", self.advisory_id)
        _require_text("package_key", self.package_key)
        if self.cvss_score is not None and not (
            _CVSS_MIN <= self.cvss_score <= _CVSS_MAX
        ):
            raise ValueError("cvss_score must be between 0 and 10")

    @property
    def natural_key(self) -> tuple[str, str, str, str, str]:
        """The tuple that identifies this finding across scans."""
        return (
            self.asset_id,
            self.advisory_id,
            self.package_key,
            self.arch,
            self.package_slot,
        )


@dataclasses.dataclass(frozen=True)
class AssetCoverage:
    """What one scan proved about one asset.

    Attributes:
        asset_id: The asset.
        credentialed_checks_passed: True or False when the scan says, None
            when it does not (for example a CSV export).
    """

    asset_id: str
    credentialed_checks_passed: bool | None


NO_FIX_CLASS: Final = "no fix"
"""The class of findings with no fixed version, which `--ignore-unfixed`
leaves out of a Trivy report."""
UNKNOWN_SEVERITY_CLASS: Final = "unknown"
"""The class of findings with no source severity (Trivy's `UNKNOWN`), which
`--severity` leaves out unless it names `UNKNOWN` (owner, 2026-12-08)."""


@dataclasses.dataclass(frozen=True)
class HistorySummary:
    """How many history rows of each status one scan wrote.

    Attributes:
        open: Findings the scan saw, still open.
        reopened: Findings that came back after being fixed.
        fixed: Findings the scan proved gone (a credentialed scan for a
            package finding, a matching policy for any other).
        needs_review: Findings the scan did not see but could not prove
            gone (no credentials, or a different policy).
        merges: The IP-only assets merged into an FQDN asset by this scan
            (V1B-D15).
        merges_skipped: Pairs the scan reported that were not merged,
            because an address was already tied to a different name, and
            assets that share a strong identity with an asset of the same
            rank or whose merge was refused (ID-D4).
        ambiguous_instances: Assets whose identity (an instance ID without
            its account and region) matched two or more stronger assets, so
            nothing merged (ID-D8).
        held_filtered: Of `needs_review`, the findings held because the
            report lists none of their class, so it looks filtered.
        built_from_linked: Image source labels that made a link (V4-D54).
        built_from_unlinked: Usable labels whose repository is not stored.
        case_spellings: (asset ID, stored spelling, new spelling) of each
            repository whose path differed only in case from the one
            stored (V4-D52).
        filtered_classes: Those classes: severity values (`low`) most
            severe first, then `no fix`. Empty when none was held.
    """

    open: int = 0
    reopened: int = 0
    fixed: int = 0
    needs_review: int = 0
    merges: tuple["AssetMerge", ...] = ()
    merges_skipped: int = 0
    ambiguous_instances: int = 0
    held_filtered: int = 0
    filtered_classes: tuple[str, ...] = ()
    case_spellings: tuple[tuple[str, str, str], ...] = ()
    built_from_linked: int = 0
    built_from_unlinked: int = 0


@dataclasses.dataclass(frozen=True)
class AssetMerge:
    """One asset merged into another (V1B-D15, v0.2d ID-D4).

    Attributes:
        legacy_id: The merged-away asset, `ip:...`.
        canonical_id: The surviving asset, `fqdn:...`.
        findings_merged: Legacy findings that also exist on the survivor.
    """

    legacy_id: str
    canonical_id: str
    findings_merged: int = 0


@dataclasses.dataclass(frozen=True)
class AdvisoryReferences:
    """The reference URLs a scanner gives for one advisory ID (V4-D77).

    Attributes:
        primary: The scanner's own primary URL for the ID, or None.
        urls: Its other reference URLs, in report order, each once.
    """

    primary: str | None
    urls: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class ParsedScan:
    """What a parser returns for one file.

    Attributes:
        scan_policy_name: Scanner policy name, if present.
        assets: Every asset in the file.
        findings: Findings kept after filtering.
        skipped_informational: Informational items dropped (no CVE).
        coverage: Per-asset credential results; an asset with no entry has
            unknown coverage.
        refused_rows: Rows the generic CSV adapter refused because they
            could not be identified (zero for the Nessus parsers).
        suffix_hosts: Hosts the generic CSV adapter gave a domain suffix
            (zero for the Nessus parsers).
        unscoped_instances: Instance IDs the generic CSV adapter read with
            no account and region (ID-D8).
        application_conflicts: Assets for which the generic CSV adapter saw
            more than one application name; the first was kept (zero for the
            Nessus parsers).
        os_conflicts: Hosts whose generic CSV rows gave two different OS
            texts; they keep none (DI-D5).
        skipped_results: Results of a Trivy report that are not operating
            system or language packages (secrets, configuration, licences),
            skipped (zero for the other parsers).
        graphless_results: Language results of a Trivy report that have
            vulnerabilities but no dependency graph (Trivy ran without
            `--list-all-pkgs`), so no direct parent is named (spec v0.4
            V4-D24); zero for the other parsers.
        unreadable_graphs: Language results of a Trivy report that have
            vulnerabilities and a dependency graph that cannot be read (a
            relationship this tool does not know), so no direct parent is
            named; zero for the other parsers.
        installed: `(asset ID, ecosystem, name, version)` of each package
            the report lists as installed, so far npm only (for
            peer ranges); empty for the other parsers.
        unmapped_findings: Findings of a Trivy report whose `Type` has no
            package ecosystem, kept as products (zero for the others).
        scan_time: When the scan ran, if the file says (the earliest
            `HOST_START` of a `.nessus`), else None.
        image_digest: The image digest a Trivy report names, or None.
        image_id: Trivy's `ImageID`, or None.
        digest_only_images: 1 when the image was given by digest only, so its
            tag is `@` plus 12 digest digits; else 0.
        links: `(host asset ID, image asset ID)` pairs for rows of the
            generic CSV adapter that name a container image: the host runs
            the image (HI-D2). Empty for the other parsers.
        sources: `(image asset ID, repository asset ID)` from a Trivy
            image's source label (V4-D54); empty for the other parsers.
        ignored_sources: Source labels or `source_repository` cells that
            were not a usable URL.
        deployed: `(host asset ID, repository asset ID)` pairs from a
            generic CSV's `source_repository` column (V4-D58).
        references: Each advisory ID (upper case) the file names, to the
            reference URLs it gives (V4-D77); empty for the parsers that
            give none.
    """

    scan_policy_name: str | None
    assets: tuple[AssetRecord, ...]
    findings: tuple[FindingRecord, ...]
    skipped_informational: int = 0
    coverage: tuple[AssetCoverage, ...] = ()
    refused_rows: int = 0
    suffix_hosts: int = 0
    application_conflicts: int = 0
    os_conflicts: int = 0
    unscoped_instances: int = 0
    skipped_results: int = 0
    unmapped_findings: int = 0
    graphless_results: int = 0
    unreadable_graphs: int = 0
    installed: tuple[tuple[str, str, str, str], ...] = ()
    scan_time: datetime.datetime | None = None
    image_digest: str | None = None
    image_id: str | None = None
    digest_only_images: int = 0
    links: tuple[tuple[str, str], ...] = ()
    sources: tuple[tuple[str, str], ...] = ()
    ignored_sources: int = 0
    deployed: tuple[tuple[str, str], ...] = ()
    references: tuple[tuple[str, AdvisoryReferences], ...] = ()


@dataclasses.dataclass(frozen=True)
class StoredFinding:
    """A finding read back from storage, ready to evaluate.

    Attributes:
        finding_id: Stable ID of the finding.
        scan_id: The latest scan that saw this finding's asset.
        finding: The finding's fields.
        reopened_at: The latest time the finding came back after being
            fixed (newest `reopened` history row), or None.
    """

    finding_id: uuid.UUID
    scan_id: str
    finding: FindingRecord
    reopened_at: datetime.datetime | None = None


@dataclasses.dataclass(frozen=True)
class AssetOs:
    """The OS facts Stage 1 reads for one asset.

    Attributes:
        branch: Normalized branch such as `rhel-8`, or None when unknown.
        is_derivative_approx: True for Rocky and Alma, which use Red Hat
            data as an approximation.
        operating_system: The scanner's OS text, or None when the scan had
            none (a CSV export has no OS column). With no branch, it tells
            "no OS information" from "OS not recognised".
    """

    branch: str | None = None
    is_derivative_approx: bool = False
    operating_system: str | None = None


@dataclasses.dataclass(frozen=True)
class VexPackageStatus:
    """One package entry in a Red Hat VEX file's `product_status`.

    Attributes:
        stream: Release stream or product, for example
            `BaseOS-8.7.0.Z.MAIN` or `red_hat_enterprise_linux_8`.
        name: Binary package name. For a `.src` row, the source name.
        status: The `product_status` group the entry is in.
        epoch: Epoch, or None for a component entry without a version.
        version_release: `version-release`, or None as above.
        arch: Architecture (`src` for source rows), or None as above.
        remediation: The remediation category for this entry, if any.
        code_not_present: True when the entry carries the
            `vulnerable_code_not_present` flag.
    """

    stream: str
    name: str
    status: enums.VexStatus
    epoch: str | None
    version_release: str | None
    arch: str | None
    remediation: enums.VexRemediation | None
    code_not_present: bool


@dataclasses.dataclass(frozen=True)
class JavaRuntime:
    """The Java a project's own build files state (V4-D29, V4-D30).

    Attributes:
        level: The Java level (`8`, `17`), or None when the files state none
            or several.
        level_from: The kind of file the level came from, or None.
        vendor: The JDK vendor, or None when no file names one.
        vendor_from: The kind of file the vendor came from, or None.
        read_on: The day the build files were read, for a stored reading;
            None for one just read.
    """

    level: str | None = None
    level_from: enums.BuildFileKind | None = None
    vendor: enums.JavaVendor | None = None
    vendor_from: enums.BuildFileKind | None = None
    read_on: datetime.date | None = None


@dataclasses.dataclass(frozen=True)
class ReleaseSupport:
    """Support dates for one major release. None means no such date applies.

    Attributes:
        cycle: The major release, for example `8`.
        release_date: General availability.
        support_end: End of full support.
        eol: End of maintenance support.
        extended_support_end: End of extended support (ELS), if offered.
    """

    cycle: str
    release_date: datetime.date | None
    support_end: datetime.date | None
    eol: datetime.date | None
    extended_support_end: datetime.date | None


@dataclasses.dataclass(frozen=True)
class SnapshotRecord:
    """One stored copy of an external feed.

    Attributes:
        snapshot_id: Unique ID, for example `cisa_kev-20261124T080000Z`.
        feed_name: Which feed this is a copy of.
        fetched_at: When it was downloaded.
        content_sha256: SHA-256 of the stored bytes, as hex.
        local_path: Path of the stored file, relative to the snapshot
            directory.
    """

    snapshot_id: str
    feed_name: enums.FeedName
    fetched_at: datetime.datetime
    content_sha256: str
    local_path: str

    def __post_init__(self) -> None:
        _require_text("snapshot_id", self.snapshot_id)
        _require_utc("fetched_at", self.fetched_at)
        if len(self.content_sha256) != _SHA256_HEX_LENGTH:
            raise ValueError("content_sha256 must be 64 hex characters")
        if self.local_path.startswith("/") or ".." in self.local_path.split(
            "/"
        ):
            raise ValueError("local_path must be relative and stay inside")


@dataclasses.dataclass(frozen=True)
class EvaluationRun:
    """One evaluation of the stored findings.

    Attributes:
        run_id: Unique ID of the run.
        started_at: Frozen time used for everything in the run.
        rule_version: Version of the policy rules applied.
        fleet_rules_hash: Hash of `fleet_rules.yaml`, or `none`.
        included_scan_ids: Scans whose findings were evaluated.
        feed_snapshot_ids: Snapshots of the feeds that were used.
        teams_hash: Hash of `teams.yaml`, or `none` (V2-D10).
        domains_hash: Hash of `domains.yaml`, or `none` (V2B-D10).
        vex_sha256s: The SHA-256 of every user VEX file the run read
            (V4-D12).
        operating_systems: The OS families the run read
            (`--operating-system`), sorted, or None for every family.
    """

    run_id: str
    started_at: datetime.datetime
    rule_version: str
    fleet_rules_hash: str
    included_scan_ids: tuple[str, ...]
    feed_snapshot_ids: tuple[str, ...]
    teams_hash: str = "none"
    domains_hash: str = "none"
    operating_systems: tuple[str, ...] | None = None
    vex_sha256s: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_text("run_id", self.run_id)
        _require_text("rule_version", self.rule_version)
        _require_text("fleet_rules_hash", self.fleet_rules_hash)
        _require_text("teams_hash", self.teams_hash)
        _require_text("domains_hash", self.domains_hash)
        _require_utc("started_at", self.started_at)


@dataclasses.dataclass(frozen=True)
class PriorTier:
    """The previous decision's priority tier for a finding (and its chain).

    Attributes:
        tier: The tier then.
        rule: The rule number then.
        decided_at: When that decision's run started.
    """

    tier: enums.PriorityTier
    rule: int
    decided_at: datetime.datetime


@dataclasses.dataclass(frozen=True)
class SlaBaseline:
    """The previous decision's clock for a finding (across its merge chain).

    Attributes:
        sla_hours: SLA hours then, or None when no clock ran.
        sla_due_at: Due date then, or None.
        prior_sla_breached: Breach flag then.
        decided_at: When that decision's run started.
    """

    sla_hours: int | None
    sla_due_at: datetime.datetime | None
    prior_sla_breached: bool
    decided_at: datetime.datetime


@dataclasses.dataclass(frozen=True)
class ExceptionRecord:
    """A human exception as stored (design section 5.5, Stage 4).

    Attributes:
        exception_id: Unique ID.
        scope_type: What the exception covers.
        finding_id: The finding, for scope `finding`.
        finding_root_id: The root of that finding after merges, as text.
        advisory_id: The advisory, for the other scopes.
        package_name: Optional narrowing to one package, other scopes.
        scope_target: The owner (or cluster), for the other scopes.
        exception_type: What the exception does.
        approved_by: Audit text: who approved it. Not authentication.
        reason: Free text from the CLI. Never copied into a decision.
        created_at: When it was added.
        expires_at: When it ends, or None (false positives only).
        revoked_at: When it was revoked, or None.
    """

    exception_id: str
    scope_type: enums.ScopeType
    finding_id: uuid.UUID | None
    finding_root_id: str | None
    advisory_id: str | None
    package_name: str | None
    scope_target: str | None
    exception_type: enums.ExceptionType
    approved_by: str
    reason: str
    created_at: datetime.datetime
    expires_at: datetime.datetime | None
    revoked_at: datetime.datetime | None = None


MAX_LOCATIONS: Final = 8
"""The most places kept for one finding (V4-D81)."""


@dataclasses.dataclass(frozen=True, order=True)
class PackageLocation:
    """Where a scanner found a package (V4-D81).

    Attributes:
        target: What the scanner read, as its report names it: Trivy's
            result `Target`, such as `usr/local/bin/trivy` for a program
            or `Python` for the packages of a language.
        path: The package's own file or folder, Trivy's `PkgPath`, such
            as `usr/lib/python3/site-packages/pip/_vendor/setuptools`;
            empty when the report gives none.
        kind: What the scanner read there, Trivy's result `Type`, such as
            `gobinary` for a compiled Go program or `python-pkg`; empty
            when not given.
    """

    target: str
    path: str = ""
    kind: str = ""


@dataclasses.dataclass(frozen=True)
class PathStep:
    """One release line a package target crosses (V4-D6).

    Attributes:
        line: The line, such as `5`, `0.3`, or a feature release such as
            `4.2` for a project on the shipped list (Django, Spring).
        newest: The line's newest published release.
        still_vulnerable: `yes` when any of the package's advisories
            affects `newest`, `unassessed` when the advisories name lines
            on both sides of this one but not it, else `no`.
    """

    line: str
    newest: str
    still_vulnerable: str


@dataclasses.dataclass(frozen=True)
class ParentBump:
    """The version of a direct parent that brings in the target (V4-D11).

    Attributes:
        parent: The direct parent's name, such as `express`.
        installed: Its installed version.
        version: The lowest later version whose range installs the
            package target or higher, clear of the package's advisories;
            None when there is none, or none is needed (`reason`).
        reason: What `version` rests on, or why there is none.
    """

    parent: str
    installed: str
    version: str | None
    reason: str


@dataclasses.dataclass(frozen=True)
class TargetEvidence:
    """What set a package target, for the plan (V4-D2).

    Evidence, not a ranking: it says why the target is not lower.

    Attributes:
        set_by: The OSV IDs of the advisories that affect the highest
            release below the target that a finding's own fix did not rule
            out.
        floor: True when a release below the target was ruled out only by
            a finding's own fix (`min_safe_version`).
        registry_checked: True when the candidates were the registry's
            published releases, False when they were the advisories' fixes.
        aligned: True when a release train moved the target to another
            member's (V4-D8, V4-D36), so `set_by` is that member's, not
            this package's.
        own_target: The package's own target, the first version that
            clears every one of its open advisories, before a release
            train or the Spring Boot pairing moved it (OS-D15). None when
            no such version is known, or for a run stored before it was
            kept.
    """

    set_by: tuple[str, ...] = ()
    floor: bool = False
    registry_checked: bool = False
    aligned: bool = False
    own_target: str | None = None


@dataclasses.dataclass(frozen=True)
class DecisionRecord:
    """The decision for one finding in one run.

    Holds the frozen inputs (context, KEV, EPSS, CVSS), the result of each
    stage that has run, and a human-readable rationale. Fields for stages
    that are not built yet carry the placeholder values defined in the
    release spec.

    Attributes:
        decision_id: The decision's ID.
        run_id: The evaluation run that made it.
        finding_id: The finding decided.
        evaluated_env: Environment the decision used.
        evaluated_exposure: Exposure the decision used.
        evaluated_owner: Owner the decision used.
        evaluated_kev: True if the advisory was on the KEV list.
        evaluated_epss: EPSS score used, or None.
        evaluated_cvss: CVSS score used, or None.
        decided_on_unknown_context: True if environment, exposure, or owner
            was unknown.
        asset_eol_warning: True if the host's OS branch is past its end of
            life.
        lifecycle_state: Stage 1 result.
        priority_tier: Stage 2 result.
        priority_rule: Number of the priority rule that fired.
        primary_queue: Stage 3 queue (Stage 4 may override it).
        requires_compensating_control: Stage 3 flag (Stage 4 may set it).
        remediation_key: Groups findings fixed by one action.
        rationale: Human-readable reason, with the lifecycle reason.
        evaluated_installed_version: Installed version Stage 1 compared, or
            None.
        unsupported_component_flag: Stage 1 flag for an unsupported
            component.
        upgrade_target: Version to upgrade to, or None.
        sla_hours: Stage 3 SLA in hours, or None.
        sla_due_at: Stage 3 due date, or None.
        prior_sla_breached: True once a deadline passed while the finding
            stayed open.
        exception_id: The Stage 4 exception that overrode the queue, or None.
        hysteresis_held: True when Stage 2 kept the prior tier against EPSS
            noise.
        remediation_domain: What kind of change fixes the finding (V2-D5).
            It never changes the tier, lifecycle, queue or SLA.
        domain_evidence: The rule that placed it, and the input it read.
        evaluated_cluster: The asset's cluster (application name) the
            decision used, or None when it had none (V2-D17).
        min_safe_version: The fix to move to (a language package with an
            OSV fix), or None (v0.2b V2B-D7).
        upgrade_ceiling: The newest release published on the installed
            branch, or None when it was not computed.
        upgrade_class: How hard the move to `min_safe_version` is, or None
            when there is no such fix.
        upgrade_warnings: Evidence beside the class that the move may break
            (UE-D4), such as a newer runtime needed.
        package_target: The one version that clears every open advisory
            on the finding's package at its installed version on the asset
            (V4-D2), or None.
        package_target_reason: Why, or which advisory blocks a target; None
            when the package has no OSV advisories to weigh.
        upgrade_path: The lines the target crosses, when it is more than
            one line away (V4-D6); empty otherwise.
        target_evidence: What set the package target.
        parent_bumps: For an npm package with a target, one per direct
            parent (ADR 0028, V4-D11); empty otherwise.
        owner_source: Which layer of the fleet rules chose the owner
            (OS-D18); None for a decision stored before it was recorded.
    """

    decision_id: str
    run_id: str
    finding_id: uuid.UUID
    evaluated_env: enums.Environment
    evaluated_exposure: enums.Exposure
    evaluated_owner: str
    evaluated_kev: bool
    evaluated_epss: float | None
    evaluated_cvss: float | None
    decided_on_unknown_context: bool
    asset_eol_warning: bool
    lifecycle_state: enums.LifecycleState
    priority_tier: enums.PriorityTier
    priority_rule: int
    primary_queue: enums.PrimaryQueue
    requires_compensating_control: bool
    remediation_key: str
    rationale: str
    evaluated_installed_version: str | None = None
    unsupported_component_flag: bool = False
    upgrade_target: str | None = None
    sla_hours: int | None = None
    sla_due_at: datetime.datetime | None = None
    prior_sla_breached: bool = False
    exception_id: str | None = None
    hysteresis_held: bool = False
    remediation_domain: enums.RemediationDomain = (
        enums.RemediationDomain.UNKNOWN
    )
    domain_evidence: str = ""
    evaluated_cluster: str | None = None
    min_safe_version: str | None = None
    upgrade_ceiling: str | None = None
    upgrade_class: enums.UpgradeClass | None = None
    upgrade_warnings: tuple[str, ...] = ()
    package_target: str | None = None
    package_target_reason: str | None = None
    upgrade_path: tuple[PathStep, ...] = ()
    parent_bumps: tuple[ParentBump, ...] = ()
    target_evidence: TargetEvidence = TargetEvidence()
    owner_source: enums.OwnerSource | None = None


@dataclasses.dataclass(frozen=True)
class ReportRow:
    """One line of the prioritized report.

    `package_key` tells apart findings that share an advisory and an asset
    (two plugins reporting one CVE): it is the package name, or the plugin
    ID when no package was extracted.

    Attributes:
        finding_id: The finding.
        priority_tier: Stage 2 tier.
        priority_rule: Number of the priority rule that fired.
        advisory_id: The advisory (CVE or vendor ID).
        title: Human-readable name, or None.
        asset_id: The finding's asset.
        package_key: Package name, or the plugin ID when there is no package.
        kev: True if the advisory was on the KEV list.
        epss: EPSS score, or None.
        cvss: CVSS score, or None.
        lifecycle_state: Stage 1 result.
        rationale: The lifecycle reason the report shows.
        primary_queue: Stage 3 queue, as changed by Stage 4 if an exception
            applies.
        sla_due_at: Stage 3 due date, or None.
        exception_id: The Stage 4 exception that changed the queue or the
            due date, or None.
        requires_compensating_control: True if the queue needs a
            compensating control.
        hysteresis_held: True when Stage 2 kept the prior tier against EPSS
            noise.
        owner: The owner frozen on the decision (a team, `unassigned` or
            `unknown`); empty when a row is built without one.
        min_safe_version: The fix to move to, or None (V2B-D7).
        upgrade_ceiling: The newest release on the installed branch, or
            None when it was not computed.
        upgrade_class: How hard the move is, or None.
        upgrade_warnings: Evidence beside the class that the move may
            break (UE-D4).
        asset_name: The name people see for the asset (ID-D6),
            or empty when a row is built without one; output then shows
            the asset ID.
        built_into_images: For a repository, how many images are linked to
            it as built from it, last seen within 30 days (V4-D55).
        built_from_repos: For an image, how many repositories it is
            linked to as built from (V4-D55).
        deployed_to_hosts: For a repository, how many hosts or functions
            are linked to it as deployed from it, last seen within 30
            days (V4-D58).
        deployed_from_repos: For a host or function, how many
            repositories it is linked to as deployed from (V4-D58).
        reaches_images: For a repository's package finding, how many live
            linked images have it at the same version (V4-D59).
        reaches_hosts: The same for linked hosts and functions.
        other_version_images: How many linked images have the package
            and advisory at another version.
        other_version_hosts: The same for linked hosts and functions.
        runs_on_hosts: For a container image, how many hosts were last
            seen running it (HI-D7, HI-D9); 0 otherwise.
        installed_version: The installed version Stage 1 compared, or None.
        package_target: The one version that clears every open advisory
            on the package (V4-D2), or None.
        package_target_reason: Why, or what blocks it, or None.
        direct_parents: The finding's direct parents (V4-D24),
            or empty.
        package_ecosystem: Where the package comes from, or None (the
            upgrade plan keys packages by purl from it, V4-D17).
        upgrade_path: The lines the target crosses (V4-D6), or empty.
        parent_bumps: The direct parents' bumps (V4-D11), or empty.
        target_evidence: What set the package target.
        dependency: `direct` or `indirect` as the asset's lockfile has
            the package, or None (V4-D32 default 4).
        dev_only: True when the lockfile marks the package as reached only
            through development dependencies; None when no lockfile lists
            it.
        dev_parents: The direct parents the lockfile marks
            development-only, or empty.
        remediation_domain: What kind of change fixes the finding (V2-D5).
        domain_evidence: The rule that placed it, and the input it read.
        owner_source: Which layer chose the owner (OS-D18), or None for a
            decision stored before it was recorded.
        first_seen_at: When a stored scan first reported the finding
            open (OS-D16), or None when no scan did.
        locations: Where the scanner found the package (V4-D81), or
            empty.
    """

    finding_id: uuid.UUID
    priority_tier: enums.PriorityTier
    priority_rule: int
    advisory_id: str
    title: str | None
    asset_id: str
    package_key: str
    kev: bool
    epss: float | None
    cvss: float | None
    lifecycle_state: enums.LifecycleState = enums.LifecycleState.UNKNOWN
    rationale: str = ""
    primary_queue: enums.PrimaryQueue = enums.PrimaryQueue.TRIAGE_REVIEW
    sla_due_at: datetime.datetime | None = None
    exception_id: str | None = None
    requires_compensating_control: bool = False
    hysteresis_held: bool = False
    owner: str = ""
    min_safe_version: str | None = None
    upgrade_ceiling: str | None = None
    upgrade_class: enums.UpgradeClass | None = None
    upgrade_warnings: tuple[str, ...] = ()
    asset_name: str = ""
    runs_on_hosts: int = 0
    built_into_images: int = 0
    built_from_repos: int = 0
    deployed_to_hosts: int = 0
    deployed_from_repos: int = 0
    reaches_images: int = 0
    reaches_hosts: int = 0
    other_version_images: int = 0
    other_version_hosts: int = 0
    installed_version: str | None = None
    package_target: str | None = None
    package_target_reason: str | None = None
    direct_parents: tuple[str, ...] = ()
    package_ecosystem: enums.PackageEcosystem | None = None
    upgrade_path: tuple[PathStep, ...] = ()
    parent_bumps: tuple[ParentBump, ...] = ()
    target_evidence: TargetEvidence = TargetEvidence()
    dependency: str | None = None
    dev_only: bool | None = None
    dev_parents: tuple[str, ...] = ()
    remediation_domain: enums.RemediationDomain = (
        enums.RemediationDomain.UNKNOWN
    )
    domain_evidence: str = ""
    owner_source: enums.OwnerSource | None = None
    first_seen_at: datetime.datetime | None = None
    locations: tuple[PackageLocation, ...] = ()


@dataclasses.dataclass(frozen=True)
class ReviewItem:
    """A finding that needs a person's attention (Coverage Review).

    Attributes:
        finding_id: The finding.
        asset_id: Its asset.
        advisory_id: Its advisory.
        title: Human-readable name.
        status: Latest history status (`open`, `reopened` or `needs_review`).
        reason: Why closure was blocked, for `needs_review` findings.
        last_observed: When a scan last reported the finding.
        days_unobserved: Whole days from `last_observed` to the report time.
        stale: True if `days_unobserved` is at least the staleness limit.
    """

    finding_id: uuid.UUID
    asset_id: str
    advisory_id: str
    title: str | None
    status: enums.FindingStatus
    reason: str | None
    last_observed: datetime.datetime
    days_unobserved: int
    stale: bool


@dataclasses.dataclass(frozen=True)
class AssumedClosure:
    """A finding closed by a scan that assumed credentialed checks.

    Attributes:
        finding_id: The finding.
        asset_id: Its asset.
        advisory_id: Its advisory.
        title: Human-readable name.
        scan_id: The scan that closed it.
        closed_at: When it was closed.
    """

    finding_id: uuid.UUID
    asset_id: str
    advisory_id: str
    title: str | None
    scan_id: str
    closed_at: datetime.datetime


@dataclasses.dataclass(frozen=True)
class UserVexStatement:
    """One statement of a user-supplied VEX file (V4-D41 to D45).

    One statement names one advisory and one package; a file statement
    with aliases or several products becomes several of these.

    Attributes:
        advisory_id: The advisory or alias, upper case (`CVE-...`, `GHSA-...`).
        purl_type: The package URL type, lower case (`npm`, `maven`, ...).
        name: The package as findings store it: `group:artifact` for Maven,
            `@scope/name` for a scoped npm package, a normalised PyPI name,
            the module path for Go.
        version: The one installed version it covers, or None for every
            version.
        status: `not_affected`, `affected`, `fixed` or
            `under_investigation`.
        justification: The justification label, or None.
        impact: The impact statement, cut to printable text, or None.
        issued_at: When the statement was made (its own time, else the
            document's).
    """

    advisory_id: str
    purl_type: str
    name: str
    version: str | None
    status: str
    justification: str | None
    impact: str | None
    issued_at: datetime.datetime


@dataclasses.dataclass(frozen=True)
class UserVexFile:
    """A parsed user-supplied VEX file.

    Attributes:
        kind: `openvex` or `csaf_vex`.
        document_id: OpenVEX `@id` or CSAF `tracking.id`; a later file with
            the same ID replaces this one.
        author: The author or publisher, cut to printable text.
        issued_at: When this version of the document was issued.
        statements: The usable statements.
        refused: `not_affected` statements with no justification and no
            impact statement (V4-D44), which are not kept.
        unmatched: Products with no package URL of a supported type, which
            are not kept.
    """

    kind: str
    document_id: str
    author: str
    issued_at: datetime.datetime
    statements: tuple[UserVexStatement, ...]
    refused: int = 0
    unmatched: int = 0
