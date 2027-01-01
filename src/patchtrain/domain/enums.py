"""Domain vocabulary: the single source of truth for every enumerated value.

Other modules import these enums instead of repeating string literals.
`tests/schema_parity_test.py` checks them against the schema and the design
document, so a value added here must also be added to both.
"""

import enum
from collections.abc import Iterator
from typing import ClassVar


class PriorityTier(str, enum.Enum):
    """How urgently a finding needs attention (design section 5.5, stage 2)."""

    ACT_NOW = "ACT_NOW"
    ACT_SOON = "ACT_SOON"
    TRACK = "TRACK"
    DEFER = "DEFER"
    UNSCORED = "UNSCORED"


class LifecycleState(str, enum.Enum):
    """Whether and how a finding can be fixed (design section 5.3)."""

    PATCH_AVAILABLE = "PATCH_AVAILABLE"
    MAJOR_UPGRADE_REQUIRED = "MAJOR_UPGRADE_REQUIRED"
    UPSTREAM_UNPATCHED = "UPSTREAM_UNPATCHED"
    VENDOR_NOT_AFFECTED = "VENDOR_NOT_AFFECTED"
    SCANNER_FALSE_POSITIVE = "SCANNER_FALSE_POSITIVE"
    UNKNOWN = "UNKNOWN"


class UpgradeClass(str, enum.Enum):
    """How hard the move to `min_safe_version` is (design 5.6, V2B-D7).

    Stored in `decisions.upgrade_class`, which the first schema reserved.
    The class comes from version numbers alone. `SAME_BRANCH` (the fix is
    on the installed major, or `0.x` minor) was `DROP_IN_SAFE` until
    V2B-D30: a measurement found same-branch upgrades that break callers,
    so the name no longer promises safety.
    """

    SAME_BRANCH = "SAME_BRANCH"
    POTENTIALLY_BREAKING = "POTENTIALLY_BREAKING"
    MAJOR_BREAKING = "MAJOR_BREAKING"
    UNKNOWN = "UNKNOWN"


class PrimaryQueue(str, enum.Enum):
    """The action queue a finding is routed to (design section 5.5)."""

    PATCH = "PATCH"
    MODERNIZATION = "MODERNIZATION"
    COMPENSATING_CONTROL = "COMPENSATING_CONTROL"
    TRIAGE_REVIEW = "TRIAGE_REVIEW"
    SUPPRESSED = "SUPPRESSED"
    DEFERRED = "DEFERRED"


class OwnerSource(str, enum.Enum):
    """Which layer of the fleet rules chose a finding's owner (OS-D18).

    The layers are tried in this order (V2-D6): an `asset_overrides` entry,
    the first matching `asset_ownership_rules` entry, the `domain_owners`
    entry for the finding's domain, then the `ecosystem_owners` entry for
    its package. `TEAM_REGISTRY` marks an owner the team registry changed
    to `unassigned` (V2-D10); `NONE` means no layer named an owner.
    """

    ASSET_OVERRIDE = "asset_override"
    OWNERSHIP_RULE = "ownership_rule"
    DOMAIN_OWNER = "domain_owner"
    ECOSYSTEM_OWNER = "ecosystem_owner"
    TEAM_REGISTRY = "team_registry"
    NONE = "none"


class Exposure(str, enum.Enum):
    """Network exposure of an asset."""

    INTERNET = "internet"
    INTERNAL = "internal"
    UNKNOWN = "unknown"


class Environment(str, enum.Enum):
    """Deployment environment of an asset."""

    PRODUCTION = "production"
    NON_PRODUCTION = "non-production"
    UNKNOWN = "unknown"


class PackageEcosystem(str, enum.Enum):
    """Where a package comes from (design section 4.3, `package_ecosystem`)."""

    RPM = "rpm"
    DEB = "deb"
    APK = "apk"
    PYPI = "pypi"
    NPM = "npm"
    MAVEN = "maven"
    GO = "go"
    CARGO = "cargo"
    RUBYGEMS = "rubygems"
    APPLIANCE = "appliance"
    PRODUCT = "product"


class ExceptionType(str, enum.Enum):
    """Kind of human exception applied to a finding."""

    RISK_ACCEPTED = "risk_accepted"
    FALSE_POSITIVE = "false_positive"
    COMPENSATING_CONTROL = "compensating_control"


class ScopeType(str, enum.Enum):
    """What an exception applies to."""

    FINDING = "finding"
    ADVISORY_CLUSTER = "advisory_cluster"
    ADVISORY_OWNER = "advisory_owner"


class ExceptionStatus(str, enum.Enum):
    """Where an exception stands at a given time (not stored)."""

    ACTIVE = "active"
    FUTURE = "future"
    EXPIRED = "expired"
    REVOKED = "revoked"


class AssetType(str, enum.Enum):
    """What kind of thing a scan found."""

    HOST = "host"
    APPLIANCE = "appliance"
    CONTAINER = "container"
    REPO = "repo"


class IdentityConfidence(str, enum.Enum):
    """How reliable an asset's identifier is (design section 4.1)."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class SourceFormat(str, enum.Enum):
    """Input format of a scan file."""

    NESSUS_XML = "nessus_xml"
    NESSUS_CSV = "nessus_csv"
    CYCLONEDX_JSON = "cyclonedx_json"
    QUALYS_CSV = "qualys_csv"
    GENERIC_CSV = "generic_csv"
    TRIVY_JSON = "trivy_json"
    GRYPE_JSON = "grype_json"
    OSV_SCANNER_JSON = "osv_scanner_json"
    SARIF_JSON = "sarif_json"


class _DomainMeta(type):
    """Lets `for domain in RemediationDomain` list the shipped domains."""

    _shipped: tuple["RemediationDomain", ...] = ()

    def __iter__(cls) -> Iterator["RemediationDomain"]:
        return iter(cls._shipped)

    def __contains__(cls, item: object) -> bool:
        return item in cls._shipped


class RemediationDomain(str, metaclass=_DomainMeta):
    """What kind of change fixes a finding, so who can make it (V2-D5).

    The domain never changes the tier, lifecycle, queue or SLA. It selects the
    owner and sets the grouping. `UNKNOWN` is never guessed and is not a
    Stage 3 input.

    A domain is its name, a string. The seven below are the ones that ship (the
    class attributes, and what iterating the class gives); a `domains.yaml`
    can add others (V2B-D10), so any valid name is a domain, and the
    list a run uses is the `DomainTable` it loaded, not this class.
    """

    OS_PACKAGE: ClassVar["RemediationDomain"]
    APPLIANCE: ClassVar["RemediationDomain"]
    INSTALLED_SOFTWARE: ClassVar["RemediationDomain"]
    APPLICATION_DEPENDENCY: ClassVar["RemediationDomain"]
    APPLICATION_CODE: ClassVar["RemediationDomain"]
    CONTAINER_IMAGE: ClassVar["RemediationDomain"]
    UNKNOWN: ClassVar["RemediationDomain"]

    @property
    def value(self) -> str:
        """The domain's name, as the old enum member's `value` was."""
        return str.__str__(self)

    @property
    def name(self) -> str:
        """The domain's name, as the old enum member's `name` was."""
        return str.__str__(self)


_SHIPPED_NAMES = (
    "OS_PACKAGE",
    "APPLIANCE",
    "INSTALLED_SOFTWARE",
    "APPLICATION_DEPENDENCY",
    "APPLICATION_CODE",
    "CONTAINER_IMAGE",
    "UNKNOWN",
)
for shipped_name in _SHIPPED_NAMES:
    setattr(RemediationDomain, shipped_name, RemediationDomain(shipped_name))
_DomainMeta._shipped = tuple(  # pylint: disable=protected-access
    RemediationDomain(shipped_name) for shipped_name in _SHIPPED_NAMES
)


class SourceSeverity(str, enum.Enum):
    """A source report's own severity for a finding (V2-D4)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class SourceStatus(str, enum.Enum):
    """A source report's own status for a finding (V2B-D11).

    The values are the ones Trivy writes in a vulnerability's `Status`.
    """

    UNKNOWN = "unknown"
    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"
    WILL_NOT_FIX = "will_not_fix"
    FIX_DEFERRED = "fix_deferred"
    END_OF_LIFE = "end_of_life"


class FindingStatus(str, enum.Enum):
    """State of a finding in one scan (design section 4.2)."""

    OPEN = "open"
    FIXED = "fixed"
    REOPENED = "reopened"
    NEEDS_REVIEW = "needs_review"


class ClosureBlock(str, enum.Enum):
    """Why an absent finding was not closed (`finding_history.reason`)."""

    NO_CREDENTIALS = "credentialed checks not confirmed"
    POLICY_MISMATCH = "scan policy differs from the last observation"
    INCOMPLETE_RUN = "the code scan failed or gave no results list"


class FeedName(str, enum.Enum):
    """External data feeds that are snapshotted (design section 6)."""

    CISA_KEV = "cisa_kev"
    FIRST_EPSS = "first_epss"
    REDHAT_CSAF = "redhat_csaf"
    ENDOFLIFE = "endoflife"
    ENDOFLIFE_NODEJS = "endoflife_nodejs"
    ENDOFLIFE_JAVA_TEMURIN = "endoflife_java_temurin"
    ENDOFLIFE_JAVA_CORRETTO = "endoflife_java_corretto"
    ENDOFLIFE_JAVA_REDHAT = "endoflife_java_redhat"
    ENDOFLIFE_JAVA_ORACLE = "endoflife_java_oracle"
    ENDOFLIFE_DEBIAN = "endoflife_debian"
    ENDOFLIFE_UBUNTU = "endoflife_ubuntu"
    ENDOFLIFE_ALPINE = "endoflife_alpine"
    AMAZON_AL2 = "amazon_al2"
    AMAZON_AL2023 = "amazon_al2023"
    DEBIAN_TRACKER = "debian_tracker"
    ALPINE_SECDB = "alpine_secdb"
    OSV_DEBIAN = "osv_debian"
    DEBIAN_CVE_LIST = "debian_cve_list"
    UBUNTU_FOCAL = "ubuntu_focal"
    UBUNTU_JAMMY = "ubuntu_jammy"
    UBUNTU_NOBLE = "ubuntu_noble"
    UBUNTU_VEX = "ubuntu_vex"
    REGISTRY_NPM = "registry_npm"
    REGISTRY_PYPI = "registry_pypi"
    REGISTRY_MAVEN = "registry_maven"
    REGISTRY_CRATES = "registry_crates"
    REGISTRY_GO = "registry_go"
    REGISTRY_RUBYGEMS = "registry_rubygems"
    OSV_PYPI = "osv_pypi"
    OSV_NPM = "osv_npm"
    OSV_MAVEN = "osv_maven"
    OSV_GO = "osv_go"
    OSV_CRATES = "osv_crates_io"
    OSV_RUBYGEMS = "osv_rubygems"
    OSV = "osv"
    REGISTRY_META = "registry_meta"


class VexStatus(str, enum.Enum):
    """CSAF `product_status` groups kept from a Red Hat VEX file."""

    FIXED = "fixed"
    KNOWN_AFFECTED = "known_affected"
    KNOWN_NOT_AFFECTED = "known_not_affected"
    UNDER_INVESTIGATION = "under_investigation"


class VexRemediation(str, enum.Enum):
    """CSAF remediation categories kept from a Red Hat VEX file.

    Declared strongest first (V1B-D7): the order is the precedence
    when a product lists several.
    """

    VENDOR_FIX = "vendor_fix"
    NO_FIX_PLANNED = "no_fix_planned"
    WORKAROUND = "workaround"
    MITIGATION = "mitigation"
    NONE_AVAILABLE = "none_available"


class LifecycleReason(str, enum.Enum):
    """Why Stage 1 chose a lifecycle state; the value is the text shown.

    The `UNKNOWN` reasons say what is missing, so a report reader can tell
    "Red Hat lookup not enabled" from "Red Hat has no record".
    """

    # Reasons for states other than UNKNOWN.
    NOT_AFFECTED = "Red Hat: not affected"
    VEX_NOT_AFFECTED = "VEX: not affected"
    CODE_FIX = "code finding: fixed by a change to the code"
    FIXED_INSTALLED = "installed version is at or above the Red Hat fix"
    FIX_AVAILABLE = "Red Hat fix is newer than the installed version"
    UPGRADE_FIXED = (
        "no fix on this release; the next supported release is fixed"
    )
    UPGRADE_NOT_AFFECTED = (
        "no fix on this release; the next supported release is not affected"
    )
    TARGET_UNPATCHED = "the next supported release is also affected"
    NO_FIX_YET = "Red Hat lists the package as affected with no fix"
    # Reasons for UNKNOWN.
    NOT_RPM = "not an RPM package finding"
    # A package ecosystem with no lifecycle source yet (V2-D8). Each
    # names the ecosystem, because "not an RPM" would hide what the finding is.
    NO_SOURCE_PRODUCT = "no lifecycle source for product-version findings"
    NO_SOURCE_APPLIANCE = "no lifecycle source for appliance findings yet"
    NO_CVE = "finding has no CVE"
    NO_OS_BRANCH = "no OS branch: the scans have no OS information"
    OS_NOT_RECOGNISED = "no OS branch: OS not recognised as a Red Hat release"
    UNREADABLE_VERSION = "installed version is missing or unreadable"
    LOOKUP_OFF = "Red Hat lookup not enabled"
    NO_RECORD = "Red Hat has no record"
    NOT_FETCHED = "Red Hat record not fetched yet"
    NOT_LISTED = "package not listed in the Red Hat record"
    SOURCE_AMBIGUOUS = "package maps to more than one Red Hat source component"
    NO_SOURCE_MATCH = "no Red Hat source component found for the package"
    NO_MINOR = "installed minor release unknown, so not-affected is unconfirmed"
    STREAM_BELOW_MINOR = (
        "not-affected only in a release below the installed minor"
    )
    UNUSABLE_STATUS = "Red Hat status or fix not usable"
    NO_TARGET = "no later release has enough support time left"
    NO_TARGET_RECORD = "no Red Hat record for the next supported release"
    # Amazon Linux (V2B-D14). Its advisories list fixed builds only,
    # so there is no "not affected" and no upgrade target.
    AMAZON_FIXED_INSTALLED = (
        "installed version is at or above the Amazon Linux fix"
    )
    AMAZON_FIX_AVAILABLE = (
        "Amazon Linux fix is newer than the installed version"
    )
    AMAZON_NOT_DOWNLOADED = "Amazon Linux advisories not downloaded"
    AMAZON_NO_ADVISORY = (
        "Amazon Linux published no advisory for this CVE and package"
    )
    AMAZON_OTHER_ARCH = (
        "Amazon Linux advisory lists the package only for other architectures"
    )
    # Debian and Alpine (V2B-D17). Both trackers are keyed by
    # source package, and a finding has its binary name, so "no entry" names
    # both causes.
    DEBIAN_FIXED_INSTALLED = "installed version is at or above the Debian fix"
    DEBIAN_FIX_AVAILABLE = "Debian fix is newer than the installed version"
    DEBIAN_NOT_AFFECTED = "Debian: this release is not affected"
    DEBIAN_NO_FIX = "Debian lists the package as affected with no fix"
    DEBIAN_PACKAGE_EOL = (
        "Debian no longer supports the package in this release; no fix will"
        " come"
    )
    DEBIAN_UNDETERMINED = (
        "Debian has not determined whether this release is affected"
    )
    DEBIAN_UNUSABLE = "Debian status or fix not usable"
    DEBIAN_NOT_LISTED = (
        "Debian tracker has no entry for this CVE under the package's name"
        " (none yet, or its source package has another name)"
    )
    DEBIAN_RELEASE_NOT_COVERED = "Debian tracker does not cover this release"
    DEBIAN_NOT_DOWNLOADED = "Debian tracker data not downloaded"
    DEBIAN_OLD_NOT_DOWNLOADED = (
        "OSV Debian data (DSA and DLA fixes of Debian 9 to 11) not downloaded"
    )
    DEBIAN_OLD_NOT_LISTED = (
        "no DSA or DLA fix for this release, and Debian unstable does not"
        " decide"
    )
    DEBIAN_SID_NOT_AFFECTED = "Debian: no release was ever affected"
    DEBIAN_RELEASE_NOT_AFFECTED = (
        "Debian tracker's CVE list: this release is not affected"
    )
    DEBIAN_LIST_NOT_DOWNLOADED = (
        "no DSA or DLA fix for this release, and the Debian tracker's CVE"
        " list was not downloaded"
    )
    DEBIAN_SID_BACKPORT = (
        "Debian unstable was never affected, but a Debian advisory fixes this"
        " CVE on another release (the code may have been in a backport)"
    )
    DEBIAN_SID_FIXED_INSTALLED = (
        "installed version is at or above the fix in Debian unstable"
    )
    DEBIAN_TARGET_NOT_LISTED = (
        "Debian tracker has no usable entry for this package and CVE in the"
        " next supported release"
    )
    DEBIAN_TARGET_NOT_COVERED = (
        "Debian tracker does not cover the next supported release"
    )
    DEBIAN_OS_NOT_RECOGNISED = (
        "no OS branch: OS not recognised as a Debian release"
    )
    ALPINE_FIXED_INSTALLED = "installed version is at or above the Alpine fix"
    ALPINE_FIX_AVAILABLE = "Alpine fix is newer than the installed version"
    ALPINE_NOT_AFFECTED = "Alpine: this release is not affected"
    ALPINE_UNUSABLE = "Alpine fix version not usable"
    ALPINE_NOT_LISTED = (
        "Alpine SecDB lists no fix for this CVE under the package's name"
        " (none yet, or its origin package has another name)"
    )
    ALPINE_BRANCH_NOT_PUBLISHED = "Alpine SecDB has no data for this release"
    ALPINE_TARGET_NOT_LISTED = (
        "Alpine SecDB lists no fix for this CVE in the next supported release"
        " either"
    )
    ALPINE_TARGET_NOT_PUBLISHED = (
        "Alpine SecDB has no data for the next supported release"
    )
    ALPINE_NOT_DOWNLOADED = "Alpine SecDB data not downloaded"
    ALPINE_OS_NOT_RECOGNISED = (
        "no OS branch: OS not recognised as an Alpine release"
    )
    # Ubuntu (V2B-D24). Canonical's OVAL data names binary
    # packages and never says "not affected", so "no entry" names every cause.
    UBUNTU_FIXED_INSTALLED = "installed version is at or above the Ubuntu fix"
    UBUNTU_FIX_AVAILABLE = "Ubuntu fix is newer than the installed version"
    UBUNTU_FIX_IN_PRO = (
        "only Ubuntu Pro (ESM) publishes a fix newer than the installed"
        " version"
    )
    UBUNTU_FIX_IN_PRO_ELSE_UPGRADE = (
        "only Ubuntu Pro (ESM) publishes a fix newer than the installed"
        " version; without Pro, the next supported release is fixed"
    )
    UBUNTU_TARGET_NOT_LISTED = (
        "Ubuntu OVAL data for the next supported release has no entry for"
        " this package and CVE"
    )
    UBUNTU_TARGET_NOT_READ = (
        "Ubuntu OVAL data for the next supported release is not read or not"
        " downloaded"
    )
    UBUNTU_NO_FIX = "Ubuntu lists the package as possibly affected with no fix"
    UBUNTU_NOT_TRIAGED = (
        "Ubuntu lists the package as possibly affected with no fix and has not"
        " yet evaluated the CVE for it (VEX: under investigation)"
    )
    UBUNTU_UNUSABLE = "Ubuntu fix version not usable"
    UBUNTU_NOT_LISTED = (
        "Ubuntu OVAL data has no entry for this CVE under the package's name"
        " (not affected, or not yet assessed)"
    )
    UBUNTU_RELEASE_NOT_COVERED = "Ubuntu OVAL data is not read for this release"
    UBUNTU_NOT_DOWNLOADED = "Ubuntu OVAL data for this release not downloaded"
    # The host's family was left out with `--operating-system` (V2B-D27).
    OS_FAMILY_NOT_ENABLED = "OS family not enabled"
    # PyPI, npm, Maven, Go and Cargo from OSV (V2B-D19). OSV is
    # downloaded per ecosystem, so "not downloaded" names the ecosystem.
    OSV_FIX_AVAILABLE = (
        "OSV fix on the same major release is newer than the installed version"
    )
    OSV_FIX_AVAILABLE_BELOW_ONE = (
        "OSV fix on the same minor release (below 1.0) is newer than the"
        " installed version"
    )
    OSV_FIX_NOT_PUBLISHED = (
        "OSV fix on the installed branch is newer than every release the"
        " registry publishes on it"
    )
    OSV_FIX_LATER_MAJOR = "OSV lists a fix only on a later major release"
    OSV_FIX_LATER_MINOR = (
        "OSV lists a fix only on a later minor release (below 1.0)"
    )
    OSV_PUBLISHED_LATER_MAJOR = (
        "the first published release that no OSV advisory affects is on a"
        " later major release; OSV names no published fix on the installed"
        " one"
    )
    OSV_PUBLISHED_LATER_MINOR = (
        "the first published release that no OSV advisory affects is on a"
        " later minor release (below 1.0); OSV names no published fix on the"
        " installed one"
    )
    OSV_NO_FIX_KNOWN = (
        "OSV lists no fixed or last affected version for the range that"
        " holds the installed version: no fixed version is known"
    )
    OSV_NOT_IN_RANGE = "installed version is outside every OSV affected range"
    OSV_PAST_KNOWN_END = (
        "likely not affected: past GitHub's last known affected version;"
        " confirm it, then close it with an exception"
    )
    OSV_NO_FIX = (
        "OSV lists no fixed version above the installed version (an advisory"
        " with only a last affected version: later versions are not affected)"
    )
    OSV_NO_FIX_LISTED = (
        "OSV lists the installed version as affected by name and gives no"
        " fixed version: no fixed version is known"
    )
    OSV_NO_FIX_KNOWN_END = (
        "OSV lists no fixed version above the installed version; later"
        " versions are likely not affected, according to GitHub's last known"
        " affected version"
    )
    OSV_UNUSABLE = "OSV range or fixed version not usable"
    OSV_NO_RANGE = (
        "OSV advisory gives no version range to check (only a commit range,"
        " a range with no introduced version, or none)"
    )
    OSV_NOT_LISTED = (
        "OSV has no advisory with this ID for the package (none yet, or the"
        " scanner names the package or the advisory differently)"
    )
    NSWG_NOT_MATCHED = (
        "Node Security WG advisory with no CVE and no single fix to match;"
        " not decided from OSV"
    )
    # A scanner's own fixed versions, read only when no vendor or OSV data
    # decides (V2B-D29).
    SCANNER_FIX_AVAILABLE = (
        "the scanner's fix on the same major release is newer than the"
        " installed version; no vendor or OSV data decided"
    )
    SCANNER_FIX_AVAILABLE_BELOW_ONE = (
        "the scanner's fix on the same minor release (below 1.0) is newer"
        " than the installed version; no vendor or OSV data decided"
    )
    SCANNER_FIX_LATER_MAJOR = (
        "the scanner lists a fix only on a later major release; no vendor or"
        " OSV data decided"
    )
    SCANNER_FIX_LATER_MINOR = (
        "the scanner lists a fix only on a later minor release (below 1.0);"
        " no vendor or OSV data decided"
    )
    OSV_NOT_DOWNLOADED_PYPI = (
        "OSV data for pypi not downloaded (sync-feeds --osv pypi)"
    )
    OSV_NOT_DOWNLOADED_NPM = (
        "OSV data for npm not downloaded (sync-feeds --osv npm)"
    )
    OSV_NOT_DOWNLOADED_MAVEN = (
        "OSV data for maven not downloaded (sync-feeds --osv maven)"
    )
    OSV_NOT_DOWNLOADED_GO = (
        "OSV data for go not downloaded (sync-feeds --osv go)"
    )
    OSV_NOT_DOWNLOADED_CARGO = (
        "OSV data for cargo not downloaded (sync-feeds --osv cargo)"
    )
    OSV_NOT_DOWNLOADED_RUBYGEMS = (
        "OSV data for rubygems not downloaded (sync-feeds --osv rubygems)"
    )


class OperatingSystem(str, enum.Enum):
    """The OS families `--operating-system` selects (V2B-D27).

    Each names one source of OS data. Rocky Linux and AlmaLinux follow
    `rhel`, as they read Red Hat's data.
    """

    RHEL = "rhel"
    AMAZON_LINUX = "amazon-linux"
    DEBIAN = "debian"
    ALPINE = "alpine"
    UBUNTU = "ubuntu"


class OsFamily(str, enum.Enum):
    """Operating-system families the engine understands (design 5.2).

    Rocky Linux and AlmaLinux are rebuilds of Red Hat Enterprise Linux and
    use Red Hat's data as an approximation. Amazon Linux (2 and 2023) has its
    own advisories (V2B-D5, V2B-D14) and never uses Red Hat's;
    Debian and Alpine have their own trackers (V2B-D17), and Ubuntu its own
    OVAL data (V2B-D24).
    """

    RHEL = "rhel"
    ROCKY = "rocky"
    ALMA = "alma"
    AMAZON = "amazon"
    DEBIAN = "debian"
    ALPINE = "alpine"
    UBUNTU = "ubuntu"


class JavaVendor(str, enum.Enum):
    """A JDK builder whose end-of-life dates are known (V4-D30).

    Each has its own endoflife.date list: `eclipse-temurin`,
    `amazon-corretto`, `redhat-build-of-openjdk` and `oracle-jdk`.
    """

    TEMURIN = "temurin"
    CORRETTO = "corretto"
    REDHAT = "redhat"
    ORACLE = "oracle"


class BuildFileKind(str, enum.Enum):
    """A project build file `ingest --build-file` reads (V4-D29, V4-D30)."""

    POM = "pom"
    GRADLE = "gradle"
    DOCKERFILE = "dockerfile"
