"""Reads a Trivy JSON report (V2B-D3, accepted 2026-11-28).

A report scans one artifact: a container image, a repository or a filesystem.
The artifact becomes one asset (`identity.image_identity` and its siblings),
and each vulnerability of a result of class `os-pkgs` or `lang-pkgs` becomes
one finding. Every value this module accepts was read from Trivy's own source
(spec v0.2b section 3, `tests/trivy_fixtures_test.py`).

The file is untrusted input (decision 0014): a size cap, a cap on results and
vulnerabilities, strict types, no `NaN`, and a refusal that never repeats what
the file says. A structural problem (a field of the wrong type where Trivy
writes a list or an object) refuses the file; a single vulnerability that is
missing a required field or has an unreadable one is refused and counted, and
a result of any other class (secrets, misconfigurations, licences) is skipped
and counted.

For an operating-system result, each vulnerability is also joined to its
package in `Packages` to read the source package it was built from (spec
V2B-D18): Debian and Alpine publish fixes by source package and source
version, as Trivy itself matches them. A package entry that cannot be read,
or a join that is missing or ambiguous, gives no source; nothing is refused
for it.

For a language result, a transitive package's direct parents are read from
the result's dependency graph when Trivy wrote one (`--list-all-pkgs`, spec
v0.4 V4-D24, `trivy_graph`).
"""

import dataclasses
import datetime
import re
from collections.abc import Callable, Iterable, Mapping
from typing import IO, Any, Final

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.domain import text as safe_text
from patchtrain.ingest import common
from patchtrain.ingest import drafts
from patchtrain.ingest import nswg_cves
from patchtrain.ingest import os_branch
from patchtrain.ingest import trivy_graph

MAX_JSON_BYTES: Final = 256 * 1024 * 1024
"""The largest report read. A Debian 11 image with 17,686 findings gave
a 96.7 MB report, 98% of it vulnerability entries; this is about 2.6 times
that. Each vulnerability entry is cut to the fields read as it is decoded
(`_slimmer`), so memory follows what is kept, not the file's size."""
# What the size error says to do.
_TOO_LARGE: Final = (
    "Most of a report this size is its vulnerability entries: scan"
    " the image with Grype instead, or with Trivy's --severity or"
    " --ignore-unfixed, which leave findings out of the report"
)
# The vulnerability fields no reader uses, and the largest: the description,
# references, CWE and vendor lists, and dates. Dropped as each entry is
# decoded.
_UNREAD_FIELDS: Final = frozenset(
    {
        "Description",
        "References",
        "CweIDs",
        "VendorIDs",
        "VendorSeverity",
        "PrimaryURL",
        "DataSource",
        "PublishedDate",
        "LastModifiedDate",
    }
)
MAX_RESULTS: Final = 10_000
MAX_VULNERABILITIES: Final = 1_000_000
MAX_PACKAGES: Final = 1_000_000

ARTIFACT_TYPES: Final = frozenset(
    {"container_image", "filesystem", "repository"}
)
"""The artifact types read; Trivy also writes `cyclonedx`, `spdx`,
`aws_account` and `vm`, which are not."""
CLASSES: Final = frozenset({"os-pkgs", "lang-pkgs"})
SEVERITIES: Final = {
    "CRITICAL": enums.SourceSeverity.CRITICAL,
    "HIGH": enums.SourceSeverity.HIGH,
    "MEDIUM": enums.SourceSeverity.MEDIUM,
    "LOW": enums.SourceSeverity.LOW,
    "UNKNOWN": None,
}
"""Trivy's severities, as the source severity they give. `UNKNOWN`, and any
other word, gives none (V2B-D3)."""

_E = enums.PackageEcosystem
_RPM_TYPES = (
    "redhat centos centos-stream rocky alma oracle amazon fedora photon"
    " azurelinux cbl-mariner sles slem opensuse opensuse-leap"
    " opensuse-tumbleweed bottlerocket coreos"
).split()
_DEB_TYPES = ["debian", "ubuntu"]
_APK_TYPES = ["alpine", "wolfi", "chainguard", "minimos"]
_NPM_TYPES = "npm yarn pnpm node-pkg bun javascript".split()
_PYPI_TYPES = "pip pipenv poetry uv pylock python-pkg".split()
_MAVEN_TYPES = ["jar", "pom", "gradle", "sbt"]
_GO_TYPES = ["gomod", "gobinary"]
_CARGO_TYPES = ["cargo", "rustbinary"]
_RUBY_TYPES = ["bundler", "gemspec"]
ECOSYSTEMS: Final[dict[str, enums.PackageEcosystem]] = {
    **dict.fromkeys(_RPM_TYPES, _E.RPM),
    **dict.fromkeys(_DEB_TYPES, _E.DEB),
    **dict.fromkeys(_APK_TYPES, _E.APK),
    **dict.fromkeys(_NPM_TYPES, _E.NPM),
    **dict.fromkeys(_PYPI_TYPES, _E.PYPI),
    **dict.fromkeys(_MAVEN_TYPES, _E.MAVEN),
    **dict.fromkeys(_GO_TYPES, _E.GO),
    **dict.fromkeys(_CARGO_TYPES, _E.CARGO),
    **dict.fromkeys(_RUBY_TYPES, _E.RUBYGEMS),
}
"""Trivy's `Type` to the package ecosystem. A type not listed (PHP, .NET,
conda and the rest) is kept as `product`, which has no lifecycle source, and is
counted."""

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
_NSWG = re.compile(r"NSWG-ECO-([0-9]{1,6})", re.IGNORECASE)
_ARCH = re.compile(r"[A-Za-z0-9_]{1,16}")
_MAX_NAME = 256
_MAX_VERSION = 128
_MAX_FIXED = 256
_MAX_TITLE = 300
_MAX_OS = 100
_MAX_LOCATION = 512
"""The longest `Target` or `PkgPath` kept (V4-D81); a longer one is
dropped, not cut, so a kept path is never a wrong one."""
_SOURCE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._~-]{0,127}")
# No `:` here: Trivy gives the epoch on its own (`SrcEpoch`), and a colon in
# the version or release would read as a larger epoch.
_SOURCE_PART = re.compile(r"[A-Za-z0-9.+~_-]{1,128}")
_MAX_EPOCH = 1_000_000
_AMBIGUOUS: Final = ("", "")


def _arch(identifier: object) -> str:
    """Reads the architecture from a package URL's `arch` qualifier.

    Args:
        identifier: The vulnerability's `PkgIdentifier` object.

    Returns:
        The architecture (`x86_64`), or an empty string.
    """
    if not isinstance(identifier, dict):
        return ""
    return common.purl_qualifier(identifier.get("PURL"), "arch", _ARCH)


def _source(package: object) -> tuple[str, str] | None:
    """Reads a package's source name and version, as Trivy formats them.

    Args:
        package: One element of a result's `Packages`.

    Returns:
        `(name, version)` with the version as `[epoch:]version[-release]`
        (Trivy's `FormatSrcVersion`), or None when the name or the version
        is missing or unusable. Both are needed: a fix is a source version,
        and a binary's own version can differ from its source's.
    """
    if not isinstance(package, dict):
        return None
    name = package.get("SrcName")
    version = package.get("SrcVersion")
    release = package.get("SrcRelease", "")
    epoch = package.get("SrcEpoch", 0)
    if (
        not isinstance(name, str)
        or not _SOURCE_NAME.fullmatch(name)
        or not isinstance(version, str)
        or not _SOURCE_PART.fullmatch(version)
        or not isinstance(release, str)
        or (release and not _SOURCE_PART.fullmatch(release))
        or isinstance(epoch, bool)
        or not isinstance(epoch, int)
        or not 0 <= epoch <= _MAX_EPOCH
    ):
        return None
    text = f"{version}-{release}" if release else version
    return name, f"{epoch}:{text}" if epoch else text


def _keys(identifier: object, package_id: object) -> list[str]:
    """The keys a package is named by: `UID:...` first, then `ID:...`.

    Args:
        identifier: A `PkgIdentifier` (on a vulnerability) or `Identifier`
            (on a package) object, read for its `UID`.
        package_id: A vulnerability's `PkgID` or a package's `ID`.

    Returns:
        The keys that are non-empty strings, UID first.
    """
    keys = []
    uid = identifier.get("UID") if isinstance(identifier, dict) else None
    if isinstance(uid, str) and uid:
        keys.append(f"UID:{uid}")
    if isinstance(package_id, str) and package_id:
        keys.append(f"ID:{package_id}")
    return keys


def _sources(
    result: Mapping[str, Any],
) -> dict[str, tuple[str, str] | None]:
    """Maps each package key of an OS result to its source name and version.

    Every package entry that is an object records its keys, including one
    whose source cannot be read (as None). So a key that two entries share
    with different answers (two sources, or a source and an unreadable
    one) is ambiguous and never guessed.

    Args:
        result: One result of class `os-pkgs`.

    Returns:
        Key (`UID:...` or `ID:...`) to `(name, version)`, None for an entry
        with no usable source, or `_AMBIGUOUS` when entries disagree.

    Raises:
        ScanParseError: `Packages` is there but is not a list, or the
            report lists more packages than the limit.
    """
    packages = result.get("Packages", [])
    if not isinstance(packages, list):
        raise common.ScanParseError("a result's Packages is not a list")
    if len(packages) > MAX_PACKAGES:
        raise common.ScanParseError(
            f"a result has more than {MAX_PACKAGES} packages"
        )
    found: dict[str, tuple[str, str] | None] = {}
    for package in packages:
        if not isinstance(package, dict):
            continue
        source = _source(package)
        for key in _keys(package.get("Identifier"), package.get("ID")):
            if key in found and found[key] != source:
                found[key] = _AMBIGUOUS
            else:
                found[key] = source
    return found


def _vulnerability_source(
    vulnerability: Mapping[str, Any],
    sources: Mapping[str, tuple[str, str] | None],
) -> tuple[str, str] | None:
    """Finds a vulnerability's package source: by UID first, then by ID.

    Args:
        vulnerability: One readable vulnerability.
        sources: What `_sources` built for its result.

    Returns:
        The `(name, version)` of the first key that names a package, or None
        when no key does, that package has no usable source, or the key is
        ambiguous.
    """
    for key in _keys(
        vulnerability.get("PkgIdentifier"), vulnerability.get("PkgID")
    ):
        if key in sources:
            found = sources[key]
            return None if found == _AMBIGUOUS else found
    return None


class _Row:
    """What one readable vulnerability gives, before slots are decided."""

    __slots__ = (
        "advisory",
        "cve",
        "name",
        "arch",
        "version",
        "fixed",
        "title",
        "severity",
        "status",
        "ecosystem",
        "source",
        "cvss",
        "parents",
        "dependents",
        "location",
    )

    def __init__(
        self,
        advisory: str,
        cve: str | None,
        name: str,
        arch: str,
        version: str,
        fixed: str | None,
        title: str | None,
        severity: enums.SourceSeverity | None,
        status: enums.SourceStatus | None,
        ecosystem: enums.PackageEcosystem,
        source: tuple[str, str] | None = None,
        cvss: float | None = None,
        parents: tuple[str, ...] = (),
        dependents: tuple[str, ...] = (),
        location: records.PackageLocation | None = None,
    ) -> None:
        self.advisory = advisory
        self.cve = cve
        self.name = name
        self.arch = arch
        self.version = version
        self.fixed = fixed
        self.title = title
        self.severity = severity
        self.status = status
        self.ecosystem = ecosystem
        self.source = source
        self.cvss = cvss
        self.parents = parents
        self.dependents = dependents
        self.location = location


def _cvss(vulnerability: Mapping[str, Any]) -> float | None:
    """Reads the CVSS score of the vendor Trivy took the severity from.

    Trivy gives a score per vendor (`nvd`, `ghsa`, `redhat`, ...), which can
    differ, and `SeveritySource` names the vendor it took the severity from.
    That vendor's score is used, so this tool chooses no vendor (spec v0.4
    V4-D23). A vendor with only a CVSS 4.0 score, as many new GHSA records
    have, gives that score (V4-D27 (a)).

    Args:
        vulnerability: One element of a result's `Vulnerabilities`.

    Returns:
        The vendor's V3 score, else its V2 score, else its V4.0 score
            (`V40Score`); None when the vulnerability
        names no source, the source has no score, or a score is not a number
        from 0 to 10.
    """
    vendor = vulnerability.get("SeveritySource")
    scores = vulnerability.get("CVSS")
    if not isinstance(vendor, str) or not isinstance(scores, dict):
        return None
    entry = scores.get(vendor)
    if not isinstance(entry, dict):
        return None
    for key in ("V3Score", "V2Score", "V40Score"):
        value = entry.get(key)
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and drafts.CVSS_MIN <= value <= drafts.CVSS_MAX
        ):
            return float(value)
    return None


def _status(value: object) -> enums.SourceStatus | None:
    """Reads a vulnerability's `Status`.

    Args:
        value: The `Status` value from the report.

    Returns:
        The status, or None when it is missing or not one of the eight words
        Trivy writes. A word outside that list is not a refusal (as for a
        severity), because nothing here decides on it.
    """
    if not isinstance(value, str):
        return None
    try:
        return enums.SourceStatus(value)
    except ValueError:
        return None


def _row(
    vulnerability: object,
    result_class: str,
    ecosystem: enums.PackageEcosystem,
) -> _Row | None:
    """Reads one vulnerability, or returns None when it is not readable.

    Args:
        vulnerability: One element of a result's `Vulnerabilities`.
        result_class: `os-pkgs` or `lang-pkgs`; only the first has an
            architecture.
        ecosystem: The ecosystem the result's `Type` gives.

    Returns:
        The row, or None when a required field (`VulnerabilityID`,
        `PkgName`, `InstalledVersion`, `Severity`) is missing or not usable,
        or `FixedVersion` is not. `Status` is read, but a missing or unknown one
        is not a refusal.
    """
    if not isinstance(vulnerability, dict):
        return None
    advisory = common.bounded_text(vulnerability.get("VulnerabilityID"), 64)
    name = common.bounded_text(vulnerability.get("PkgName"), _MAX_NAME)
    version = common.bounded_text(
        vulnerability.get("InstalledVersion"), _MAX_VERSION
    )
    severity_text = vulnerability.get("Severity")
    if (
        advisory is None
        or _ADVISORY.fullmatch(advisory) is None
        or name is None
        or version is None
        or not isinstance(severity_text, str)
    ):
        return None
    fixed = vulnerability.get("FixedVersion")
    if fixed is not None and fixed != "":
        fixed = common.bounded_text(fixed, _MAX_FIXED)
        if fixed is None:
            return None
    else:
        fixed = None
    cve = None
    if ecosystem == _E.NPM and (nswg := _NSWG.fullmatch(advisory)):
        # An old Node Security WG ID that the Working Group's data ties to
        # one CVE is that CVE, so it merges with the CVE's own finding.
        advisory = nswg_cves.NSWG_TO_CVE.get(int(nswg.group(1)), advisory)
    if identity.CVE_ID.fullmatch(advisory.upper()):
        advisory = cve = advisory.upper()
    if ecosystem == _E.PYPI:
        name = identity.pypi_name(name)
    title = common.bounded_text(vulnerability.get("Title"), _MAX_TITLE)
    if title is not None:
        # Defence in depth: a spreadsheet must not run a stored title.
        title = safe_text.neutralize_formula(title)[:_MAX_TITLE]
    return _Row(
        advisory,
        cve,
        name,
        _arch(vulnerability.get("PkgIdentifier"))
        if result_class == "os-pkgs"
        else "",
        version,
        fixed,
        title,
        SEVERITIES.get(severity_text),
        _status(vulnerability.get("Status")),
        ecosystem,
        cvss=_cvss(vulnerability),
    )


_GIVE_PATH = (
    "; or give the folder's full path to ingest instead:"
    " --artifact-path /full/path"
)
"""Added to the relative-path refusal: the other way out (V4-D16)."""


def _artifact(
    report: Mapping[str, Any], artifact_path: str | None = None
) -> identity.ArtifactIdentity:
    """Builds the identity of the scanned artifact.

    Args:
        report: The report's top-level object.
        artifact_path: The full path `ingest --artifact-path` gives for a
            repository or filesystem report whose `ArtifactName` is
            relative (V4-D16), or None.

    Returns:
        The artifact's identity.

    Raises:
        ScanParseError: The artifact type is not read, or its name is
            missing or unusable; or `artifact_path` was given for an image,
            or for a report whose name is not a relative path.
    """
    kind = report.get("ArtifactType")
    if not isinstance(kind, str) or kind not in ARTIFACT_TYPES:
        raise common.ScanParseError(
            "the report's artifact type is not read (a container image, a"
            " repository or a filesystem is)"
        )
    name = report.get("ArtifactName")
    if not isinstance(name, str) or not name.strip():
        # A missing name is not a relative one, so no option can stand in.
        raise common.ScanParseError("the report has no artifact name")
    if artifact_path is not None:
        name = _given_path(kind, name, artifact_path)
    try:
        if kind == "container_image":
            return identity.image_identity(name)
        if kind == "repository":
            return identity.repository_identity(name)
        return identity.filesystem_identity(name)
    except ValueError as error:
        if artifact_path is not None:
            raise common.ScanParseError(f"--artifact-path: {error}") from error
        hint = _GIVE_PATH if identity.is_relative_path(name) else ""
        raise common.ScanParseError(
            f"the artifact name: {error}{hint}"
        ) from error


def _given_path(kind: str, name: str, artifact_path: str) -> str:
    """Checks `ingest --artifact-path` against the report (V4-D16).

    Args:
        kind: The report's `ArtifactType`.
        name: The report's `ArtifactName`.
        artifact_path: The path the option gives.

    Returns:
        The path, to use in place of the name. It is then checked as an
        `ArtifactName` would be.

    Raises:
        ScanParseError: The report is of an image, its name is not a
            relative path, or the path given is not a full path.
    """
    if kind == "container_image":
        raise common.ScanParseError(
            "--artifact-path applies to a repository or filesystem report;"
            " this report is of a container image"
        )
    if not identity.is_relative_path(name):
        raise common.ScanParseError(
            "--artifact-path applies only when the report's artifact name is"
            " a relative path; this report names its own full path or URL,"
            " so leave the option out"
        )
    if not identity.is_full_path(artifact_path):
        raise common.ScanParseError(
            "--artifact-path must be the folder's full path, such as"
            " /srv/app"
        )
    return artifact_path


def _os_parts(report: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Reads the OS family and release from the report's metadata.

    Args:
        report: The report's top-level object.

    Returns:
        `(family, name)`, such as `("redhat", "9.4")`; each None when the
        report has none or it is not usable text.
    """
    metadata = report.get("Metadata")
    system = metadata.get("OS") if isinstance(metadata, dict) else None
    if not isinstance(system, dict):
        return None, None
    return common.bounded_text(system.get("Family"), 40), common.bounded_text(
        system.get("Name"), 40
    )


def _operating_system(report: Mapping[str, Any]) -> str | None:
    """Reads the OS text (`family name`) from the report's metadata.

    Args:
        report: The report's top-level object.

    Returns:
        For example `redhat 9.4`, or None when the report has none.
    """
    family, name = _os_parts(report)
    if family is None:
        return None
    return common.bounded_text(f"{family} {name}" if name else family, _MAX_OS)


def _image_attributes(
    report: Mapping[str, Any], artifact: identity.ArtifactIdentity
) -> tuple[str | None, str | None]:
    """Reads the digests an image scan covered (V2B-D2).

    Args:
        report: The report's top-level object.
        artifact: The scanned artifact's identity.

    Returns:
        `(image_digest, image_id)`, each a `sha256:` digest or None. The
        first is the digest the reference names, else the digest of the
        `RepoDigests` entry for this image's own name. Both are None for a
        repository or a filesystem, and for anything that is not exactly a
        `sha256:` digest of 64 lower-case hex digits.
    """
    if artifact.asset_type != enums.AssetType.CONTAINER:
        return None, None
    metadata = report.get("Metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    image_id = metadata.get("ImageID")
    if not isinstance(image_id, str) or not _DIGEST.fullmatch(image_id):
        image_id = None
    digest = artifact.digest
    if digest is None:
        repo_digests = metadata.get("RepoDigests")
        for entry in repo_digests if isinstance(repo_digests, list) else []:
            if not isinstance(entry, str) or "@" not in entry:
                continue
            # Only the name is compared without case; the digest must
            # already be lower-case hex, never repaired.
            name, _, found = entry.partition("@")
            if name.lower() == artifact.cluster and _DIGEST.fullmatch(found):
                digest = found
                break
    return digest, image_id


_SOURCE_LABEL = "org.opencontainers.image.source"


def _image_source(
    report: Mapping[str, Any], artifact: identity.ArtifactIdentity
) -> tuple[tuple[tuple[str, str], ...], int]:
    """Reads an image's source label as a link to a repository (V4-D54).

    Args:
        report: The report's top-level object.
        artifact: The scanned artifact's identity.

    Returns:
        `((image ID, repository ID),)` when the label is a usable URL, and
        the number of labels that were not (0 or 1). The label's text is
        never kept.
    """
    if artifact.asset_type != enums.AssetType.CONTAINER:
        return (), 0
    found: Any = report.get("Metadata")
    for key in ("ImageConfig", "config", "Labels"):
        found = found.get(key) if isinstance(found, dict) else None
    label = found.get(_SOURCE_LABEL) if isinstance(found, dict) else None
    if label is None:
        return (), 0
    repo = identity.source_repository_identity(label)
    if repo is None:
        return (), 1
    return ((artifact.asset_id, repo.asset_id),), 0


def _slimmer(
    found: dict[str, records.AdvisoryReferences],
) -> Callable[[list[tuple[str, Any]]], dict[str, Any]]:
    """Makes the decode hook that cuts a finding's unread fields.

    Args:
        found: Filled with each advisory ID's reference URLs (upper case,
            first seen kept; V4-D77), read before they are cut, so the
            URLs are held once per ID and not per finding.

    Returns:
        The hook: it builds one decoded object, and only an object that
        names a `VulnerabilityID` is cut, so the report's other objects
        are kept whole. A later repeat of a key wins, as with `json.loads`.
    """

    def slim(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        built = dict(pairs)
        advisory = built.get("VulnerabilityID")
        if advisory is None:
            return built
        if isinstance(advisory, str) and advisory.upper() not in found:
            found[advisory.upper()] = common.references(
                built.get("PrimaryURL"), built.get("References")
            )
        for field in _UNREAD_FIELDS.intersection(built):
            del built[field]
        return built

    return slim


def _check_schema(report: Any) -> None:
    """Checks that the decoded JSON is a Trivy report.

    Args:
        report: The decoded JSON.

    Raises:
        ScanParseError: The file is not a Trivy report (SchemaVersion 2).
    """
    if (
        not isinstance(report, dict)
        or isinstance(report.get("SchemaVersion"), bool)
        or report.get("SchemaVersion") != 2
    ):
        raise common.ScanParseError(
            "the file is not a Trivy report (SchemaVersion 2 is read)"
        )


def _results(report: Mapping[str, Any]) -> list[Any]:
    """Returns the report's `Results`.

    Args:
        report: The decoded report.

    Returns:
        The results, or an empty list when the report has none.

    Raises:
        ScanParseError: `Results` is not a list or is longer than
            `MAX_RESULTS`.
    """
    results = report.get("Results", [])
    if not isinstance(results, list):
        raise common.ScanParseError("the report's Results is not a list")
    if len(results) > MAX_RESULTS:
        raise common.ScanParseError(
            f"the report has more than {MAX_RESULTS} results"
        )
    return results


def _location(
    result: Mapping[str, Any], vulnerability: Mapping[str, Any]
) -> records.PackageLocation | None:
    """Where the scanner found a vulnerability's package (V4-D81).

    Args:
        result: The result, for its `Target` and `Type`.
        vulnerability: The vulnerability, for its `PkgPath`.

    Returns:
        The location, or None when the result has no readable `Target`.
        A `PkgPath` that is not readable is left out.
    """
    where = common.bounded_text(result.get("Target"), _MAX_LOCATION)
    if where is None:
        return None
    path = common.bounded_text(vulnerability.get("PkgPath"), _MAX_LOCATION)
    kind = result.get("Type")
    return records.PackageLocation(
        where, path or "", kind if kind in ECOSYSTEMS else ""
    )


def _read_rows(
    results: list[Any], installed: set[tuple[str, str]]
) -> tuple[list[_Row], int, int, int, int]:
    """Reads every vulnerability of the results that Trivy gave a class.

    Args:
        results: The report's results (`_results`).
        installed: Filled with the `(name, version)` of each npm package
            the npm results list, up to `MAX_PACKAGES`.

    Returns:
        The readable rows, how many vulnerabilities could not be read, how
        many results were skipped for a class this tool does not read, and
        how many language results with a readable vulnerability have no
        dependency graph (V4-D24), and how many have one that
        cannot be read.

    Raises:
        ScanParseError: A result is not an object, a result's
            `Vulnerabilities` is not a list, or the report holds more than
            `MAX_VULNERABILITIES`.
    """
    rows: list[_Row] = []
    refused = skipped = seen = graphless = unreadable = 0
    for result in results:
        if not isinstance(result, dict):
            raise common.ScanParseError(
                "a result of the report is not an object"
            )
        result_class = result.get("Class")
        if result_class not in CLASSES:
            skipped += 1
            continue
        vulnerabilities = result.get("Vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise common.ScanParseError(
                "a result's Vulnerabilities is not a list"
            )
        seen += len(vulnerabilities)
        if seen > MAX_VULNERABILITIES:
            raise common.ScanParseError(
                f"the report has more than {MAX_VULNERABILITIES}"
                " vulnerabilities"
            )
        kind = result.get("Type")
        mapped = ECOSYSTEMS.get(kind) if isinstance(kind, str) else None
        ecosystem = mapped or _E.PRODUCT
        sources = _sources(result) if result_class == "os-pkgs" else {}
        graph = (
            trivy_graph.read(result) if result_class == "lang-pkgs" else None
        )
        if graph is trivy_graph.UNREADABLE and vulnerabilities:
            unreadable += 1
        elif graph is None and result_class == "lang-pkgs" and vulnerabilities:
            graphless += 1
        if result_class == "lang-pkgs" and ecosystem == _E.NPM:
            for package in trivy_graph.npm_packages(result):
                if len(installed) < MAX_PACKAGES:
                    installed.add(package)
        for vulnerability in vulnerabilities:
            row = _row(vulnerability, str(result_class), ecosystem)
            if row is None:
                refused += 1
                continue
            row.source = _vulnerability_source(vulnerability, sources)
            row.location = _location(result, vulnerability)
            row.parents = trivy_graph.direct_parents(
                graph, vulnerability.get("PkgID")
            )
            if ecosystem == _E.NPM:
                row.dependents = trivy_graph.dependents(
                    graph, vulnerability.get("PkgID")
                )
            rows.append(row)
    return rows, refused, skipped, graphless, unreadable


def _findings(
    rows: list[_Row], asset_id: str
) -> dict[tuple[str, str, str, str, str], records.FindingRecord]:
    """Turns the rows into findings, one per natural key.

    Args:
        rows: The readable rows, in report order.
        asset_id: The scanned artifact's asset.

    Returns:
        The findings by natural key. A package at several versions gets one
        finding per version, told apart by the slot. Where two rows of one
        finding disagree on its source, the finding keeps none.
    """
    versions: dict[tuple[str, str], set[str]] = {}
    for row in rows:
        versions.setdefault((row.name, row.arch), set()).add(row.version)
    findings: dict[tuple[str, str, str, str, str], records.FindingRecord] = {}
    for row in rows:
        slot = row.version if len(versions[(row.name, row.arch)]) > 1 else ""
        finding = records.FindingRecord(
            asset_id=asset_id,
            advisory_id=row.advisory,
            cve_id=row.cve,
            package_key=row.name,
            raw_plugin_id=None,
            title=row.title,
            cvss_score=row.cvss,
            arch=row.arch,
            package_slot=slot,
            package_name=row.name,
            installed_version=row.version,
            scanner_fixed_ver=row.fixed,
            package_ecosystem=row.ecosystem,
            source_facts=records.SourceFacts(
                severity=row.severity, status=row.status
            ),
            source_component=row.source[0] if row.source else None,
            source_version=row.source[1] if row.source else None,
            direct_parents=row.parents,
            dependents=row.dependents,
            locations=(row.location,) if row.location else (),
        )
        kept = findings.setdefault(finding.natural_key, finding)
        if not set(finding.locations) <= set(kept.locations):
            # The same package in two targets: keep where both were found.
            kept = findings[finding.natural_key] = dataclasses.replace(
                kept,
                locations=tuple(
                    sorted({*kept.locations, *finding.locations})[
                        : records.MAX_LOCATIONS
                    ]
                ),
            )
        if kept.dependents != finding.dependents:
            # The same package in two targets: keep the dependents of both.
            kept = findings[finding.natural_key] = dataclasses.replace(
                kept,
                dependents=tuple(
                    sorted({*kept.dependents, *finding.dependents})[
                        : trivy_graph.MAX_DEPENDENTS
                    ]
                ),
            )
        if kept.direct_parents != finding.direct_parents:
            # The same package in two targets: name the parents of both.
            kept = findings[finding.natural_key] = dataclasses.replace(
                kept,
                direct_parents=tuple(
                    sorted({*kept.direct_parents, *finding.direct_parents})[
                        : trivy_graph.MAX_PARENTS
                    ]
                ),
            )
        if (kept.source_component, kept.source_version) != (
            finding.source_component,
            finding.source_version,
        ):
            # Two vulnerabilities of one finding disagree on its source:
            # keep none rather than guess (V2B-D18 c).
            findings[finding.natural_key] = dataclasses.replace(
                kept, source_component=None, source_version=None
            )
    return findings


def _asset(
    report: Mapping[str, Any],
    artifact: identity.ArtifactIdentity,
    observed_at: datetime.datetime,
) -> records.AssetRecord:
    """Builds the one asset a report stands for.

    Args:
        report: The decoded report.
        artifact: The scanned artifact's identity.
        observed_at: The ingest time, recorded as first and last seen.

    Returns:
        The artifact as an asset. An image gets its operating-system branch,
        which lets an RPM finding reach the Red Hat stream.
    """
    # Only an image has an operating system the lifecycle engine can use; the
    # branch is what lets an RPM finding reach the Red Hat stream.
    release = (
        os_branch.from_family(*_os_parts(report))
        if artifact.asset_type == enums.AssetType.CONTAINER
        else None
    )
    return records.AssetRecord(
        asset_id=artifact.asset_id,
        asset_type=artifact.asset_type,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn=None,
        ip_address=None,
        operating_system=_operating_system(report),
        first_seen=observed_at,
        last_seen=observed_at,
        cluster=artifact.cluster,
        spelling=artifact.spelling,
        os_major_branch=release.branch if release else None,
        is_derivative_approx=release.is_derivative_approx if release else False,
    )


def parse(
    stream: IO[bytes],
    *,
    observed_at: datetime.datetime,
    max_bytes: int = common.DEFAULT_MAX_BYTES,
    artifact_path: str | None = None,
) -> records.ParsedScan:
    """Parses a Trivy JSON report.

    Args:
        stream: The report, as bytes (UTF-8).
        observed_at: The ingest time, recorded as the asset's first and last
            seen.
        max_bytes: The general file limit; the report is also held to
            `MAX_JSON_BYTES`.
        artifact_path: The full path of a repository or filesystem whose
            report names it by a relative path (`ingest --artifact-path`,
            V4-D16), or None.

    Returns:
        The artifact as one asset, its findings (a package at several
        versions gets one finding per version, told apart by the slot), and
        the counts of vulnerabilities refused, results skipped and findings
        whose type has no ecosystem.

    Raises:
        ScanParseError: The file is too large, not UTF-8 JSON, not a Trivy
            report, or has a field of the wrong type. The message never
            repeats the file's text.
    """
    cited: dict[str, records.AdvisoryReferences] = {}
    report = common.load_json(
        stream,
        min(max_bytes, MAX_JSON_BYTES),
        MAX_JSON_BYTES,
        "Trivy reports",
        _TOO_LARGE,
        _slimmer(cited),
    )
    _check_schema(report)
    artifact = _artifact(report, artifact_path)
    installed: set[tuple[str, str]] = set()
    rows, refused, skipped, graphless, unreadable = _read_rows(
        _results(report), installed
    )
    findings = _findings(rows, artifact.asset_id)
    # Counted on the stored findings, after the merge above.
    unmapped = sum(f.package_ecosystem == _E.PRODUCT for f in findings.values())
    asset = _asset(report, artifact, observed_at)
    image_digest, image_id = _image_attributes(report, artifact)
    sources, ignored = _image_source(report, artifact)
    return records.ParsedScan(
        scan_policy_name=None,
        assets=(asset,),
        findings=tuple(findings.values()),
        # The scan read the artifact's packages itself, so a package it no
        # longer reports is fixed: the same as a credentialed host scan.
        coverage=(records.AssetCoverage(asset.asset_id, True),),
        refused_rows=refused,
        skipped_results=skipped,
        unmapped_findings=unmapped,
        graphless_results=graphless,
        unreadable_graphs=unreadable,
        installed=tuple(
            (artifact.asset_id, _E.NPM.value, name, version)
            for name, version in sorted(installed)
        ),
        image_digest=image_digest,
        image_id=image_id,
        digest_only_images=int((artifact.tag or "").startswith("@")),
        sources=sources,
        ignored_sources=ignored,
        references=_cited(cited, findings.values()),
    )


def _cited(
    cited: Mapping[str, records.AdvisoryReferences],
    findings: Iterable[records.FindingRecord],
) -> tuple[tuple[str, records.AdvisoryReferences], ...]:
    """The reference URLs of the advisory IDs the findings kept (V4-D77).

    Args:
        cited: Each advisory ID the report named, to its URLs.
        findings: The findings kept.

    Returns:
        `(ID, URLs)` for each kept ID that has any URL, sorted by ID.
    """
    kept = {(f.advisory_id or "").upper() for f in findings}
    return tuple(
        (advisory, held)
        for advisory, held in sorted(cited.items())
        if advisory in kept and (held.primary or held.urls)
    )
