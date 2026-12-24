"""Reads a Grype JSON report (spec rows GO-D1 to GO-D7, accepted 2026-12-13).

A report scans one source: a container image or a folder. The source becomes
one asset, named by the same `identity` functions as a Trivy report's, and each
match becomes one finding. The file is untrusted input (decision 0014), read
with the Trivy adapter's limits and rules: a structural problem refuses the
file, and a match with a missing or unusable field is refused and counted.

- **Advisory (GO-D1).** A match on a GHSA or other non-CVE ID takes the CVE
  of its `relatedVulnerabilities` when there is exactly one, so one
  vulnerability is one finding whichever scanner found it. The tool's own ID
  is kept in `raw_plugin_id`.
- **Fix state (GO-D3).** `fixed` with versions gives the scanner's fix
  (V2B-D29). Every state is kept as the source status, so `wont-fix` is
  counted like Trivy's `will_not_fix` and never changes lifecycle or priority
  (V2B-D13).
- **Binary matches (GO-D5).** A `binary` match (a runtime found by its file)
  has no package ecosystem. It is skipped and counted.
- **Source package.** Debian and Alpine publish fixes by source package and
  source version (V2B-D18). Grype gives a source name, and a source version
  only for RPM, so a finding gets a source only when both are given. A
  version is never borrowed from the binary package.
"""

import dataclasses
import datetime
import re
from collections.abc import Mapping
from typing import IO, Any, Final

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.domain import text as safe_text
from patchtrain.ingest import common
from patchtrain.ingest import os_branch

MAX_JSON_BYTES: Final = 64 * 1024 * 1024
"""The largest report read, as for a Trivy report."""
MAX_MATCHES: Final = 1_000_000

SOURCE_TYPES: Final = frozenset({"image", "directory"})
"""The source types read; Grype also writes `file` and SBOM sources."""
SEVERITIES: Final = {
    "Critical": enums.SourceSeverity.CRITICAL,
    "High": enums.SourceSeverity.HIGH,
    "Medium": enums.SourceSeverity.MEDIUM,
    "Low": enums.SourceSeverity.LOW,
    # Below low (Debian and Ubuntu's "negligible"). Read as low rather than
    # dropped: flagging too much is the acceptable error.
    "Negligible": enums.SourceSeverity.LOW,
}
"""Grype's severities. `Unknown`, and any other word, gives none."""
FIX_STATES: Final = {
    "fixed": enums.SourceStatus.FIXED,
    "not-fixed": enums.SourceStatus.AFFECTED,
    "wont-fix": enums.SourceStatus.WILL_NOT_FIX,
    "unknown": enums.SourceStatus.UNKNOWN,
}
SKIPPED_TYPES: Final = frozenset({"binary"})
"""Artifact types skipped and counted (GO-D5)."""

_E = enums.PackageEcosystem
ECOSYSTEMS: Final[dict[str, enums.PackageEcosystem]] = {
    "deb": _E.DEB,
    "rpm": _E.RPM,
    "apk": _E.APK,
    "npm": _E.NPM,
    "python": _E.PYPI,
    "java-archive": _E.MAVEN,
    "go-module": _E.GO,
    "rust-crate": _E.CARGO,
    "gem": _E.RUBYGEMS,
}
"""Grype's artifact `type` to the package ecosystem. Any other type is kept as
`product`, which has no lifecycle source, and is counted (as for Trivy)."""
_OS_TYPES: Final = frozenset({"deb", "rpm", "apk"})
_SAME_VERSION_TYPES: Final = frozenset({"deb", "apk"})
"""OS types whose source version is the package's own when Grype gives
none (V4-D73). Syft writes the source RPM's version, so RPM is not one."""

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
_ARCH = re.compile(r"[A-Za-z0-9_]{1,16}")
_MAVEN_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_SOURCE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._~-]{0,127}")
_SOURCE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}")
_MAX_NAME = 256
_MAX_VERSION = 128
_MAX_FIXED = 256
_MAX_TITLE = 300
_MAX_OS = 100
_MAX_FIXES = 16
_MAX_RELATED = 64


def _maven_name(purl: object) -> str | None:
    """Reads `group:artifact` from a Maven package URL, as Trivy names it.

    Args:
        purl: The artifact's package URL.

    Returns:
        `group:artifact`, or None when the URL is not a usable Maven one.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:maven/"):
        return None
    path = purl[len("pkg:maven/") :].partition("@")[0].partition("?")[0]
    group, _, artifact = path.partition("/")
    if not _MAVEN_PART.fullmatch(group) or not _MAVEN_PART.fullmatch(artifact):
        return None
    return f"{group}:{artifact}"


def _advisory(
    vulnerability: Mapping[str, Any], related: object
) -> tuple[str, str | None, str | None] | None:
    """Chooses a match's advisory ID (GO-D1).

    Args:
        vulnerability: The match's `vulnerability` object.
        related: The match's `relatedVulnerabilities`.

    Returns:
        `(advisory, cve, own_id)`: the CVE and no own ID for a CVE match;
        the one related CVE and the tool's ID for another match with exactly
        one; else the tool's ID and no CVE. None when the ID is unusable.
    """
    own = common.bounded_text(vulnerability.get("id"), 64)
    if own is None or _ADVISORY.fullmatch(own) is None:
        return None
    if identity.CVE_ID.fullmatch(own.upper()):
        return own.upper(), own.upper(), None
    cves = set()
    for entry in related[:_MAX_RELATED] if isinstance(related, list) else []:
        alias = entry.get("id") if isinstance(entry, dict) else None
        if isinstance(alias, str) and identity.CVE_ID.fullmatch(alias.upper()):
            cves.add(alias.upper())
    if len(cves) == 1:
        cve = cves.pop()
        return cve, cve, own
    return own, None, None


def _fixed(fix: object) -> tuple[str | None, enums.SourceStatus | None] | None:
    """Reads a match's fix versions and state (GO-D3).

    Args:
        fix: The vulnerability's `fix` object.

    Returns:
        `(fixed, status)`: the versions joined by `, ` (the form a scanner's
        fix list is stored in), or None when the state is not `fixed`; and
        the status, or None for a missing or unknown state. None when a
        version is unusable.
    """
    if not isinstance(fix, dict):
        return None, None
    state = fix.get("state")
    status = FIX_STATES.get(state) if isinstance(state, str) else None
    versions = fix.get("versions", [])
    if status != enums.SourceStatus.FIXED or not isinstance(versions, list):
        return None, status
    read = []
    for version in versions[:_MAX_FIXES]:
        text = common.bounded_text(version, _MAX_VERSION)
        if text is None or "," in text:
            return None
        read.append(text)
    joined = ", ".join(read)
    if len(joined) > _MAX_FIXED:
        return None
    return joined or None, status


def _source(
    artifact: Mapping[str, Any], kind: str, installed: str
) -> tuple[str, str] | None:
    """Reads an OS package's source name and version.

    Args:
        artifact: The match's `artifact` object.
        kind: The artifact's type, such as `deb`.
        installed: The package's own installed version.

    Returns:
        `(name, version)` when the first upstream gives both and they are
        usable. For a `deb` or `apk` package whose first upstream gives a
        usable name and no version, the version is the package's own
        (V4-D73): dpkg writes `Source:` with no version
        when the two match, and an Alpine package shares its origin's
        version. Else None.
    """
    upstreams = artifact.get("upstreams")
    if not isinstance(upstreams, list) or not upstreams:
        return None
    first = upstreams[0]
    if not isinstance(first, dict):
        return None
    name = first.get("name")
    version = first.get("version")
    if version in (None, "") and kind in _SAME_VERSION_TYPES:
        version = installed
    if (
        not isinstance(name, str)
        or not _SOURCE_NAME.fullmatch(name)
        or not isinstance(version, str)
        or not _SOURCE_VERSION.fullmatch(version)
    ):
        return None
    return name, version


def _finding(
    match: object, asset_id: str
) -> records.FindingRecord | str | None:
    """Reads one match.

    Args:
        match: One element of `matches`.
        asset_id: The source's asset.

    Returns:
        The finding (with no slot yet); `skipped` for a skipped type; or
        None when a required field is missing or unusable.
    """
    if not isinstance(match, dict):
        return None
    vulnerability = match.get("vulnerability")
    artifact = match.get("artifact")
    if not isinstance(vulnerability, dict) or not isinstance(artifact, dict):
        return None
    kind = artifact.get("type")
    if not isinstance(kind, str):
        return None
    if kind in SKIPPED_TYPES:
        return "skipped"
    chosen = _advisory(vulnerability, match.get("relatedVulnerabilities"))
    ecosystem = ECOSYSTEMS.get(kind, _E.PRODUCT)
    if ecosystem == _E.MAVEN:
        name = _maven_name(artifact.get("purl"))
    else:
        name = common.bounded_text(artifact.get("name"), _MAX_NAME)
    if name is not None and ecosystem == _E.PYPI:
        # One package is one finding whichever scanner names it.
        name = identity.pypi_name(name)
    version = common.bounded_text(artifact.get("version"), _MAX_VERSION)
    fixed = _fixed(vulnerability.get("fix"))
    severity = vulnerability.get("severity")
    if (
        chosen is None
        or name is None
        or version is None
        or fixed is None
        or not isinstance(severity, str)
    ):
        return None
    advisory, cve, own = chosen
    title = common.bounded_text(vulnerability.get("description"), _MAX_TITLE)
    if title is not None:
        title = safe_text.neutralize_formula(title)[:_MAX_TITLE]
    is_os = kind in _OS_TYPES
    source = _source(artifact, kind, version) if is_os else None
    return records.FindingRecord(
        asset_id=asset_id,
        advisory_id=advisory,
        cve_id=cve,
        package_key=name,
        raw_plugin_id=own,
        title=title,
        cvss_score=None,
        arch=common.purl_qualifier(artifact.get("purl"), "arch", _ARCH)
        if is_os
        else "",
        package_slot="",
        package_name=name,
        installed_version=version,
        scanner_fixed_ver=fixed[0],
        package_ecosystem=ecosystem,
        source_facts=records.SourceFacts(
            severity=SEVERITIES.get(severity), status=fixed[1]
        ),
        source_component=source[0] if source else None,
        source_version=source[1] if source else None,
    )


def _artifact(
    source: object,
) -> tuple[identity.ArtifactIdentity, str | None, str | None]:
    """Builds the identity of the scanned source.

    Args:
        source: The report's `source` object.

    Returns:
        The identity, and the image digest and image ID (None for a folder,
        and for anything that is not exactly a `sha256:` digest).

    Raises:
        ScanParseError: The source type is not read, or its name is missing
            or unusable.
    """
    if not isinstance(source, dict) or source.get("type") not in SOURCE_TYPES:
        raise common.ScanParseError(
            "the report's source type is not read (an image or a directory is)"
        )
    target = source.get("target")
    try:
        if source["type"] == "directory":
            if not isinstance(target, str):
                raise common.ScanParseError("the report has no source name")
            return identity.repository_identity(target), None, None
        if not isinstance(target, dict) or not isinstance(
            target.get("userInput"), str
        ):
            raise common.ScanParseError("the report has no source name")
        artifact = identity.image_identity(target["userInput"])
    except ValueError as error:
        raise common.ScanParseError(f"the source name: {error}") from error
    image_id = target.get("imageID")
    if not isinstance(image_id, str) or not _DIGEST.fullmatch(image_id):
        image_id = None
    digest = artifact.digest
    repo_digests = target.get("repoDigests")
    for entry in repo_digests if isinstance(repo_digests, list) else []:
        if digest is not None:
            break
        if not isinstance(entry, str) or "@" not in entry:
            continue
        name, _, found = entry.partition("@")
        if name.lower() == artifact.cluster and _DIGEST.fullmatch(found):
            digest = found
    return artifact, digest, image_id


def _matches(report: Any) -> list[Any]:
    """Checks that the decoded JSON is a Grype report and returns its matches.

    Args:
        report: The decoded JSON.

    Returns:
        The report's `matches`.

    Raises:
        ScanParseError: The file is not a Grype report, or its `matches` is
            not a list or is longer than `MAX_MATCHES`.
    """
    if not isinstance(report, dict) or not isinstance(
        report.get("descriptor"), dict
    ):
        raise common.ScanParseError(
            "the file is not a Grype report (matches, source and descriptor"
            " are read)"
        )
    if report["descriptor"].get("name") != "grype":
        raise common.ScanParseError("the file is not a Grype report")
    matches = report.get("matches")
    if not isinstance(matches, list):
        raise common.ScanParseError("the report's matches is not a list")
    if len(matches) > MAX_MATCHES:
        raise common.ScanParseError(
            f"the report has more than {MAX_MATCHES} matches"
        )
    return matches


def _slotted(
    read: list[records.FindingRecord],
) -> dict[tuple[str, str, str, str, str], records.FindingRecord]:
    """Gives a package at several versions one finding per version.

    Args:
        read: The findings read, in report order.

    Returns:
        The findings by natural key. A package at several versions is told
        apart by the slot. Where two matches of one finding disagree on its
        source, the finding keeps none.
    """
    versions: dict[tuple[str, str], set[str]] = {}
    for finding in read:
        key = (finding.package_key, finding.arch)
        versions.setdefault(key, set()).add(finding.installed_version or "")
    findings: dict[tuple[str, str, str, str, str], records.FindingRecord] = {}
    for finding in read:
        many = len(versions[(finding.package_key, finding.arch)]) > 1
        slotted = dataclasses.replace(
            finding,
            package_slot=(finding.installed_version or "") if many else "",
        )
        kept = findings.setdefault(slotted.natural_key, slotted)
        if (kept.source_component, kept.source_version) != (
            slotted.source_component,
            slotted.source_version,
        ):
            # Two matches of one finding disagree on its source: keep none
            # rather than guess (V2B-D18 c).
            findings[slotted.natural_key] = dataclasses.replace(
                kept, source_component=None, source_version=None
            )
    return findings


def _asset(
    report: dict[str, Any],
    artifact: identity.ArtifactIdentity,
    observed_at: datetime.datetime,
) -> tuple[records.AssetRecord, bool]:
    """Builds the one asset a report stands for.

    Args:
        report: The decoded report.
        artifact: The scanned source's identity.
        observed_at: The ingest time, recorded as first and last seen.

    Returns:
        The asset, and whether the source is a container image. An image
        gets its operating-system branch, which lets an RPM finding reach the
        Red Hat stream.
    """
    distro = report.get("distro")
    family = version = None
    if isinstance(distro, dict):
        family = common.bounded_text(distro.get("name"), 40)
        version = common.bounded_text(distro.get("version"), 40)
    is_image = artifact.asset_type == enums.AssetType.CONTAINER
    release = os_branch.from_family(family, version) if is_image else None
    system = None
    if family is not None:
        system = common.bounded_text(
            f"{family} {version}" if version else family, _MAX_OS
        )
    asset = records.AssetRecord(
        asset_id=artifact.asset_id,
        asset_type=artifact.asset_type,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn=None,
        ip_address=None,
        operating_system=system,
        first_seen=observed_at,
        last_seen=observed_at,
        cluster=artifact.cluster,
        spelling=artifact.spelling,
        os_major_branch=release.branch if release else None,
        is_derivative_approx=release.is_derivative_approx if release else False,
    )
    return asset, is_image


def parse(
    stream: IO[bytes],
    *,
    observed_at: datetime.datetime,
    max_bytes: int = common.DEFAULT_MAX_BYTES,
) -> records.ParsedScan:
    """Parses a Grype JSON report.

    Args:
        stream: The report, as bytes (UTF-8).
        observed_at: The ingest time, recorded as the asset's first and last
            seen.
        max_bytes: The general file limit; the report is also held to
            `MAX_JSON_BYTES`.

    Returns:
        The source as one asset, its findings (a package at several versions
        gets one finding per version, told apart by the slot), and the
        counts of matches refused, matches skipped (GO-D5) and findings
        whose type has no ecosystem.

    Raises:
        ScanParseError: The file is too large, not UTF-8 JSON, not a Grype
            report, or has a field of the wrong type. The message never
            repeats the file's text.
    """
    report = common.load_json(
        stream, min(max_bytes, MAX_JSON_BYTES), MAX_JSON_BYTES, "Grype reports"
    )
    matches = _matches(report)
    artifact, digest, image_id = _artifact(report.get("source"))
    read: list[records.FindingRecord] = []
    cited: dict[str, records.AdvisoryReferences] = {}
    refused = skipped = 0
    for match in matches:
        finding = _finding(match, artifact.asset_id)
        if finding is None:
            refused += 1
        elif isinstance(finding, str):
            skipped += 1
        else:
            read.append(finding)
            _cite(match, (finding.advisory_id or "").upper(), cited)
    findings = _slotted(read)
    # Counted on the stored findings, after the merge above.
    unmapped = sum(f.package_ecosystem == _E.PRODUCT for f in findings.values())
    asset, is_image = _asset(report, artifact, observed_at)
    return records.ParsedScan(
        scan_policy_name=None,
        assets=(asset,),
        findings=tuple(findings.values()),
        coverage=(records.AssetCoverage(asset.asset_id, True),),
        refused_rows=refused,
        skipped_results=skipped,
        unmapped_findings=unmapped,
        image_digest=digest if is_image else None,
        image_id=image_id if is_image else None,
        digest_only_images=int((artifact.tag or "").startswith("@")),
        references=tuple(sorted(cited.items())),
    )


def _cite(
    match: dict[str, Any],
    advisory: str,
    cited: dict[str, records.AdvisoryReferences],
) -> None:
    """Notes a kept finding's reference URLs once per ID (V4-D77).

    The entry read is the match's vulnerability or the related one whose ID
    the finding took: its `dataSource` is the primary URL, and its `urls`
    the others.

    Args:
        match: One readable match.
        advisory: The finding's advisory ID, upper case.
        cited: Filled with each ID's URLs, first seen kept.
    """
    if not advisory or advisory in cited:
        return
    related = match.get("relatedVulnerabilities")
    entries = [
        match["vulnerability"],
        *(related if isinstance(related, list) else []),
    ]
    for entry in entries:
        if isinstance(entry, dict) and str(entry.get("id", "")).upper() == (
            advisory
        ):
            held = common.references(entry.get("dataSource"), entry.get("urls"))
            if held.primary or held.urls:
                cited[advisory] = held
            return
