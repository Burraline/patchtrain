"""Reads an OSV-Scanner JSON report (spec rows GO-D1 to GO-D7, 2026-12-13).

OSV-Scanner reads lockfiles in a folder and lists, for each lockfile, each
package with the OSV records that affect it and the groups those records form.
The report does not name the folder it was run on, so the asset is the deepest
folder that holds every lockfile of the report, named as Trivy names a folder
(`repo:<path>`). When every lockfile sits in one subfolder, that subfolder is
the asset: a known limit of the format.

- **One finding per group (GO-D2).** A group is the set of records that are one
  vulnerability (a GHSA, a PYSEC and the CVE they share).
- **The advisory (GO-D1).** A group takes its CVE alias when there is exactly
  one; otherwise the first of its record IDs. The first record ID is kept in
  `raw_plugin_id`.
- **The fix (GO-D4).** Read from the group's embedded records, with the same
  reader as the OSV feed (`domain.osv_record`): every `fixed` event of a range
  for this package, in order and without repeats, is the scanner's fix.
- **Severity.** The group's `max_severity` is a CVSS base score; it gives the
  band (9.0 and up critical, 7.0 high, 4.0 medium, above 0 low). The score
  itself is not stored, as for Trivy and Grype.

The file is untrusted input (decision 0014): the Trivy adapter's limits and
rules apply, and a package or group that cannot be read is refused and counted.
"""

import dataclasses
import datetime
import posixpath
from collections.abc import Mapping, Sequence
from typing import IO, Any, Final

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import osv_record
from patchtrain.domain import records
from patchtrain.ingest import common

MAX_JSON_BYTES: Final = 64 * 1024 * 1024
MAX_RESULTS: Final = 10_000
MAX_PACKAGES: Final = 1_000_000

_E = enums.PackageEcosystem
ECOSYSTEMS: Final[dict[str, enums.PackageEcosystem]] = {
    "PyPI": _E.PYPI,
    "npm": _E.NPM,
    "Maven": _E.MAVEN,
    "Go": _E.GO,
    "crates.io": _E.CARGO,
    "RubyGems": _E.RUBYGEMS,
}
"""OSV's ecosystem names to the package ecosystem. Any other is kept as
`product`, which has no lifecycle source, and is counted."""

_MAX_NAME = 256
_MAX_VERSION = 128
_MAX_FIXED = 256
_MAX_FIXES = 16
_MAX_PATH = 4096
_MAX_GROUP_IDS = 200


def _band(score: object) -> enums.SourceSeverity | None:
    """Reads a CVSS base score as a severity band.

    Args:
        score: A group's `max_severity`, a number as text (`"7.5"`).

    Returns:
        The band, or None for a missing, empty or unusable score.
    """
    text = common.bounded_text(score, 8)
    if text is None:
        return None
    try:
        value = float(text)
    except ValueError:
        return None
    if not 0.0 < value <= 10.0:
        return None
    if value >= 9.0:
        return enums.SourceSeverity.CRITICAL
    if value >= 7.0:
        return enums.SourceSeverity.HIGH
    if value >= 4.0:
        return enums.SourceSeverity.MEDIUM
    return enums.SourceSeverity.LOW


def _fixes(
    advisories: Sequence[osv_record.Advisory],
    name: str,
    ecosystem: enums.PackageEcosystem,
) -> str | None:
    """Collects the fixed versions the records give for one package (GO-D4).

    A PyPI name is compared in its PEP 503 form on both sides, since a
    lockfile and an OSV record can spell it differently.

    Args:
        advisories: The group's readable records.
        name: The package name, as the report writes it.
        ecosystem: The package's ecosystem.

    Returns:
        The versions joined by `, `, or None when there are none, too many,
        or one holds a comma.
    """

    def same(other: str) -> bool:
        if ecosystem == _E.PYPI:
            return identity.pypi_name(other) == identity.pypi_name(name)
        return other == name

    found: list[str] = []
    for advisory in advisories:
        for affected in advisory.affected:
            if not same(affected.name):
                continue
            for rng in affected.ranges:
                for event, version in rng.events:
                    if event == "fixed" and version not in found:
                        found.append(version)
    if not found or any("," in v for v in found):
        return None
    joined = ", ".join(found[:_MAX_FIXES])
    return joined if len(joined) <= _MAX_FIXED else None


@dataclasses.dataclass(frozen=True)
class _Group:
    """One readable group: its advisory, the tool's own ID and its records."""

    advisory: str
    cve: str | None
    own: str | None
    severity: enums.SourceSeverity | None
    records: tuple[osv_record.Advisory, ...]


def _group(
    group: object, by_id: Mapping[str, osv_record.Advisory]
) -> _Group | None:
    """Reads one group (GO-D1, GO-D2).

    Args:
        group: One element of a package's `groups`.
        by_id: The package's readable records by ID.

    Returns:
        The group, or None when its IDs are missing or unusable.
    """
    if not isinstance(group, dict):
        return None
    ids = group.get("ids")
    aliases = group.get("aliases", [])
    if (
        not isinstance(ids, list)
        or not ids
        or len(ids) > _MAX_GROUP_IDS
        or not isinstance(aliases, list)
        or len(aliases) > _MAX_GROUP_IDS
    ):
        return None
    read = []
    for item in ids:
        text = common.bounded_text(item, 64)
        if text is None or osv_record.ID.fullmatch(text) is None:
            return None
        read.append(text)
    cves = {
        alias.upper()
        for alias in [*read, *aliases]
        if isinstance(alias, str) and identity.CVE_ID.fullmatch(alias.upper())
    }
    own = read[0]
    if len(cves) == 1:
        cve = cves.pop()
        advisory, own_id = cve, (None if own.upper() == cve else own)
    else:
        cve, advisory, own_id = None, own, None
    return _Group(
        advisory,
        cve,
        own_id,
        _band(group.get("max_severity")),
        tuple(by_id[i] for i in read if i in by_id),
    )


def _records(
    vulnerabilities: object, ecosystem: str
) -> dict[str, osv_record.Advisory] | None:
    """Reads a package's embedded records, by ID.

    Args:
        vulnerabilities: The package's `vulnerabilities`.
        ecosystem: The package's OSV ecosystem name.

    Returns:
        The readable records by ID (an unreadable one is left out, so its
        group gives no fix from it), or None when the list is not a list.
    """
    if not isinstance(vulnerabilities, list):
        return None
    found = {}
    for raw in vulnerabilities:
        advisory = osv_record.read(raw, ecosystem)
        if advisory is not None:
            found[advisory.osv_id] = advisory
    return found


def _root(paths: Sequence[str]) -> str:
    """The deepest folder that holds every lockfile.

    Args:
        paths: The lockfiles' absolute paths.

    Returns:
        The folder, without a trailing `/`.

    Raises:
        ScanParseError: There is no path, one is not absolute, or the
            files share no folder but `/`.
    """
    if not paths:
        raise common.ScanParseError("the report names no scanned file")
    if any(not p.startswith("/") for p in paths):
        raise common.ScanParseError(
            "a scanned file's path is not absolute; re-run OSV-Scanner with"
            " the folder's full path"
        )
    # Normalised first, so `/bench/../etc` is `/etc` and never a second
    # name for one folder.
    root = posixpath.commonpath(
        [posixpath.dirname(posixpath.normpath(p)) for p in paths]
    )
    if root == "/":
        # Unrelated projects would share one asset, and a later scan of it
        # would close the others' findings. The paths stay unsaid.
        raise common.ScanParseError(
            "the scanned files share no folder; scan one project at a time"
        )
    return root


def _package(
    entry: object, asset_id: str
) -> tuple[list[records.FindingRecord], int, int] | None:
    """Reads one package and its groups.

    Args:
        entry: One element of a result's `packages`.
        asset_id: The report's asset.

    Returns:
        Its findings (no slot yet), the number of groups refused, and 1
        when its ecosystem is not mapped; or None when the package itself
        cannot be read.
    """
    if not isinstance(entry, dict) or not isinstance(
        entry.get("package"), dict
    ):
        return None
    package = entry["package"]
    name = common.bounded_text(package.get("name"), _MAX_NAME)
    version = common.bounded_text(package.get("version"), _MAX_VERSION)
    named = common.bounded_text(package.get("ecosystem"), 40)
    groups = entry.get("groups", [])
    if name is None or version is None or named is None:
        return None
    by_id = _records(entry.get("vulnerabilities", []), named)
    if by_id is None or not isinstance(groups, list):
        return None
    ecosystem = ECOSYSTEMS.get(named, _E.PRODUCT)
    # One package is one finding whichever scanner names it.
    key = identity.pypi_name(name) if ecosystem == _E.PYPI else name
    findings = []
    refused = 0
    for raw in groups:
        group = _group(raw, by_id)
        if group is None:
            refused += 1
            continue
        findings.append(
            records.FindingRecord(
                asset_id=asset_id,
                advisory_id=group.advisory,
                cve_id=group.cve,
                package_key=key,
                raw_plugin_id=group.own,
                title=None,
                cvss_score=None,
                arch="",
                package_slot="",
                package_name=key,
                installed_version=version,
                scanner_fixed_ver=_fixes(group.records, name, ecosystem),
                package_ecosystem=ecosystem,
                source_facts=records.SourceFacts(severity=group.severity),
            )
        )
    return findings, refused, int(ecosystem == _E.PRODUCT) * len(findings)


def _results(report: Any) -> tuple[list[Any], list[str]]:
    """Checks that the decoded JSON is an OSV-Scanner report.

    Args:
        report: The decoded JSON.

    Returns:
        The report's results, and the source path of each.

    Raises:
        ScanParseError: The file is not an OSV-Scanner report, has more than
            `MAX_RESULTS` results, or a result has no source path or
            packages list.
    """
    if not isinstance(report, dict) or not isinstance(
        report.get("results"), list
    ):
        raise common.ScanParseError(
            "the file is not an OSV-Scanner report (results is read)"
        )
    results = report["results"]
    if len(results) > MAX_RESULTS:
        raise common.ScanParseError(
            f"the report has more than {MAX_RESULTS} results"
        )
    paths = []
    for result in results:
        source = result.get("source") if isinstance(result, dict) else None
        path = (
            common.bounded_text(source.get("path"), _MAX_PATH)
            if isinstance(source, dict)
            else None
        )
        if path is None or not isinstance(result.get("packages"), list):
            raise common.ScanParseError(
                "a result of the report has no source path or packages list"
            )
        paths.append(path)
    return results, paths


def _slotted(
    read: list[records.FindingRecord],
) -> dict[tuple[str, str, str, str, str], records.FindingRecord]:
    """Gives a package at several versions one finding per version.

    Args:
        read: The findings read, in report order.

    Returns:
        The findings by natural key, told apart by the slot when a package
        is at several versions.
    """
    versions: dict[str, set[str]] = {}
    for finding in read:
        versions.setdefault(finding.package_key, set()).add(
            finding.installed_version or ""
        )
    kept: dict[tuple[str, str, str, str, str], records.FindingRecord] = {}
    for finding in read:
        many = len(versions[finding.package_key]) > 1
        slotted = dataclasses.replace(
            finding,
            package_slot=(finding.installed_version or "") if many else "",
        )
        kept.setdefault(slotted.natural_key, slotted)
    return kept


def parse(
    stream: IO[bytes],
    *,
    observed_at: datetime.datetime,
    max_bytes: int = common.DEFAULT_MAX_BYTES,
) -> records.ParsedScan:
    """Parses an OSV-Scanner JSON report.

    Args:
        stream: The report, as bytes (UTF-8).
        observed_at: The ingest time, recorded as the asset's first and last
            seen.
        max_bytes: The general file limit; the report is also held to
            `MAX_JSON_BYTES`.

    Returns:
        The scanned folder as one asset, one finding per group of each
        package version (a package at several versions gets one finding per
        version, told apart by the slot), and the counts of packages and
        groups refused and findings whose ecosystem is not mapped.

    Raises:
        ScanParseError: The file is too large, not UTF-8 JSON, not an
            OSV-Scanner report, or has a field of the wrong type. The message
            never repeats the file's text.
    """
    report: Any = common.load_json(
        stream,
        min(max_bytes, MAX_JSON_BYTES),
        MAX_JSON_BYTES,
        "OSV-Scanner reports",
    )
    results, paths = _results(report)
    try:
        artifact = identity.repository_identity(_root(paths))
    except ValueError as error:
        raise common.ScanParseError(f"the scanned folder: {error}") from error
    read: list[records.FindingRecord] = []
    cited: dict[str, records.AdvisoryReferences] = {}
    refused = seen = 0
    for result in results:
        seen += len(result["packages"])
        if seen > MAX_PACKAGES:
            raise common.ScanParseError(
                f"the report has more than {MAX_PACKAGES} packages"
            )
        for entry in result["packages"]:
            outcome = _package(entry, artifact.asset_id)
            if outcome is None:
                refused += 1
                continue
            findings, groups_refused, _ = outcome
            read.extend(findings)
            _cite(entry, findings, cited)
            refused += groups_refused
    kept = _slotted(read)
    # Counted on the stored findings, after the merge above.
    unmapped = sum(f.package_ecosystem == _E.PRODUCT for f in kept.values())
    asset = records.AssetRecord(
        asset_id=artifact.asset_id,
        asset_type=artifact.asset_type,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn=None,
        ip_address=None,
        operating_system=None,
        first_seen=observed_at,
        last_seen=observed_at,
        cluster=artifact.cluster,
        spelling=artifact.spelling,
    )
    return records.ParsedScan(
        scan_policy_name=None,
        assets=(asset,),
        findings=tuple(kept.values()),
        coverage=(records.AssetCoverage(asset.asset_id, True),),
        refused_rows=refused,
        unmapped_findings=unmapped,
        references=tuple(sorted(cited.items())),
    )


def _cite(
    entry: dict[str, Any],
    findings: Sequence[records.FindingRecord],
    cited: dict[str, records.AdvisoryReferences],
) -> None:
    """Notes the kept findings' reference URLs once per ID (V4-D77).

    The OSV record whose ID or alias is the finding's advisory gives its
    `references` URLs. OSV records have no primary URL.

    Args:
        entry: One readable package entry of the report.
        findings: The findings it gave.
        cited: Filled with each ID's URLs, first seen kept.
    """
    listed = entry.get("vulnerabilities")
    raw = listed if isinstance(listed, list) else []
    for finding in findings:
        advisory = (finding.advisory_id or "").upper()
        if not advisory or advisory in cited:
            continue
        for record in raw:
            if not isinstance(record, dict):
                continue
            aliases = record.get("aliases")
            names = [
                record.get("id"),
                *(aliases if isinstance(aliases, list) else []),
            ]
            if advisory not in {str(n).upper() for n in names}:
                continue
            links = record.get("references")
            held = common.references(
                None,
                [
                    link.get("url")
                    for link in (links if isinstance(links, list) else [])
                    if isinstance(link, dict)
                ],
            )
            if held.urls:
                cited[advisory] = held
            break
