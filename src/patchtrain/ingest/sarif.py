"""Reads a SARIF 2.1.0 log from a code scanner (spec v0.4 V4-D46 to V4-D48).

SARIF is the format code scanners such as CodeQL and Semgrep write. A log
holds one or more runs, each with its tool's rules and results.

- **Security results only (V4-D46).** A result is kept when its rule has a
  `security-severity` property or a `security` tag (on the rule or the
  result). Others (linters write SARIF too) are counted and skipped, as are
  suppressed results, results with level `none`, and results whose
  `baselineState` is `absent`.
- **One repository per file (V4-D47).** The asset is the `repo` named by the
  runs' `versionControlProvenance[].repositoryUri`, or the one the caller
  gives (`ingest --asset`) when no run names one. Every run must name the
  same repository and come from the same tool, because a later file from
  that tool closes the results it no longer has.
- **Identity (V4-D47).** The advisory is `<tool>/<ruleId>`. The package key is
  a hash of the result's `partialFingerprints` (or `fingerprints`), which
  survive code moving between lines; without either, a hash of the file,
  the start line and the rule.
- **Priority inputs (V4-D48).** The rule's `security-severity` (0 to 10) is
  stored as the finding's score; the result's level (`error`, `warning`,
  `note`, from the result, else the rule's default, else `warning`) is
  stored as the source's severity (`high`, `medium`, `low`).

The file is untrusted input (decision 0014): it is held to 32 MiB and read
strictly, a result that cannot be read is refused and counted, and no
message repeats the file's text. Text kept from it (the message, the path)
is cut to printable characters and capped.
"""

import dataclasses
import datetime
import hashlib
import math
import re
from collections.abc import Mapping
from typing import IO, Any, Final

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.ingest import common

MAX_JSON_BYTES: Final = 32 * 1024 * 1024
MAX_RUNS: Final = 100
MAX_RESULTS: Final = 200_000

_VERSION: Final = "2.1.0"
_MAX_TOOL = 100
_MAX_CATEGORY = 256
_MAX_RULE = 256
_MAX_TITLE = 500
_MAX_URI = 1024
_MAX_FINGERPRINT = 1024
_RULE_ID = re.compile(r"[!-~]{1,256}")
_UNPRINTABLE = re.compile(r"[^ -~\u00a0-\ufffc]+")
_LEVELS: Final = {
    "error": enums.SourceSeverity.HIGH,
    "warning": enums.SourceSeverity.MEDIUM,
    "note": enums.SourceSeverity.LOW,
}


@dataclasses.dataclass(frozen=True)
class _Rule:
    """What a result needs from its rule.

    Attributes:
        security: Whether the rule is a security rule.
        score: Its `security-severity`, or None.
        level: Its default level, or None.
        name: Its short description, or None.
    """

    security: bool
    score: float | None
    level: str | None
    name: str | None


def _printable(value: object, limit: int) -> str | None:
    """Cuts a text field to printable characters and a length.

    Args:
        value: The field.
        limit: The most characters kept.

    Returns:
        The text, with runs of other characters made one space, or None
        when it is not a string or nothing is left.
    """
    if not isinstance(value, str):
        return None
    text = " ".join(_UNPRINTABLE.sub(" ", value).split())[:limit]
    return text or None


def _tags(properties: object) -> frozenset[str]:
    """The lower-case tags of a property bag."""
    if not isinstance(properties, dict):
        return frozenset()
    tags = properties.get("tags")
    if not isinstance(tags, list):
        return frozenset()
    return frozenset(t.strip().lower() for t in tags if isinstance(t, str))


def _score(properties: object) -> float | None:
    """Reads a `security-severity` property.

    Args:
        properties: A rule's or a result's property bag.

    Returns:
        The score, or None when there is none.

    Raises:
        ValueError: There is one, and it is not a number from 0 to 10.
    """
    if not isinstance(properties, dict):
        return None
    raw = properties.get("security-severity")
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
        raise ValueError("security-severity")
    value = float(raw)
    if not math.isfinite(value) or not 0 <= value <= 10:
        raise ValueError("security-severity")
    return value


def _level(value: object) -> str | None:
    """A SARIF level, or None when it is absent.

    Raises:
        ValueError: The level is not one SARIF defines.
    """
    if value is None:
        return None
    if value not in ("error", "warning", "note", "none"):
        raise ValueError("level")
    return str(value)


def _read_rule(raw: object) -> tuple[str, _Rule] | None:
    """Reads one rule of a tool component.

    Args:
        raw: The rule.

    Returns:
        Its ID and what results need from it, or None when it is not
        readable (its results are then refused).
    """
    if not isinstance(raw, dict):
        return None
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
        return None
    properties = raw.get("properties")
    config = raw.get("defaultConfiguration")
    try:
        score = _score(properties)
        level = _level(
            config.get("level") if isinstance(config, dict) else None
        )
    except ValueError:
        return None
    short = raw.get("shortDescription")
    name = _printable(
        short.get("text") if isinstance(short, dict) else None, _MAX_TITLE
    )
    security = score is not None or "security" in _tags(properties)
    return rule_id, _Rule(security, score, level, name)


def _rules(run: Mapping[str, Any]) -> dict[str, _Rule | None]:
    """The rules of a run's driver and extensions, by ID.

    Args:
        run: The run.

    Returns:
        Each rule by ID; None for a rule that names an ID but cannot be
        read.
    """
    tool = run.get("tool")
    components: list[Any] = []
    if isinstance(tool, dict):
        components.append(tool.get("driver"))
        extensions = tool.get("extensions")
        if isinstance(extensions, list):
            components.extend(extensions)
    found: dict[str, _Rule | None] = {}
    for component in components:
        rules = component.get("rules") if isinstance(component, dict) else None
        if not isinstance(rules, list):
            continue
        for raw in rules:
            read = _read_rule(raw)
            if read is not None:
                found.setdefault(read[0], read[1])
            elif isinstance(raw, dict) and isinstance(raw.get("id"), str):
                found.setdefault(raw["id"], None)
    return found


def _driver_rule_ids(run: Mapping[str, Any]) -> list[object]:
    """The driver's rules in order, for a result's `ruleIndex`."""
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    rules = driver.get("rules") if isinstance(driver, dict) else None
    if not isinstance(rules, list):
        return []
    return [r.get("id") if isinstance(r, dict) else None for r in rules]


def _tool(run: Mapping[str, Any]) -> str:
    """The run's tool name.

    Raises:
        ScanParseError: The run names no tool.
    """
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    name = _printable(
        driver.get("name") if isinstance(driver, dict) else None, _MAX_TOOL
    )
    if name is None:
        raise common.ScanParseError("a run names no tool (tool.driver.name)")
    return name


def _category(run: Mapping[str, Any]) -> str | None:
    """The run's category: `automationDetails.id` up to its last `/`.

    SARIF 2.1.0 (3.17.4) and GitHub code scanning read the part after the
    last `/` as the run's own instance and the rest as its category, such
    as CodeQL's `/language:python/`. Logs of one tool with different
    categories cover different code, so each closes only its own findings.

    Raises:
        ScanParseError: The ID is there but is not short printable text.
    """
    details = run.get("automationDetails")
    if details is None:
        return None
    raw = details.get("id") if isinstance(details, dict) else details
    if raw is None:
        return None
    category = _printable(raw, _MAX_CATEGORY)
    if category is None or category != raw:
        raise common.ScanParseError(
            "a run's automationDetails.id cannot be read"
        )
    slash = category.rfind("/")
    return category[: slash + 1] if slash >= 0 else None


def _complete(run: Mapping[str, Any]) -> bool:
    """Whether the run proves what it did not find.

    A run whose `results` is absent or null gave no results at all, which
    SARIF does not treat as finding nothing, and a run with an invocation
    whose `executionSuccessful` is false did not finish. Neither closes a
    finding (V4-D47).
    """
    invocations = run.get("invocations")
    failed = isinstance(invocations, list) and any(
        isinstance(i, dict) and i.get("executionSuccessful") is False
        for i in invocations
    )
    return isinstance(run.get("results"), list) and not failed


def _repository(run: Mapping[str, Any]) -> str | None:
    """The repository a run names, or None.

    Raises:
        ScanParseError: The run names more than one repository.
    """
    provenance = run.get("versionControlProvenance")
    if not isinstance(provenance, list):
        return None
    uris = {
        entry["repositoryUri"]
        for entry in provenance
        if isinstance(entry, dict)
        and isinstance(entry.get("repositoryUri"), str)
    }
    if len(uris) > 1:
        raise common.ScanParseError(
            "a run names more than one repository; give one per file"
        )
    return next(iter(uris), None)


def _suppressed(result: Mapping[str, Any]) -> bool:
    """Whether a result is suppressed or gone from the code."""
    if result.get("baselineState") == "absent":
        return True
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list):
        return False
    return any(
        isinstance(s, dict) and s.get("status", "accepted") == "accepted"
        for s in suppressions
    )


def _location(result: Mapping[str, Any]) -> tuple[str, int | None]:
    """The first location's file and start line.

    Returns:
        The file's URI as text (empty when there is none) and the line, or
        None.
    """
    locations = result.get("locations")
    first = locations[0] if isinstance(locations, list) and locations else None
    physical = (
        first.get("physicalLocation") if isinstance(first, dict) else None
    )
    if not isinstance(physical, dict):
        return "", None
    artifact = physical.get("artifactLocation")
    uri = _printable(
        artifact.get("uri") if isinstance(artifact, dict) else None, _MAX_URI
    )
    region = physical.get("region")
    line = region.get("startLine") if isinstance(region, dict) else None
    if isinstance(line, bool) or not isinstance(line, int) or line < 1:
        line = None
    return uri or "", line


def _key(
    result: Mapping[str, Any], rule_id: str, uri: str, line: int | None
) -> str:
    """The finding's package key: its fingerprints, else its place.

    Raises:
        ValueError: A fingerprint is not a short string.
    """
    for field in ("partialFingerprints", "fingerprints"):
        prints = result.get(field)
        if isinstance(prints, dict) and prints:
            parts = []
            for name, value in sorted(prints.items()):
                if not isinstance(value, str) or len(value) > _MAX_FINGERPRINT:
                    raise ValueError(field)
                parts.append(f"{name}={value}")
            digest = hashlib.sha256("\x00".join(parts).encode()).hexdigest()
            return f"fingerprint:{digest[:32]}"
    place = "\x00".join((uri, str(line or 0), rule_id))
    return f"location:{hashlib.sha256(place.encode()).hexdigest()[:32]}"


def _rule_of(
    result: Mapping[str, Any],
    rules: Mapping[str, _Rule | None],
    indexed: list[object],
) -> tuple[str, _Rule | None]:
    """The result's rule ID and rule.

    Raises:
        ValueError: The result names no usable rule ID.
    """
    rule_id = result.get("ruleId")
    if rule_id is None:
        ref = result.get("rule")
        rule_id = ref.get("id") if isinstance(ref, dict) else None
    if rule_id is None:
        index = result.get("ruleIndex")
        if isinstance(index, int) and not isinstance(index, bool):
            if 0 <= index < len(indexed):
                rule_id = indexed[index]
    if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
        raise ValueError("ruleId")
    return rule_id, rules.get(rule_id)


@dataclasses.dataclass
class _Counts:
    """What was left out, for the ingest message."""

    refused: int = 0
    skipped: int = 0


def _result(
    result: object,
    *,
    asset_id: str,
    tool: str,
    rules: Mapping[str, _Rule | None],
    indexed: list[object],
    counts: _Counts,
) -> records.FindingRecord | None:
    """Reads one result.

    Args:
        result: The result.
        asset_id: The repository's asset ID.
        tool: The tool's name.
        rules: The run's rules by ID.
        indexed: The driver's rule IDs in order.
        counts: Counts to add a refused or skipped result to.

    Returns:
        The finding, or None when the result is refused or skipped.
    """
    if not isinstance(result, dict):
        counts.refused += 1
        return None
    try:
        rule_id, rule = _rule_of(result, rules, indexed)
        properties = result.get("properties")
        score = _score(properties)
        level = _level(result.get("level"))
    except ValueError:
        counts.refused += 1
        return None
    if rule_id in rules and rule is None:
        counts.refused += 1
        return None
    security = (rule is not None and rule.security) or score is not None
    security = security or "security" in _tags(properties)
    level = level or (rule.level if rule else None) or "warning"
    if not security or level == "none" or _suppressed(result):
        counts.skipped += 1
        return None
    uri, line = _location(result)
    try:
        key = _key(result, rule_id, uri, line)
    except ValueError:
        counts.refused += 1
        return None
    message = result.get("message")
    text = _printable(
        message.get("text") if isinstance(message, dict) else None, _MAX_TITLE
    )
    where = f"{uri}:{line}" if uri and line else uri
    title = text or (rule.name if rule else None) or rule_id
    if where:
        title = f"{title} ({where})"[:_MAX_TITLE]
    slug = tool.lower().replace(" ", "-")
    advisory = f"{slug}/{rule_id}"[:_MAX_RULE]
    return records.FindingRecord(
        asset_id=asset_id,
        advisory_id=advisory,
        cve_id=None,
        package_key=key,
        raw_plugin_id=rule_id,
        title=title,
        cvss_score=score
        if score is not None
        else (rule.score if rule else None),
        source_facts=records.SourceFacts(severity=_LEVELS[level]),
    )


def _runs(report: Any) -> list[Mapping[str, Any]]:
    """Checks the log's shape and returns its runs.

    Raises:
        ScanParseError: It is not a SARIF 2.1.0 log, or has too many runs.
    """
    if not isinstance(report, dict) or report.get("version") != _VERSION:
        raise common.ScanParseError(
            "not a SARIF 2.1.0 log (version 2.1.0 is read)"
        )
    runs = report.get("runs")
    if not isinstance(runs, list) or not all(isinstance(r, dict) for r in runs):
        raise common.ScanParseError("the log's runs are not a list of objects")
    if len(runs) > MAX_RUNS:
        raise common.ScanParseError(f"the log has more than {MAX_RUNS} runs")
    return runs


def _asset_and_tool(
    runs: list[Mapping[str, Any]], asset: str | None
) -> tuple[identity.ArtifactIdentity, str]:
    """The one repository of the log, and its tool and category.

    Raises:
        ScanParseError: The runs name different tools, categories or
            repositories, or no repository is named and none was given.
    """
    if not runs:
        raise common.ScanParseError("the log has no runs")
    tools = {_tool(run) for run in runs}
    if len(tools) > 1:
        raise common.ScanParseError(
            "the runs come from more than one tool; give one tool per file"
        )
    categories = {_category(run) for run in runs}
    if len(categories) > 1:
        raise common.ScanParseError(
            "the runs have more than one category (automationDetails.id);"
            " give one per file"
        )
    category = categories.pop()
    tool = tools.pop()
    if category is not None:
        tool = f"{tool} {category}"
    named = {uri for run in runs if (uri := _repository(run)) is not None}
    if len(named) > 1:
        raise common.ScanParseError(
            "the runs name more than one repository; give one per file"
        )
    name = next(iter(named), None) or asset
    if name is None:
        raise common.ScanParseError(
            "the log names no repository (versionControlProvenance); give"
            " one with --asset"
        )
    try:
        return identity.repository_identity(name), tool
    except ValueError as error:
        raise common.ScanParseError(f"the repository: {error}") from error


def parse(
    stream: IO[bytes],
    *,
    observed_at: datetime.datetime,
    max_bytes: int = common.DEFAULT_MAX_BYTES,
    asset: str | None = None,
) -> records.ParsedScan:
    """Parses a SARIF 2.1.0 log.

    Args:
        stream: The log, as bytes (UTF-8).
        observed_at: The ingest time, recorded as the asset's first and last
            seen.
        max_bytes: The general file limit; the log is also held to
            `MAX_JSON_BYTES`.
        asset: The repository (a URL or an absolute path) when the log
            names none (`ingest --asset`); one the log names wins.

    Returns:
        The repository as one asset and one finding per security result.
        The tool's name, with the run's category when it has one, is the
        scan's policy name, so a later complete log from the same tool and
        category closes what this one no longer has. Refused results are
        in `refused_rows`, skipped ones in `skipped_results`.

    Raises:
        ScanParseError: The file is too large, not UTF-8 JSON, not a SARIF
            2.1.0 log, or names no single repository and tool. The message
            never repeats the file's text.
    """
    report: Any = common.load_json(
        stream, min(max_bytes, MAX_JSON_BYTES), MAX_JSON_BYTES, "SARIF logs"
    )
    runs = _runs(report)
    artifact, tool = _asset_and_tool(runs, asset)
    counts = _Counts()
    kept: dict[tuple[str, ...], records.FindingRecord] = {}
    seen = 0
    for run in runs:
        results = run.get("results")
        if results is None:
            results = []
        if not isinstance(results, list):
            raise common.ScanParseError("a run's results are not a list")
        seen += len(results)
        if seen > MAX_RESULTS:
            raise common.ScanParseError(
                f"the log has more than {MAX_RESULTS} results"
            )
        rules, indexed = _rules(run), _driver_rule_ids(run)
        for raw in results:
            finding = _result(
                raw,
                asset_id=artifact.asset_id,
                tool=tool,
                rules=rules,
                indexed=indexed,
                counts=counts,
            )
            if finding is not None:
                kept.setdefault(finding.natural_key, finding)
    repository = records.AssetRecord(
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
        scan_policy_name=tool,
        assets=(repository,),
        findings=tuple(kept.values()),
        # Only a log whose every run is complete proves a finding is gone.
        coverage=(
            records.AssetCoverage(
                repository.asset_id, all(_complete(run) for run in runs)
            ),
        ),
        refused_rows=counts.refused,
        skipped_results=counts.skipped,
    )
