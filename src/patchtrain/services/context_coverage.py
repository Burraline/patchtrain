"""First-run context coverage report (design 5.4, V1B-D16).

Read-only. For every stored asset it resolves the fleet context the way
`evaluate` does, and counts how many assets and findings have a known and an
unknown environment, exposure, and owner. The owner is counted per finding,
since it depends on the finding's domain: an asset is owner-unknown when none
of its findings has an owner, and one with only some findings owned is
counted apart as partly owner-unknown. It then suggests rules that would
close the gap: IPv4 /24 blocks for exposure and hostname prefixes (the text
before the first `-`) for environment and owner.

Only counts and the suggested /24 or prefix are shown. No hostname, FQDN, or
address from a scan is printed (standards section 9). A prefix is shown only
when it is 1 to 32 lower-case letters or digits, so it is safe to paste into
YAML and a regular expression.
"""

import collections
import dataclasses
import ipaddress
import pathlib
import re

import duckdb

from patchtrain.domain import domains
from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import text as domain_text
from patchtrain.policy import fleet_context
from patchtrain.services import evaluate
from patchtrain.services import fleet_rules
from patchtrain.services import report
from patchtrain.store import repository

MIN_ASSETS = 2  # V1B-D16: a suggestion must cover at least two assets.
MAX_SUGGESTIONS = 5  # Per section, so the report stays short.
_PREFIX = re.compile(r"[a-z0-9]{1,32}")
# Names a cloud provider generated (V2-D23): an EC2 instance ID
# and an AWS private DNS name. Their text before the first `-` says only
# what kind of name it is, never environment or owner, so no prefix is
# suggested from them. Checked against the first label of the name.
_PROVIDER_NAME = re.compile(
    r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})"
    r"|ip-[0-9]{1,3}-[0-9]{1,3}-[0-9]{1,3}-[0-9]{1,3}"
)
_UNKNOWN_OWNER = fleet.UNKNOWN_OWNER


@dataclasses.dataclass(frozen=True)
class Coverage:
    """Known and unknown counts for one context field.

    Attributes:
        field: `environment`, `exposure`, or `owner`.
        known_assets: Assets where the field is known.
        unknown_assets: Assets where it is unknown.
        known_findings: Findings on those known assets.
        unknown_findings: Findings on those unknown assets.
        partly_unknown_assets: Assets where only some findings have the
            field known. Only `owner` can be partly unknown (the other two
            fields are per asset); it is 0 for the rest. These assets are
            not in `unknown_assets` (V2-D13).
    """

    field: str
    known_assets: int
    unknown_assets: int
    known_findings: int
    unknown_findings: int
    partly_unknown_assets: int = 0


@dataclasses.dataclass(frozen=True)
class Suggestion:
    """One rule that would give context to assets that have none.

    Attributes:
        field: The context field the rule would set.
        value: The /24 block or hostname prefix.
        assets: Assets with unknown `field` that it would match.
        findings: Findings on those assets.
        snippet: YAML that the fleet rules loader accepts as it stands. The
            value to set carries a comment: replace it with the real one.
        covers_all: True when it matches every asset still unknown for
            `field`, so it may say nothing about them (V2-D23 b).
    """

    field: str
    value: str
    assets: int
    findings: int
    snippet: str
    covers_all: bool = False


@dataclasses.dataclass(frozen=True)
class ContextCoverage:
    """The context coverage report.

    Attributes:
        total_assets: Assets in the database.
        total_findings: Findings from each asset's latest scan.
        rules_loaded: False when no fleet rules file was given.
        coverage: One entry per context field.
        suggestions: Ranked by findings, then assets, per field.
        skipped_provider_ids: Assets still without an environment or owner
            whose name a cloud provider generated, so no prefix was taken
            from it (V2-D23).
    """

    total_assets: int
    total_findings: int
    rules_loaded: bool
    coverage: tuple[Coverage, ...]
    suggestions: tuple[Suggestion, ...]
    skipped_provider_ids: int = 0


def _provider_named(facts: fleet.AssetFacts) -> bool:
    """True when the asset's name is one a cloud provider generated."""
    name = (facts.hostname or facts.fqdn or "").lower()
    return _PROVIDER_NAME.fullmatch(name.partition(".")[0]) is not None


def _prefix(facts: fleet.AssetFacts) -> str | None:
    """Returns the text before the first `-` of the hostname, if usable.

    None for a name a cloud provider generated (`_provider_named`).
    """
    if _provider_named(facts):
        return None
    name = (facts.hostname or facts.fqdn or "").lower()
    head, dash, _ = name.partition("-")
    return head if dash and _PREFIX.fullmatch(head) else None


def _block(facts: fleet.AssetFacts) -> str | None:
    """Returns the IPv4 /24 of the asset's address, if it has one."""
    try:
        address = ipaddress.ip_address((facts.ip_address or "").strip())
    except ValueError:
        return None
    if address.version != 4:
        return None
    return str(ipaddress.ip_network(f"{address}/24", strict=False))


_SNIPPETS = {
    "exposure": (
        "exposure_rules:\n"
        "  - cidr: {value}\n"
        "    exposure: internal  # set internal or internet\n"
    ),
    "environment": (
        "environment_rules:\n"
        '  - hostname_regex: "^{value}-"\n'
        "    environment: production  # set production or non-production\n"
    ),
    "owner": (
        "asset_ownership_rules:\n"
        "  - name: Hosts named {value}\n"
        '    match_hostname: "^{value}-"\n'
        "    owner: set-owner-team  # set the owning team\n"
    ),
}


def _rank(
    field: str,
    keys: dict[str, str | None],
    findings: collections.Counter[str],
) -> list[Suggestion]:
    """Ranks the keys of the assets that lack `field`."""
    assets: collections.Counter[str] = collections.Counter()
    counted: collections.Counter[str] = collections.Counter()
    for asset_id, key in keys.items():
        if key is not None:
            assets[key] += 1
            counted[key] += findings[asset_id]
    ranked = sorted(
        (k for k, n in assets.items() if n >= MIN_ASSETS),
        key=lambda k: (-counted[k], -assets[k], k),
    )
    return [
        Suggestion(
            field=field,
            value=key,
            assets=assets[key],
            findings=counted[key],
            snippet=_SNIPPETS[field].format(value=key),
            covers_all=assets[key] == len(keys),
        )
        for key in ranked[:MAX_SUGGESTIONS]
    ]


def load_rules(
    path: pathlib.Path | None, table: domains.DomainTable = domains.DEFAULT
) -> fleet.FleetRules | None:
    """Loads the rules to measure, so a caller reads the file once.

    Args:
        path: The `fleet_rules.yaml`, or None for no rules.
        table: The remediation domains in use (see `fleet_rules.parse`).

    Returns:
        The rules, or None when there is no file.

    Raises:
        UserError: The rules file cannot be read or is invalid.
    """
    return fleet_rules.load(path, table).rules if path else None


def _unknown_assets(
    contexts: dict[str, fleet.FleetContext],
    no_owner: collections.Counter[str],
    findings: collections.Counter[str],
) -> dict[str, set[str]]:
    """Finds the assets whose exposure, environment or owner is unknown.

    Args:
        contexts: Each asset's resolved context.
        no_owner: For each asset, how many of its findings have no owner.
        findings: For each asset, how many findings it has.

    Returns:
        The asset IDs that are unknown, by field.
    """
    return {
        "exposure": {
            a
            for a, c in contexts.items()
            if c.exposure == enums.Exposure.UNKNOWN
        },
        "environment": {
            a
            for a, c in contexts.items()
            if c.environment == enums.Environment.UNKNOWN
        },
        # An asset's owner is unknown when none of its findings has one; an
        # asset with no findings is judged by its own context.
        "owner": {
            a
            for a, c in contexts.items()
            if (
                no_owner[a] == findings[a]
                if findings[a]
                else c.owner == _UNKNOWN_OWNER
            )
        },
    }


def _suggestions(
    unknown: dict[str, set[str]],
    facts: dict[str, fleet.AssetFacts],
    findings: collections.Counter[str],
) -> list[Suggestion]:
    """Ranks the rules that would settle the most unknown assets.

    Args:
        unknown: The unknown asset IDs, by field (`_unknown_assets`).
        facts: Each asset's facts.
        findings: For each asset, how many findings it has.

    Returns:
        The suggestions for exposure, then environment, then owner.
    """
    return (
        _rank(
            "exposure",
            {a: _block(facts[a]) for a in unknown["exposure"]},
            findings,
        )
        + _rank(
            "environment",
            {a: _prefix(facts[a]) for a in unknown["environment"]},
            findings,
        )
        + _rank(
            "owner",
            {a: _prefix(facts[a]) for a in unknown["owner"]},
            findings,
        )
    )


def build(
    con: duckdb.DuckDBPyConnection,
    rules: fleet.FleetRules | None = None,
    table: domains.DomainTable = domains.DEFAULT,
) -> ContextCoverage:
    """Builds the report from the stored assets and findings.

    Args:
        con: An open connection (read-only is enough).
        rules: The rules to measure (see `load_rules`), or None to measure
            with no rules (everything unknown).
        table: The remediation domains and rules, as `evaluate` uses them,
            so the owner counted is the owner `evaluate` gives.

    Returns:
        The coverage counts and the suggested rules.
    """
    active = rules or fleet.FleetRules()
    # A merged asset is the same machine as its root: count roots only.
    roots = repository.asset_roots(con)
    all_facts = repository.asset_facts(con)
    facts = {a: f for a, f in all_facts.items() if roots.get(a, a) == a}
    stored = repository.latest_findings(con)
    findings = collections.Counter(
        roots.get(item.finding.asset_id, item.finding.asset_id)
        for item in stored
    )
    contexts = {a: fleet_context.resolve(active, f) for a, f in facts.items()}
    # The owner depends on each finding's domain and ecosystem (V2-D6),
    # so it is counted per finding, with the function `evaluate` uses.
    resolved = evaluate.resolve_finding_contexts(
        stored,
        all_facts,
        active,
        repository.scan_formats(con),
        table=table,
    )
    no_owner = collections.Counter(
        roots.get(item.finding.asset_id, item.finding.asset_id)
        for item in stored
        if resolved[item.finding_id].context.owner == _UNKNOWN_OWNER
    )
    unknown = _unknown_assets(contexts, no_owner, findings)
    # Different parts of an asset can have different owners (V2-D13): an asset
    # with some findings owned and some not is partly owner-unknown.
    partly_unknown = {a for a in contexts if 0 < no_owner[a] < findings[a]}
    unknown_findings = {
        "exposure": {a: findings[a] for a in unknown["exposure"]},
        "environment": {a: findings[a] for a in unknown["environment"]},
        "owner": no_owner,
    }
    coverage = tuple(
        Coverage(
            field=field,
            known_assets=len(facts) - len(ids),
            unknown_assets=len(ids),
            known_findings=sum(findings.values())
            - sum(unknown_findings[field].values()),
            unknown_findings=sum(unknown_findings[field].values()),
            partly_unknown_assets=(
                len(partly_unknown) if field == "owner" else 0
            ),
        )
        for field, ids in unknown.items()
    )
    suggestions = _suggestions(unknown, facts, findings)
    return ContextCoverage(
        total_assets=len(facts),
        total_findings=sum(findings.values()),
        rules_loaded=rules is not None,
        coverage=coverage,
        suggestions=tuple(suggestions),
        skipped_provider_ids=sum(
            1
            for a in unknown["environment"] | unknown["owner"]
            if _provider_named(facts[a])
        ),
    )


def _percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "-"


def _table(data: ContextCoverage) -> str:
    assets = domain_text.plural(data.total_assets, "asset")
    findings = domain_text.plural(data.total_findings, "finding")
    lines = [f"Context coverage: {assets}, {findings}."]
    if not data.rules_loaded:
        lines.append("No fleet rules given: all unknown.")
    lines += ["", "FIELD        UNKNOWN ASSETS    UNKNOWN FINDINGS"]
    lines += [
        f"{c.field:<12} {c.unknown_assets:>6} "
        f"({_percent(c.unknown_assets, data.total_assets):>4})   "
        f"{c.unknown_findings:>8} "
        f"({_percent(c.unknown_findings, data.total_findings):>4})"
        for c in data.coverage
    ]
    partly = {c.field: c.partly_unknown_assets for c in data.coverage}
    partly_owner = domain_text.plural(partly.get("owner", 0), "asset")
    lines.append(
        f"Partly owner-unknown: {partly_owner} (some findings owned, some not)."
    )
    if data.suggestions:
        lines += [
            "",
            "Suggested rules: add each one under the section of the same "
            "name in\nfleet_rules.yaml, then set the value in its comment:",
        ]
        for s in data.suggestions:
            lines += [
                "",
                f"# {s.field}: {s.value} covers {s.assets} assets, "
                f"{s.findings} findings",
            ]
            if s.covers_all:
                lines.append(
                    "# covers every host still unknown: check that it means"
                    " something"
                )
            lines.append(s.snippet.rstrip("\n"))
    if data.skipped_provider_ids:
        skipped = domain_text.plural(data.skipped_provider_ids, "asset")
        lines += [
            "",
            f"No name prefix was suggested for {skipped} named by a cloud"
            " provider ID\n(such as an EC2 instance ID); cloud tags or a cidr"
            " rule fit them better.",
        ]
    return "\n".join(lines)


def _json(data: ContextCoverage) -> str:
    return report.run_document(
        "context-coverage/1",
        None,
        {
            "total_assets": data.total_assets,
            "total_findings": data.total_findings,
            "rules_loaded": data.rules_loaded,
            "coverage": [dataclasses.asdict(c) for c in data.coverage],
            "suggestions": [dataclasses.asdict(s) for s in data.suggestions],
            "skipped_provider_ids": data.skipped_provider_ids,
        },
    )


def render(data: ContextCoverage, report_format: report.ReportFormat) -> str:
    """Renders the report as text.

    Args:
        data: The report from `build`.
        report_format: Table or JSON.

    Returns:
        The report text.
    """
    if report_format == report.ReportFormat.JSON:
        return _json(data)
    return _table(data)
