"""Every stored asset with its context: `context-coverage --assets` (OS-D19).

Read-only. Each asset's exposure, environment and own owner come from the
fleet rules given to the command, as the rest of `context-coverage` does,
with what set each one (OS-D20). Its open findings by tier come from the
latest run, and its last scan from the stored scans. Every stored asset is
listed, also one with no open findings (OS-D21). A merged asset is listed
once, as its root, with the findings and scans of the assets merged into it.

Unlike the counts `context-coverage` prints, this names hosts, images and
repositories, so the output is sensitive (OS-D22).
"""

import dataclasses
import datetime
from collections.abc import Mapping
from typing import Any, Final

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import ranking
from patchtrain.domain import records
from patchtrain.policy import fleet_context
from patchtrain.services import evaluate
from patchtrain.services import output
from patchtrain.services import report
from patchtrain.store import repository
from patchtrain.store import runs

SCHEMA: Final = "assets/1"
_TIERS: Final = tuple(sorted(enums.PriorityTier, key=ranking.tier_sort_key))
_NO_RULES_NOTE: Final = (
    "No fleet rules given, so every exposure, environment and owner is"
    " unknown."
)
_DIFFER_NOTE: Final = (
    "The fleet rules given differ from the latest run's, so the context"
    " shown is not the one its open findings were decided with."
)
_ASSET_WIDTH: Final = 40


@dataclasses.dataclass(frozen=True)
class AssetEntry:
    """One asset of the list.

    Attributes:
        asset_id: The asset (a root, when assets were merged).
        name: The name people see for it.
        asset_type: What kind of asset it is.
        context: Its exposure, environment and own owner, and what set each.
        open_findings: Open findings in the latest run, by tier; every tier
            is present.
        last_scan: The newest scan that named it, and that scan's time, or
            None when no stored scan did.
    """

    asset_id: str
    name: str
    asset_type: enums.AssetType
    context: fleet_context.ContextSources
    open_findings: Mapping[enums.PriorityTier, int]
    last_scan: tuple[str, datetime.datetime] | None


@dataclasses.dataclass(frozen=True)
class AssetList:
    """The asset list and what it was made from.

    Attributes:
        run: The latest run, whose findings are counted, or None.
        warnings: `NO_FLEET_RULES` or `RULES_DIFFER_FROM_RUN`, if any.
        assets: One entry per stored asset, by name, then ID.
    """

    run: records.EvaluationRun | None
    warnings: tuple[output.Notice, ...]
    assets: tuple[AssetEntry, ...]


def _warnings(
    run: records.EvaluationRun | None, rules_hash: str | None
) -> tuple[output.Notice, ...]:
    """The warnings for the rules given, against the latest run."""
    found = []
    if rules_hash is None:
        found.append(output.Notice("NO_FLEET_RULES", _NO_RULES_NOTE))
    given = rules_hash or evaluate.NO_FLEET_RULES
    if run is not None and run.fleet_rules_hash != given:
        found.append(output.Notice("RULES_DIFFER_FROM_RUN", _DIFFER_NOTE))
    return tuple(found)


def _counts(
    by_asset: Mapping[str, Mapping[enums.PriorityTier, int]],
    roots: Mapping[str, str],
) -> dict[str, dict[enums.PriorityTier, int]]:
    """Adds each merged asset's counts to its root's."""
    found: dict[str, dict[enums.PriorityTier, int]] = {}
    for asset_id, tiers in by_asset.items():
        root = found.setdefault(roots.get(asset_id, asset_id), {})
        for tier, count in tiers.items():
            root[tier] = root.get(tier, 0) + count
    return found


def _scans(
    scans: Mapping[str, tuple[str, datetime.datetime]],
    roots: Mapping[str, str],
) -> dict[str, tuple[str, datetime.datetime]]:
    """Keeps each root's newest scan, among its own and its merged assets'."""
    found: dict[str, tuple[str, datetime.datetime]] = {}
    for asset_id, scan in scans.items():
        root = roots.get(asset_id, asset_id)
        if root not in found or (scan[1], scan[0]) > (
            found[root][1],
            found[root][0],
        ):
            found[root] = scan
    return found


def build(
    con: duckdb.DuckDBPyConnection,
    rules: fleet.FleetRules | None,
    rules_hash: str | None,
) -> AssetList:
    """Lists every stored asset with its context.

    Args:
        con: An open connection (read-only is enough).
        rules: The fleet rules given to the command, or None for none.
        rules_hash: The SHA-256 of the rules file, or None for none.

    Returns:
        The list, with the warnings for the rules given.
    """
    active = rules or fleet.FleetRules()
    roots = repository.asset_roots(con)
    facts = {
        a: f
        for a, f in repository.asset_facts(con).items()
        if roots.get(a, a) == a
    }
    run = runs.latest_run(con)
    counts = _counts(runs.tiers_by_asset(con, run.run_id) if run else {}, roots)
    scans = _scans(repository.last_scans(con), roots)
    names = runs.asset_names(con, facts)
    entries = [
        AssetEntry(
            asset_id=asset_id,
            name=names.get(asset_id, asset_id),
            asset_type=found.asset_type,
            context=fleet_context.explain(active, found),
            open_findings={
                tier: counts.get(asset_id, {}).get(tier, 0) for tier in _TIERS
            },
            last_scan=scans.get(asset_id),
        )
        for asset_id, found in facts.items()
    ]
    entries.sort(key=lambda entry: (entry.name, entry.asset_id))
    return AssetList(run, _warnings(run, rules_hash), tuple(entries))


def _source_json(source: fleet_context.Source) -> dict[str, Any]:
    return {
        "source": source.source,
        "rule": source.rule,
        "position": source.position,
        "name": source.name,
    }


def _entry_json(entry: AssetEntry) -> dict[str, Any]:
    context = entry.context
    return {
        "asset": output.asset_object(
            entry.asset_id,
            entry.name,
            entry.asset_type,
            enums.Exposure(context.exposure.value),
            enums.Environment(context.environment.value),
            context.owner.value,
        ),
        "open_findings": {
            tier.value: count for tier, count in entry.open_findings.items()
        },
        "last_scan": (
            {
                "scan_id": entry.last_scan[0],
                "scanned_at": output.utc(entry.last_scan[1]),
            }
            if entry.last_scan
            else None
        ),
        "context": {
            "exposure": _source_json(context.exposure),
            "environment": _source_json(context.environment),
            "owner": _source_json(context.owner),
        },
    }


def _shown(source: fleet_context.Source) -> str:
    """A context value for the table, with what set it."""
    if source.source == "asset_override":
        return f"{source.value} (override)"
    if source.source == "rule":
        return f"{source.value} (rule {source.position})"
    if source.source == "default":
        return f"{source.value} (default)"
    return source.value


def _table(data: AssetList) -> str:
    tiers = "  ".join(f"{tier.value:>8}" for tier in _TIERS)
    lines = [
        f"Assets: {len(data.assets)}."
        + ("" if data.run else " No run yet: open findings are 0."),
        *(f"Warning: {notice.message}" for notice in data.warnings),
        "",
        "ASSET".ljust(_ASSET_WIDTH)
        + "  TYPE       EXPOSURE              ENVIRONMENT                "
        + "OWNER".ljust(28)
        + f"  {tiers}  LAST SCAN",
    ]
    for entry in data.assets:
        counts = "  ".join(f"{entry.open_findings[tier]:>8}" for tier in _TIERS)
        scanned = output.utc(entry.last_scan[1]) if entry.last_scan else "never"
        lines.append(
            f"{report.clean_middle(entry.name, _ASSET_WIDTH):<{_ASSET_WIDTH}}"
            f"  {entry.asset_type.value:<9}"
            f"  {report.clean_text(_shown(entry.context.exposure), 20):<20}"
            f"  {report.clean_text(_shown(entry.context.environment), 25):<25}"
            f"  {report.clean_text(_shown(entry.context.owner), 28):<28}"
            f"  {counts}  {scanned}"
        )
    return "\n".join(lines)


def render(data: AssetList, report_format: report.ReportFormat) -> str:
    """Renders the asset list.

    Args:
        data: The list from `build`.
        report_format: Table or JSON (`assets/1`).

    Returns:
        The text.
    """
    if report_format == report.ReportFormat.JSON:
        return report.run_document(
            SCHEMA,
            data.run,
            {"assets": [_entry_json(entry) for entry in data.assets]},
            data.warnings,
        )
    return _table(data)
