"""The `ingest/1` and `evaluation/1` documents (OS-D11, OS-D12).

Both follow `patchtrain-output/1` (`services/output`). Their schemas are
`schemas/ingest-1.schema.json` and `schemas/evaluation-1.schema.json`.
"""

import datetime
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import ranking
from patchtrain.services import evaluate
from patchtrain.services import ingest
from patchtrain.services import output
from patchtrain.services import vex
from patchtrain.store import repository
from patchtrain.store import runs

INGEST: Final = "ingest/1"
EVALUATION: Final = "evaluation/1"
_COMPARED: Final = ("tier", "queue", "owner", "exposure")


def asset_objects(
    con: duckdb.DuckDBPyConnection,
    asset_ids: Iterable[str],
    run_id: str | None = None,
) -> dict[str, dict[str, Any]]:
    """The asset object of each asset (OS-D4).

    Args:
        con: An open connection.
        asset_ids: The assets.
        run_id: The run whose context to use, or None for the latest
            stored run that holds each asset.

    Returns:
        By asset ID. An asset that is not stored is absent.
    """
    return {
        asset_id: output.asset_object(
            asset_id,
            seen.name,
            seen.asset_type,
            seen.exposure,
            seen.environment,
            seen.owner,
        )
        for asset_id, seen in runs.run_assets(con, asset_ids, run_id).items()
    }


def asset_or_unknown(
    objects: Mapping[str, dict[str, Any]], asset_id: str
) -> dict[str, Any]:
    """The asset object of one asset, or one of unknowns if none is stored.

    Args:
        objects: From `asset_objects`.
        asset_id: The asset.

    Returns:
        A copy of its object, or a host with unknown exposure, environment
        and owner, named by its ID.
    """
    return dict(
        objects.get(asset_id)
        or output.asset_object(
            asset_id,
            None,
            enums.AssetType.HOST,
            enums.Exposure.UNKNOWN,
            enums.Environment.UNKNOWN,
            fleet.UNKNOWN_OWNER,
        )
    )


def ingest_warnings(result: ingest.IngestResult) -> list[output.Notice]:
    """The warnings of a scan's ingest, as codes and counts only.

    Args:
        result: The ingest result.

    Returns:
        The warnings, in the order the text output gives them.
    """
    found = []
    if result.refused_rows:
        found.append(
            output.Notice(
                "ROWS_REFUSED",
                f"{result.refused_rows} rows or results of the file were"
                " refused",
            )
        )
    spellings = len(result.history.case_spellings)
    if spellings:
        found.append(
            output.Notice(
                "ASSET_SPELLINGS_MERGED",
                f"{spellings} repositories were scanned under a spelling that"
                " differs only in case, and are one asset",
            )
        )
    if result.history.held_filtered:
        found.append(
            output.Notice(
                "SCAN_LOOKS_FILTERED",
                f"{result.history.held_filtered} findings are held for review"
                " because the report looks filtered; re-ingest with"
                " --complete if it is not",
            )
        )
    return found


def ingest_body(
    con: duckdb.DuckDBPyConnection, result: ingest.IngestResult
) -> dict[str, Any]:
    """The body of `ingest/1` for a scan (OS-D11).

    Args:
        con: An open connection, after the ingest.
        result: The ingest result.

    Returns:
        The scan, the assets it covers and its counts.
    """
    history = result.history
    asset_ids = repository.scan_asset_ids(con, result.scan_id)
    objects = asset_objects(con, asset_ids)
    return {
        "scan_id": result.scan_id,
        "source_format": (
            result.source_format.value if result.source_format else None
        ),
        "adapter": result.adapter,
        "already_ingested": result.already_ingested,
        "vex": None,
        "assets": [objects[a] for a in asset_ids if a in objects],
        "counts": {
            "assets": result.assets,
            "findings": result.findings,
            "new": (
                0
                if result.already_ingested
                else repository.new_findings(con, result.scan_id)
            ),
            "open": history.open,
            "reopened": history.reopened,
            "closed": history.fixed,
            "held_for_review": history.needs_review,
            "held_as_filtered": history.held_filtered,
            "closed_by_complete": result.completed,
            "refused": result.refused_rows,
            "skipped_informational": result.skipped_informational,
            "skipped_results": result.skipped_results,
            "unmapped_findings": result.unmapped_findings,
            "graphless_results": result.graphless_results,
            "unreadable_graphs": result.unreadable_graphs,
            "suffix_hosts": result.suffix_hosts,
            "unscoped_instances": result.unscoped_instances,
            "os_conflicts": result.os_conflicts,
            "application_conflicts": result.application_conflicts,
            "digest_only_images": result.digest_only_images,
            "linked_images": result.linked_images,
            "image_links": result.image_links,
            "merged_assets": len(history.merges),
        },
    }


def vex_warnings(done: vex.VexIngest) -> list[output.Notice]:
    """The warnings of a VEX file's ingest.

    Args:
        done: What `ingest` did with the file.

    Returns:
        The warnings, counts only.
    """
    found = []
    if done.refused:
        found.append(
            output.Notice(
                "VEX_STATEMENTS_REFUSED",
                f"{done.refused} not_affected statements give no justification"
                " or impact statement and were left out",
            )
        )
    if done.unmatched:
        found.append(
            output.Notice(
                "VEX_PRODUCTS_UNMATCHED",
                f"{done.unmatched} products have no package URL of a language"
                " package and match no finding",
            )
        )
    return found


def vex_body(done: vex.VexIngest) -> dict[str, Any]:
    """The body of `ingest/1` for a VEX file (OS-D11).

    Args:
        done: What `ingest` did with the file.

    Returns:
        No scan and no assets; `vex` holds the document's ID, author,
        statements kept and outcome.
    """
    return {
        "scan_id": None,
        "source_format": done.kind,
        "adapter": None,
        "already_ingested": done.outcome in ("unchanged", "older"),
        "vex": {
            "document_id": done.document_id,
            "author": done.author,
            "outcome": done.outcome,
            "statements": done.statements,
            "refused": done.refused,
            "unmatched": done.unmatched,
        },
        "assets": [],
        "counts": None,
    }


def _current(
    result: evaluate.EvaluationResult,
) -> dict[str, runs.DecisionSummary]:
    """The compared values of each decision of an evaluation."""
    rows = {str(row.finding_id): row for row in result.rows}
    return {
        key: runs.DecisionSummary(
            key,
            row.asset_id,
            row.advisory_id,
            row.package_key,
            decision.priority_tier.value,
            decision.primary_queue.value,
            decision.evaluated_owner,
            decision.evaluated_exposure.value,
        )
        for decision in result.decisions
        if (row := rows.get(key := str(decision.finding_id))) is not None
    }


def _values(summary: runs.DecisionSummary) -> dict[str, str]:
    return {name: getattr(summary, name) for name in _COMPARED}


def changes(
    before: Mapping[str, runs.DecisionSummary],
    after: Mapping[str, runs.DecisionSummary],
    assets: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """What changed between two runs, by finding ID (OS-D12).

    Args:
        before: The run before's decisions.
        after: This run's decisions.
        assets: The asset object of each asset either run names.

    Returns:
        Each finding that is new, closed, or has a new tier, queue, owner
        or exposure, by finding ID. `before` is null for a new finding
        and `after` for a closed one.
    """
    found = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        if old and new and _values(old) == _values(new):
            continue
        either = new or old
        assert either is not None
        found.append(
            {
                "finding_id": key,
                "asset": assets.get(either.asset_id),
                "advisory": either.advisory_id,
                "package": either.package_key,
                "kind": "new"
                if old is None
                else "closed"
                if new is None
                else "changed",
                "before": _values(old) if old else None,
                "after": _values(new) if new else None,
            }
        )
    return found


def _counts(
    result: evaluate.EvaluationResult,
) -> tuple[dict[str, int], dict[str, int]]:
    """Counts the decisions by tier and by queue, every value listed."""
    tiers = {
        t.value: 0
        for t in sorted(enums.PriorityTier, key=ranking.tier_sort_key)
    }
    queues = {q.value: 0 for q in enums.PrimaryQueue}
    for decision in result.decisions:
        tiers[decision.priority_tier.value] += 1
        queues[decision.primary_queue.value] += 1
    return tiers, queues


def evaluation_warnings(
    result: evaluate.EvaluationResult,
) -> list[output.Notice]:
    """The warnings of an evaluation, counts and team names only.

    Args:
        result: The evaluation.

    Returns:
        One `OWNER_NOT_ACCEPTED` warning for each team and domain where a
        chosen owner was kept although its team does not accept the
        domain.
    """
    return [
        output.Notice(
            "OWNER_NOT_ACCEPTED",
            f"{count} findings kept with team {team}, which does not accept"
            f" {domain}",
        )
        for team, domain, count in result.owner_mismatches
    ]


def evaluation_body(
    con: duckdb.DuckDBPyConnection,
    result: evaluate.EvaluationResult,
    previous_run_id: str | None,
) -> dict[str, Any]:
    """The body of `evaluation/1` (OS-D12).

    Args:
        con: An open connection, after the evaluation.
        result: The evaluation.
        previous_run_id: The run compared with: the latest stored run
            before this one, or for a dry run the latest stored run. None
            when there is none, and then no change is listed.

    Returns:
        `previous_run_id`, `dry_run`, the counts and the changes.
    """
    tiers, queues = _counts(result)
    after = _current(result)
    before = (
        runs.decision_summaries(con, previous_run_id) if previous_run_id else {}
    )
    named = {s.asset_id for s in (*after.values(), *before.values())}
    # The latest stored run holding each asset: this run once stored, and
    # the run before for an asset this run no longer holds.
    objects = asset_objects(con, named)
    if not result.stored:
        objects = with_contexts(objects, result.assets)
    return {
        "previous_run_id": previous_run_id,
        "dry_run": not result.stored,
        "counts": {
            "findings": len(result.decisions),
            "assets": len(result.assets),
            "by_tier": tiers,
            "by_queue": queues,
        },
        "changes": (changes(before, after, objects) if previous_run_id else []),
    }


def with_contexts(
    stored: Mapping[str, dict[str, Any]],
    contexts: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    """Gives a dry run's assets the context it decided, not a stored one.

    Args:
        stored: The asset objects, as `asset_objects` reads them.
        contexts: Each asset's own context in the dry run
            (`EvaluationResult.assets`).

    Returns:
        The objects, with `exposure`, `environment` and `owner` from
        `contexts` for each asset it holds.
    """
    return {
        asset_id: (
            seen
            | {
                "exposure": contexts[asset_id].exposure.value,
                "environment": contexts[asset_id].environment.value,
                "owner": contexts[asset_id].owner,
            }
            if asset_id in contexts
            else seen
        )
        for asset_id, seen in stored.items()
    }


def latest_run_id(con: duckdb.DuckDBPyConnection) -> str | None:
    """The latest stored run, compared with by the next evaluation.

    Args:
        con: An open connection.

    Returns:
        Its ID, or None when no run is stored.
    """
    run = runs.latest_run(con)
    return run.run_id if run else None


def run_object(result: evaluate.EvaluationResult) -> dict[str, Any]:
    """The `run` object of `evaluation/1`.

    Args:
        result: The evaluation.

    Returns:
        A dry run's `run_id` is null.
    """
    run = result.run
    return output.run_object(
        run.run_id if result.stored else None, run.rule_version, run.started_at
    )


def document(
    schema: str,
    run: Mapping[str, Any] | None,
    body: Mapping[str, Any],
    warnings: Sequence[output.Notice] = (),
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """A whole document: the common start, then the body.

    Args:
        schema: `ingest/1` or `evaluation/1`.
        run: The `run` object, or None.
        body: The document's own fields.
        warnings: Its warnings.
        now: The generation time, cut to the second; the current time when
            None.

    Returns:
        The document, ready for `json.dumps`.
    """
    when = now.replace(microsecond=0) if now else None
    return output.start(schema, run, warnings, when) | dict(body)
