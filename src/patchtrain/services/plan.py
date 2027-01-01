"""`patchtrain plan`: the upgrade plan of the report's assets (V4-D17).

The plan is built from the newest stored run, so it says only what the
report already shows. It covers every asset of the run, or the ones
`--asset` names (owner decision 2026-12-21). `stale` says
when there is no run, or scans were ingested after it, so the command
can offer to evaluate first. With `--emit`, the same plan is also written as an
OpenRewrite recipe, Renovate `packageRules` or a plain-text brief, each
next to the plan file.
"""

import dataclasses
import datetime
import enum
import json
import pathlib
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import duckdb

from patchtrain.domain import records
from patchtrain.policy import package_owners
from patchtrain.policy import upgrade_plan
from patchtrain.policy import upgrade_stages
from patchtrain.services import errors
from patchtrain.services import export as export_service
from patchtrain.services import output as output_standard
from patchtrain.services import report
from patchtrain.services import run_documents
from patchtrain.store import lockfiles
from patchtrain.store import repository
from patchtrain.store import runs


class Emit(str, enum.Enum):
    """A file written from the plan for a consuming tool."""

    OPENREWRITE = "openrewrite"
    RENOVATE = "renovate"
    BRIEF = "brief"


_OWN_LIMIT = 200

Answer = upgrade_stages.Answer
"""The person's answer on a retired project's suggestion."""

_SUFFIXES = {
    Emit.OPENREWRITE: ".openrewrite.yml",
    Emit.RENOVATE: ".renovate.json",
    Emit.BRIEF: ".brief.txt",
}
_EMITTERS = {
    Emit.OPENREWRITE: upgrade_plan.openrewrite,
    Emit.RENOVATE: upgrade_plan.renovate,
    Emit.BRIEF: upgrade_plan.brief,
}


@dataclasses.dataclass(frozen=True)
class Written:
    """One file `write` wrote.

    Attributes:
        emit: The emitter, or None for the plan itself.
        path: Where it went.
        count: Packages in the file (for OpenRewrite and Renovate, those
            with a target).
        skipped: Targets an emitter left out (`upgrade_plan.Emitted`).
        skipped_reason: Why, as the end of a sentence; empty when none were.
        differing: Packages Renovate left out because their targets
            differ across the assets.
    """

    emit: Emit | None
    path: pathlib.Path
    count: int
    skipped: int = 0
    skipped_reason: str = ""
    differing: int = 0


def stale(con: duckdb.DuckDBPyConnection) -> str | None:
    """Why the newest run cannot stand for the stored scans, if it cannot.

    Args:
        con: An open connection (read-only is enough).

    Returns:
        "no evaluation run yet", or how many scans were ingested after the
        newest run; None when the run covers every stored scan.
    """
    run = runs.latest_run(con)
    if run is None:
        return "no evaluation run yet"
    # By time, not by `included_scan_ids`: evaluate lists only the scans
    # that gave a finding, so a scan with none would look new forever.
    row = con.execute(
        "SELECT count(*) FROM scans WHERE ingested_at > (SELECT started_at"
        " FROM evaluation_runs WHERE run_id = ?)",
        [run.run_id],
    ).fetchone()
    newer = int(row[0]) if row else 0
    if not newer:
        return None
    noun = "scan was" if newer == 1 else "scans were"
    return f"{newer} {noun} ingested after the newest run ({run.run_id})"


def build(
    con: duckdb.DuckDBPyConnection,
    assets: Sequence[str] = (),
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Builds the plan of some or all assets from the newest stored run.

    Args:
        con: An open connection (read-only is enough).
        assets: Asset IDs, or display names that exactly one asset of the
            run has; empty for every asset with a finding in the run.
        now: The generation time; the current time when None.

    Returns:
        The `upgrade-plan/3` document, its assets in ID order.

    Raises:
        UserError: No run is stored, the run has no findings, or a given
            asset has no finding in the run or its name fits several.
    """
    run = runs.latest_run(con)
    if run is None:
        raise errors.UserError(
            "no evaluation run yet; run evaluate first", code="NO_RUN"
        )
    rows = runs.report_rows(con, run.run_id)
    if assets:
        chosen = {_one_asset(rows, asset, run.run_id) for asset in assets}
    else:
        chosen = {row.asset_id for row in rows}
        if not chosen:
            raise errors.UserError(
                f"run {run.run_id} has no findings to plan",
                code="NOTHING_TO_PLAN",
            )
    by_asset: dict[str, list[records.ReportRow]] = {a: [] for a in chosen}
    for row in rows:
        if row.asset_id in by_asset:
            by_asset[row.asset_id].append(row)
    named = modules(con)
    lines: dict[str, list[tuple[str, bool]]] = {a: [] for a in chosen}
    for owner, line, ended in repository.runtime_lines(con, run.run_id):
        if owner in lines:
            lines[owner].append((line, ended))
    objects = run_documents.asset_objects(con, chosen, run.run_id)
    return document(
        run,
        [
            upgrade_plan.asset_plan(
                run_documents.asset_or_unknown(objects, asset_id)
                | {"name": by_asset[asset_id][0].asset_name or asset_id},
                by_asset[asset_id],
                lines[asset_id],
                _missing(con, run, asset_id, by_asset[asset_id]),
                modules=named.get(asset_id),
            )
            for asset_id in sorted(chosen)
        ],
        report.run_credits(run, rows),
        now,
    )


def document(
    run: records.EvaluationRun,
    assets: Iterable[Mapping[str, Any]],
    feed_credits: Sequence[str],
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """The `upgrade-plan/3` document of some assets' plans.

    `with_warnings` sets its warnings once the answers are in.

    Args:
        run: The stored run the plans come from.
        assets: `upgrade_plan.asset_plan` results, in the order to write
            them.
        feed_credits: The run's feed credits, as `report.run_credits`
            gives them (OS-D23).
        now: The generation time, cut to the second; the current time when
            None.

    Returns:
        The document, ready for `json.dumps`.
    """
    run_json = output_standard.run_object(
        run.run_id, run.rule_version, run.started_at
    )
    run_json |= {
        "fleet_rules_hash": run.fleet_rules_hash,
        "scan_ids": list(run.included_scan_ids),
        "feed_snapshot_ids": list(run.feed_snapshot_ids),
    }
    when = now.replace(microsecond=0) if now else None
    return output_standard.start(upgrade_plan.SCHEMA, run_json, (), when) | {
        "assets": list(assets),
        "credits": list(feed_credits),
    }


def _missing(
    con: duckdb.DuckDBPyConnection,
    run: records.EvaluationRun,
    asset_id: str,
    rows: Sequence[records.ReportRow],
) -> list[dict[str, str]]:
    """What one asset's plan could not use.

    Args:
        con: An open connection.
        run: The run planned from.
        asset_id: The asset.
        rows: Its report rows.

    Returns:
        `upgrade_plan.missing_inputs` for the asset. The scan's own graph
        (`direct_parents`) counts as a graph.
    """
    has_lockfile = lockfiles.load(con, asset_id) is not None
    return upgrade_plan.missing_inputs(
        {row.package_ecosystem for row in rows if row.package_ecosystem},
        run.feed_snapshot_ids,
        has_graph=has_lockfile or any(row.direct_parents for row in rows),
        has_lockfile=has_lockfile,
        graph_ecosystems={
            row.package_ecosystem
            for row in rows
            if row.package_ecosystem and package_owners.owners(row.locations)[1]
        },
        split_train=any(
            warning.startswith("train ")
            for row in rows
            for warning in row.upgrade_warnings
        ),
    )


def gap_warnings(plan: dict[str, Any]) -> list[str]:
    """One warning line per input the plan could not use.

    Args:
        plan: An `upgrade-plan/3` document.

    Returns:
        The lines, for standard error. With several assets each line names
        its asset.
    """
    lines = []
    several = len(plan["assets"]) > 1
    for item in plan["assets"]:
        asset = item["asset"]["name"]
        where = f"{asset}: " if several else ""
        for gap in item.get("missing_inputs", ()):
            name, fix = gap["name"], gap["fix"]
            what = f"OSV data for {name}" if gap["kind"] == "osv" else name
            lines.append(
                f"Warning: {where}not checked: {what}. Targets may be"
                f" missing or too low. Fix: {fix}."
            )
    return lines


def modules(
    con: duckdb.DuckDBPyConnection,
) -> dict[str, dict[tuple[str, str], list[str]]]:
    """Names the modules that list each package, for every asset (V4-D51).

    Args:
        con: An open connection.

    Returns:
        Asset ID to (package name, installed version) to the sorted
        labels of the stored documents that list it. A document with no
        label names no module, and an asset with none has no entry.
    """
    labels = lockfiles.load_labels(con)
    found: dict[str, dict[tuple[str, str], list[str]]] = {}
    for asset, held in lockfiles.load_documents(con).items():
        names = labels.get(asset, {})
        for package_id, shas in held.items():
            module = sorted({names[sha] for sha in shas if sha in names})
            name, _, installed = package_id.rpartition("@")
            if module and name:
                found.setdefault(asset, {})[(name, installed)] = module
    return found


def open_suggestions(
    plan: dict[str, Any],
    accepted: dict[str, upgrade_stages.Answer] | None = None,
) -> list[dict[str, Any]]:
    """Lists the retired projects whose suggestion nobody has accepted.

    Args:
        plan: An `upgrade-plan/3` document.
        accepted: The answers already given, by the project's group.

    Returns:
        One entry per project over every asset (`key`, `packages`, `text`
        and `who`), in the order first met.
    """
    found: dict[str, dict[str, Any]] = {}
    for item in plan["assets"]:
        for entry in upgrade_stages.undecided(item, accepted):
            known = found.setdefault(entry["key"], {**entry, "packages": []})
            known["packages"].extend(entry["packages"])
    return list(found.values())


def accept_suggestions(
    plan: dict[str, Any], answers: dict[str, upgrade_stages.Answer]
) -> dict[str, Any]:
    """The plan again with the answers on suggestions (V4-D50).

    Args:
        plan: An `upgrade-plan/3` document.
        answers: The answers by the project's group. Empty keeps the plan.

    Returns:
        The document with its stages and `accepted_suggestions` set.
    """
    return upgrade_plan.restage(plan, answers) if answers else plan


def own_alternative(text: str) -> str | None:
    """A person's own alternative, cleaned, or None when it cannot be used.

    Args:
        text: What was typed.

    Returns:
        The text with outer spaces removed, when it is 1 to 200 printable
        ASCII characters. None otherwise.
    """
    cleaned = text.strip()
    if 1 <= len(cleaned) <= _OWN_LIMIT and cleaned.isascii():
        return cleaned if cleaned.isprintable() else None
    return None


def unaccepted_warnings(plan: dict[str, Any]) -> list[str]:
    """One line per suggestion the plan left as not accepted.

    Args:
        plan: An `upgrade-plan/3` document, after any answers.

    Returns:
        The lines, for standard error.
    """
    return [_unaccepted(entry) for entry in open_suggestions(plan)]


def with_warnings(plan: dict[str, Any]) -> dict[str, Any]:
    """The plan with its warnings as codes and counts (OS-D5).

    The full lines, with package names, stay on standard error.

    Args:
        plan: An `upgrade-plan/3` document, after any answers.

    Returns:
        A copy whose `warnings` has `PLAN_INPUTS_MISSING` when some input
        could not be used, and `SUGGESTIONS_NOT_ACCEPTED` when a suggestion
        was left out.
    """
    found = []
    gaps = sum(len(i.get("missing_inputs", ())) for i in plan["assets"])
    if gaps:
        found.append(
            output_standard.Notice(
                "PLAN_INPUTS_MISSING",
                f"the plan could not use {gaps} inputs, so targets may be"
                " missing or too low; each asset's missing_inputs says what"
                " and how to fix it",
            )
        )
    left = len(open_suggestions(plan))
    if left:
        found.append(
            output_standard.Notice(
                "SUGGESTIONS_NOT_ACCEPTED",
                f"{left} suggestions for retired projects were not accepted;"
                " run plan --accept-suggestions, or answer at the prompt",
            )
        )
    return plan | {"warnings": [dataclasses.asdict(w) for w in found]}


def _unaccepted(entry: dict[str, Any]) -> str:
    names, text = ", ".join(entry["packages"]), entry["text"]
    return (
        f"Not accepted: {text} for {names}. Run plan"
        " --accept-suggestions, or answer at the prompt, to put it in the"
        " plan."
    )


def _one_asset(
    rows: Sequence[records.ReportRow], asset: str, run_id: str
) -> str:
    """The asset ID that an `--asset` value names.

    Args:
        rows: The run's report rows.
        asset: An asset ID, or a display name.
        run_id: The run, for the message.

    Returns:
        The asset ID.

    Raises:
        UserError: No finding of the run is on that asset, or the name
            fits several assets.
    """
    chosen = {row.asset_id for row in rows if row.asset_id == asset}
    if not chosen:
        chosen = {row.asset_id for row in rows if row.asset_name == asset}
    if len(chosen) > 1:
        raise errors.UserError(
            f"{len(chosen)} assets have that name; give the asset ID"
            " (shown in the report JSON as `asset`)",
            code="ASSET_AMBIGUOUS",
        )
    if not chosen:
        raise errors.UserError(
            f"no finding of run {run_id} is on that asset; give an asset"
            " ID from the report JSON (`asset`)",
            code="ASSET_NOT_IN_RUN",
        )
    (asset_id,) = chosen
    return asset_id


def render(plan: dict[str, Any]) -> str:
    """The plan as JSON text.

    Args:
        plan: An `upgrade-plan/3` document.

    Returns:
        Indented JSON with a final newline.
    """
    return json.dumps(plan, indent=2) + "\n"


def write(
    plan: dict[str, Any],
    output: pathlib.Path,
    emits: Sequence[Emit],
    *,
    force: bool,
) -> list[Written]:
    """Writes the plan and each emitted file, mode 0600.

    An emitted file goes next to the plan, named from it:
    `plan.json` gives `plan.openrewrite.yml`, `plan.renovate.json` and
    `plan.brief.txt`. Every path is checked before anything is written. An
    emitter with nothing to say (no Maven target for OpenRewrite) writes
    no file and reports a count of 0.

    Args:
        plan: An `upgrade-plan/3` document.
        output: The plan file.
        emits: The emitters to run, once each.
        force: Replace existing regular files.

    Returns:
        What was written, the plan first.

    Raises:
        UserError: A path is not allowed or a file cannot be written.
    """
    texts: list[tuple[Emit | None, pathlib.Path, str, upgrade_plan.Emitted]] = [
        (
            None,
            output,
            render(plan),
            upgrade_plan.Emitted("", upgrade_plan.package_count(plan)),
        )
    ]
    stem = output.with_suffix("") if output.suffix == ".json" else output
    for kind in dict.fromkeys(emits):
        made = _EMITTERS[kind](plan)
        path = stem.with_name(stem.name + _SUFFIXES[kind])
        text = made.text if made.count else ""
        texts.append((kind, path, text, made))
    for _, path, text, _ in texts:
        if text:
            export_service.check_target(path, force)
    written = []
    for emit, path, text, made in texts:
        if text:
            export_service.write_atomically(path, text, force=force)
        written.append(
            Written(
                emit,
                path,
                made.count,
                made.skipped,
                made.skipped_reason,
                made.differing,
            )
        )
    return written
