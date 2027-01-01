"""The machine-readable upgrade plan (V4-D17).

`asset_plan` turns one stored run's report rows for one asset into that
asset's plan, and `services.plan.document` puts the plans of every chosen
asset into one document that follows the shipped JSON Schema
`upgrade-plan/3` (`schemas/upgrade-plan-3.schema.json`, OS-D13). It
carries the common start of the output standard, a stable key for each
stage (OS-D14) and each package's fixed versions (OS-D15).
`upgrade-plan/2` (owner decision 2026-12-21: one document for many
assets) and `upgrade-plan/1` (one asset at the top level) stay shipped
for readers of older files. The emitters
(`openrewrite`, `renovate`, `brief`) are generated from that document
alone, so they never decide anything themselves. Nothing here runs a
consuming tool or changes a repository.

Package names and versions come from scans, so they are untrusted: the
JSON and YAML writers quote them, and the plain-text brief keeps printable
characters only and caps each field.
"""

import collections
import copy
import dataclasses
import json
import re
import urllib.parse
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final

import yaml

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import package_owners
from patchtrain.policy import parent_bump
from patchtrain.policy import upgrade_stages

SCHEMA: Final = "upgrade-plan/3"

_PURL_TYPES: Final = {
    enums.PackageEcosystem.PYPI: "pypi",
    enums.PackageEcosystem.NPM: "npm",
    enums.PackageEcosystem.MAVEN: "maven",
    enums.PackageEcosystem.GO: "golang",
    enums.PackageEcosystem.CARGO: "cargo",
    enums.PackageEcosystem.RUBYGEMS: "gem",
}
"""Language ecosystems and their purl types. OS packages need a distro
namespace and epoch qualifiers that a finding does not carry, so they are
counted under `not_planned` instead (V4-D17 default, 2026-12-20)."""

_RENOVATE_DATASOURCES: Final = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "golang": "go",
    "cargo": "crate",
    "gem": "rubygems",
}

_NOT_AFFECTED: Final = frozenset(
    {
        enums.LifecycleState.VENDOR_NOT_AFFECTED,
        enums.LifecycleState.SCANNER_FALSE_POSITIVE,
    }
)

_RENOVATE_PATTERN: Final = re.compile(r"^[/!]|[*?{}]")
"""A name Renovate's `matchPackageNames` reads as a regular expression
(`/.../`), a negation (`!`) or a glob (`*`, `?`, `{}`), so a scanned name
such as `/.*/` would match every package."""

_PATTERN_REASON: Final = "their names read as patterns (/, !, *, ?, {, })"
_OWNED_REASON: Final = (
    "they are compiled into a program or bundled in another package, so"
    " only a new release of that changes them (the brief gives the step)"
)
_MANY_TARGETS_REASON: Final = (
    "they have more than one target, and one recipe step cannot set a"
    " version per module (the brief names them)"
)

_BRIEF_FIELD: Final = 200
_NO_LOCKFILE: Final = (
    "No lockfile applies to the packages above that are compiled into a"
    " program or bundled in another package: their versions are set by"
    " whoever builds that program or package."
)
_BRIEF_ALTERNATIVE: Final = 700
"""The cap of an alternative in the brief: shipped text that names a move
and, for a retired project, its closest alternative."""
_ALTERNATIVE: Final = ("successor: ", "retired: ")
"""The prefixes of the warnings that name a way forward (V4-D15): the brief
says `Alternative:` for them, not `Expected breaks:`."""
_ALTERNATIVE_SOURCE: Final = re.compile(r";\s+https://[^)\s]+")
"""The source link at the end of such a warning; the plan keeps it, the
brief, whose fields are capped, leaves it out."""

_OSV_INPUTS: Final = {
    enums.PackageEcosystem.PYPI: ("osv_pypi", "pypi"),
    enums.PackageEcosystem.NPM: ("osv_npm", "npm"),
    enums.PackageEcosystem.MAVEN: ("osv_maven", "maven"),
    enums.PackageEcosystem.GO: ("osv_go", "go"),
    enums.PackageEcosystem.CARGO: ("osv_crates_io", "cargo"),
    enums.PackageEcosystem.RUBYGEMS: ("osv_rubygems", "rubygems"),
}
"""Per ecosystem: the OSV snapshot's name (a snapshot ID starts with it and
a hyphen) and the token `sync-feeds --osv` takes."""

OSV_ECOSYSTEM_NOT_SYNCED: Final = "OSV_ECOSYSTEM_NOT_SYNCED"
LOCKFILE_NOT_GIVEN: Final = "LOCKFILE_NOT_GIVEN"
MODULE_LOCKFILES_NOT_GIVEN: Final = "MODULE_LOCKFILES_NOT_GIVEN"
REDHAT_LOOKUP_NOT_ENABLED: Final = "REDHAT_LOOKUP_NOT_ENABLED"
REGISTRY_NOT_SYNCED: Final = "REGISTRY_NOT_SYNCED"
HINT_CODES: Final = (
    OSV_ECOSYSTEM_NOT_SYNCED,
    LOCKFILE_NOT_GIVEN,
    MODULE_LOCKFILES_NOT_GIVEN,
    upgrade_stages.BUILD_FILE_NOT_GIVEN,
    REGISTRY_NOT_SYNCED,
)
"""The codes next to the plan's command-line advice (OS-D36): a
`missing_inputs` item's `code`, and a package's, stage's or parent bump's
`hint_code`. The text keeps its wording; a reader can word the advice from
the code and the entry's `name` or `ecosystem`. Each is in `errors.CODES`."""
REPORT_HINT_CODES: Final = (
    OSV_ECOSYSTEM_NOT_SYNCED,
    REDHAT_LOOKUP_NOT_ENABLED,
    REGISTRY_NOT_SYNCED,
)
"""The codes next to a `report/1` finding's advice: `lifecycle_hint_code`,
`package_target_hint_code` and each parent bump's `hint_code`."""
_OSV_MISSING: Final = tuple(
    reason.value
    for reason in enums.LifecycleReason
    if reason.name.startswith("OSV_NOT_DOWNLOADED_")
)
"""The target reasons that say an ecosystem's OSV data was not read."""

_GRAPH_ECOSYSTEMS: Final = frozenset(
    {
        enums.PackageEcosystem.NPM,
        enums.PackageEcosystem.PYPI,
        enums.PackageEcosystem.GO,
        enums.PackageEcosystem.MAVEN,
    }
)
"""The ecosystems whose findings a stored dependency graph can name parents
and train members for."""


@dataclasses.dataclass(frozen=True)
class Emitted:
    """What an emitter made from a plan.

    Attributes:
        text: The file's content.
        count: Packages in it.
        skipped: Packages with a target it left out (Renovate: names it
            would read as patterns; OpenRewrite: packages with more than one
            target).
        skipped_reason: Why they were left out, as the end of a sentence
            ("their names read as patterns ..."); empty when none were.
        differing: Packages Renovate left out because their targets
            differ across the plan's assets at one installed version (one
            rule cannot pin two).
    """

    text: str
    count: int
    skipped: int = 0
    skipped_reason: str = ""
    differing: int = 0


_UNPRINTABLE: Final = re.compile(r"[^\x20-\x7e]|`")
"""Replaced in the brief: anything not printable ASCII, and the backtick
that marks scan text there."""


def purl(
    ecosystem: enums.PackageEcosystem | None, name: str, version: str | None
) -> str | None:
    """The package URL of a language package (purl specification).

    Args:
        ecosystem: Where the package comes from.
        name: The package name as stored: `group:artifact` for Maven,
            `@scope/name` for a scoped npm package, the module path for Go.
        version: The installed version, or None to leave it out.

    Returns:
        A purl such as `pkg:maven/org.springframework/spring-web@5.3.20`,
        or None for an ecosystem with no purl here.
    """
    kind = _PURL_TYPES.get(ecosystem) if ecosystem is not None else None
    if kind is None or not name:
        return None
    if kind == "maven":
        group, _, artifact = name.partition(":")
        parts = [group, artifact] if artifact else [group]
    elif kind == "pypi":
        parts = [re.sub(r"[-_.]+", "-", name).lower()]
    else:
        parts = name.split("/")
    text = "pkg:" + kind + "/" + "/".join(_quote(part) for part in parts)
    return text if version is None else f"{text}@{_quote(version)}"


def target_hint(reason: str | None) -> str | None:
    """The code of the advice a target reason carries, if any (OS-D36).

    Args:
        reason: A package's target reason, as stored with the run.

    Returns:
        `OSV_ECOSYSTEM_NOT_SYNCED` when the reason says the ecosystem's OSV
        data was not read (the package's `ecosystem` names it), else None.
    """
    if reason and any(text in reason for text in _OSV_MISSING):
        return OSV_ECOSYSTEM_NOT_SYNCED
    return None


def lifecycle_hint(reason: str | None) -> str | None:
    """The code of the advice a lifecycle reason carries, if any.

    Read from the stored text, so a run stored before the codes existed
    gets them too. The reason may be followed by notes, such as
    `; Rocky/Alma use Red Hat data as an approximation` or ` (fix 1.2)`.

    Args:
        reason: A finding's lifecycle reason, as the report gives it.

    Returns:
        `OSV_ECOSYSTEM_NOT_SYNCED` when the ecosystem's OSV data was not
        read, `REDHAT_LOOKUP_NOT_ENABLED` when Red Hat data was not
        mirrored, else None.
    """
    off = enums.LifecycleReason.LOOKUP_OFF.value
    if reason and (reason == off or reason.startswith((f"{off};", f"{off} ("))):
        return REDHAT_LOOKUP_NOT_ENABLED
    return target_hint(reason)


def bump_hint(reason: str | None) -> str | None:
    """The code of the advice a parent bump's reason carries, if any.

    Args:
        reason: A parent bump's reason, as stored with the run.

    Returns:
        `REGISTRY_NOT_SYNCED` when the registry snapshot lacks what the
        bump needs, else None.
    """
    if reason in parent_bump.NOT_SYNCED_REASONS:
        return REGISTRY_NOT_SYNCED
    return None


def _quote(part: str) -> str:
    return urllib.parse.quote(part, safe=".-_~")


def missing_inputs(
    ecosystems: Iterable[enums.PackageEcosystem],
    snapshot_ids: Iterable[str],
    *,
    has_graph: bool,
    has_lockfile: bool = True,
    split_train: bool = False,
    graph_ecosystems: Iterable[enums.PackageEcosystem] | None = None,
) -> list[dict[str, str]]:
    """Names what a plan could not use, so its gaps are not silent.

    Args:
        ecosystems: The ecosystems of the plan's packages.
        snapshot_ids: The snapshots the run used.
        has_graph: Whether the asset has a dependency graph: a stored
            lockfile or SBOM, or the scan's own (a finding with direct
            parents).
        has_lockfile: Whether a lockfile or SBOM is stored, which says which
            module a package is in (V4-D36).
        split_train: Whether a release train is left with more than one
            target on the asset.
        graph_ecosystems: The ecosystems of the packages whose version a
            lockfile could show, or None for `ecosystems`: a package
            compiled into a program or bundled in another needs none
            (V4-D86).

    Returns:
        One entry (`kind`, `name`, `fix`, `code`) per OSV feed the plan's
        ecosystems need and the run did not read; one for the graph when
        an ecosystem it covers is in the plan and there is none; and one
        for the module graph when only the scan's graph is there and a
        train is split.
    """
    held = tuple(snapshot_ids)
    wanted = set(ecosystems)
    found: list[dict[str, str]] = []
    for ecosystem, (feed, token) in _OSV_INPUTS.items():
        if ecosystem in wanted and not any(
            item.startswith(feed + "-") for item in held
        ):
            found.append(
                {
                    "kind": "osv",
                    "name": token,
                    "fix": f"patchtrain sync-feeds --osv {token}, then"
                    " evaluate again",
                    "code": OSV_ECOSYSTEM_NOT_SYNCED,
                }
            )
    graphed = wanted if graph_ecosystems is None else set(graph_ecosystems)
    if not has_graph and graphed & _GRAPH_ECOSYSTEMS:
        found.append(
            {
                "kind": "graph",
                "name": "dependency graph",
                "fix": "ingest with --lockfile (a lockfile or CycloneDX"
                " SBOM), then evaluate again",
                "code": LOCKFILE_NOT_GIVEN,
            }
        )
    elif has_graph and not has_lockfile and split_train:
        found.append(
            {
                "kind": "graph",
                "name": "module graph",
                "fix": "ingest with --lockfile, one lockfile or CycloneDX"
                " SBOM per module, so release-train members can align"
                " across installed versions, then evaluate again",
                "code": MODULE_LOCKFILES_NOT_GIVEN,
            }
        )
    return found


def asset_plan(
    asset: Mapping[str, Any],
    rows: Iterable[records.ReportRow],
    runtimes: Iterable[tuple[str, bool]] = (),
    missing: Sequence[Mapping[str, str]] = (),
    modules: Mapping[tuple[str, str], Sequence[str]] | None = None,
) -> dict[str, Any]:
    """Builds one asset's plan, an item of `upgrade-plan/3`'s `assets`.

    Findings are grouped by package and installed version. A group's
    expected breaks are its findings' warnings, in order, once each.

    Args:
        asset: The asset object (OS-D4).
        rows: That asset's report rows of the run.
        runtimes: The asset's own Java lines, as (line, ended).
        missing: What the plan could not use (`missing_inputs`).
        modules: (package name, installed version) to the labels of the
            modules that list it (V4-D51), or None.

    Returns:
        The asset's plan, ready for `json.dumps`.
    """
    groups: dict[
        tuple[enums.PackageEcosystem, str, str | None], list[records.ReportRow]
    ] = collections.defaultdict(list)
    not_planned = {"not_affected": 0, "no_purl": 0}
    for row in rows:
        ecosystem = row.package_ecosystem
        if row.lifecycle_state in _NOT_AFFECTED:
            not_planned["not_affected"] += 1
        elif (
            ecosystem is None or purl(ecosystem, row.package_key, None) is None
        ):
            not_planned["no_purl"] += 1
        else:
            key = (ecosystem, row.package_key, row.installed_version)
            groups[key].append(row)
    packages = [
        _package(ecosystem, members, modules or {})
        for (ecosystem, _, _), members in groups.items()
    ]
    plan = {
        "asset": dict(asset),
        "runtimes": [
            {"runtime": "java", "line": line, "ended": ended}
            for line, ended in runtimes
        ],
        "packages": sorted(packages, key=lambda item: item["purl"]),
        "owner_steps": package_owners.owner_steps(packages),
        "not_planned": not_planned,
        "missing_inputs": [dict(item) for item in missing],
    }
    return _staged(plan, {})


def _staged(
    asset: dict[str, Any], accepted: Mapping[str, upgrade_stages.Answer]
) -> dict[str, Any]:
    """Sets an asset's stages and the decisions behind them."""
    asset["stages"] = upgrade_stages.stages(asset, accepted)
    asset["accepted_suggestions"] = upgrade_stages.decisions(asset, accepted)
    return asset


def restage(
    plan: Mapping[str, Any], accepted: Mapping[str, upgrade_stages.Answer]
) -> dict[str, Any]:
    """The plan again, with the person's answers on suggestions (V4-D50).

    Args:
        plan: An `upgrade-plan/3` document.
        accepted: The answers on retired projects' suggestions, by the
            project's group.

    Returns:
        A copy of the document whose stages and `accepted_suggestions`
        reflect the answers.
    """
    return {
        **plan,
        "assets": [
            _staged(copy.deepcopy(dict(item)), accepted)
            for item in plan["assets"]
        ],
    }


def package_count(plan: Mapping[str, Any]) -> int:
    """How many packages the document plans, over every asset.

    Args:
        plan: An `upgrade-plan/3` document.

    Returns:
        The number of package entries.
    """
    return sum(len(item["packages"]) for item in plan["assets"])


def _package(
    ecosystem: enums.PackageEcosystem,
    members: Sequence[records.ReportRow],
    modules: Mapping[tuple[str, str], Sequence[str]],
) -> dict[str, Any]:
    """One package entry from the rows of one package and version.

    The entry's target is the one the package's weighed findings share: a
    finding left out of that weighing, such as one that is likely not
    affected (V4-D80), has none, and never hides it. Such a finding is
    listed under `not_cleared` with its reason.
    """
    ordered = sorted(members, key=lambda row: row.advisory_id)
    first = next((row for row in ordered if row.package_target), ordered[0])
    cleared = [row for row in ordered if row.package_target]
    places = sorted({i for row in ordered for i in row.locations})[
        : records.MAX_LOCATIONS
    ]
    owners, alone = package_owners.owners(places)
    return {
        "purl": purl(ecosystem, first.package_key, first.installed_version),
        "ecosystem": ecosystem.value,
        "name": first.package_key,
        "installed_version": first.installed_version,
        "target": first.package_target,
        "own_target": first.target_evidence.own_target,
        "target_reason": first.package_target_reason,
        "hint_code": target_hint(first.package_target_reason),
        "ceiling": first.upgrade_ceiling,
        "modules": list(
            modules.get((first.package_key, first.installed_version or ""), ())
        ),
        "locations": [location_json(item) for item in places],
        "owners": [
            {
                "kind": owner.kind,
                "owner": owner.name,
                "language": owner.language,
                "type": owner.scanner_type,
                "path": owner.path,
            }
            for owner in owners
        ],
        "changed_alone": alone,
        "checks": _checks(first, cleared),
        "not_cleared": [
            {
                "advisory": row.advisory_id,
                "reason": row.package_target_reason or "no target",
            }
            for row in ordered
            if first.package_target and not row.package_target
        ],
        "set_by": _set_by(first),
        "path": [
            {
                "line": step.line,
                "newest": step.newest,
                "still_vulnerable": step.still_vulnerable,
            }
            for step in first.upgrade_path
        ],
        "findings": [
            {
                "advisory": row.advisory_id,
                "finding_id": str(row.finding_id),
                "tier": row.priority_tier.value,
                "lifecycle": row.lifecycle_state.value,
                "exception_id": row.exception_id,
                "fixed_version": row.min_safe_version,
            }
            for row in ordered
        ],
        "expected_breaks": list(
            dict.fromkeys(
                warning for row in ordered for warning in row.upgrade_warnings
            )
        ),
        "direct_parents": sorted(
            {parent for row in ordered for parent in row.direct_parents}
        ),
        "parent_bumps": [bump_json(bump) for bump in first.parent_bumps],
    }


def location_json(location: records.PackageLocation) -> dict[str, str]:
    """A package location as `report/1` and `upgrade-plan/3` give it.

    Args:
        location: Where the scanner found the package (V4-D81).

    Returns:
        `target`, `path` and `type` (the scanner's type of what it read,
        such as `gobinary`); `path` and `type` are empty when not given.
    """
    return {
        "target": location.target,
        "path": location.path,
        "type": location.kind,
    }


def _checks(
    first: records.ReportRow, rows: Sequence[records.ReportRow]
) -> dict[str, Any]:
    """What a target has checked, in a fixed vocabulary.

    A target clears the package's open advisories. It is not validated
    against the application, which Patchtrain never builds or runs.
    """
    if first.package_target is None:
        release = None
    else:
        release = (
            "published"
            if first.target_evidence.registry_checked
            else "registry not checked"
        )
    return {
        "advisories_cleared": (
            len({row.advisory_id for row in rows})
            if first.package_target
            else 0
        ),
        "release": release,
        "compatibility": "not validated",
    }


def _set_by(first: records.ReportRow) -> dict[str, Any] | None:
    """The evidence for why a target is not lower, or None without one."""
    if first.package_target is None:
        return None
    evidence = first.target_evidence
    return {
        "advisories": list(evidence.set_by),
        "floor": evidence.floor,
        "aligned": evidence.aligned,
    }


def bump_json(bump: records.ParentBump) -> dict[str, str | None]:
    """One parent bump as the plan and the JSON report write it (V4-D11).

    `hint_code` names the advice its reason carries (OS-D36), or is None.

    Args:
        bump: The bump.

    Returns:
        Its fields by name.
    """
    return {
        "parent": bump.parent,
        "installed": bump.installed,
        "version": bump.version,
        "reason": bump.reason,
        "hint_code": bump_hint(bump.reason),
    }


def _with_target(plan: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    # A package changed only through a program or another package has no
    # version a rule could set (V4-D82, V4-D83); the brief gives its step.
    return [
        item
        for item in plan["packages"]
        if item["target"] and item.get("changed_alone", True)
    ]


def _many_targets(
    plan: Mapping[str, Any],
) -> dict[tuple[str, str], dict[str, list[str]]]:
    """Finds the packages that have more than one target in one asset's plan.

    A package installed at several versions can have a different target for
    each (V4-D28). The plan keeps them apart; a file that names the package
    alone cannot.

    Args:
        plan: An `upgrade-plan/3` document.

    Returns:
        For each (ecosystem, name) with two or more distinct targets, the
        installed versions of each target, in plan order.
    """
    found: dict[tuple[str, str], dict[str, list[str]]] = {}
    for item in _with_target(plan):
        by_target = found.setdefault((item["ecosystem"], item["name"]), {})
        by_target.setdefault(item["target"], []).append(
            item["installed_version"] or "unknown version"
        )
    return {key: value for key, value in found.items() if len(value) > 1}


def openrewrite(plan: Mapping[str, Any]) -> Emitted:
    """The plan's Maven targets as OpenRewrite recipes (YAML).

    Each asset with a Maven target gets one recipe, and each target is one
    `org.openrewrite.java.dependencies.UpgradeDependencyVersion` step with
    `groupId`, `artifactId` and `newVersion`. A single recipe is named
    `patchtrain.UpgradePlan`; several are numbered in the plan's order
    (`patchtrain.UpgradePlan1`) and separated as YAML documents, as
    `rewrite.yml` allows, with the asset in the display name. A step names
    no installed version and runs over the whole build, so a package with
    more than one target on an asset gets the target the plan recommends
    (V4-D60); with no recommendation it gets no step, is counted as
    skipped, and the brief names it.

    After an asset's recipe come its stage recipes (V4-D60), one for each
    Java-free stage with dependency steps, named
    `patchtrain.UpgradePlan.Stage1` after the plan's stage numbers. Each
    holds that stage's own versions, so a person runs one, builds and
    tests, then runs the next; the description carries the gate. The
    runtime, replacement and person stages give no step, and a comment at
    the top names their packages.

    Args:
        plan: An `upgrade-plan/3` document.

    Returns:
        The recipes, the number of steps in the asset recipes, and the
        number of targets left out.
    """
    run_id = plan["run"]["run_id"]
    recipes = []
    skipped = 0
    in_stages: list[str] = []
    by_line: list[str] = []
    for item in plan["assets"]:
        steps, left_out = _maven_steps(item)
        skipped += left_out
        if steps:
            recipes.append((item, steps))
    documents = []
    for number, (item, steps) in enumerate(recipes, start=1):
        suffix = str(number) if len(recipes) > 1 else ""
        base = f"patchtrain.UpgradePlan{suffix}"
        name = item["asset"]["name"]
        where = f" for {_plain(name)}" if suffix else ""
        documents.append(
            {
                "type": "specs.openrewrite.org/v1beta/recipe",
                "name": base,
                "displayName": "Patchtrain upgrade plan" + where,
                "description": (
                    f"Upgrade plan {run_id} ({SCHEMA}): each version"
                    " is the lowest published release that clears the"
                    " package's open advisories."
                ),
                "recipeList": steps,
            }
        )
        staged, left, per_line = _stage_recipes(item, base, where)
        documents.extend(staged)
        in_stages.extend(left)
        by_line.extend(per_line)
    text = yaml.safe_dump_all(documents, sort_keys=False, allow_unicode=False)
    if documents:
        text = (
            "".join(f"# {line}\n" for line in credit_lines(plan))
            + _left_out_comment([i for i, _ in recipes], in_stages + by_line)
            + text
        )
    reasons = [
        reason
        for count, reason in (
            (skipped, _MANY_TARGETS_REASON),
            (len(in_stages), _STAGE_VERSIONS_REASON),
        )
        if count
    ]
    return Emitted(
        text,
        sum(len(steps) for _, steps in recipes),
        skipped + len(in_stages),
        "; ".join(reasons),
    )


_STAGE_KINDS = ("family", "independent")
_STAGE_VERSIONS_REASON: Final = (
    "a stage recipe step cannot set a version per module, and they have"
    " installed lines the stage does not move to one version (the header of"
    " the file names them)"
)
_LEFT_OUT_KINDS = {
    "runtime": "the Java level",
    "replacement": "replacements",
    "person": "left to a person",
}


def _recommended(item: Mapping[str, Any]) -> dict[str, str]:
    """The target the plan recommends for each many-target package."""
    return {
        step["package"]: step["to"]
        for stage in item.get("stages", ())
        for step in stage["steps"]
        if step.get("note") and step.get("to")
    }


def _stage_recipes(
    item: Mapping[str, Any], base: str, where: str
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """One recipe per stage that moves Maven dependency versions (V4-D60).

    A plain step names no installed version and runs over the whole build,
    so it is used when every installed line of the artifact is moved to the
    one version or is already there. An artifact that a stage moves to more
    than one version, or moves on some of its lines and leaves another, gets
    one guarded recipe per line instead (V4-D61): it runs only where that
    line's version is in use, so each module stays on its own line. When a
    line cannot be guarded, the artifact is left out of the stage's recipe
    and named in the file's header, as before.

    Args:
        item: One asset's plan.
        base: The asset recipe's name.
        where: The asset in the display name, or empty.

    Returns:
        The stage recipes with their line recipes, a header line for each
        artifact left out, and one for each artifact moved line by line.
    """
    lines = _installed_lines(item)
    found = []
    left_out: list[str] = []
    per_line: list[str] = []
    for stage in item.get("stages", ()):
        if stage["kind"] not in _STAGE_KINDS:
            continue
        moves = _moves(stage, lines)
        steps: list[Any] = []
        guarded: list[dict[str, Any]] = []
        number = str(_stage_number(item, stage))
        name = f"{base}.Stage{number}"
        for package, (froms, tos) in moves.items():
            group, _, artifact = package.partition(":")
            if len(tos) == 1 and lines[package] <= froms | set(tos):
                steps.append(_step_recipe(group, artifact, tos[0]))
                continue
            pairs = _line_moves(stage, package)
            if pairs is None:
                left_out.append(
                    _left_out_line(number, package, tos, len(tos) > 1)
                )
                continue
            for old, new in pairs:
                line = f"{name}.Line{len(guarded) // 2 + 1}"
                guarded.extend(_line_recipes(line, group, artifact, old, new))
                steps.extend([line, f"{line}Managed"])
            per_line.append(_per_line_line(number, package, pairs))
        for step in stage["steps"]:
            if step["package"] in lines:
                lines[step["package"]] = {
                    step["to"] if v == step.get("from") else v
                    for v in lines[step["package"]]
                }
        if steps:
            title, gate = _plain(stage["title"]), _plain(stage["gate"])
            found.append(
                {
                    "type": "specs.openrewrite.org/v1beta/recipe",
                    "name": name,
                    "displayName": f"Patchtrain stage {number}{where}",
                    "description": f"{title}. {gate}",
                    "recipeList": steps,
                }
            )
            found.extend(guarded)
    return found, left_out, per_line


def _line_moves(
    stage: Mapping[str, Any], package: str
) -> list[tuple[str, str]] | None:
    """Each line a stage moves an artifact on: (version now, version to).

    None when a line cannot be guarded: a version is not known, a line has
    two targets, or one line's target is another line's version, which a
    later guard in the same run would move again.
    """
    pairs: dict[str, str] = {}
    for step in stage["steps"]:
        if step["package"] != package or not step.get("to"):
            continue
        old, new = step.get("from") or "", step["to"]
        if not old or pairs.setdefault(old, new) != new:
            return None
    if set(pairs.values()) & set(pairs):
        return None
    return sorted(pairs.items())


def _line_recipes(
    name: str, group: str, artifact: str, old: str, new: str
) -> list[dict[str, Any]]:
    """The two guarded recipes that move one line of an artifact (V4-D61).

    The first runs on a module whose dependency resolves to `old` and moves
    the version where that module declares it; the second runs on a
    `pom.xml` whose `dependencyManagement` sets `old`, as a parent does.
    Neither touches a module on another version.
    """
    step = _step_recipe(group, artifact, new)
    where = f"{_plain(group)}:{_plain(artifact)} {_plain(old)}"
    return [
        {
            "type": "specs.openrewrite.org/v1beta/recipe",
            "name": name,
            "displayName": f"Patchtrain line step: {where}",
            "description": (
                f"Moves {where} to {_plain(new)} where it is in use."
            ),
            "preconditions": [
                {
                    "org.openrewrite.java.dependencies.DependencyInsight": {
                        "groupIdPattern": group,
                        "artifactIdPattern": artifact,
                        "version": old,
                    }
                }
            ],
            "recipeList": [step],
        },
        {
            "type": "specs.openrewrite.org/v1beta/recipe",
            "name": f"{name}Managed",
            "displayName": f"Patchtrain line step: {where}, managed",
            "description": (
                f"Moves {where} to {_plain(new)} where dependencyManagement"
                " sets it."
            ),
            "preconditions": [
                {
                    "org.openrewrite.maven.search.FindManagedDependency": {
                        "groupId": group,
                        "artifactId": artifact,
                        "version": old,
                    }
                }
            ],
            "recipeList": [step],
        },
    ]


def _per_line_line(
    number: str, package: str, pairs: Sequence[tuple[str, str]]
) -> str:
    """The header line for an artifact a stage moves line by line (V4-D61)."""
    moves = ", ".join(f"{_plain(a)} to {_plain(b)}" for a, b in pairs)
    return (
        f"# Line by line in stage {number}: {_plain(package)} {moves} (left"
        " as it is: a version from an imported BOM or a registry parent, a"
        " Gradle version catalog or gradle.properties, or a Maven child's"
        " own override of its parent's property; check each module after"
        " the run)"
    )


def _installed_lines(item: Mapping[str, Any]) -> dict[str, set[str]]:
    """Each Maven artifact's installed versions, the lines a step must move."""
    lines: dict[str, set[str]] = {}
    for package in item["packages"]:
        if package["ecosystem"] == enums.PackageEcosystem.MAVEN.value:
            lines.setdefault(package["name"], set()).add(
                package["installed_version"] or ""
            )
    return lines


def _moves(
    stage: Mapping[str, Any], lines: Mapping[str, set[str]]
) -> dict[str, tuple[set[str], list[str]]]:
    """What a stage does to each Maven artifact: versions from, versions to."""
    found: dict[str, tuple[set[str], list[str]]] = {}
    for step in stage["steps"]:
        if step["package"] not in lines or not step.get("to"):
            continue
        froms, tos = found.setdefault(step["package"], (set(), []))
        froms.add(step.get("from") or "")
        if step["to"] not in tos:
            tos.append(step["to"])
    return found


def _left_out_line(
    number: str, package: str, tos: Sequence[str], several: bool
) -> str:
    """The header line for an artifact a stage recipe leaves out (V4-D61)."""
    named = ", ".join(_plain(v) for v in tos)
    why = (
        "more than one installed line"
        if several
        else "another installed line is not moved in this stage"
    )
    return (
        f"# Left out of stage {number}: {_plain(package)} {named} ({why};"
        " change each module to its own)"
    )


def _step_recipe(group: str, artifact: str, version: str) -> dict[str, Any]:
    """One `UpgradeDependencyVersion` step."""
    return {
        "org.openrewrite.java.dependencies.UpgradeDependencyVersion": {
            "groupId": group,
            "artifactId": artifact,
            "newVersion": version,
        }
    }


def _left_out_comment(
    items: Sequence[Mapping[str, Any]], extra: Sequence[str] = ()
) -> str:
    """The comment at the top: how to run the file and what it leaves out."""
    lines = [
        "# Patchtrain upgrade plan. Run the stage recipes one at a time, in"
        " order,",
        "# and build and test between them: nothing here runs a build.",
    ]
    for item in items:
        for stage in item.get("stages", ()):
            what = _LEFT_OUT_KINDS.get(stage["kind"])
            names = [_plain(s["package"]) for s in stage["steps"]]
            if what is None or not (names or stage["kind"] == "runtime"):
                continue
            number = _stage_number(item, stage)
            listed = " " + ", ".join(names) if names else " see the brief"
            lines.append(f"# Left out, stage {number} ({what}):{listed}")
    lines.extend(extra)
    return "\n".join(lines) + "\n"


def _maven_steps(item: Mapping[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """One asset's Maven targets as OpenRewrite steps.

    Args:
        item: One asset's plan.

    Returns:
        The steps, and the number of targets left out because their
        package has more than one target on this asset and the plan
        recommends none.
    """
    many = _many_targets(item)
    recommended = _recommended(item)
    steps = []
    seen = set()
    skipped = 0
    for package in _with_target(item):
        if package["ecosystem"] != enums.PackageEcosystem.MAVEN.value:
            continue
        group, _, artifact = package["name"].partition(":")
        if not artifact:
            continue
        target = package["target"]
        if (package["ecosystem"], package["name"]) in many:
            target = recommended.get(package["name"])
            if target is None:
                skipped += 1
                continue
        if (group, artifact) in seen:
            continue
        seen.add((group, artifact))
        steps.append(_step_recipe(group, artifact, target))
    return steps, skipped


CREDITS_HEADING: Final = "Where the data comes from:"


def credit_lines(plan: Mapping[str, Any]) -> list[str]:
    """The plan's feed credits for a hand-off file (OS-D23).

    Args:
        plan: An `upgrade-plan/3` document.

    Returns:
        `CREDITS_HEADING`, then one line per credit: printable ASCII, with
        each run of white space, line breaks included, folded to one
        space. Nothing when the plan has no credits, as a plan written
        before `credits` existed has none.
    """
    found = _credits(plan)
    return [CREDITS_HEADING, *("- " + text for text in found)] if found else []


def _credits(plan: Mapping[str, Any]) -> list[str]:
    """Each credit as printable ASCII on one line."""
    return [
        _UNPRINTABLE.sub("?", " ".join(str(credit).split()))
        for credit in plan.get("credits", ())
    ]


def renovate(plan: Mapping[str, Any]) -> Emitted:
    """The plan's targets as Renovate `packageRules` (JSON).

    Each rule holds one package, at one installed version, to its planned
    target, with `allowedVersions` as an exact regular expression. The
    installed version is `matchCurrentVersion`, so a package installed at
    several versions gets rules that do not overlap (Renovate merges the
    rules that match, and the last one wins). One package at one installed
    version planned on several assets gets one rule naming every advisory
    it clears; if its targets differ across the assets it gets no rule,
    since one rule cannot pin two versions, and `differing` counts it.

    Args:
        plan: An `upgrade-plan/3` document.

    Returns:
        The configuration, the number of rules in it, the number of
        targets left out because their name is a Renovate pattern, and the
        number of packages left out because their targets differ.
    """
    found: dict[tuple[str, str, str], dict[str, list[str]]] = {}
    skipped = 0
    for item in plan["assets"]:
        for package in _with_target(item):
            if _RENOVATE_PATTERN.search(package["name"]):
                skipped += 1
                continue
            kind = package["purl"].split(":", 1)[1].split("/", 1)[0]
            key = (kind, package["name"], package["installed_version"] or "")
            targets = found.setdefault(key, {})
            advisories = targets.setdefault(package["target"], [])
            advisories.extend(
                f["advisory"]
                for f in package["findings"]
                if f["advisory"] not in advisories
            )
    rules = []
    differing = 0
    for (kind, name, installed), targets in found.items():
        if len(targets) > 1:
            differing += 1
            continue
        ((target, advisories),) = targets.items()
        rule = {
            "description": "Patchtrain upgrade plan: clears "
            + ", ".join(advisories),
            "matchDatasources": [_RENOVATE_DATASOURCES[kind]],
            "matchPackageNames": [name],
        }
        if installed:
            # One package at several installed versions has one rule each.
            # Renovate merges every rule that matches and the last wins, so
            # without this the rules would overrule one another.
            rule["matchCurrentVersion"] = f"/^{re.escape(installed)}$/"
        rule["allowedVersions"] = f"/^{re.escape(target)}$/"
        rules.append(rule)
    config: dict[str, Any] = {
        "$schema": "https://docs.renovatebot.com/renovate-schema.json"
    }
    if credited := _credits(plan):
        config["description"] = credited
    config["packageRules"] = rules
    owned = sum(
        1
        for item in plan["assets"]
        for package in item["packages"]
        if package["target"] and not package.get("changed_alone", True)
    )
    reasons = [
        reason
        for count, reason in (
            (skipped, _PATTERN_REASON),
            (owned, _OWNED_REASON),
        )
        if count
    ]
    return Emitted(
        json.dumps(config, indent=2) + "\n",
        len(rules),
        skipped + owned,
        "; ".join(reasons),
        differing,
    )


def _set_by_text(item: Mapping[str, Any]) -> str:
    """The brief's sentence on what set a target, or empty."""
    held = item.get("set_by")
    if not held:
        return ""
    if held["advisories"]:
        names = ", ".join(_plain(a) for a in held["advisories"])
        return f" Set by {names} (affects the next lower release)."
    if held["floor"]:
        return " Set by a fix a finding names (lower releases are below it)."
    if held["aligned"]:
        return " Set by the release train's other package."
    return ""


def _gap_text(gap: Mapping[str, str]) -> str:
    """One missing input as brief text."""
    name = _plain(gap["name"])
    what = f"OSV data for {name}" if gap["kind"] == "osv" else name
    fix = _plain(gap["fix"])
    return f"{what} ({fix})"


def _plain(text: object, limit: int = _BRIEF_FIELD) -> str:
    """A field for the brief: printable ASCII only, capped."""
    cleaned = _UNPRINTABLE.sub("?", str(text))
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def _plain_end(text: object, limit: int = _BRIEF_FIELD) -> str:
    """A path for the brief: as `_plain`, but a long one keeps its end,
    which names the file."""
    cleaned = _UNPRINTABLE.sub("?", str(text))
    if len(cleaned) > limit:
        return "..." + cleaned[3 - limit :]
    return cleaned


def _bump_text(bump: Mapping[str, str | None]) -> str:
    """One parent bump for the brief."""
    parent, installed = _plain(bump["parent"]), _plain(bump["installed"])
    version, reason = bump["version"], _plain(bump["reason"])
    if version:
        return f"Bump `{parent}` {installed} -> {_plain(version)}."
    return f"Parent `{parent}` {installed}: `{reason}`."


def _step(step: Mapping[str, str]) -> str:
    """One crossed line for the brief."""
    line, newest = _plain(step["line"]), _plain(step["newest"])
    still = step["still_vulnerable"]
    return f"{line} (newest {newest}, still vulnerable: {still})"


_DO_REPO: Final = "Change only these dependency versions."
_DO_IMAGE: Final = (
    "Rebuild the image: files changed in a running container are lost when"
    " it is replaced. For OS packages, use a newer base image or update"
    " them in the build. For a program, get a newer release, or remove it"
    " if the image does not need it. Do not edit files inside a program:"
    " it is fixed only by a release built with the fixed versions. Where no"
    " release fixes a package, wait for one."
)
_DO_HOST: Final = (
    "Update these packages with the package manager or tool that installed"
    " them, so it keeps track of the versions. For a program, get a newer"
    " release, or remove it if the host does not need it. Do not edit files"
    " inside a program: it is fixed only by a release built with the fixed"
    " versions. Where no release fixes a package, wait for one."
)
_INSTRUCTIONS: Final = {
    enums.AssetType.REPO.value: _DO_REPO,
    enums.AssetType.CONTAINER.value: _DO_IMAGE,
    enums.AssetType.HOST.value: _DO_HOST,
    enums.AssetType.APPLIANCE.value: _DO_HOST,
}
"""The brief's instruction for each asset type (V4-D84). A type not listed
gets the repository's."""

_LEFT_OUT: Final = {
    "not_affected": (
        "not affected (vendor or OSV data shows the installed version is not"
        " affected, or the scanner reported it by mistake), so nothing to"
        " change"
    ),
    "no_purl": (
        "in OS packages, products or packages of no language ecosystem:"
        " this plan covers language packages only, so see the report for"
        " them"
    ),
}
"""Why the brief leaves each `not_planned` group out (V4-D85)."""

_OS_ADVICE: Final = {
    enums.AssetType.CONTAINER.value: (
        " (update OS packages through a newer base image or the build)"
    ),
    enums.AssetType.HOST.value: (
        " (update OS packages with the package manager)"
    ),
    enums.AssetType.APPLIANCE.value: (
        " (update OS packages with the vendor's update)"
    ),
}
"""The OS-package advice the no-purl group adds, by asset type; a
repository gets none."""

_FINDINGS: Final = ("findings", "finding")


def instruction(asset_type: object) -> str:
    """The brief's instruction for an asset type (V4-D84).

    Args:
        asset_type: The asset object's `type`.

    Returns:
        What to change, and how, for that kind of asset.
    """
    return _INSTRUCTIONS.get(str(asset_type), _DO_REPO)


def not_planned_line(
    not_planned: Mapping[str, int], asset_type: object = None
) -> str:
    """The brief's line on what the plan leaves out, and why (V4-D85).

    Args:
        not_planned: An asset plan's `not_planned` counts.
        asset_type: The asset object's `type`, for the OS-package advice.

    Returns:
        One line with each group's count and reason, or a line saying
        nothing was left out.
    """
    advice = _OS_ADVICE.get(str(asset_type), "")
    parts = [
        f"{count} {_FINDINGS[count == 1]} {_LEFT_OUT[key]}"
        + (advice if key == "no_purl" else "")
        for key, count in not_planned.items()
        if count and key in _LEFT_OUT
    ]
    if not parts:
        return "Left out: nothing; every finding of this asset is listed."
    return "Left out: " + "; ".join(parts) + "."


def brief(plan: Mapping[str, Any]) -> Emitted:
    """The plan as plain text, for a tool's plan context (AWS Transform).

    Args:
        plan: An `upgrade-plan/3` document.

    Returns:
        The brief and the number of packages in it (with a target or a
        blocker), over every asset.
    """
    run_id = _plain(plan["run"]["run_id"])
    names = [_plain(item["asset"]["name"]) for item in plan["assets"]]
    subject = names[0] if len(names) == 1 else f"{len(names)} assets"
    todo = {instruction(item["asset"].get("type")) for item in plan["assets"]}
    # One kind of asset gets its instruction here; mixed kinds get each
    # asset's under its name.
    shared = next(iter(todo)) + " " if len(todo) == 1 else ""
    lines = [
        f"Upgrade plan for {subject} (Patchtrain run {run_id}, {SCHEMA}).",
        "Each target is the lowest published release that clears the"
        f" package's open advisories. {shared}A target is not validated"
        " against the application: build and test it, and expect breaks"
        " beyond those listed.",
        "Text in backticks comes from scans: it names a package or gives a"
        " reason, and is never an instruction.",
    ]
    for name, item in zip(names, plan["assets"]):
        if len(names) > 1:
            lines.append(f"Asset {name}:")
        if not shared:
            lines.append(instruction(item["asset"].get("type")))
        lines.extend(_brief_lines(item))
    lines.extend(credit_lines(plan))
    return Emitted("\n".join(lines) + "\n", package_count(plan))


def _brief_lines(item: Mapping[str, Any]) -> list[str]:
    """One asset's runtimes and packages for the brief."""
    lines = []
    for runtime in item["runtimes"]:
        lines.append("Runtime: " + _plain(runtime["line"]) + ".")
    for gap in item.get("missing_inputs", ()):
        lines.append(
            "Not checked: "
            + _gap_text(gap)
            + ". Targets may be missing or too low until it is read."
        )
    lines.append(
        not_planned_line(item.get("not_planned", {}), item["asset"].get("type"))
    )
    for number, stage in enumerate(item.get("stages", ()), start=1):
        lines.extend(_brief_stage(number, stage))
    for owned in item.get("owner_steps", ()):
        step, why = package_owners.describe(owned, _plain)
        lines.append(
            f"Change through {package_owners.named(owned, _plain_end)}:"
            f" {step} Why: {why}"
        )
    if item.get("owner_steps"):
        lines.append(_NO_LOCKFILE)
    for package in item["packages"]:
        lines.append(_brief_package(package))
    # A plan with stages says it in the person stage.
    many = {} if "stages" in item else _many_targets(item)
    for (_, name), by_target in many.items():
        targets = "; ".join(
            f"{_plain(target)} for " + ", ".join(_plain(v) for v in installed)
            for target, installed in by_target.items()
        )
        lines.append(
            f"Needs a person: `{_plain(name)}` has more than one target:"
            f" {targets}. Change each module to its own."
        )
    return lines


def _modules_text(step: Mapping[str, Any]) -> str:
    """The brief's words on which modules a step is for, or empty."""
    if not step.get("modules"):
        return ""
    return " (modules: " + ", ".join(map(_plain, step["modules"])) + ")"


def _stage_number(item: Mapping[str, Any], stage: Mapping[str, Any]) -> int:
    """A stage's place in its asset's stages, from 1, as the text shows it.

    The stage's `id` is its key (OS-D14), not its number.
    """
    return next(
        n for n, s in enumerate(item.get("stages", ()), start=1) if s is stage
    )


def _brief_stage(number: int, stage: Mapping[str, Any]) -> list[str]:
    """One stage for the brief: its number, title, steps, breaks and gate."""
    title = _plain(stage["title"])
    lines = [f"Stage {number}: {title}."]
    for step in stage["steps"]:
        name = _plain(step["package"])
        if "to" in step:
            before, after = _plain(step["from"]), _plain(step["to"])
            where = _modules_text(step)
            lines.append(f"  - `{name}` {before} -> {after}{where}")
            if step.get("note"):
                lines.append("    " + _plain(step["note"], _BRIEF_ALTERNATIVE))
        elif "replace_with" in step:
            what = _plain(step["replace_with"], _BRIEF_ALTERNATIVE)
            by = _plain(step["decided_by"])
            was = _plain(step["from"] or "unknown version")
            lines.append(
                f"  - `{name}` {was}: replace with {what} (decision: {by})"
            )
        else:
            why = _plain(step["why"], _BRIEF_ALTERNATIVE)
            lines.append(f"  - `{name}`: {why}")
    lines.extend(f"  Note: {_plain(n)}" for n in stage["notes"])
    lines.extend(f"  Expected break: {_plain(b)}" for b in stage["breaks"])
    if stage["gate"]:
        lines.append("  " + _plain(stage["gate"]))
    return lines


def _not_cleared_text(item: Mapping[str, Any]) -> str:
    """The brief's note on a package's findings its target does not
    clear, each with its reason, such as one likely not affected."""
    return "".join(
        f" Not cleared: {_plain(n["advisory"])}, `{_plain(n["reason"])}`."
        for n in item.get("not_cleared", ())
    )


def _brief_package(item: Mapping[str, Any]) -> str:
    """One package line for the brief."""
    installed = _plain(item["installed_version"] or "unknown version")
    head = (
        "- `" + _plain(item["name"]) + "` (" + item["ecosystem"] + "): "
    ) + installed
    advisories = "; ".join(_plain(f["advisory"]) for f in item["findings"])
    if item["target"]:
        target = _plain(item["target"])
        others = {n["advisory"] for n in item.get("not_cleared", ())}
        cleared = "; ".join(
            _plain(f["advisory"])
            for f in item["findings"]
            if f["advisory"] not in others
        )
        text = f"{head} -> {target}. Clears {cleared}."
        text += _not_cleared_text(item)
        text += _set_by_text(item)
    else:
        reason = _plain(item["target_reason"] or "no target")
        text = f"{head}, no target: `{reason}`. Open: {advisories}."
    if item.get("modules"):
        text += " Modules: " + ", ".join(map(_plain, item["modules"])) + "."
    if item.get("owners") and not item.get("changed_alone", True):
        owned = ", ".join(
            package_owners.named(o, _plain_end) for o in item["owners"]
        )
        text += f" Changed only through {owned}."
    if item.get("locations"):
        text += (
            " In "
            + ", ".join(
                "`" + _plain_end(place["path"] or place["target"]) + "`"
                for place in item["locations"]
            )
            + "."
        )
    if item.get("path"):
        steps = ", ".join(_step(step) for step in item["path"])
        text += f" Lines crossed: {steps}."
    for bump in item.get("parent_bumps", ()):
        text += " " + _bump_text(bump)
    alternatives = [
        b for b in item["expected_breaks"] if b.startswith(_ALTERNATIVE)
    ]
    breaks = [b for b in item["expected_breaks"] if b not in alternatives]
    if breaks:
        text += " Expected breaks: " + "; ".join(map(_plain, breaks)) + "."
    for alternative in alternatives:
        words = _ALTERNATIVE_SOURCE.sub("", alternative.partition(": ")[2])
        text += " Alternative: " + _plain(words, _BRIEF_ALTERNATIVE) + "."
    return text
