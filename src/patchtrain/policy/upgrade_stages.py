"""The order of work of an upgrade plan (V4-D50).

`stages` turns one asset's packages, with their targets, paths and
warnings, into an ordered list: the Java level, the Spring Boot and Spring
Framework family through its interim stops, the packages that move on their
own, the replacements for packages with no fix, and last the packages that
need a person. It reads the plan document alone, so it never decides what a
package's target is, and it never runs a build: each stage ends with a gate
that is words only. Pure functions.
"""

import dataclasses
import functools
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final

from patchtrain.domain import enums
from patchtrain.domain import versions
from patchtrain.policy import osv
from patchtrain.policy import trains
from patchtrain.policy import upgrade_warnings

GATE: Final = "Build and run the tests before the next stage."
BUILD_FILE_NOT_GIVEN: Final = "BUILD_FILE_NOT_GIVEN"
"""The runtime stage's `hint_code` when the Java level was not read: give a
build file at ingest (OS-D36)."""

_FAMILY: Final = (trains.BOOT_GROUP, trains.FRAMEWORK_GROUP)
_ALTERNATIVE_PREFIXES: Final = ("successor: ", "retired: ")
_RUNTIME_LINE: Final = re.compile(r"java (\d+)\b")
_JAVA_FLOOR: Final = re.compile(r"needs Java (\d+)|\bjava \d+ -> (\d+)")
_PACKAGE_JAVA: Final = re.compile(
    r"java (\d+) -> (\d+)(?: \(the package's own Java level\))?"
)
_SUCCESSOR: Final = re.compile(
    r"successor: (?P<old>\S+) has no fix; move to (?P<to>\S+)"
    r"(?: \((?P<note>.*)\))?$"
)
_LINK: Final = re.compile(r";\s+https://[^)\s]+")
_LEADING_NUMBER: Final = re.compile(r"\d+")


@dataclasses.dataclass(frozen=True)
class Answer:
    """What the person said about one retired project's suggestion.

    Attributes:
        how: `--accept-suggestions` or `the prompt`.
        text: The person's own alternative, or None to take Patchtrain's.
    """

    how: str
    text: str | None = None


@dataclasses.dataclass(frozen=True)
class _Alternative:
    """The way forward a warning names for a package with no fix."""

    key: str
    replace_with: str
    decided_by: str | None
    who: str = ""


def stages(
    asset: Mapping[str, Any], accepted: Mapping[str, Answer] | None = None
) -> list[dict[str, Any]]:
    """Orders one asset's work into stages.

    Args:
        asset: One asset of an `upgrade-plan/3` document, with its
            `runtimes` and `packages`.
        accepted: The person's answers on retired projects' suggestions,
            by the project's group.

    Returns:
        The stages in order, each with `id`, `kind` (`runtime`, `family`,
        `independent`, `replacement` or `person`), `title`, `steps`,
        `breaks`, `notes` and `gate`. The `id` is the stage's key
        (OS-D14): its kind, or for a family stage `family-latest-line`,
        `family-interim` or `family-target`. No asset has two stages with
        one key, so a key stays the same from run to run while the stage
        does the same kind of work.
    """
    answers = accepted or {}
    # A package changed only through a program or another package is in
    # `owner_steps`, not a stage (V4-D82, V4-D83).
    packages = [p for p in asset["packages"] if p.get("changed_alone", True)]
    found: list[dict[str, Any]] = []
    found.extend(_runtime_stage(asset, packages))
    families = [p for p in packages if p["target"] and _in_family(p)]
    found.extend(_family_stages(families))
    others = [p for p in packages if p["target"] and not _in_family(p)]
    many = _many_targets(others)
    advice = _advice(others, many)
    found.extend(
        _independent_stage(
            [
                _recommended(p, advice)
                for p in others
                if _placed(p, many, advice)
            ],
            {name: note for name, (_, note) in advice.items()},
        )
    )
    replacements, waiting = _decided(packages, answers)
    found.extend(_replacement_stage(replacements))
    left = {n: why for n, why in many.items() if n not in advice}
    found.extend(_person_stage(left, waiting))
    return found


def undecided(
    asset: Mapping[str, Any], accepted: Mapping[str, Answer] | None = None
) -> list[dict[str, Any]]:
    """Lists the shipped suggestions nobody has accepted yet.

    Args:
        asset: One asset of an `upgrade-plan/3` document.
        accepted: The answers already given, by the project's group.

    Returns:
        One entry per retired project: its `key` (group), `packages`, the
        suggestion's `text` and `who` makes it.
    """
    found: dict[str, dict[str, Any]] = {}
    for package in asset["packages"]:
        if package["target"]:
            continue
        alternative = _alternative(package, accepted or {})
        if alternative is not None and alternative.decided_by is None:
            entry = found.setdefault(
                alternative.key,
                {
                    "key": alternative.key,
                    "packages": [],
                    "text": alternative.replace_with,
                    "who": alternative.who,
                },
            )
            entry["packages"].append(package["name"])
    return list(found.values())


def decisions(
    asset: Mapping[str, Any], accepted: Mapping[str, Answer]
) -> list[dict[str, str]]:
    """Records the answers that changed this asset's plan.

    Args:
        asset: One asset of an `upgrade-plan/3` document.
        accepted: The person's answers, by the project's group.

    Returns:
        One entry per answered project that has a package here: the
        project, how it was decided and the alternative.
    """
    found: list[dict[str, str]] = []
    for package in asset["packages"]:
        if package["target"]:
            continue
        alternative = _alternative(package, accepted)
        if (
            alternative is not None
            and alternative.key in accepted
            and alternative.key not in {d["project"] for d in found}
        ):
            found.append(
                {
                    "project": alternative.key,
                    "decided_by": alternative.decided_by or "",
                    "alternative": alternative.replace_with,
                }
            )
    return found


# --- the Java level -----------------------------------------------------------


def _java_level(asset: Mapping[str, Any]) -> int | None:
    """The Java level the build files state, or None when not read."""
    for runtime in asset["runtimes"]:
        found = _RUNTIME_LINE.match(runtime["line"])
        if found:
            return int(found[1])
    return None


def _java_floor(packages: Iterable[Mapping[str, Any]]) -> tuple[int, list[str]]:
    """The highest Java level a target needs, and the warnings that say so.

    A package's own `java 7 -> 17` warning is the Java level of its
    installed and target releases, not the application's, so the stage
    says so. The package's name is left out: it is scan text, and
    the brief quotes scan text only in the fields made for it.
    """
    floor = 0
    causes: list[tuple[int, str]] = []
    for package in packages:
        if not package["target"]:
            continue
        for warning in package["expected_breaks"]:
            for found in _JAVA_FLOOR.finditer(warning):
                need = int(found[1] or found[2])
                floor = max(floor, need)
                causes.append((need, _cause(warning)))
    return floor, [w for need, w in dict.fromkeys(causes) if need == floor]


def _cause(warning: str) -> str:
    """A Java warning as the runtime stage says it."""
    found = _PACKAGE_JAVA.fullmatch(warning)
    if not found:
        return warning
    return (
        f"a package target needs Java {found[2]} (that package's installed"
        f" release needs Java {found[1]})"
    )


def _runtime_stage(
    asset: Mapping[str, Any], packages: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """Stage 0: the Java level, when it is below what a target needs."""
    floor, causes = _java_floor(packages)
    if not floor:
        return []
    level = _java_level(asset)
    if level is None:
        return [
            _stage(
                "runtime",
                f"Check the Java level: it was not read, and a target needs"
                f" Java {floor} (give --build-file)",
                [],
                causes,
                gate=True,
                hint_code=BUILD_FILE_NOT_GIVEN,
            )
        ]
    if level >= floor:
        return []
    return [
        _stage(
            "runtime",
            f"Move the application from Java {level} to Java {floor}",
            [],
            causes,
            notes=[
                "Confirm the installed versions run on that Java before the"
                " later stages."
            ],
            gate=True,
        )
    ]


# --- the Spring Boot and Spring Framework family ------------------------------


def _group(package: Mapping[str, Any]) -> str:
    return str(package["name"]).partition(":")[0]


def _in_family(package: Mapping[str, Any]) -> bool:
    return package["ecosystem"] == "maven" and _group(package) in _FAMILY


def _major(version: str | None) -> int | None:
    found = _LEADING_NUMBER.match(version or "")
    return int(found[0]) if found else None


def _line_order(line: str) -> tuple[int, ...]:
    return tuple(int(part) for part in line.split("."))


def _interim(package: Mapping[str, Any]) -> tuple[str, str] | None:
    """The first line before the target's with no vulnerable release."""
    for step in package["path"][:-1]:
        if step["still_vulnerable"] == "no":
            return step["line"], step["newest"]
    return None


def _crosses_a_major(package: Mapping[str, Any]) -> bool:
    now, then = _major(package["installed_version"]), _major(package["target"])
    return now is not None and then is not None and then > now


def _family_stages(
    members: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """The stages that move Spring Boot and Spring Framework together."""
    if not members:
        return []
    notes: list[str] = []
    line_by_group = _interim_lines(members, notes)
    current = {id(p): p["installed_version"] for p in members}
    result: list[dict[str, Any]] = []
    plans = [
        (
            "family-latest-line",
            "Move to the latest release of the installed lines",
            [
                (p, p["ceiling"])
                for p in members
                if _crosses_a_major(p)
                and p["ceiling"]
                and p["ceiling"] != p["installed_version"]
            ],
        ),
        (
            "family-interim",
            _interim_title(line_by_group),
            _interim_moves(members, line_by_group),
        ),
        (
            "family-target",
            "Move to the targets",
            [
                (p, p["target"])
                for p in members
                if p["target"] != p["installed_version"]
            ],
        ),
    ]
    for key, title, moves in plans:
        if not moves:
            continue
        steps = []
        for package, version in moves:
            step = _move(package, current[id(package)], version)
            current[id(package)] = version
            # Two installed versions can arrive at the same place.
            if step not in steps:
                steps.append(step)
        stage = _stage(
            "family",
            title,
            steps,
            [b for s in steps for b in s["breaks"]],
            notes=notes,
            gate=True,
        )
        result.append(stage | {"id": key})
    return result


def _interim_lines(
    members: Sequence[Mapping[str, Any]], notes: list[str]
) -> dict[str, str]:
    """The interim line of each group, if the two lines pair."""
    lines: dict[str, tuple[str, str]] = {}
    for group in _FAMILY:
        found = [
            stop
            for p in members
            if _group(p) == group and (stop := _interim(p)) is not None
        ]
        if found:
            lines[group] = max(found, key=lambda stop: _line_order(stop[0]))
    boot, framework = lines.get(trains.BOOT_GROUP), lines.get(
        trains.FRAMEWORK_GROUP
    )
    if (
        boot
        and framework
        and trains.boot_framework_line(boot[1]) != framework[0]
    ):
        notes.append(
            f"Spring Boot {boot[0]} does not pair with Spring Framework"
            f" {framework[0]}, so there is no interim stop for them."
        )
        return {}
    return {group: stop[0] for group, stop in lines.items()}


def _interim_title(lines: Mapping[str, str]) -> str:
    named = []
    if trains.BOOT_GROUP in lines:
        named.append(f"Spring Boot {lines[trains.BOOT_GROUP]}")
    if trains.FRAMEWORK_GROUP in lines:
        named.append(f"Spring Framework {lines[trains.FRAMEWORK_GROUP]}")
    joined = " and ".join(named)
    return f"Move to {joined}, the first lines with no vulnerable release"


def _interim_moves(
    members: Sequence[Mapping[str, Any]], lines: Mapping[str, str]
) -> list[tuple[Mapping[str, Any], str]]:
    moves = []
    for package in members:
        line = lines.get(_group(package))
        step = next(
            (s for s in package["path"][:-1] if s["line"] == line), None
        )
        if line and step is not None:
            moves.append((package, step["newest"]))
    return moves


def _move(
    package: Mapping[str, Any], before: str, after: str
) -> dict[str, Any]:
    """One step: a package from one version to another, with its breaks."""
    step: dict[str, Any] = {
        "package": package["name"],
        "from": before,
        "to": after,
        "breaks": list(
            upgrade_warnings.known_breaks(
                enums.PackageEcosystem.MAVEN, package["name"], before, after
            )
        ),
    }
    if package.get("modules"):
        step["modules"] = list(package["modules"])
    return step


# --- the others ---------------------------------------------------------------


def _own_breaks(package: Mapping[str, Any]) -> list[str]:
    """A package's breaks, without alternatives and the runtime line."""
    return [
        w
        for w in package["expected_breaks"]
        if not w.startswith(_ALTERNATIVE_PREFIXES) and not w.startswith("java ")
    ]


def _many_targets(packages: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """Packages with more than one target, with a sentence for each."""
    by_name: dict[str, dict[str, list[str]]] = {}
    for package in packages:
        by_name.setdefault(package["name"], {}).setdefault(
            package["target"], []
        ).append(package["installed_version"] or "an unknown version")
    return {
        name: "; ".join(_for_each(target, v) for target, v in targets.items())
        for name, targets in by_name.items()
        if len(targets) > 1
    }


def _highest(ecosystem: str, targets: Iterable[str]) -> str | None:
    """The highest of some targets, or None when they cannot be ordered."""
    rules = osv.ECOSYSTEMS.get(enums.PackageEcosystem(ecosystem))
    if rules is None:
        return None
    try:
        return functools.reduce(
            lambda a, b: a if rules.compare(a, b) >= 0 else b, targets
        )
    except versions.InvalidVersionError:
        return None


def _advice(
    packages: Sequence[Mapping[str, Any]], many: Mapping[str, str]
) -> dict[str, tuple[str, str]]:
    """The recommended target and its note, for each many-target package.

    The highest of a package's targets is at or above each installed
    version's own target. A package whose targets cannot be ordered has
    no entry.
    """
    advice: dict[str, tuple[str, str]] = {}
    for name, why in many.items():
        members = [p for p in packages if p["name"] == name]
        best = _highest(members[0]["ecosystem"], {p["target"] for p in members})
        if best is not None:
            advice[name] = (
                best,
                f"recommended: the highest of its targets. Its own targets:"
                f" {why}",
            )
    return advice


def _placed(
    package: Mapping[str, Any],
    many: Mapping[str, str],
    advice: Mapping[str, tuple[str, str]],
) -> bool:
    """Whether a package goes in the independent stage."""
    return package["name"] not in many or package["name"] in advice


def _recommended(
    package: Mapping[str, Any], advice: Mapping[str, tuple[str, str]]
) -> Mapping[str, Any]:
    """The package with its recommended target, when it has one."""
    if package["name"] in advice:
        return {**package, "target": advice[package["name"]][0]}
    return package


def _for_each(target: str, installed: Sequence[str]) -> str:
    return f"{target} for " + ", ".join(installed)


def _independent_stage(
    packages: Sequence[Mapping[str, Any]],
    notes: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    steps = []
    for package in sorted(
        packages, key=lambda p: (p["name"], p["installed_version"] or "")
    ):
        step = _move(package, package["installed_version"], package["target"])
        step["breaks"] = list(
            dict.fromkeys([*step["breaks"], *_own_breaks(package)])
        )
        if notes and package["name"] in notes:
            step["note"] = notes[package["name"]]
        steps.append(step)
    if not steps:
        return []
    return [
        _stage(
            "independent",
            "Upgrade the packages that move on their own",
            steps,
            [b for s in steps for b in s["breaks"]],
            gate=True,
        )
    ]


def _alternative(
    package: Mapping[str, Any], accepted: Mapping[str, Answer]
) -> _Alternative | None:
    """The way forward a package's warnings name, and who decided it."""
    for warning in package["expected_breaks"]:
        if warning.startswith("successor: "):
            return _successor(warning)
        if warning.startswith("retired: "):
            return _retired(package, warning, accepted)
    return None


def _successor(warning: str) -> _Alternative | None:
    found = _SUCCESSOR.match(warning)
    if found is None:
        return None
    note = found["note"] or ""
    if "(fleet rules)" in warning:
        decided = "your fleet rules"
    elif "says it was relocated" in note:
        decided = "the POM on Maven Central says it was relocated"
    else:
        decided = "named by the project"
    clean = _LINK.sub("", note)
    text = found["to"] + (
        f" ({clean})" if clean and decided != "your fleet rules" else ""
    )
    return _Alternative(found["old"].partition(":")[0], text, decided)


def _retired(
    package: Mapping[str, Any], warning: str, accepted: Mapping[str, Answer]
) -> _Alternative:
    key = _group(package)
    if "Closest alternative (" in warning:
        _, _, tail = warning.partition("Closest alternative (")
        who, _, text = tail.partition("): ")
        answer = accepted.get(key)
        if answer is None:
            return _Alternative(key, _LINK.sub("", text), None, who)
        if answer.text:
            return _Alternative(
                key, answer.text, "your own alternative at the prompt", who
            )
        return _Alternative(key, _LINK.sub("", text), _accepted_by(answer), who)
    if "Alternative (accepted from " in warning:
        text = warning.partition("): ")[2]
        return _Alternative(key, _LINK.sub("", text), "the fleet rules")
    if "Alternative (fleet rules): " in warning:
        return _Alternative(
            key,
            warning.partition("Alternative (fleet rules): ")[2],
            "the fleet rules",
        )
    return _Alternative(key, "", None)


def _accepted_by(answer: Answer) -> str:
    if answer.how == "the prompt":
        return "accepted at the prompt"
    return f"accepted with {answer.how}"


def _decided(
    packages: Sequence[Mapping[str, Any]], answers: Mapping[str, Answer]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Splits the packages with no target into replaced and waiting."""
    replacements: list[dict[str, Any]] = []
    waiting: list[dict[str, str]] = []
    for package in sorted(
        (p for p in packages if not p["target"]),
        key=lambda p: (p["name"], p["installed_version"] or ""),
    ):
        alternative = _alternative(package, answers)
        if alternative is not None and alternative.decided_by is not None:
            replacements.append(
                {
                    "package": package["name"],
                    "from": package["installed_version"],
                    "replace_with": alternative.replace_with,
                    "decided_by": alternative.decided_by,
                    "breaks": _own_breaks(package),
                }
            )
            continue
        why = "no target"
        if alternative is not None and alternative.replace_with:
            why = (
                f"no target. Patchtrain's suggestion was not accepted:"
                f" {alternative.replace_with} ({alternative.who})"
            )
            if "Patchtrain" not in alternative.who:
                why = (
                    f"no target. The suggestion was not accepted:"
                    f" {alternative.replace_with} ({alternative.who})"
                )
        waiting.append(
            {
                "package": package["name"],
                "from": package["installed_version"],
                "why": why,
            }
        )
    return replacements, waiting


def _replacement_stage(
    replacements: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    if not replacements:
        return []
    return [
        _stage(
            "replacement",
            "Replace the packages that have no fix",
            list(replacements),
            [b for step in replacements for b in step["breaks"]],
            notes=[
                "A replacement is not a drop-in: its coordinates, and often"
                " its API, change."
            ],
            gate=True,
        )
    ]


def _person_stage(
    many: Mapping[str, str], waiting: Sequence[dict[str, str]]
) -> list[dict[str, Any]]:
    steps = [
        {
            "package": name,
            "from": "",
            "why": f"has more than one target: {why}."
            " Change each module to its own",
        }
        for name, why in many.items()
    ]
    steps.extend(waiting)
    if not steps:
        return []
    return [
        _stage(
            "person",
            "Left to a person",
            steps,
            [],
        )
    ]


def _stage(
    kind: str,
    title: str,
    steps: Sequence[dict[str, Any]],
    breaks: Iterable[str],
    notes: Sequence[str] = (),
    gate: bool = False,
    hint_code: str | None = None,
) -> dict[str, Any]:
    """One stage, with its breaks once each.

    `hint_code` names the advice a title carries, so a reader can word it
    itself (OS-D36); the title keeps its command-line wording.
    """
    return {
        "id": kind,
        "kind": kind,
        "title": title,
        "steps": list(steps),
        "breaks": list(dict.fromkeys(breaks)),
        "notes": list(notes),
        "gate": GATE if gate else "",
        "hint_code": hint_code,
    }
