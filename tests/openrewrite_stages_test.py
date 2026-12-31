"""Tests for the OpenRewrite stage recipes (spec v0.4 V4-D60, V4-D61)."""

# pylint: disable=missing-function-docstring,protected-access

import pytest
import yaml
from upgrade_stages_test import _asset
from upgrade_stages_test import _family
from upgrade_stages_test import _JAVA8
from upgrade_stages_test import _package

from patchtrain.policy import upgrade_plan
from patchtrain.policy import upgrade_stages

_BOOT = "org.springframework.boot:spring-boot"
_CORE = "org.springframework:spring-core"
_LEFT_AS_IT_IS = (
    " (left as it is: a version from an imported BOM or a registry parent, a"
    " Gradle version catalog or gradle.properties, or a Maven child's own"
    " override of its parent's property; check each module after the run)"
)


def _plan(*assets):
    items = []
    for number, asset in enumerate(assets, start=1):
        asset["asset"] = {"id": f"repo:{number}", "name": f"app{number}"}
        asset["stages"] = upgrade_stages.stages(asset, {})
        asset["accepted_suggestions"] = []
        items.append(asset)
    return {"run": {"run_id": "run-d60"}, "assets": items}


def _recipes(made):
    return [
        r for r in yaml.safe_load_all(made.text) if ".Line" not in r["name"]
    ]


def _line_recipes(made):
    return {
        r["name"]: r
        for r in yaml.safe_load_all(made.text)
        if ".Line" in r["name"]
    }


def _stage_steps(recipe):
    return sorted(
        (v["artifactId"], v["newVersion"])
        for entry in recipe["recipeList"]
        if isinstance(entry, dict)
        for v in entry.values()
    )


def test_a_staged_plan_gets_a_recipe_for_each_stage_with_versions():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    names = [r["name"] for r in _recipes(made)]

    # Stage 1 is the Java level, which gives no recipe.
    assert names == [
        "patchtrain.UpgradePlan",
        "patchtrain.UpgradePlan.Stage2",
        "patchtrain.UpgradePlan.Stage3",
        "patchtrain.UpgradePlan.Stage4",
    ]


def test_each_stage_recipe_holds_that_stages_own_versions():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    _, latest, interim, target = _recipes(made)

    assert ("spring-boot", "2.7.18") in _stage_steps(latest)
    assert ("spring-boot", "3.5.16") in _stage_steps(interim)
    assert ("spring-core", "6.2.19") in _stage_steps(interim)
    assert ("spring-boot", "4.0.6") in _stage_steps(target)
    assert ("spring-core", "7.0.9") in _stage_steps(target)


def test_the_stage_recipe_says_what_it_is_and_carries_the_gate():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    recipe = _recipes(made)[2]

    assert recipe["displayName"] == "Patchtrain stage 3"
    assert recipe["description"].startswith("Move to Spring Boot 3.5 and")
    assert recipe["description"].endswith(upgrade_stages.GATE)


def test_the_main_recipe_keeps_its_name_and_the_final_targets():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    main = _recipes(made)[0]

    assert main["name"] == "patchtrain.UpgradePlan"
    assert ("spring-boot", "4.0.6") in _stage_steps(main)
    assert made.count == 2
    # spring-core's two installed lines at stage 2 move line by line
    # (V4-D61), so nothing is left out.
    assert made.skipped == 0


def test_the_header_names_what_the_recipes_leave_out():
    packages = [
        *_family(),
        _package("dom4j:dom4j", "1.6.1", None),
        _package("g:b", "1.0", None),
    ]
    made = upgrade_plan.openrewrite(_plan(_asset(packages, [_JAVA8])))

    header = [line for line in made.text.splitlines() if line.startswith("#")]

    assert any("Run the stage recipes one at a time" in h for h in header)
    assert any("(the Java level)" in h for h in header)
    assert any("(left to a person)" in h and "g:b" in h for h in header)


def test_a_non_maven_package_gets_no_stage_step():
    packages = [_package("lodash", "4.0.0", "4.17.21")]
    packages[0]["ecosystem"] = "npm"
    made = upgrade_plan.openrewrite(_plan(_asset(packages)))

    assert made.text == ""
    assert made.count == 0


def test_several_assets_number_their_stage_recipes_after_the_asset():
    made = upgrade_plan.openrewrite(
        _plan(_asset(_family(), [_JAVA8]), _asset(_family(), [_JAVA8]))
    )

    names = [r["name"] for r in _recipes(made)]

    assert "patchtrain.UpgradePlan1.Stage2" in names
    assert "patchtrain.UpgradePlan2.Stage4" in names
    assert names.count("patchtrain.UpgradePlan1") == 1


def test_a_plan_with_no_stages_is_written_as_before():
    plan = _plan(_asset(_family(), [_JAVA8]))
    for item in plan["assets"]:
        item.pop("stages")

    made = upgrade_plan.openrewrite(plan)

    assert [r["name"] for r in _recipes(made)] == ["patchtrain.UpgradePlan"]
    assert "Run the stage recipes" in made.text


def test_an_artifact_with_two_lines_in_a_stage_moves_line_by_line():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    _, latest, interim, target = _recipes(made)

    # Stage 2 moves spring-core 5.3.39 to 5.3.40 and 6.2.3 to 6.2.19: no
    # plain step, which would move both lines to one version.
    assert "spring-core" not in [a for a, _ in _stage_steps(latest)]
    assert ("spring-boot", "2.7.18") in _stage_steps(latest)
    assert [e for e in latest["recipeList"] if isinstance(e, str)] == [
        "patchtrain.UpgradePlan.Stage2.Line1",
        "patchtrain.UpgradePlan.Stage2.Line1Managed",
        "patchtrain.UpgradePlan.Stage2.Line2",
        "patchtrain.UpgradePlan.Stage2.Line2Managed",
    ]
    # One version in stages 3 and 4, so they keep their plain steps.
    assert ("spring-core", "6.2.19") in _stage_steps(interim)
    assert ("spring-core", "7.0.9") in _stage_steps(target)


def test_each_line_recipe_runs_only_where_its_version_is():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    lines = _line_recipes(made)
    step = {
        "org.openrewrite.java.dependencies.UpgradeDependencyVersion": {
            "groupId": "org.springframework",
            "artifactId": "spring-core",
            "newVersion": "5.3.40",
        }
    }

    assert lines["patchtrain.UpgradePlan.Stage2.Line1"] == {
        "type": "specs.openrewrite.org/v1beta/recipe",
        "name": "patchtrain.UpgradePlan.Stage2.Line1",
        "displayName": "Patchtrain line step: org.springframework:spring-core"
        " 5.3.39",
        "description": "Moves org.springframework:spring-core 5.3.39 to"
        " 5.3.40 where it is in use.",
        "preconditions": [
            {
                "org.openrewrite.java.dependencies.DependencyInsight": {
                    "groupIdPattern": "org.springframework",
                    "artifactIdPattern": "spring-core",
                    "version": "5.3.39",
                }
            }
        ],
        "recipeList": [step],
    }
    managed = lines["patchtrain.UpgradePlan.Stage2.Line1Managed"]
    assert managed["preconditions"] == [
        {
            "org.openrewrite.maven.search.FindManagedDependency": {
                "groupId": "org.springframework",
                "artifactId": "spring-core",
                "version": "5.3.39",
            }
        }
    ]
    assert managed["recipeList"] == [step]
    assert [
        (
            r["preconditions"][0][next(iter(r["preconditions"][0]))]["version"],
            r["recipeList"][0][next(iter(r["recipeList"][0]))]["newVersion"],
        )
        for r in lines.values()
    ] == [
        ("5.3.39", "5.3.40"),
        ("5.3.39", "5.3.40"),
        ("6.2.3", "6.2.19"),
        ("6.2.3", "6.2.19"),
    ]


def test_the_header_names_the_artifact_moved_line_by_line():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    header = [x for x in made.text.splitlines() if x.startswith("# Line")]

    assert header == [
        "# Line by line in stage 2: org.springframework:spring-core 5.3.39 to"
        " 5.3.40, 6.2.3 to 6.2.19" + _LEFT_AS_IT_IS
    ]
    assert not [x for x in made.text.splitlines() if "Left out of" in x]
    assert made.skipped_reason == ""


def test_a_package_with_several_targets_has_one_step_in_its_stage():
    packages = [
        _package("g:a", "1.0", "1.1"),
        _package("g:a", "2.0", "2.1"),
    ]
    made = upgrade_plan.openrewrite(_plan(_asset(packages)))

    names = [r["name"] for r in _recipes(made)]

    # The plan recommends 2.1 for both installed versions, so the stage
    # holds one version of the artifact and keeps its step.
    assert names == ["patchtrain.UpgradePlan", "patchtrain.UpgradePlan.Stage1"]
    assert _stage_steps(_recipes(made)[1]) == [("a", "2.1")]
    assert made.skipped == 0


def _lines_asset():
    # spring-context at two lines: 5.3.39 is already the latest of its line,
    # so stage 2 moves only the 6.2.3 line.
    context = _core_package("spring-context")
    return _asset([*_family(), *context], [_JAVA8])


def _core_package(artifact):
    name = f"org.springframework:{artifact}"
    path = _family()[1]["path"]
    old = _package(name, "5.3.39", "7.0.9", ceiling="5.3.39", path=path)
    new = _package(name, "6.2.3", "7.0.9", ceiling="6.2.19")
    return [old, new]


def test_an_artifact_with_a_line_the_stage_does_not_move_moves_its_line():
    made = upgrade_plan.openrewrite(_plan(_lines_asset()))

    docs = _recipes(made)
    stage2 = next(d for d in docs if d["name"].endswith("Stage2"))
    lines = _line_recipes(made)

    # Only the 6.2.3 line moves; the 5.3.39 line matches no guard.
    assert "spring-context" not in [a for a, _ in _stage_steps(stage2)]
    context = [
        r["preconditions"][0][next(iter(r["preconditions"][0]))]["version"]
        for r in lines.values()
        if "spring-context" in r["displayName"]
    ]
    assert context == ["6.2.3", "6.2.3"]
    assert (
        "# Line by line in stage 2: org.springframework:spring-context 6.2.3"
        " to 6.2.19" + _LEFT_AS_IT_IS
    ) in made.text.splitlines()


def _stage_with(moves):
    """One independent stage moving g:a, as (from, to) pairs."""
    item = _asset([_package("g:a", "1.0", moves[0][1])])
    item["asset"] = {"id": "repo:1", "name": "app1"}
    item["stages"] = [
        {
            "id": "independent",
            "kind": "independent",
            "title": "Move the rest",
            "steps": [
                {"package": "g:a", "from": old, "to": new} for old, new in moves
            ],
            "breaks": [],
            "notes": [],
            "gate": upgrade_stages.GATE,
            "hint_code": None,
        }
    ]
    item["accepted_suggestions"] = []
    return {"run": {"run_id": "run-d61"}, "assets": [item]}


@pytest.mark.parametrize(
    ("moves", "why"),
    [
        # An installed version that was not read cannot be guarded.
        ([("1.0", "1.1"), (None, "2.1")], "more than one installed line"),
        # 1.0 moves to 2.0, which another guard would move on to 3.0 in the
        # same run.
        ([("1.0", "2.0"), ("2.0", "3.0")], "more than one installed line"),
    ],
)
def test_a_line_that_cannot_be_guarded_keeps_the_artifact_left_out(moves, why):
    made = upgrade_plan.openrewrite(_stage_with(moves))

    assert not _line_recipes(made)
    targets = ", ".join(t for _, t in moves)
    assert [x for x in made.text.splitlines() if "of stage" in x] == [
        f"# Left out of stage 1: g:a {targets} ({why};"
        " change each module to its own)"
    ]
    assert made.skipped == 1


def test_it_comes_back_once_every_line_moves_or_is_already_there():
    made = upgrade_plan.openrewrite(_plan(_lines_asset()))

    docs = _recipes(made)
    names = {d["name"]: _stage_steps(d) for d in docs}

    # Stage 3 moves the 5.3.39 line to 6.2.19; the 6.2.3 line is already at
    # 6.2.19 after stage 2, so the step cannot move it.
    assert ("spring-context", "6.2.19") in names[
        "patchtrain.UpgradePlan.Stage3"
    ]
    assert ("spring-context", "7.0.9") in names["patchtrain.UpgradePlan.Stage4"]


def test_an_artifact_whose_every_line_moves_keeps_its_step():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    stage2 = next(d for d in _recipes(made) if d["name"].endswith("Stage2"))

    assert ("spring-boot", "2.7.18") in _stage_steps(stage2)
