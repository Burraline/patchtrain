"""Tests for the OpenRewrite stage recipes (spec v0.4 V4-D60)."""

# pylint: disable=missing-function-docstring,protected-access

import yaml
from upgrade_stages_test import _asset
from upgrade_stages_test import _family
from upgrade_stages_test import _JAVA8
from upgrade_stages_test import _package

from patchtrain.policy import upgrade_plan
from patchtrain.policy import upgrade_stages

_BOOT = "org.springframework.boot:spring-boot"
_CORE = "org.springframework:spring-core"


def _plan(*assets):
    items = []
    for number, asset in enumerate(assets, start=1):
        asset["asset"] = {"id": f"repo:{number}", "name": f"app{number}"}
        asset["stages"] = upgrade_stages.stages(asset, {})
        asset["accepted_suggestions"] = []
        items.append(asset)
    return {"run": {"run_id": "run-d60"}, "assets": items}


def _recipes(made):
    return list(yaml.safe_load_all(made.text))


def _stage_steps(recipe):
    return sorted(
        (v["artifactId"], v["newVersion"])
        for entry in recipe["recipeList"]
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
    # spring-core has two installed lines at stage 2 (V4-D61).
    assert made.skipped == 1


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


def test_an_artifact_with_two_versions_in_a_stage_is_left_out_of_it():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    _, latest, interim, target = _recipes(made)

    # Stage 2 moves spring-core 5.3.39 to 5.3.40 and 6.2.3 to 6.2.19.
    assert "spring-core" not in [a for a, _ in _stage_steps(latest)]
    assert ("spring-boot", "2.7.18") in _stage_steps(latest)
    # One version in stages 3 and 4, so they keep their steps.
    assert ("spring-core", "6.2.19") in _stage_steps(interim)
    assert ("spring-core", "7.0.9") in _stage_steps(target)


def test_the_header_names_the_artifact_with_its_versions():
    made = upgrade_plan.openrewrite(_plan(_asset(_family(), [_JAVA8])))

    header = [
        x for x in made.text.splitlines() if x.startswith("# Left out of")
    ]

    assert header == [
        "# Left out of stage 2: org.springframework:spring-core 5.3.40, 6.2.19"
        " (more than one installed line; change each module to its own)"
    ]
    assert "installed lines the stage does not move" in made.skipped_reason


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


def test_an_artifact_with_a_line_the_stage_does_not_move_is_left_out():
    made = upgrade_plan.openrewrite(_plan(_lines_asset()))

    docs = _recipes(made)
    stage2 = next(d for d in docs if d["name"].endswith("Stage2"))

    assert "spring-context" not in [a for a, _ in _stage_steps(stage2)]
    assert any(
        line.startswith(
            "# Left out of stage 2: org.springframework:spring-context"
        )
        and "another installed line is not moved in this stage" in line
        for line in made.text.splitlines()
    )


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
