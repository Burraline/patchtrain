"""Tests for the staged upgrade steps of the plan (V4-D50)."""

# pylint: disable=missing-function-docstring,protected-access

import json
import plan_doc

from typer.testing import CliRunner
from upgrade_plan_test import _RUN

from upgrade_plan_test import _row
from java_runtime_test import _env  # pylint: disable=unused-import
from java_runtime_test import _evaluate
from java_runtime_test import _ingest

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.policy import successors
from patchtrain.policy import upgrade_plan
from patchtrain.policy import upgrade_stages
from patchtrain.services import plan as plan_service

_MAVEN = enums.PackageEcosystem.MAVEN
_BOOT = "org.springframework.boot:spring-boot"
_CORE = "org.springframework:spring-core"
_JAVA8 = {"line": "java 8, vendor not detected: support ended", "ended": True}
_JAVA21 = {"line": "java 21, vendor not detected", "ended": False}
_JAVA17_BREAK = "Spring Framework 6 needs Java 17 and Jakarta EE 9 (javax.*)"
_BOOT3 = "Spring Boot 3 needs Java 17 and the Jakarta EE APIs (javax.*)"
_BOOT4 = "Spring Boot 4 needs a Servlet 6.1 server (Undertow is dropped)"


def _steps(*pairs):
    return [
        {"line": line, "newest": newest, "still_vulnerable": vulnerable}
        for line, newest, vulnerable in pairs
    ]


def _package(name, installed, target, **fields):
    value = {
        "purl": "pkg:maven/" + name.replace(":", "/") + "@" + installed,
        "ecosystem": "maven",
        "name": name,
        "installed_version": installed,
        "target": target,
        "target_reason": None,
        "path": [],
        "ceiling": None,
        "expected_breaks": [],
        "findings": [],
    }
    value.update(fields)
    return value


def _boot():
    return _package(
        _BOOT,
        "2.7.10",
        "4.0.6",
        ceiling="2.7.18",
        path=_steps(
            ("3.0", "3.0.13", "unassessed"),
            ("3.1", "3.1.12", "yes"),
            ("3.5", "3.5.16", "no"),
            ("4.0", "4.0.11", "no"),
        ),
        expected_breaks=[_BOOT3, _BOOT4],
    )


def _core(installed, ceiling, path):
    return _package(
        _CORE,
        installed,
        "7.0.9",
        ceiling=ceiling,
        path=path,
        expected_breaks=[_JAVA17_BREAK] if path else [],
    )


def _asset(packages, runtimes=()):
    return {
        "asset": {"id": "repo:x", "name": "x"},
        "runtimes": list(runtimes),
        "packages": packages,
        "not_planned": {"not_affected": 0, "no_purl": 0},
        "missing_inputs": [],
    }


def _family():
    return [
        _boot(),
        _core(
            "5.3.39",
            "5.3.40",
            _steps(
                ("6.0", "6.0.23", "yes"),
                ("6.1", "6.1.21", "yes"),
                ("6.2", "6.2.19", "no"),
                ("7.0", "7.0.12", "no"),
            ),
        ),
        _core("6.2.3", "6.2.19", []),
    ]


def _kinds(stages):
    return [stage["kind"] for stage in stages]


def _one(stages, kind, nth=0):
    return [s for s in stages if s["kind"] == kind][nth]


def _has(stage, text):
    return any(text in b for b in stage["breaks"])


def _moves(stage):
    return sorted((s["package"], s["from"], s["to"]) for s in stage["steps"])


# --- Stage 0, the Java level -------------------------------------------------


def test_java_8_under_a_java_17_floor_is_the_first_stage():
    stages = upgrade_stages.stages(_asset(_family(), [_JAVA8]), {})

    assert _kinds(stages)[0] == "runtime"
    first = stages[0]
    assert "Java 8" in first["title"] and "Java 17" in first["title"]
    assert first["gate"] == upgrade_stages.GATE
    assert any("Spring" in b for b in first["breaks"])
    # The title carries no advice, so no code (OS-D36).
    assert all(stage["hint_code"] is None for stage in stages)


def test_a_package_java_level_is_named_with_its_package():
    # "java 7 -> 17" in the stage read as if the app were on Java 7.
    package = _package(
        "org.springframework:spring-expression",
        "4.3.30.RELEASE",
        "7.0.9",
        expected_breaks=["java 7 -> 17 (the package's own Java level)"],
    )

    first = upgrade_stages.stages(_asset([package], [_JAVA8]), {})[0]

    assert first["title"] == "Move the application from Java 8 to Java 17"
    assert first["breaks"] == [
        "a package target needs Java 17 (that package's installed release"
        " needs Java 7)"
    ]
    assert package["expected_breaks"] == [
        "java 7 -> 17 (the package's own Java level)"
    ]


def test_a_java_level_stored_before_the_wording_change_is_still_read():
    package = _package(
        "org.springframework:spring-expression",
        "4.3.30.RELEASE",
        "7.0.9",
        expected_breaks=["java 7 -> 17"],
    )

    first = upgrade_stages.stages(_asset([package], [_JAVA8]), {})[0]

    assert first["breaks"] == [
        "a package target needs Java 17 (that package's installed release"
        " needs Java 7)"
    ]


def test_a_java_level_at_the_floor_has_no_runtime_stage():
    stages = upgrade_stages.stages(_asset(_family(), [_JAVA21]), {})

    assert "runtime" not in _kinds(stages)


def test_an_unread_java_level_is_said_and_not_guessed():
    stages = upgrade_stages.stages(_asset(_family()), {})

    first = stages[0]
    assert first["kind"] == "runtime"
    assert "not read" in first["title"]
    assert first["title"].endswith("(give --build-file)")
    assert first["hint_code"] == "BUILD_FILE_NOT_GIVEN"
    assert not first["steps"]


def test_no_floor_means_no_runtime_stage():
    stages = upgrade_stages.stages(
        _asset([_package("g:a", "1.0", "1.1")], [_JAVA8]), {}
    )

    assert "runtime" not in _kinds(stages)


# --- the paired family -------------------------------------------------------


def test_a_family_moves_through_the_latest_a_clean_line_and_the_target():
    stages = upgrade_stages.stages(_asset(_family(), [_JAVA8]), {})

    latest, interim, target = [s for s in stages if s["kind"] == "family"]
    assert _moves(latest) == [
        (_BOOT, "2.7.10", "2.7.18"),
        (_CORE, "5.3.39", "5.3.40"),
        (_CORE, "6.2.3", "6.2.19"),
    ]
    # Each stage starts from where the stage before it left the package.
    assert _moves(interim) == [
        (_BOOT, "2.7.18", "3.5.16"),
        (_CORE, "5.3.40", "6.2.19"),
    ]
    assert _moves(target) == [
        (_BOOT, "3.5.16", "4.0.6"),
        (_CORE, "6.2.19", "7.0.9"),
    ]
    assert all(s["gate"] == upgrade_stages.GATE for s in stages)


def test_installed_versions_that_meet_at_one_version_make_one_step():
    packages = [
        _core("5.3.31", "5.3.39", []),
        _core("5.3.39", "5.3.39", []),
    ]
    packages[0]["target"] = packages[1]["target"] = "6.2.19"

    stages = upgrade_stages.stages(_asset(packages), {})

    final = [s for s in stages if s["kind"] == "family"][-1]
    assert _moves(final) == [(_CORE, "5.3.39", "6.2.19")]


def test_each_stage_names_the_break_it_brings():
    stages = upgrade_stages.stages(_asset(_family(), [_JAVA8]), {})

    _, interim, target = [s for s in stages if s["kind"] == "family"]
    assert _has(interim, "Spring Boot 3") and not _has(interim, "Spring Boot 4")
    assert _has(target, "Spring Boot 4") and not _has(target, "Spring Boot 3")


def test_a_family_within_one_line_of_its_target_has_one_stage():
    packages = [
        _package(
            _CORE,
            "6.2.3",
            "6.2.19",
            ceiling="6.2.19",
            path=[],
        )
    ]

    stages = upgrade_stages.stages(_asset(packages), {})

    family = [s for s in stages if s["kind"] == "family"]
    assert len(family) == 1
    assert _moves(family[0]) == [(_CORE, "6.2.3", "6.2.19")]


def test_an_interim_line_that_does_not_pair_is_dropped_and_said():
    boot = _boot()
    # Boot's first clean line is 3.0, which pairs with Framework 6.0, not 6.2.
    boot["path"] = _steps(("3.0", "3.0.13", "no"), ("4.0", "4.0.11", "no"))
    packages = [boot, _family()[1]]

    stages = upgrade_stages.stages(_asset(packages), {})

    family = [s for s in stages if s["kind"] == "family"]
    assert (
        len(family) == 2
    )  # the latest release of the installed lines, then the target
    assert any("does not pair" in note for s in family for note in s["notes"])


# --- the others ---------------------------------------------------------------


def test_independent_packages_follow_the_family_in_one_stage():
    packages = [
        *_family(),
        _package("io.netty:netty-codec", "4.1.107.Final", "4.1.137.Final"),
        _package("org.apache.logging.log4j:log4j-api", "2.21.1", "2.25.5"),
    ]

    stages = upgrade_stages.stages(_asset(packages, [_JAVA21]), {})

    assert _kinds(stages)[-1] == "independent"
    assert [s["package"] for s in stages[-1]["steps"]] == [
        "io.netty:netty-codec",
        "org.apache.logging.log4j:log4j-api",
    ]


def test_a_package_with_more_than_one_target_gets_the_highest_as_advice():
    packages = [
        _package("net.minidev:json-smart", "2.3", "2.4.9"),
        _package("net.minidev:json-smart", "2.5.0", "2.5.2"),
        _package("g:a", "1.0", "1.1"),
    ]

    stages = upgrade_stages.stages(_asset(packages), {})

    steps = _one(stages, "independent")["steps"]
    assert [(s["package"], s["from"], s["to"]) for s in steps] == [
        ("g:a", "1.0", "1.1"),
        ("net.minidev:json-smart", "2.3", "2.5.2"),
        ("net.minidev:json-smart", "2.5.0", "2.5.2"),
    ]
    note = steps[1]["note"]
    assert "recommended" in note and "2.4.9 for 2.3" in note
    assert "2.5.2 for 2.5.0" in note
    assert "note" not in steps[0]
    assert "person" not in _kinds(stages)


def test_targets_that_cannot_be_ordered_are_left_to_a_person():
    packages = [
        _package("g:a", "1.0", "not a version"),
        _package("g:a", "2.0", "2.1"),
    ]
    packages[0]["ecosystem"] = "pypi"
    packages[1]["ecosystem"] = "pypi"

    stages = upgrade_stages.stages(_asset(packages), {})

    (step,) = _one(stages, "person")["steps"]
    assert step["package"] == "g:a"
    assert "more than one target" in step["why"]


def _no_fix(name, installed, warning):
    return _package(name, installed, None, expected_breaks=[warning])


def test_a_named_successor_is_a_replacement():
    text = successors.warning(_MAVEN, "dom4j:dom4j")
    stages = upgrade_stages.stages(
        _asset([_no_fix("dom4j:dom4j", "1.6.1", text)]), {}
    )

    (step,) = _one(stages, "replacement")["steps"]
    assert step["package"] == "dom4j:dom4j"
    assert step["replace_with"].startswith("org.dom4j:dom4j")
    assert step["decided_by"] == "named by the project"
    assert "person" not in _kinds(stages)


def test_an_unaccepted_suggestion_waits_for_a_person_and_is_listed():
    text = successors.warning(_MAVEN, "org.apache.tiles:tiles-core")
    asset = _asset([_no_fix("org.apache.tiles:tiles-core", "2.2.2", text)])

    stages = upgrade_stages.stages(asset, {})

    assert "replacement" not in _kinds(stages)
    (step,) = _one(stages, "person")["steps"]
    assert "not accepted" in step["why"]
    assert "Thymeleaf" in step["why"]
    open_one = upgrade_stages.undecided(asset)[0]
    assert open_one["key"] == "org.apache.tiles"
    assert open_one["packages"] == ["org.apache.tiles:tiles-core"]
    assert "Patchtrain's suggestion" in open_one["who"]


def test_an_accepted_suggestion_is_a_replacement_and_says_how():
    text = successors.warning(_MAVEN, "org.apache.tiles:tiles-core")
    asset = _asset([_no_fix("org.apache.tiles:tiles-core", "2.2.2", text)])
    accepted = {
        "org.apache.tiles": upgrade_stages.Answer("--accept-suggestions")
    }

    stages = upgrade_stages.stages(asset, accepted)

    (step,) = _one(stages, "replacement")["steps"]
    assert "Thymeleaf" in step["replace_with"]
    assert step["decided_by"] == "accepted with --accept-suggestions"
    assert "person" not in _kinds(stages)
    assert not upgrade_stages.undecided(asset, accepted)


def test_an_own_alternative_typed_at_the_prompt_is_used():
    text = successors.warning(_MAVEN, "org.apache.tiles:tiles-core")
    asset = _asset([_no_fix("org.apache.tiles:tiles-core", "2.2.2", text)])
    accepted = {
        "org.apache.tiles": upgrade_stages.Answer(
            "the prompt", "Use our Thymeleaf starter"
        )
    }

    (step,) = _one(upgrade_stages.stages(asset, accepted), "replacement")[
        "steps"
    ]

    assert step["replace_with"] == "Use our Thymeleaf starter"
    assert step["decided_by"] == "your own alternative at the prompt"


def test_a_decision_in_the_fleet_rules_is_a_replacement_without_acceptance():
    text = successors.warning(
        _MAVEN,
        "org.apache.tiles:tiles-core",
        retired={(_MAVEN, "org.apache.tiles"): "accept"},
    )
    stages = upgrade_stages.stages(
        _asset([_no_fix("org.apache.tiles:tiles-core", "2.2.2", text)]), {}
    )

    (step,) = _one(stages, "replacement")["steps"]
    assert step["decided_by"] == "the fleet rules"


def test_a_package_with_no_target_and_no_alternative_is_left_to_a_person():
    stages = upgrade_stages.stages(_asset([_package("g:a", "1.0", None)]), {})

    (step,) = _one(stages, "person")["steps"]
    assert step["package"] == "g:a"
    assert "no target" in step["why"]


def test_the_stages_run_in_the_order_of_the_spec():
    text = successors.warning(_MAVEN, "dom4j:dom4j")
    packages = [
        *_family(),
        _package("g:a", "1.0", "1.1"),
        _no_fix("dom4j:dom4j", "1.6.1", text),
        _package("g:b", "1.0", None),
    ]

    stages = upgrade_stages.stages(_asset(packages, [_JAVA8]), {})

    assert _kinds(stages) == [
        "runtime",
        "family",
        "family",
        "family",
        "independent",
        "replacement",
        "person",
    ]
    # Each stage's key names its kind of work (OS-D14).
    assert [s["id"] for s in stages] == [
        "runtime",
        "family-latest-line",
        "family-interim",
        "family-target",
        "independent",
        "replacement",
        "person",
    ]


def test_a_stage_keeps_its_key_when_another_stage_goes():
    own = [_package("g:a", "1.0", "1.1")]
    before = upgrade_stages.stages(_asset([*_family(), *own], []), {})
    after = upgrade_stages.stages(_asset(own, []), {})

    # The runtime and family stages go. The independent stage was fifth
    # and is now first, and its key stays the same.
    assert [s["id"] for s in before] == [
        "runtime",
        "family-latest-line",
        "family-interim",
        "family-target",
        "independent",
    ]
    assert [s["id"] for s in after] == ["independent"]


# --- the document and the brief ----------------------------------------------


def _document(accept=None):
    rows = [
        _row(
            "CVE-2099-1",
            "org.apache.tiles:tiles-core",
            _MAVEN,
            upgrade_warnings=(
                successors.warning(_MAVEN, "org.apache.tiles:tiles-core"),
            ),
        ),
        _row(
            "CVE-2099-2",
            "g:a",
            _MAVEN,
            package_target="1.1",
            package_target_reason="clears its one open advisory (published)",
        ),
    ]
    plan = plan_doc.document(
        _RUN,
        [plan_doc.asset_plan("a", "app", rows, [(_JAVA21["line"], False)])],
    )
    return upgrade_plan.restage(plan, accept) if accept else plan


def test_the_plan_holds_its_stages_and_follows_the_schema():
    plan = _document()

    plan_doc.validate(plan)
    asset = plan["assets"][0]
    assert _kinds(asset["stages"]) == ["independent", "person"]
    assert asset["accepted_suggestions"] == []


def test_accepting_restages_the_plan_and_records_the_decision():
    plan = _document({"org.apache.tiles": upgrade_stages.Answer("the prompt")})

    plan_doc.validate(plan)
    asset = plan["assets"][0]
    assert _kinds(asset["stages"]) == ["independent", "replacement"]
    assert asset["accepted_suggestions"] == [
        {
            "project": "org.apache.tiles",
            "decided_by": "accepted at the prompt",
            "alternative": asset["stages"][1]["steps"][0]["replace_with"],
        }
    ]


def test_the_brief_prints_the_stages_in_order_with_the_gate():
    plan = _document({"org.apache.tiles": upgrade_stages.Answer("the prompt")})

    text = plan_doc.brief_body(plan)

    first = text.index("Stage 1")
    second = text.index("Stage 2")
    assert first < second < text.index("- `g:a` (maven)")
    assert text.count(upgrade_stages.GATE) == 2
    assert "Thymeleaf" in text
    assert "https://" not in text


def test_the_brief_says_which_suggestions_were_not_accepted():
    text = upgrade_plan.brief(_document()).text

    assert "not accepted" in text
    assert "Thymeleaf" in text


# --- asking the person (plan_service and the plan command) -------------------


def _tiles_plan():
    return _document()


def test_the_flag_accepts_every_open_suggestion():
    answers = cli._suggestion_answers(_tiles_plan(), True)

    assert answers == {
        "org.apache.tiles": plan_service.Answer("--accept-suggestions")
    }
    plan = plan_service.accept_suggestions(_tiles_plan(), answers)
    (done,) = plan["assets"][0]["accepted_suggestions"]
    assert done["decided_by"] == "accepted with --accept-suggestions"
    assert not plan_service.open_suggestions(plan, answers)


def test_without_a_terminal_nothing_is_accepted_and_the_plan_says_so(
    monkeypatch,
):
    monkeypatch.setattr(cli, "_interactive", lambda: False)

    answers = cli._suggestion_answers(_tiles_plan(), False)

    assert not answers
    (line,) = plan_service.unaccepted_warnings(_tiles_plan())
    assert "Thymeleaf" in line and "org.apache.tiles:tiles-core" in line
    assert "--accept-suggestions" in line


def test_the_prompt_takes_yes_no_or_the_persons_own_text(monkeypatch):
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr(cli.typer, "confirm", lambda *_, **__: True)
    yes = cli._suggestion_answers(_tiles_plan(), False)
    assert yes == {"org.apache.tiles": plan_service.Answer("the prompt")}

    monkeypatch.setattr(cli.typer, "confirm", lambda *_, **__: False)
    monkeypatch.setattr(cli.typer, "prompt", lambda *_, **__: "")
    assert not cli._suggestion_answers(_tiles_plan(), False)

    monkeypatch.setattr(cli.typer, "prompt", lambda *_, **__: " Our starter ")
    own = cli._suggestion_answers(_tiles_plan(), False)
    assert own == {
        "org.apache.tiles": plan_service.Answer("the prompt", "Our starter")
    }


def test_an_own_alternative_that_is_not_plain_text_is_not_used(
    monkeypatch, capsys
):
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr(cli.typer, "confirm", lambda *_, **__: False)
    monkeypatch.setattr(cli.typer, "prompt", lambda *_, **__: "x\x1b[2J")

    assert not cli._suggestion_answers(_tiles_plan(), False)
    assert "printable ASCII" in capsys.readouterr().err
    assert plan_service.own_alternative("a" * 201) is None
    assert plan_service.own_alternative("   ") is None


def test_the_plan_command_takes_the_flag(env, tmp_path):
    con, directory, _, report = env
    _ingest(con, report)
    _evaluate(con, directory)
    con.close()

    ran = CliRunner().invoke(
        cli.app,
        ["--db", str(tmp_path / "t.duckdb"), "plan", "--accept-suggestions"],
    )

    assert ran.exit_code == 0, ran.output
    assert "stages" in json.loads(ran.stdout)["assets"][0]
