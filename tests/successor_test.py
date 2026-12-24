"""Tests for naming a successor of an artifact with no fix (V4-D15)."""

# pylint: disable=missing-function-docstring,protected-access

import dataclasses

import pytest
import plan_doc
from package_target_test import _decision
from package_target_test import _stored
from upgrade_plan_test import _RUN
from upgrade_plan_test import _row

from patchtrain.domain import enums
from patchtrain.feeds import registry
from patchtrain.policy import successors
from patchtrain.policy import upgrade_plan
from patchtrain.services import evaluate
from patchtrain.services import fleet_rules

_MAVEN = enums.PackageEcosystem.MAVEN


@pytest.mark.parametrize(
    ("name", "moved"),
    [
        ("commons-lang:commons-lang", "org.apache.commons:commons-lang3"),
        (
            "commons-httpclient:commons-httpclient",
            "org.apache.httpcomponents:httpclient",
        ),
        ("dom4j:dom4j", "org.dom4j:dom4j"),
        ("software.amazon.ion:ion-java", "com.amazon.ion:ion-java"),
        ("log4j:log4j", "org.apache.logging.log4j:log4j-core"),
        ("struts:struts", "org.apache.struts:struts2-core"),
        ("org.apache.struts:struts-core", "org.apache.struts:struts2-core"),
        ("axis:axis", "org.apache.axis2:axis2-kernel"),
        ("org.apache.axis:axis", "org.apache.axis2:axis2-kernel"),
        (
            "org.bouncycastle:bcprov-jdk15on",
            "org.bouncycastle:bcprov-jdk18on",
        ),
        (
            "org.bouncycastle:bcpkix-jdk15on",
            "org.bouncycastle:bcpkix-jdk18on",
        ),
        (
            "commons-configuration:commons-configuration",
            "org.apache.commons:commons-configuration2",
        ),
        (
            "org.apache.velocity:velocity",
            "org.apache.velocity:velocity-engine-core",
        ),
        (
            "org.codehaus.jackson:jackson-mapper-asl",
            "com.fasterxml.jackson.core:jackson-databind",
        ),
    ],
)
def test_a_renamed_artifact_names_where_it_moved(name, moved):
    text = successors.warning(_MAVEN, name)

    assert text is not None
    assert text.startswith(f"successor: {name} has no fix; move to {moved}")
    assert "https://" in text


def test_a_retired_group_says_there_is_no_successor_and_names_the_closest():
    text = successors.warning(_MAVEN, "org.apache.tiles:tiles-core")

    assert text is not None
    assert text.startswith("retired: org.apache.tiles:tiles-core has no fix")
    assert "no successor project" in text
    assert "https://attic.apache.org" in text
    assert (
        "Closest alternative (Patchtrain's suggestion, not the project's)"
        in text
    )
    assert "SiteMesh 3" in text and "Thymeleaf" in text


def test_a_retired_project_that_names_its_own_replacement_says_so():
    text = successors.warning(_MAVEN, "oro:oro")

    assert text is not None
    assert text.startswith("retired: oro:oro has no fix")
    assert "Closest alternative (the project's suggestion)" in text
    assert "java.util.regex" in text


@pytest.mark.parametrize(
    ("crate", "advisory", "closest"),
    [
        (
            "atty",
            "RUSTSEC-2024-0375",
            "std::io::IsTerminal in the standard library, stable since Rust"
            " 1.70 (the project's README; https://github.com/softprops/atty)",
        ),
        (
            "failure",
            "RUSTSEC-2020-0036",
            "anyhow in place of failure::Error, and thiserror in place of"
            " #[derive(Fail)] (the project's README;"
            " https://github.com/rust-lang-deprecated/failure)",
        ),
    ],
)
def test_a_retired_crate_names_the_projects_own_alternative(
    crate, advisory, closest
):
    text = successors.warning(enums.PackageEcosystem.CARGO, crate)

    assert text == (
        f"retired: {crate} has no fix and no successor project"
        f" ({successors.RETIRED_CRATES[crate][0]};"
        f" https://rustsec.org/advisories/{advisory}.html). Closest"
        f" alternative (the project's suggestion): {closest}"
    )


def test_a_crate_name_is_not_read_in_another_ecosystem():
    assert successors.warning(_MAVEN, "atty") is None
    assert successors.warning(enums.PackageEcosystem.NPM, "failure") is None
    assert successors.warning(enums.PackageEcosystem.CARGO, "anyhow") is None


def test_a_maintained_artifact_of_a_retired_neighbour_gets_nothing():
    # Struts 2 shares a group with the Struts 1 artifacts, which are listed
    # by name; the group is not.
    assert successors.warning(_MAVEN, "org.apache.struts:struts2-core") is None
    assert (
        successors.warning(_MAVEN, "org.apache.logging.log4j:log4j-core")
        is None
    )


def test_an_artifact_with_no_entry_gets_nothing():
    assert successors.warning(_MAVEN, "g:a") is None
    assert successors.warning(enums.PackageEcosystem.NPM, "dom4j:dom4j") is None
    assert successors.warning(_MAVEN, "no-colon") is None


def test_a_team_entry_names_its_own_successor_and_wins():
    added = {
        (_MAVEN, "com.example:old"): "com.example:new",
        (_MAVEN, "dom4j:dom4j"): "com.example:our-dom4j",
    }

    assert successors.warning(_MAVEN, "com.example:old", added) == (
        "successor: com.example:old has no fix; move to com.example:new"
        " (fleet rules)"
    )
    assert "com.example:our-dom4j" in successors.warning(
        _MAVEN, "dom4j:dom4j", added
    )


def test_every_shipped_entry_is_a_valid_name_with_a_source():
    assert successors.SUCCESSORS
    for name, (moved, note, source) in successors.SUCCESSORS.items():
        assert registry.is_valid_name(_MAVEN, name)
        assert registry.is_valid_name(_MAVEN, moved) and moved != name
        assert note and source.startswith("https://")
    for group, (
        note,
        source,
        closest,
        who,
    ) in successors.RETIRED_GROUPS.items():
        assert group and note and source.startswith("https://")
        assert "https://" in closest
        assert who in successors.SUGGESTERS
    for crate, (
        note,
        source,
        closest,
        who,
    ) in successors.RETIRED_CRATES.items():
        assert registry.is_valid_name(enums.PackageEcosystem.CARGO, crate)
        assert note and source.startswith("https://")
        assert "https://" in closest
        assert who in successors.SUGGESTERS


def _unpatched(name, installed="2.6"):
    found = _stored(1, "CVE-2099-0001")
    finding = dataclasses.replace(
        found.finding,
        package_key=name,
        package_name=name,
        installed_version=installed,
        package_ecosystem=_MAVEN,
    )
    return dataclasses.replace(found, finding=finding)


def test_an_unpatched_finding_gets_the_warning_and_a_patched_one_not(
    monkeypatch,
):
    monkeypatch.setattr(evaluate, "_osv_advisories", lambda *_: None)
    stored = [_unpatched("commons-lang:commons-lang")]
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.UPSTREAM_UNPATCHED, None),
            evaluated_installed_version="2.6",
        )
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    assert found[0].package_target is None
    (warning,) = found[0].upgrade_warnings
    assert "org.apache.commons:commons-lang3" in warning
    patched = [
        dataclasses.replace(
            decisions[0], lifecycle_state=enums.LifecycleState.PATCH_AVAILABLE
        )
    ]
    again = evaluate.with_package_targets(stored, patched, feeds=None)
    assert not any("successor" in w for w in again[0].upgrade_warnings)


def test_a_team_successor_reaches_the_warning(monkeypatch):
    monkeypatch.setattr(evaluate, "_osv_advisories", lambda *_: None)
    stored = [_unpatched("com.example:old", "1.0.0")]
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.UPSTREAM_UNPATCHED, None),
            evaluated_installed_version="1.0.0",
        )
    ]

    found = evaluate.with_package_targets(
        stored,
        decisions,
        feeds=None,
        successors={(_MAVEN, "com.example:old"): "com.example:new"},
    )

    assert "com.example:new" in found[0].upgrade_warnings[0]


def test_the_fleet_rules_take_a_successor_list():
    rules = fleet_rules.parse(
        b"successors:\n  maven:\n    'com.example:old': 'com.example:new'\n"
    ).rules

    assert rules.successors == {(_MAVEN, "com.example:old"): "com.example:new"}
    assert fleet_rules.parse(b"defaults: {}\n").rules.successors == {}


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("successors:\n  go: {a: b}\n", "maven, npm, pypi"),
        ("successors:\n  maven: [x]\n", "successors"),
        (
            "successors:\n  maven: {'no-colon': 'g:a'}\n",
            "a maven name is not a valid package name",
        ),
        (
            "successors:\n  maven: {'g:a': '../x'}\n",
            "a maven name is not a valid package name",
        ),
    ],
)
def test_a_bad_successor_list_is_refused(text, fragment):
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(text.encode())
    assert fragment in str(caught.value)


def test_the_brief_says_alternative_not_expected_break():
    text = successors.warning(_MAVEN, "dom4j:dom4j")
    row = _row(
        "CVE-2099-1",
        "dom4j:dom4j",
        _MAVEN,
        upgrade_warnings=(text, "java 8 -> 17"),
    )
    plan = plan_doc.document(_RUN, [plan_doc.asset_plan("a", "app", [row])])

    brief = upgrade_plan.brief(plan).text

    assert (
        "Alternative: dom4j:dom4j has no fix; move to org.dom4j:dom4j" in brief
    )
    assert "Expected breaks: java 8 -> 17." in brief
    assert "Expected breaks: successor" not in brief


def test_the_brief_keeps_the_closest_alternative_and_drops_the_links():
    text = successors.warning(_MAVEN, "org.apache.tiles:tiles-core")
    row = _row(
        "CVE-2099-1",
        "org.apache.tiles:tiles-core",
        _MAVEN,
        upgrade_warnings=(text,),
    )
    plan = plan_doc.document(_RUN, [plan_doc.asset_plan("a", "app", [row])])

    brief = upgrade_plan.brief(plan).text

    assert (
        "Alternative: org.apache.tiles:tiles-core has no fix and no successor"
        in brief
    )
    assert "Closest alternative (Patchtrain's suggestion" in brief
    assert "SiteMesh 3" in brief
    assert "https://" not in brief


# --- accept Patchtrain's suggestion or supply your own ----------------

_TILES = (_MAVEN, "org.apache.tiles")


def test_an_accepted_suggestion_is_the_teams_choice():
    text = successors.warning(
        _MAVEN, "org.apache.tiles:tiles-core", retired={_TILES: "accept"}
    )

    assert text.startswith("retired: org.apache.tiles:tiles-core has no fix")
    assert "Alternative (accepted from Patchtrain's suggestion):" in text
    assert "SiteMesh 3" in text and "Thymeleaf" in text
    assert "Closest alternative" not in text


def test_accepting_the_projects_own_suggestion_says_so():
    text = successors.warning(
        _MAVEN, "oro:oro", retired={(_MAVEN, "oro"): "accept"}
    )

    assert "Alternative (accepted from the project's suggestion):" in text
    assert "java.util.regex" in text


def test_a_teams_own_alternative_replaces_the_suggestion():
    text = successors.warning(
        _MAVEN,
        "org.apache.tiles:tiles-core",
        retired={_TILES: "Use the Thymeleaf starter in our platform repo"},
    )

    assert text.startswith("retired: org.apache.tiles:tiles-core has no fix")
    assert text.endswith(
        "Alternative (fleet rules): Use the Thymeleaf starter in our platform"
        " repo"
    )
    assert "SiteMesh" not in text


def test_a_team_can_list_a_retired_project_of_its_own():
    text = successors.warning(
        _MAVEN,
        "example-legacy:old-client",
        retired={(_MAVEN, "example-legacy"): "Use example-client instead"},
    )

    assert text == (
        "retired: example-legacy:old-client has no fix (fleet rules)."
        " Alternative (fleet rules): Use example-client instead"
    )


def test_an_artifact_entry_wins_over_its_group_entry():
    retired = {
        _TILES: "group answer",
        (_MAVEN, "org.apache.tiles:tiles-core"): "artifact answer",
    }

    assert successors.warning(
        _MAVEN, "org.apache.tiles:tiles-core", retired=retired
    ).endswith("artifact answer")
    assert successors.warning(
        _MAVEN, "org.apache.tiles:tiles-api", retired=retired
    ).endswith("group answer")


def test_a_retired_entry_does_not_reach_a_renamed_artifact():
    # dom4j has a named successor, which wins over a retired entry.
    text = successors.warning(
        _MAVEN, "dom4j:dom4j", retired={(_MAVEN, "dom4j"): "x"}
    )

    assert text.startswith("successor: dom4j:dom4j has no fix; move to")


def test_the_evaluation_passes_the_teams_choice_through(monkeypatch):
    monkeypatch.setattr(evaluate, "_osv_advisories", lambda *_: None)
    stored = [_unpatched("org.apache.tiles:tiles-core", "2.2.2")]
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.UPSTREAM_UNPATCHED, None),
            evaluated_installed_version="2.2.2",
        )
    ]

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, retired={_TILES: "accept"}
    )

    assert (
        "accepted from Patchtrain's suggestion" in found[0].upgrade_warnings[0]
    )


def test_the_fleet_rules_take_retired_alternatives():
    rules = fleet_rules.parse(
        b"retired_alternatives:\n"
        b"  maven:\n"
        b"    org.apache.tiles: accept\n"
        b"    'example-legacy:old-client': Use example-client instead\n"
    ).rules

    assert rules.retired_alternatives == {
        _TILES: "accept",
        (_MAVEN, "example-legacy:old-client"): "Use example-client instead",
    }
    assert not fleet_rules.parse(b"defaults: {}\n").rules.retired_alternatives


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("retired_alternatives:\n  go: {a: b}\n", "maven, npm, pypi"),
        ("retired_alternatives:\n  maven: [x]\n", "retired_alternatives"),
        (
            "retired_alternatives:\n  maven: {'bad key': x}\n",
            "a maven project name is not valid",
        ),
        (
            "retired_alternatives:\n  maven: {example-legacy: ''}\n",
            "an alternative must be 1 to 200 printable characters",
        ),
        (
            'retired_alternatives:\n  maven: {example-legacy: "a\\tb"}\n',
            "an alternative must be 1 to 200 printable characters",
        ),
        (
            "retired_alternatives:\n  maven: {example-legacy: accept}\n",
            "Patchtrain has no suggestion to accept for a maven project",
        ),
        (
            "retired_alternatives:\n  npm: {left-pad: accept}\n",
            "Patchtrain has no suggestion to accept for a npm project",
        ),
    ],
)
def test_a_bad_retired_alternative_is_refused(text, fragment):
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(text.encode())
    assert fragment in str(caught.value)


def test_the_brief_shows_an_accepted_alternative():
    text = successors.warning(
        _MAVEN, "org.apache.tiles:tiles-core", retired={_TILES: "accept"}
    )
    row = _row(
        "CVE-2099-1",
        "org.apache.tiles:tiles-core",
        _MAVEN,
        upgrade_warnings=(text,),
    )
    plan = plan_doc.document(_RUN, [plan_doc.asset_plan("a", "app", [row])])

    brief = upgrade_plan.brief(plan).text

    assert "Alternative (accepted from Patchtrain's suggestion)" in brief
    assert "https://" not in brief
