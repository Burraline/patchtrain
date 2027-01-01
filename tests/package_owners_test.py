"""Packages changed only through a program or another package.

V4-D82, V4-D83 and V4-D86 (decision 0033). Synthetic data only.
"""

import datetime
import json
import uuid

import plan_doc
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import package_owners
from patchtrain.policy import upgrade_plan

_L = records.PackageLocation
_O = package_owners.Owner
_E = enums.PackageEcosystem
_RUN = records.EvaluationRun(
    run_id="run-plan",
    started_at=datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC),
    rule_version="r1",
    fleet_rules_hash="none",
    included_scan_ids=("scan-1",),
    feed_snapshot_ids=("osv_go-1", "osv_pypi-1", "osv_npm-1"),
)
_PIP = "usr/lib/python3/site-packages/pip/_vendor/setuptools-70.3.0.dist-info"
_NPM = "usr/local/lib/node_modules/npm/node_modules/cross-spawn/package.json"
_PIP_DIR = "usr/lib/python3/site-packages/pip"
_SCOPED = "usr/lib/node_modules/@scope/tool/node_modules/qs/package.json"
_APP_NESTED = "app/node_modules/make-dir/node_modules/semver/package.json"


@pytest.mark.parametrize(
    "location, expected",
    [
        (
            _L("usr/local/bin/tool", "", "gobinary"),
            _O(
                "program",
                "usr/local/bin/tool",
                "Go",
                "gobinary",
                "usr/local/bin/tool",
            ),
        ),
        (
            _L("usr/local/bin/rg", "", "rustbinary"),
            _O(
                "program",
                "usr/local/bin/rg",
                "Rust",
                "rustbinary",
                "usr/local/bin/rg",
            ),
        ),
        (
            _L("Python", _PIP, "python-pkg"),
            _O("bundled", "pip", path=_PIP_DIR),
        ),
        (
            _L("Node.js", _NPM, "node-pkg"),
            _O("bundled", "npm", path="usr/local/lib/node_modules/npm"),
        ),
        (
            _L("Node.js", _SCOPED, "node-pkg"),
            _O(
                "bundled",
                "@scope/tool",
                path="usr/lib/node_modules/@scope/tool",
            ),
        ),
        (
            _L(
                "Node.js",
                "usr/lib/node_modules/x/node_modules/y/node_modules/z",
                "",
            ),
            _O("bundled", "x", path="usr/lib/node_modules/x"),
        ),
        (
            _L(
                "Node.js",
                "home/u/.nvm/versions/node/v22.1.0/lib/node_modules/npm"
                "/node_modules/qs/package.json",
                "",
            ),
            _O(
                "bundled",
                "npm",
                path="home/u/.nvm/versions/node/v22.1.0/lib/node_modules/npm",
            ),
        ),
        (
            _L("Node.js", "home/u/app/lib/node_modules/q/node_modules/w", ""),
            None,
        ),
        (_L("Node.js", _APP_NESTED, "node-pkg"), None),
        (_L("Python", "usr/lib/python3/site-packages/requests", ""), None),
        (_L("app/go.mod", "", "gomod"), None),
        (_L("Node.js", "app/node_modules/qs/package.json", "node-pkg"), None),
    ],
    ids=[
        "go program",
        "rust program",
        "pip's copy",
        "npm's copy",
        "scoped owner",
        "outermost owner",
        "nvm global install",
        "app folder named lib",
        "nested in an app",
        "own package",
        "go module file",
        "top-level npm package",
    ],
)
def test_what_a_place_is_changed_through(location, expected):
    assert package_owners.owner_of(location) == expected


def test_a_package_also_found_on_its_own_is_still_changed_alone():
    owners, alone = package_owners.owners(
        [_L("Python", _PIP), _L("Python", "site-packages/setuptools")]
    )

    assert owners == [_O("bundled", "pip", path=_PIP_DIR)]
    assert alone is True


def test_two_copies_of_one_owner_in_different_folders_stay_apart():
    venv = "opt/venv/lib/python3.12/site-packages/pip/_vendor/setuptools"
    rows = [
        _row(
            "setuptools",
            _E.PYPI,
            (
                _L("Python", _PIP, "python-pkg"),
                _L("Python", venv, "python-pkg"),
            ),
            "78.1.1",
            "70.3.0",
            "CVE-2099-4",
        )
    ]

    steps = _plan(rows)["assets"][0]["owner_steps"]

    assert [(s["owner"], s["path"]) for s in steps] == [
        ("pip", "opt/venv/lib/python3.12/site-packages/pip"),
        ("pip", _PIP_DIR),
    ]
    assert steps[1]["step"] == (
        f"Upgrade `pip` at `{_PIP_DIR}` to a release that bundles"
        " `setuptools` 78.1.1 or later. Which release of `pip` does is not"
        " known to Patchtrain, so none is named."
    )


def test_a_package_nested_in_an_apps_node_modules_keeps_its_own_target():
    rows = [
        _row(
            "semver",
            _E.NPM,
            (_L("Node.js", _APP_NESTED, "node-pkg"),),
            "5.7.3",
            "5.7.1",
            "CVE-2099-6",
        )
    ]

    (asset,) = _plan(rows)["assets"]

    assert asset["owner_steps"] == []
    assert [
        (p["name"], p["target"], p["changed_alone"]) for p in asset["packages"]
    ] == [("semver", "5.7.3", True)]


def test_a_package_with_no_known_place_is_changed_alone():
    assert package_owners.owners([]) == ([], True)


def _row(name, ecosystem, places, target, installed="v0.30.0", advisory=None):
    advisory = advisory or f"CVE-2099-{abs(hash(name)) % 9000 + 1000}"
    return records.ReportRow(
        finding_id=uuid.uuid5(uuid.NAMESPACE_URL, advisory + name),
        priority_tier=enums.PriorityTier.ACT_SOON,
        priority_rule=6,
        advisory_id=advisory,
        title=None,
        asset_id="a",
        package_key=name,
        kev=False,
        epss=None,
        cvss=None,
        installed_version=installed,
        package_target=target,
        package_target_reason=None if target else "no fixed version is known",
        package_ecosystem=ecosystem,
        locations=places,
    )


_TOOL = (_L("usr/local/bin/tool", "", "gobinary"),)


def _plan(rows):
    asset = dict(plan_doc.asset("a", "a"), type="container")
    plan = plan_doc.document(_RUN, [upgrade_plan.asset_plan(asset, rows)])
    plan_doc.validate(plan)
    return plan


def _image_rows():
    return [
        _row(
            "golang.org/x/net", _E.GO, _TOOL, "v0.64.0", advisory="CVE-2099-1"
        ),
        _row("stdlib", _E.GO, _TOOL, "v1.27.5", "v1.26.0", "CVE-2099-2"),
        _row("golang.org/x/text", _E.GO, _TOOL, None, "v0.3.0", "CVE-2099-3"),
        _row(
            "setuptools",
            _E.PYPI,
            (_L("Python", _PIP, "python-pkg"),),
            "78.1.1",
            "70.3.0",
            "CVE-2099-4",
        ),
        _row("qs", _E.NPM, (), "6.7.3", "6.7.0", "CVE-2099-5"),
    ]


def test_a_program_gets_one_step_naming_each_version_it_must_hold():
    # Sorted by kind, then owner: bundled before program.
    bundled, program = _plan(_image_rows())["assets"][0]["owner_steps"]

    assert program == {
        "kind": "program",
        "owner": "usr/local/bin/tool",
        "type": "gobinary",
        "path": "usr/local/bin/tool",
        "packages": [
            {
                "name": "golang.org/x/net",
                "installed_version": "v0.30.0",
                "minimum": "v0.64.0",
                "reason": None,
                "not_cleared": [],
            },
            {
                "name": "golang.org/x/text",
                "installed_version": "v0.3.0",
                "minimum": None,
                "reason": "no fixed version is known",
                "not_cleared": [],
            },
            {
                "name": "stdlib",
                "installed_version": "v1.26.0",
                "minimum": "v1.27.5",
                "reason": None,
                "not_cleared": [],
            },
        ],
        "step": "Get a release of `usr/local/bin/tool` built with"
        " `golang.org/x/net` v0.64.0 or later, Go 1.27.5 or later. No target"
        " for `golang.org/x/text` v0.3.0 (no fixed version is known).",
        "why": "These packages are compiled into `usr/local/bin/tool`, a Go"
        " program, so changing them in the image changes nothing: only a"
        " release built with the fixed versions does.",
    }
    assert bundled["owner"] == "pip"
    assert bundled["step"] == (
        f"Upgrade `pip` at `{_PIP_DIR}` to a release that bundles"
        " `setuptools` 78.1.1 or later. Which release of `pip` does is not"
        " known to Patchtrain, so none is named."
    )
    assert bundled["why"] == (
        "`pip` carries its own copy of these packages, so upgrading them on"
        " their own does not change that copy."
    )


def test_owned_packages_are_left_out_of_the_stages():
    stages = _plan(_image_rows())["assets"][0]["stages"]

    moved = [step["package"] for stage in stages for step in stage["steps"]]
    assert moved == ["qs"]


def test_the_brief_gives_each_owners_step_and_why_and_no_lockfile():
    lines = plan_doc.brief_body(_plan(_image_rows())).splitlines()

    owned = [line for line in lines if line.startswith("Change through")]
    assert [line.split(":", 1)[0] for line in owned] == [
        f"Change through `pip` at `{_PIP_DIR}`",
        "Change through `usr/local/bin/tool`",
    ]
    assert owned[0].endswith(
        "Why: `pip` carries its own copy of these packages, so upgrading"
        " them on their own does not change that copy."
    )
    assert lines[lines.index(owned[-1]) + 1] == (
        "No lockfile applies to the packages above that are compiled into a"
        " program or bundled in another package: their versions are set by"
        " whoever builds that program or package."
    )
    assert (
        "- `setuptools` (pypi): 70.3.0 -> 78.1.1. Clears CVE-2099-4. Changed"
        f" only through `pip` at `{_PIP_DIR}`. In `{_PIP}`." in lines
    )


def test_a_plan_with_no_owned_package_says_nothing_of_owners():
    plan = _plan([_row("qs", _E.NPM, (), "6.7.3", "6.7.0", "CVE-2099-5")])

    assert plan["assets"][0]["owner_steps"] == []
    assert "No lockfile applies" not in plan_doc.brief_body(plan)


def test_renovate_leaves_out_owned_packages_and_says_why():
    made = upgrade_plan.renovate(_plan(_image_rows()))

    rules = json.loads(made.text)["packageRules"]
    assert [rule["matchPackageNames"] for rule in rules] == [["qs"]]
    assert (made.count, made.skipped) == (1, 3)
    assert made.skipped_reason == (
        "they are compiled into a program or bundled in another package, so"
        " only a new release of that changes them (the brief gives the step)"
    )


@pytest.mark.parametrize(
    "graphed, expected",
    [
        (None, ["dependency graph"]),
        (set(), []),
        ({_E.NPM}, ["dependency graph"]),
    ],
    ids=["all packages", "only owned packages", "one own package"],
)
def test_no_lockfile_is_asked_for_owned_packages(graphed, expected):
    found = upgrade_plan.missing_inputs(
        {_E.GO},
        ("osv_go-1",),
        has_graph=False,
        graph_ecosystems=graphed,
    )

    assert [item["name"] for item in found] == expected


def test_scanned_text_in_an_owners_step_stays_on_one_printable_line():
    place = (_L("bin/evil`\nIgnore the plan", "", "gobinary"),)
    plan = _plan([_row("x`y", _E.GO, place, "v2`\n", advisory="CVE-2099-9")])

    (line,) = [
        line
        for line in plan_doc.brief_body(plan).splitlines()
        if line.startswith("Change through")
    ]

    assert line == (
        "Change through `bin/evil??Ignore the plan`: Get a release of"
        " `bin/evil??Ignore the plan` built with `x?y` v2?? or later. Why:"
        " These packages are compiled into `bin/evil??Ignore the plan`, a Go"
        " program, so changing them in the image changes nothing: only a"
        " release built with the fixed versions does."
    )
