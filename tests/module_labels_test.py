"""Tests for naming the module of a package (V4-D51)."""

# pylint: disable=missing-function-docstring,protected-access

import datetime
import json
import plan_doc

from upgrade_plan_test import _RUN

from upgrade_plan_test import _row

from patchtrain.domain import enums
from patchtrain.policy import upgrade_plan
from patchtrain.services import ingest as ingest_service
from patchtrain.services import plan as plan_service
from patchtrain.store import db
from patchtrain.store import lockfiles

_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_ASSET = "repo:example.test/app"
_CORE = "org.example:core@5.3.39"
_OLD = "org.example:core@6.2.3"
_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {
            "bom-ref": "core",
            "type": "library",
            "group": "org.example",
            "name": "core",
            "version": "5.3.39",
            "purl": "pkg:maven/org.example/core@5.3.39",
        }
    ],
    "dependencies": [{"ref": "core", "dependsOn": []}],
}


def _write(folder, name="bom.cdx.json"):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(json.dumps(_SBOM))
    return path


def test_a_lockfiles_label_is_the_name_of_its_folder(tmp_path):
    read = ingest_service.read_lockfiles([_write(tmp_path / "billing")])[0][0]

    assert read.label == "billing"


def test_a_label_is_short_printable_ascii(tmp_path):
    long = _write(tmp_path / ("m" * 80))
    odd = _write(tmp_path / "caf\u00e9 \x1b[2J")

    found = ingest_service.read_lockfiles([long, odd])
    a, b = found[0][0], found[1][0]

    assert a.label == "m" * 64
    assert b.label.isascii() and b.label.isprintable()
    assert b.label.startswith("caf")


def test_the_store_keeps_the_label_of_each_document(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    lockfiles.save(
        con,
        _ASSET,
        [("a", "cyclonedx", 1, 0), ("b", "cyclonedx", 1, 0)],
        {_CORE: "direct"},
        set(),
        {},
        _NOW,
        documents={"a": [_CORE], "b": [_CORE]},
        labels={"a": "billing"},
    )

    assert lockfiles.load_labels(con) == {_ASSET: {"a": "billing"}}


def test_plan_names_the_modules_that_list_a_package(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    lockfiles.save(
        con,
        _ASSET,
        [("a", "cyclonedx", 2, 0), ("b", "cyclonedx", 1, 0)],
        {_CORE: "direct", _OLD: "direct"},
        set(),
        {},
        _NOW,
        documents={"a": [_CORE, _OLD], "b": [_CORE]},
        labels={"a": "billing", "b": "reports"},
    )

    found = plan_service.modules(con)

    assert found == {
        _ASSET: {
            ("org.example:core", "5.3.39"): ["billing", "reports"],
            ("org.example:core", "6.2.3"): ["billing"],
        }
    }


def test_a_document_without_a_label_names_no_module(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    lockfiles.save(
        con,
        _ASSET,
        [("a", "cyclonedx", 1, 0)],
        {_CORE: "direct"},
        set(),
        {},
        _NOW,
        documents={"a": [_CORE]},
    )

    assert not plan_service.modules(con)


def _plan(modules):
    rows = [
        _row(
            "CVE-2099-1",
            "org.example:core",
            enums.PackageEcosystem.MAVEN,
            installed_version="5.3.39",
            package_target="7.0.9",
        ),
        _row(
            "CVE-2099-2",
            "org.example:core",
            enums.PackageEcosystem.MAVEN,
            installed_version="6.2.3",
            package_target="7.0.9",
        ),
    ]
    return plan_doc.document(
        _RUN, [plan_doc.asset_plan("a", "app", rows, modules=modules)]
    )


def test_a_package_and_its_steps_carry_their_modules():
    plan = _plan(
        {
            ("org.example:core", "5.3.39"): ["billing", "reports"],
            ("org.example:core", "6.2.3"): ["billing"],
        }
    )

    plan_doc.validate(plan)
    asset = plan["assets"][0]
    assert [p["modules"] for p in asset["packages"]] == [
        ["billing", "reports"],
        ["billing"],
    ]
    steps = asset["stages"][0]["steps"]
    assert [s["modules"] for s in steps] == [
        ["billing", "reports"],
        ["billing"],
    ]
    text = upgrade_plan.brief(plan).text
    assert "5.3.39 -> 7.0.9 (modules: billing, reports)" in text
    assert "6.2.3 -> 7.0.9 (modules: billing)" in text


def test_without_modules_nothing_changes():
    plan = _plan(None)

    asset = plan["assets"][0]
    assert all(p["modules"] == [] for p in asset["packages"])
    assert all("modules" not in s for s in asset["stages"][0]["steps"])
    assert "modules:" not in upgrade_plan.brief(plan).text
