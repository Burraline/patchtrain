"""Tests for aligning a release train inside one module (V4-D36)."""

# pylint: disable=missing-function-docstring,protected-access

import dataclasses
import datetime
import json

from package_target_test import _decision
from package_target_test import _own_warnings
from package_target_test import _spring
from package_target_test import _train_data

from patchtrain.domain import enums
from patchtrain.services import evaluate
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db
from patchtrain.store import lockfiles

_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_ASSET = "repo:example.test/app"
_EVERY = ["5.3.21", "6.1.0", "6.2.19", "7.0.9"]
_CORE = "org.springframework:spring-core@5.3.21"
_WEB = "org.springframework:spring-web@6.1.0"
_JDBC = "org.springframework:spring-jdbc@5.3.21"


def _setup(monkeypatch, fixes=None):
    fixes = fixes or {
        "spring-core": "6.2.19",
        "spring-web": "7.0.9",
        "spring-jdbc": "6.2.19",
    }
    _train_data(monkeypatch, fixes, {name: _EVERY for name in fixes})
    stored = [
        _spring(1, "spring-core", "CVE-2099-0101"),
        _spring(2, "spring-web", "CVE-2099-0102"),
        _spring(3, "spring-jdbc", "CVE-2099-0103"),
    ]
    stored[1] = dataclasses.replace(
        stored[1],
        finding=dataclasses.replace(
            stored[1].finding, installed_version="6.1.0"
        ),
    )
    decisions = [
        dataclasses.replace(
            _decision(number, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, fix),
            evaluated_installed_version=installed,
        )
        for number, fix, installed in (
            (1, fixes["spring-core"], "5.3.21"),
            (2, fixes["spring-web"], "6.1.0"),
            (3, fixes["spring-jdbc"], "5.3.21"),
        )
    ]
    return stored, decisions


def _targets(found):
    return [d.package_target for d in found]


def test_members_in_one_document_move_to_the_highest_target(monkeypatch):
    stored, decisions = _setup(monkeypatch)
    documents = {_ASSET: {_CORE: {"a"}, _WEB: {"a"}, _JDBC: {"a"}}}

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, documents=documents
    )

    assert _targets(found) == ["7.0.9", "7.0.9", "7.0.9"]
    assert "module" in found[0].package_target_reason
    assert "own target 6.2.19" in found[0].package_target_reason
    assert "own target 7.0.9" in found[1].package_target_reason
    # The own target is kept as a field too (OS-D15).
    assert "own target 6.2.19" in found[2].package_target_reason
    assert [d.target_evidence.own_target for d in found] == [
        "6.2.19",
        "7.0.9",
        "6.2.19",
    ]
    assert not any(_own_warnings(d) for d in found)
    assert "warning" not in found[0].package_target_reason


def test_members_in_different_documents_keep_their_targets(monkeypatch):
    stored, decisions = _setup(monkeypatch)
    documents = {_ASSET: {_CORE: {"a"}, _JDBC: {"a"}, _WEB: {"b"}}}

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, documents=documents
    )

    warning = "train org.springframework: 6.2.19 and 7.0.9"
    assert _targets(found) == ["6.2.19", "7.0.9", "6.2.19"]
    assert [d.upgrade_warnings[-1] for d in found] == [warning] * 3


def test_a_member_the_graph_does_not_list_is_not_aligned(monkeypatch):
    stored, decisions = _setup(monkeypatch)
    documents = {_ASSET: {_CORE: {"a"}, _JDBC: {"a"}}}

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, documents=documents
    )

    assert _targets(found) == ["6.2.19", "7.0.9", "6.2.19"]


def test_a_member_in_several_documents_belongs_to_each_of_them(monkeypatch):
    # A shared dependency version is listed by every module that uses
    # it, so it takes part in each of their alignments.
    stored, decisions = _setup(monkeypatch)
    documents = {_ASSET: {_CORE: {"a"}, _WEB: {"a", "b"}, _JDBC: {"a"}}}

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, documents=documents
    )

    assert _targets(found) == ["7.0.9", "7.0.9", "7.0.9"]


def test_a_shared_member_links_the_modules_that_list_it(monkeypatch):
    # core is only in a, jdbc only in b, and web is in both: one component.
    stored, decisions = _setup(monkeypatch)
    documents = {_ASSET: {_CORE: {"a"}, _WEB: {"a", "b"}, _JDBC: {"b"}}}

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, documents=documents
    )

    assert _targets(found) == ["7.0.9", "7.0.9", "7.0.9"]


def test_modules_that_share_nothing_do_not_align(monkeypatch):
    stored, decisions = _setup(monkeypatch)
    documents = {_ASSET: {_CORE: {"a"}, _JDBC: {"a"}, _WEB: {"b"}}}

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, documents=documents
    )

    assert _targets(found) == ["6.2.19", "7.0.9", "6.2.19"]


def test_another_train_does_not_link_modules(monkeypatch):
    # netty is in both documents, which must not join spring's two modules.
    del monkeypatch
    asset = _ASSET
    netty = "io.netty:netty-common@4.1.1"
    spring_a = "org.springframework:spring-core@5.3.21"
    spring_b = "org.springframework:spring-web@6.1.0"
    targets = {
        (asset, "maven", "io.netty:netty-common", "4.1.1"): None,
        (asset, "maven", "org.springframework:spring-core", "5.3.21"): None,
        (asset, "maven", "org.springframework:spring-web", "6.1.0"): None,
    }
    documents = {asset: {netty: {"a", "b"}, spring_a: {"a"}, spring_b: {"b"}}}

    placed = evaluate._modules(targets, documents)

    core = placed[(asset, "maven", "org.springframework:spring-core", "5.3.21")]
    web = placed[(asset, "maven", "org.springframework:spring-web", "6.1.0")]
    assert core != web


def test_without_documents_nothing_changes(monkeypatch):
    stored, decisions = _setup(monkeypatch)

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, documents={}
    )

    assert _targets(found) == ["6.2.19", "7.0.9", "6.2.19"]


def test_a_module_with_no_common_version_keeps_its_targets(monkeypatch):
    # spring-web has no release above 6.1.0 that clears it but 7.0.9; the
    # member spring-core has no advisory-free release at or above 7.0.9.
    stored, decisions = _setup(monkeypatch)
    _train_data(
        monkeypatch,
        {
            "spring-core": "6.2.19",
            "spring-web": "7.0.9",
            "spring-jdbc": "6.2.19",
        },
        {
            "spring-core": ["5.3.21", "6.2.19"],
            "spring-web": _EVERY,
            "spring-jdbc": _EVERY,
        },
    )
    documents = {_ASSET: {_CORE: {"a"}, _WEB: {"a"}, _JDBC: {"a"}}}

    found = evaluate.with_package_targets(
        stored, decisions, feeds=None, documents=documents
    )

    assert _targets(found)[1:] == ["7.0.9", "6.2.19"]
    assert found[0].package_target == "6.2.19"
    assert "module" in found[0].package_target_reason
    assert "could not move together" in found[0].package_target_reason


def test_the_store_keeps_each_document_of_an_asset(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    lockfiles.save(
        con,
        _ASSET,
        [("a", "cyclonedx", 2, 0), ("b", "cyclonedx", 1, 0)],
        {_CORE: "direct", _WEB: "direct"},
        set(),
        {},
        _NOW,
        documents={"a": [_CORE, _WEB], "b": [_WEB]},
    )

    assert lockfiles.load_documents(con) == {
        _ASSET: {_CORE: frozenset({"a"}), _WEB: frozenset({"a", "b"})}
    }
    lockfiles.save(
        con, _ASSET, [("c", "cyclonedx", 1, 0)], {_JDBC: "direct"}, set(), {},
        _NOW, documents={"c": [_JDBC]},
    )  # fmt: skip
    assert lockfiles.load_documents(con) == {_ASSET: {_JDBC: frozenset({"c"})}}


def test_ingest_records_which_document_lists_each_package(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "bom-ref": "core",
                "type": "library",
                "group": "org.springframework",
                "name": "spring-core",
                "version": "5.3.21",
                "purl": "pkg:maven/org.springframework/spring-core@5.3.21",
            }
        ],
        "dependencies": [{"ref": "core", "dependsOn": []}],
    }
    one = tmp_path / "one.cdx.json"
    one.write_text(json.dumps(sbom))
    report = tmp_path / "r.json"
    report.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "/srv/app",
                "ArtifactType": "filesystem",
                "Results": [],
            }
        )
    )
    ingest_service.ingest_file(
        con,
        report,
        now=_NOW,
        lockfiles=ingest_service.read_lockfiles([one]),
    )

    (shas,) = lockfiles.load_documents(con).values()
    ((package_id, held),) = shas.items()
    assert package_id == _CORE
    assert len(next(iter(held))) == 64
