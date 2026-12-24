"""Tests for the Trivy dependency graph (V4-D24)."""

import datetime
import io
import json

import pytest

from patchtrain.ingest import common
from patchtrain.ingest import trivy
from patchtrain.ingest import trivy_graph

_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)


def _package(package_id, relationship="indirect", depends=None):
    package = {"ID": package_id, "Relationship": relationship}
    if depends is not None:
        package["DependsOn"] = depends
    return package


def _parents(packages, package_id):
    graph = trivy_graph.read({"Packages": packages})
    return trivy_graph.direct_parents(graph, package_id)


_EXPRESS = [
    _package("root@1.0.0", "root", ["express@4.17.1"]),
    _package("express@4.17.1", "direct", ["body-parser@1.19.0", "qs@6.7.0"]),
    _package("body-parser@1.19.0", "indirect", ["qs@6.7.0"]),
    _package("qs@6.7.0"),
]


@pytest.mark.parametrize(
    ("package_id", "expected"),
    [
        ("qs@6.7.0", ("express@4.17.1",)),
        ("body-parser@1.19.0", ("express@4.17.1",)),
        # A direct package names no parent; nor does the root.
        ("express@4.17.1", ()),
        ("root@1.0.0", ()),
        ("missing@1.0.0", ()),
        (None, ()),
        (7, ()),
    ],
)
def test_the_direct_parents_are_named(package_id, expected):
    assert _parents(_EXPRESS, package_id) == expected


def test_every_direct_parent_is_named_sorted():
    packages = [
        _package("b@1", "direct", ["x@1"]),
        _package("a@1", "direct", ["m@1"]),
        _package("m@1", "indirect", ["x@1"]),
        _package("x@1"),
    ]
    assert _parents(packages, "x@1") == ("a@1", "b@1")


def test_the_walk_passes_unknown_and_stops_at_root_and_workspace():
    packages = [
        _package("app@1", "root", ["x@1"]),
        _package("ws@1", "workspace", ["x@1"]),
        _package("d@1", "direct", ["u@1"]),
        _package("u@1", "unknown", ["x@1"]),
        _package("x@1"),
    ]
    assert _parents(packages, "x@1") == ("d@1",)


def test_a_missing_relationship_reads_as_unknown():
    packages = [
        _package("d@1", "direct", ["u@1"]),
        {"ID": "u@1", "DependsOn": ["x@1"]},
        _package("x@1"),
    ]
    assert _parents(packages, "x@1") == ("d@1",)


def test_a_cycle_ends_the_walk():
    packages = [
        _package("d@1", "direct", ["a@1"]),
        _package("a@1", "indirect", ["b@1"]),
        _package("b@1", "indirect", ["a@1", "b@1"]),
    ]
    assert _parents(packages, "b@1") == ("d@1",)


def test_a_cycle_with_no_direct_package_names_none():
    packages = [
        _package("a@1", "indirect", ["b@1"]),
        _package("b@1", "indirect", ["a@1"]),
    ]
    assert not _parents(packages, "a@1")


def test_the_parents_are_capped():
    count = trivy_graph.MAX_PARENTS + 5
    packages = [
        _package(f"d{n:02d}@1", "direct", ["x@1"]) for n in range(count)
    ] + [_package("x@1")]
    parents = _parents(packages, "x@1")
    assert parents == tuple(
        f"d{n:02d}@1" for n in range(trivy_graph.MAX_PARENTS)
    )


def test_an_unknown_relationship_drops_the_graph():
    packages = [*_EXPRESS, _package("z@1", "sibling")]
    assert trivy_graph.read({"Packages": packages}) is trivy_graph.UNREADABLE
    assert not _parents(packages, "qs@6.7.0")


@pytest.mark.parametrize(
    "packages",
    [
        [],
        [{"ID": "a@1", "DependsOn": ["b@1"]}, {"ID": "b@1"}],
    ],
    ids=["no-packages", "no-relationship"],
)
def test_a_result_without_a_graph_gives_none(packages):
    assert trivy_graph.read({"Packages": packages}) is None
    assert trivy_graph.read({}) is None


@pytest.mark.parametrize(
    "bad_id", ["", " a@1", "a@1\n", "a b@1", "x" * 400, 5, None, ["a@1"]]
)
def test_an_unreadable_id_is_skipped(bad_id):
    packages = [
        _package("d@1", "direct", [bad_id, "x@1"]),
        _package(bad_id, "direct", ["x@1"]),
        _package("x@1"),
    ]
    assert _parents(packages, "x@1") == ("d@1",)


def test_non_object_packages_are_skipped():
    assert _parents(["text", 1, None, *_EXPRESS], "qs@6.7.0") == (
        "express@4.17.1",
    )


def test_a_depends_on_that_is_not_a_list_refuses_the_file():
    secret = "private-lib@9.9.9"
    packages = [_package("d@1", "direct", secret)]
    with pytest.raises(common.ScanParseError) as error:
        trivy_graph.read({"Packages": packages})
    assert str(error.value) == "a package's DependsOn is not a list"
    assert secret not in str(error.value)


def test_packages_that_are_not_a_list_refuse_the_file():
    with pytest.raises(common.ScanParseError) as error:
        trivy_graph.read({"Packages": {"ID": "a@1"}})
    assert str(error.value) == "a result's Packages is not a list"


def test_too_many_edges_refuse_the_file(monkeypatch):
    monkeypatch.setattr(trivy_graph, "MAX_EDGES", 3)
    with pytest.raises(common.ScanParseError) as error:
        trivy_graph.read({"Packages": _EXPRESS})
    assert str(error.value) == "a result has more than 3 dependency edges"


def test_too_many_packages_refuse_the_file(monkeypatch):
    monkeypatch.setattr(trivy_graph, "MAX_PACKAGES", 3)
    with pytest.raises(common.ScanParseError) as error:
        trivy_graph.read({"Packages": _EXPRESS})
    assert str(error.value) == "a result has more than 3 packages"


# --- through the Trivy parser ----------------------------------------------


def _vulnerability(name, version, advisory="CVE-2099-58001"):
    return {
        "VulnerabilityID": advisory,
        "PkgID": f"{name}@{version}",
        "PkgName": name,
        "InstalledVersion": version,
        "Severity": "HIGH",
    }


def _result(target, packages, vulnerabilities, result_class="lang-pkgs"):
    return {
        "Target": target,
        "Class": result_class,
        "Type": "npm",
        "Packages": packages,
        "Vulnerabilities": vulnerabilities,
    }


def _parse(*results):
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example.test/team/app:1",
        "ArtifactType": "container_image",
        "Results": list(results),
    }
    scan = trivy.parse(
        io.BytesIO(json.dumps(report).encode()), observed_at=_NOW
    )
    return {f.package_name: f.direct_parents for f in scan.findings}


def test_a_trivy_finding_carries_its_direct_parents():
    found = _parse(
        _result(
            "package-lock.json",
            _EXPRESS,
            [
                _vulnerability("qs", "6.7.0"),
                _vulnerability("express", "4.17.1"),
            ],
        )
    )
    assert found == {"qs": ("express@4.17.1",), "express": ()}


def test_one_package_in_two_targets_names_the_parents_of_both():
    other = [
        _package("koa@2.0.0", "direct", ["qs@6.7.0"]),
        _package("qs@6.7.0"),
    ]
    found = _parse(
        _result(
            "a/package-lock.json", _EXPRESS, [_vulnerability("qs", "6.7.0")]
        ),
        _result("b/package-lock.json", other, [_vulnerability("qs", "6.7.0")]),
    )
    assert found == {"qs": ("express@4.17.1", "koa@2.0.0")}


def test_a_report_without_packages_names_no_parent():
    found = _parse(
        _result("package-lock.json", [], [_vulnerability("qs", "6.7.0")])
    )
    assert found == {"qs": ()}


@pytest.mark.parametrize("relationship", [["indirect"], {}, {"a": 1}, 1, None])
def test_a_relationship_that_is_not_text_drops_the_graph(relationship):
    packages = [*_EXPRESS, {"ID": "z@1", "Relationship": relationship}]
    assert trivy_graph.read({"Packages": packages}) is trivy_graph.UNREADABLE


def test_the_walk_is_kept_per_package():
    graph = trivy_graph.read({"Packages": _EXPRESS})
    first = trivy_graph.direct_parents(graph, "qs@6.7.0")
    graph.pulled_by.clear()
    assert trivy_graph.direct_parents(graph, "qs@6.7.0") == first
    assert first == ("express@4.17.1",)


def _scan(*results):
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example.test/team/app:1",
        "ArtifactType": "container_image",
        "Results": list(results),
    }
    return trivy.parse(
        io.BytesIO(json.dumps(report).encode()), observed_at=_NOW
    )


def test_language_results_without_a_graph_are_counted():
    scan = _scan(
        _result("a/package-lock.json", [], [_vulnerability("qs", "6.7.0")]),
        _result(
            "b/package-lock.json", _EXPRESS, [_vulnerability("qs", "6.7.0")]
        ),
        # No vulnerabilities, or an OS result: nothing to name.
        _result("c/package-lock.json", [], []),
        _result("d", [], [_vulnerability("zlib", "1.2.13")], "os-pkgs"),
    )
    assert (scan.graphless_results, scan.unreadable_graphs) == (1, 0)


def test_an_unreadable_graph_is_counted_apart_from_a_missing_one():
    # A graph Trivy wrote but this tool cannot read is not
    # "run Trivy with --list-all-pkgs".
    odd = [*_EXPRESS, _package("z@1", "sibling")]
    scan = _scan(
        _result("a/package-lock.json", odd, [_vulnerability("qs", "6.7.0")]),
        _result("b/package-lock.json", odd, []),
        _result("c/package-lock.json", [], [_vulnerability("qs", "6.7.0")]),
    )
    assert (scan.graphless_results, scan.unreadable_graphs) == (1, 1)
    assert all(f.direct_parents == () for f in scan.findings)


def test_an_earlier_answer_is_used_whole_not_capped():
    count = trivy_graph.MAX_PARENTS + 2
    packages = [
        *(_package(f"d{n:02d}@1", "direct", ["m@1"]) for n in range(count)),
        _package("a@1", "direct", ["x@1"]),
        _package("m@1", "indirect", ["x@1"]),
        _package("x@1"),
    ]
    graph = trivy_graph.read({"Packages": packages})
    assert len(trivy_graph.direct_parents(graph, "m@1")) == 10
    assert trivy_graph.direct_parents(graph, "x@1") == (
        "a@1",
        *(f"d{n:02d}@1" for n in range(trivy_graph.MAX_PARENTS - 1)),
    )
    assert len(graph.found["x@1"]) == count + 1


def test_an_answer_inside_a_cycle_is_whole():
    packages = [
        _package("d@1", "direct", ["a@1"]),
        _package("e@1", "direct", ["b@1"]),
        _package("a@1", "indirect", ["b@1"]),
        _package("b@1", "indirect", ["a@1"]),
    ]
    graph = trivy_graph.read({"Packages": packages})
    assert trivy_graph.direct_parents(graph, "b@1") == ("d@1", "e@1")
    assert trivy_graph.direct_parents(graph, "a@1") == ("d@1", "e@1")


@pytest.mark.parametrize(
    ("parent", "shown"),
    [
        # Trivy's Maven PkgID suffix is cut, and the version
        # joined with @ as the lockfile reader writes it.
        ("org.example:web:5.3.20::1a2b3c4d", "org.example:web@5.3.20"),
        ("org.example:web:5.3.20", "org.example:web@5.3.20"),
        ("express@4.17.1", "express@4.17.1"),
        ("@scope/pkg@1.0.0", "@scope/pkg@1.0.0"),
        ("github.com/a/b@v1.2.0", "github.com/a/b@v1.2.0"),
        # Not Trivy's form: left as it is.
        ("org.example:web:5.3.20::NOTHEX", "org.example:web:5.3.20::NOTHEX"),
        ("a::1::2", "a::1::2"),
        ("a:b:c:d", "a:b:c:d"),
    ],
)
def test_a_parent_id_is_written_as_name_at_version(parent, shown):
    assert trivy_graph.shown_id(parent) == shown


def test_maven_parents_drop_trivy_s_suffix():
    packages = [
        _package(
            "org.example:web:5.3.20::1a2b3c4d",
            "direct",
            ["org.example:core:5.3.20::99aa"],
        ),
        _package(
            "org.example:other:1.0::77",
            "direct",
            ["org.example:core:5.3.20::99aa"],
        ),
        _package("org.example:core:5.3.20::99aa"),
    ]
    assert _parents(packages, "org.example:core:5.3.20::99aa") == (
        "org.example:other@1.0",
        "org.example:web@5.3.20",
    )
