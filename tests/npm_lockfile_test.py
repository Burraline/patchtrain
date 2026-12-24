"""Tests for npm lockfile graphs (V4-D32, V4-D33)."""

# pylint: disable=missing-function-docstring

import datetime
import json

import pytest

from patchtrain.ingest import lockfiles
from patchtrain.ingest import trivy_graph
from patchtrain.services import errors
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db
from patchtrain.store import repository

_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_LOCK = {
    "name": "app",
    "lockfileVersion": 3,
    "packages": {
        "": {
            "name": "app",
            "version": "1.0.0",
            "dependencies": {"express": "^4.17.1", "ui": "*"},
            "devDependencies": {"jest": "^29.0.0"},
        },
        "node_modules/express": {
            "version": "4.17.1",
            "dependencies": {"body-parser": "1.19.0", "qs": "6.7.0"},
        },
        "node_modules/body-parser": {
            "version": "1.19.0",
            "dependencies": {"qs": "6.5.0"},
        },
        # body-parser's own older qs, as npm nests a conflicting version.
        "node_modules/body-parser/node_modules/qs": {"version": "6.5.0"},
        "node_modules/qs": {"version": "6.7.0"},
        "node_modules/jest": {
            "version": "29.0.0",
            "dev": True,
            "dependencies": {"qs": "6.7.0"},
        },
        "node_modules/ui": {"resolved": "packages/ui", "link": True},
        "packages/ui": {
            "name": "ui",
            "version": "0.1.0",
            "dependencies": {"@s/kit": "1.0.0"},
        },
        "node_modules/@s/kit": {
            "version": "1.0.0",
            "peerDependencies": {"qs": "*"},
        },
        "node_modules/bad name": {"version": "1.0.0"},
    },
}


def _read(document=None):
    data = json.dumps(_LOCK if document is None else document).encode()
    return lockfiles.parse(lockfiles.NPM, data)


def test_the_graph_follows_node_resolution():
    read = _read()
    assert read.relationships == {
        "app@1.0.0": "root",
        "express@4.17.1": "direct",
        "jest@29.0.0": "direct",
        "body-parser@1.19.0": "indirect",
        "qs@6.5.0": "indirect",
        "qs@6.7.0": "indirect",
        "ui@0.1.0": "workspace",
        "@s/kit@1.0.0": "direct",
    }
    assert read.pulled_by == {
        "express@4.17.1": frozenset({"app@1.0.0"}),
        "jest@29.0.0": frozenset({"app@1.0.0"}),
        "body-parser@1.19.0": frozenset({"express@4.17.1"}),
        "qs@6.5.0": frozenset({"body-parser@1.19.0"}),
        "qs@6.7.0": frozenset(
            {"express@4.17.1", "jest@29.0.0", "@s/kit@1.0.0"}
        ),
        "@s/kit@1.0.0": frozenset({"ui@0.1.0"}),
    }
    assert read.dev == frozenset({"jest@29.0.0"})
    assert read.skipped == 2  # The link and the bad name.
    graph = lockfiles.graph([read])
    assert trivy_graph.direct_parents(graph, "qs@6.5.0") == ("express@4.17.1",)
    assert trivy_graph.direct_parents(graph, "qs@6.7.0") == (
        "@s/kit@1.0.0",
        "express@4.17.1",
        "jest@29.0.0",
    )


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"not json", "the lockfile is not valid JSON"),
        (b'{"lockfileVersion": 1, "dependencies": {}}', "version 2 or 3"),
        (b'{"lockfileVersion": 3, "packages": {}}', "has no packages"),
        (b"[]", "version 2 or 3"),
    ],
)
def test_a_bad_lockfile_is_refused_without_echo(data, message):
    with pytest.raises(lockfiles.LockfileError, match=message):
        lockfiles.parse(lockfiles.NPM, data)


def test_only_npm_lockfiles_are_read():
    assert lockfiles.kind_of("npm-shrinkwrap.json") == lockfiles.NPM
    with pytest.raises(lockfiles.LockfileError, match="not a lockfile"):
        lockfiles.kind_of("yarn.lock")
    assert lockfiles.kind_of("uv.lock") == lockfiles.UV


def _trivy(tmp_path, name, graph):
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "/srv/app",
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Packages": graph,
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2099-0001",
                        "PkgID": "qs@6.5.0",
                        "PkgName": "qs",
                        "InstalledVersion": "6.5.0",
                        "FixedVersion": "6.14.1",
                        "Severity": "HIGH",
                    }
                ],
            }
        ],
    }
    path = tmp_path / name
    path.write_text(json.dumps(report))
    return path


def test_the_lockfile_names_parents_now_and_in_later_scans(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps(_LOCK))
    # The scan's own graph says webpack; the lockfile wins.
    scan_graph = [
        {"ID": "app@1.0.0", "Relationship": "root", "DependsOn": ["w@1.0.0"]},
        {"ID": "w@1.0.0", "Relationship": "direct", "DependsOn": ["qs@6.5.0"]},
        {"ID": "qs@6.5.0", "Relationship": "indirect"},
    ]
    result = ingest_service.ingest_file(
        con,
        _trivy(tmp_path, "one.json", scan_graph),
        now=_NOW,
        lockfiles=ingest_service.read_lockfiles([lock]),
    )
    assert result.lockfile_matched == (1, 1)
    (stored,) = repository.latest_findings(con)
    assert stored.finding.direct_parents == ("express@4.17.1",)
    assert stored.finding.dependents == ("body-parser@1.19.0",)
    # A later scan without --lockfile still uses the stored graph.
    later = ingest_service.ingest_file(
        con, _trivy(tmp_path, "two.json", []), now=_NOW
    )
    assert later.lockfile_matched == (1, 1)
    (stored,) = repository.latest_findings(con)
    assert stored.finding.direct_parents == ("express@4.17.1",)


def test_a_bad_lockfile_names_only_the_file(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text('{"secret": "do not echo"')
    with pytest.raises(errors.UserError) as raised:
        ingest_service.read_lockfiles([lock])
    assert str(raised.value) == (
        "package-lock.json: the lockfile is not valid JSON"
    )
    missing = tmp_path / "gone" / "package-lock.json"
    with pytest.raises(errors.UserError, match="cannot read package-lock.json"):
        ingest_service.read_lockfiles([missing])


def _private():
    """npm writes no name or version at the root of a private app."""
    packages = dict(_LOCK["packages"])
    packages[""] = {
        k: v for k, v in packages[""].items() if k not in ("name", "version")
    }
    packages["packages/ui"] = {
        k: v for k, v in packages["packages/ui"].items() if k != "version"
    }
    return {"lockfileVersion": 3, "packages": packages}


def test_a_root_and_workspace_with_no_name_or_version_are_kept():
    read = _read(_private())
    assert read.relationships["(project)"] == "root"
    assert read.relationships["(workspace:packages/ui)"] == "workspace"
    assert read.relationships["express@4.17.1"] == "direct"
    assert read.relationships["@s/kit@1.0.0"] == "direct"
    assert read.skipped == 2  # Still only the link and the bad name.
    graph = lockfiles.graph([read])
    assert trivy_graph.direct_parents(graph, "qs@6.5.0") == ("express@4.17.1",)


def test_a_private_app_lockfile_keeps_direct_parents(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps(_private()))
    ingest_service.ingest_file(
        con,
        _trivy(tmp_path, "one.json", []),
        now=_NOW,
        lockfiles=ingest_service.read_lockfiles([lock]),
    )
    (stored,) = repository.latest_findings(con)
    assert stored.finding.direct_parents == ("express@4.17.1",)


def test_an_untraced_package_keeps_the_scans_parents(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    # The lockfile lists qs 6.5.0 but nothing that depends on it.
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"w": "1.0.0"}},
                    "node_modules/w": {"version": "1.0.0"},
                    "node_modules/qs": {"version": "6.5.0"},
                },
            }
        )
    )
    scan_graph = [
        {"ID": "app@1.0.0", "Relationship": "root", "DependsOn": ["w@1.0.0"]},
        {"ID": "w@1.0.0", "Relationship": "direct", "DependsOn": ["qs@6.5.0"]},
        {"ID": "qs@6.5.0", "Relationship": "indirect"},
    ]
    result = ingest_service.ingest_file(
        con,
        _trivy(tmp_path, "one.json", scan_graph),
        now=_NOW,
        lockfiles=ingest_service.read_lockfiles([lock]),
    )
    assert result.lockfile_matched == (1, 1)
    (stored,) = repository.latest_findings(con)
    assert stored.finding.direct_parents == ("w@1.0.0",)


def _labels(con):
    return con.execute(
        "SELECT package_name, installed_version, dependency, dev_only,"
        " dev_parents FROM findings ORDER BY package_name"
    ).fetchall()


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        # Pulled in by express (main) and jest (dev): not dev-only, and
        # jest is named as the dev-only parent.
        ("qs", "6.7.0", ("indirect", False, "jest@29.0.0")),
        ("jest", "29.0.0", ("direct", True, None)),
        ("express", "4.17.1", ("direct", False, None)),
        # Not in the lockfile: no labels.
        ("left-pad", "1.0.0", (None, None, None)),
    ],
)
def test_the_lockfile_labels_each_finding(tmp_path, name, version, expected):
    con = db.connect(tmp_path / "t.duckdb")
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps(_LOCK))
    report = json.loads(_trivy(tmp_path, "one.json", []).read_text())
    (vuln,) = report["Results"][0]["Vulnerabilities"]
    vuln.update(
        PkgID=f"{name}@{version}", PkgName=name, InstalledVersion=version
    )
    path = tmp_path / "one.json"
    path.write_text(json.dumps(report))
    ingest_service.ingest_file(
        con, path, now=_NOW, lockfiles=ingest_service.read_lockfiles([lock])
    )
    assert _labels(con) == [(name, version, *expected)]


def test_a_scan_with_no_lockfile_has_no_labels(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(con, _trivy(tmp_path, "one.json", []), now=_NOW)
    assert _labels(con) == [("qs", "6.5.0", None, None, None)]
