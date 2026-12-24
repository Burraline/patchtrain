"""Tests for uv, Poetry and go.mod graphs (V4-D34)."""

# pylint: disable=missing-function-docstring,use-implicit-booleaness-not-comparison

import datetime
import json

import pytest

from patchtrain.ingest import lockfiles
from patchtrain.ingest import trivy_graph
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_UV = b"""
version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "Requests" }]

[package.optional-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }, { name = "idna", version = "3.4" }]

[[package]]
name = "urllib3"
version = "1.26.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "idna"
version = "3.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "pluggy" }, { name = "urllib3" }]

[[package]]
name = "pluggy"
version = "1.4.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "bad name!"
version = "1"
"""


def test_uv_names_the_project_direct_packages_and_dev_only_ones():
    read = lockfiles.parse(lockfiles.UV, _UV)
    assert read.relationships == {
        "app@0.1.0": "root",
        "requests@2.31.0": "direct",
        "pytest@8.0.0": "direct",
        "urllib3@1.26.0": "indirect",
        "idna@3.4": "indirect",
        "idna@3.7": "indirect",
        "pluggy@1.4.0": "indirect",
    }
    assert read.dev == frozenset({"pytest@8.0.0", "pluggy@1.4.0"})
    assert read.skipped == 1
    graph = lockfiles.graph([read])
    assert trivy_graph.direct_parents(graph, "urllib3@1.26.0") == (
        "pytest@8.0.0",
        "requests@2.31.0",
    )
    assert trivy_graph.direct_parents(graph, "idna@3.4") == ("requests@2.31.0",)
    assert trivy_graph.dependents(graph, "idna@3.7") == ()


_POETRY = b"""
[[package]]
name = "Django"
version = "4.2.0"
groups = ["main"]

[package.dependencies]
sqlparse = ">=0.3.1"
asgiref = {version = ">=3.6.0,<4"}

[[package]]
name = "sqlparse"
version = "0.4.3"
groups = ["main"]

[[package]]
name = "asgiref"
version = "3.6.0"
category = "main"

[[package]]
name = "black"
version = "23.1.0"
groups = ["dev"]

[package.dependencies]
click = "*"

[[package]]
name = "click"
version = "8.1.3"
category = "dev"
"""
_PYPROJECT = b"""
[tool.poetry.dependencies]
python = "^3.11"
django = "^4.2"

[tool.poetry.group.dev.dependencies]
black = "*"
"""


def test_poetry_needs_pyproject_to_name_direct_parents():
    alone = lockfiles.parse(lockfiles.POETRY, _POETRY)
    assert set(alone.relationships.values()) == {"unknown"}
    assert alone.dev == frozenset({"black@23.1.0", "click@8.1.3"})
    graph = lockfiles.graph([alone])
    assert trivy_graph.direct_parents(graph, "sqlparse@0.4.3") == ()
    assert trivy_graph.dependents(graph, "sqlparse@0.4.3") == ("django@4.2.0",)
    project = lockfiles.parse(lockfiles.PYPROJECT, _PYPROJECT)
    assert project.project_names == frozenset({"django", "black"})
    graph = lockfiles.graph([alone, project])
    assert graph.relationships["django@4.2.0"] == "direct"
    assert trivy_graph.direct_parents(graph, "sqlparse@0.4.3") == (
        "django@4.2.0",
    )
    assert trivy_graph.direct_parents(graph, "click@8.1.3") == ("black@23.1.0",)


def test_pyproject_reads_pep_621_requirements():
    data = b"""
[project]
dependencies = ["Flask>=2", "requests[socks] ; python_version > '3'"]
[project.optional-dependencies]
test = ["pytest_cov"]
"""
    read = lockfiles.parse(lockfiles.PYPROJECT, data)
    assert read.project_names == frozenset({"flask", "requests", "pytest-cov"})


@pytest.mark.parametrize(
    "data",
    [
        b'tool = "x"',
        b"[tool]\npoetry = 1",
        b'[tool.poetry]\ngroup = "x"\ndependencies = []',
        b"project = 1",
    ],
)
def test_pyproject_with_odd_types_names_nothing(data):
    read = lockfiles.parse(lockfiles.PYPROJECT, data)
    assert read.project_names == frozenset()


_GO_MOD = b"""module example.com/app

go 1.22

require github.com/single/dep v1.0.0

require (
\tgolang.org/x/net v0.17.0
\tgolang.org/x/text v0.13.0 // indirect
\tnot a requirement line
)
"""


def test_go_mod_gives_direct_or_indirect_only():
    read = lockfiles.parse(lockfiles.GO_MOD, _GO_MOD)
    assert read.relationships == {
        "(project)": "root",
        "github.com/single/dep@v1.0.0": "direct",
        "golang.org/x/net@v0.17.0": "direct",
        "golang.org/x/text@v0.13.0": "indirect",
    }
    assert read.skipped == 1
    graph = lockfiles.graph([read])
    assert trivy_graph.direct_parents(graph, "golang.org/x/text@v0.13.0") == ()


@pytest.mark.parametrize(
    ("kind", "data", "message"),
    [
        (lockfiles.UV, b"not = [toml", "not valid TOML"),
        (lockfiles.UV, b"version = 1", "no package list"),
        (lockfiles.POETRY, b"\xff", "not valid TOML"),
        (lockfiles.GO_MOD, b"require x v1.0.0", "no module line"),
        (lockfiles.GO_MOD, b"\xff\xfe", "not valid UTF-8"),
    ],
)
def test_bad_files_are_refused_without_echo(kind, data, message):
    with pytest.raises(lockfiles.LockfileError, match=message):
        lockfiles.parse(kind, data)


_BOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {"component": {"bom-ref": "app", "name": "app"}},
    "components": [
        {
            "bom-ref": "boot",
            "purl": "pkg:maven/org.springframework.boot/spring-boot@3.1.0",
        },
        {
            "bom-ref": "core",
            "purl": "pkg:maven/org.springframework/spring-core@6.0.9?type=jar",
            "components": [
                {
                    "bom-ref": "jcl",
                    "purl": "pkg:maven/org.springframework/spring-jcl@6.0.9",
                }
            ],
        },
        {"bom-ref": "scoped", "purl": "pkg:npm/%40babel/core@7.22.0"},
        {"bom-ref": "py", "purl": "pkg:pypi/Jinja2@3.1.2"},
        {"bom-ref": "go", "purl": "pkg:golang/golang.org/x/net@v0.7.0"},
        {"bom-ref": "deb", "purl": "pkg:deb/debian/openssl@3.0.11"},
        {"bom-ref": "nopurl", "name": "thing"},
    ],
    "dependencies": [
        {"ref": "app", "dependsOn": ["boot", "scoped"]},
        {"ref": "boot", "dependsOn": ["core", "missing-ref"]},
        {"ref": "core", "dependsOn": ["jcl", "core", "app"]},
    ],
}


def _bom(document):
    return lockfiles.parse(lockfiles.CYCLONEDX, json.dumps(document).encode())


def test_cyclonedx_names_maven_parents_from_its_graph():
    read = _bom(_BOM)
    assert read.relationships == {
        "(project)": "root",
        "org.springframework.boot:spring-boot@3.1.0": "direct",
        "org.springframework:spring-core@6.0.9": "indirect",
        "org.springframework:spring-jcl@6.0.9": "indirect",
        "@babel/core@7.22.0": "direct",
        "jinja2@3.1.2": "indirect",
        "golang.org/x/net@v0.7.0": "indirect",
    }
    assert read.skipped == 2
    graph = lockfiles.graph([read])
    assert trivy_graph.direct_parents(
        graph, "org.springframework:spring-jcl@6.0.9"
    ) == ("org.springframework.boot:spring-boot@3.1.0",)
    assert trivy_graph.dependents(
        graph, "org.springframework:spring-jcl@6.0.9"
    ) == ("org.springframework:spring-core@6.0.9",)


def test_cyclonedx_1_7_is_read():
    assert _bom({**_BOM, "specVersion": "1.7"}) == _bom(_BOM)


def test_cyclonedx_without_a_root_names_dependents_only():
    document = {**_BOM, "metadata": {}}
    read = _bom(document)
    assert set(read.relationships.values()) == {"unknown"}
    assert trivy_graph.dependents(
        lockfiles.graph([read]), "org.springframework:spring-core@6.0.9"
    ) == ("org.springframework.boot:spring-boot@3.1.0",)


@pytest.mark.parametrize(
    "document",
    [
        {"bomFormat": "CycloneDX", "specVersion": "1.3"},
        {"bomFormat": "CycloneDX", "specVersion": "1.8"},
        {"bomFormat": "SPDX", "specVersion": "1.5"},
        [],
    ],
)
def test_cyclonedx_other_versions_and_formats_are_refused(document):
    with pytest.raises(lockfiles.LockfileError, match="1.4 to 1.7"):
        _bom(document)


def test_cyclonedx_file_names():
    assert lockfiles.kind_of("bom.json") == lockfiles.CYCLONEDX
    assert lockfiles.kind_of("app.cdx.json") == lockfiles.CYCLONEDX
    with pytest.raises(lockfiles.LockfileError):
        lockfiles.kind_of("sbom.spdx.json")


def test_cyclonedx_as_trivy_writes_it_puts_the_module_under_its_manifest():
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "top", "type": "application"}},
        "components": [
            {"bom-ref": "pom", "type": "application", "name": "pom.xml"},
            {"bom-ref": "demo", "purl": "pkg:maven/com.example/demo@1.0.0"},
            {
                "bom-ref": "mvc",
                "purl": "pkg:maven/org.springframework/spring-webmvc@5.3.20",
            },
            {
                "bom-ref": "core",
                "purl": "pkg:maven/org.springframework/spring-core@5.3.20",
            },
        ],
        "dependencies": [
            {"ref": "top", "dependsOn": ["pom"]},
            {"ref": "pom", "dependsOn": ["demo"]},
            {"ref": "demo", "dependsOn": ["mvc"]},
            {"ref": "mvc", "dependsOn": ["core"]},
        ],
    }
    read = _bom(document)
    assert read.relationships == {
        "(project)": "root",
        "com.example:demo@1.0.0": "root",
        "org.springframework:spring-webmvc@5.3.20": "direct",
        "org.springframework:spring-core@5.3.20": "indirect",
    }
    assert trivy_graph.direct_parents(
        lockfiles.graph([read]), "org.springframework:spring-core@5.3.20"
    ) == ("org.springframework:spring-webmvc@5.3.20",)


@pytest.mark.parametrize(
    ("module", "version", "expected"),
    [
        ("golang.org/x/text", "0.13.0", "indirect"),
        ("golang.org/x/net", "v0.17.0", "direct"),
    ],
)
def test_a_go_finding_shows_go_mods_label(tmp_path, module, version, expected):
    con = db.connect(tmp_path / "t.duckdb")
    mod = tmp_path / "go.mod"
    mod.write_bytes(_GO_MOD)
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "/srv/goapp",
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "go.mod",
                "Class": "lang-pkgs",
                "Type": "gomod",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2099-0002",
                        "PkgID": f"{module}@{version}",
                        "PkgName": module,
                        "InstalledVersion": version,
                        "FixedVersion": "0.99.0",
                        "Severity": "HIGH",
                    }
                ],
            }
        ],
    }
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(report))
    ingest_service.ingest_file(
        con,
        path,
        now=datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC),
        lockfiles=ingest_service.read_lockfiles([mod]),
    )
    assert con.execute(
        "SELECT dependency, dev_only, dev_parents FROM findings"
    ).fetchall() == [(expected, False, None)]
