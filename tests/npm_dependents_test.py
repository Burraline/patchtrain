"""Tests for the dependents' npm peer warning."""

import datetime
import io
import json

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import trivy
from patchtrain.ingest import trivy_graph
from patchtrain.policy import lifecycle
from patchtrain.policy import npm_range
from patchtrain.policy import upgrade_warnings
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import repository

_NPM = enums.PackageEcosystem.NPM
_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)


# --- reading a range -------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "version", "expected"),
    [
        ("^4.0.0", "4.2.1", True),
        ("^4.0.0", "5.0.0", False),
        ("^4.0.0", "3.9.9", False),
        ("^4", "4.99.0", True),
        ("^4.1", "4.0.9", False),
        ("^0.2.3", "0.2.9", True),
        ("^0.2.3", "0.3.0", False),
        ("^0.0.3", "0.0.4", False),
        ("^0.0", "0.0.9", True),
        ("^0.0", "0.1.0", False),
        ("^0", "0.9.0", True),
        ("^0", "1.0.0", False),
        ("~1.2.3", "1.2.9", True),
        ("~1.2.3", "1.3.0", False),
        ("~1.2", "1.2.0", True),
        ("~1", "1.9.0", True),
        ("~1", "2.0.0", False),
        ("~>1.2", "1.3.0", False),
        ("4.x", "4.5.6", True),
        ("4.x", "5.0.0", False),
        ("4", "4.0.0", True),
        ("4.1.x", "4.2.0", False),
        ("4.1.2", "4.1.2", True),
        ("=4.1.2", "4.1.3", False),
        ("v4.1.2", "4.1.2", True),
        (">=4", "4.0.0", True),
        (">=4.1", "4.0.9", False),
        (">4", "4.9.9", False),
        (">4", "5.0.0", True),
        (">4.1", "4.2.0", True),
        (">4.1.2", "4.1.2", False),
        ("<5", "4.9.9", True),
        ("<5", "5.0.0", False),
        ("<=4", "4.9.9", True),
        ("<=4", "5.0.0", False),
        ("<=4.1", "4.1.9", True),
        ("<=4.1.2", "4.1.3", False),
        (">= 3.0.0 < 5", "4.0.0", True),
        (">=3 <5", "5.0.0", False),
        ("1.2.3 - 2.3.4", "2.3.4", True),
        ("1.2.3 - 2.3.4", "2.3.5", False),
        ("1.2 - 2", "2.9.0", True),
        ("1.2 - 2", "3.0.0", False),
        ("^3.0.0 || ^4.0.0", "4.1.0", True),
        ("^3.0.0 || ^4.0.0", "5.0.0", False),
        ("^4.0.0 ||   ^5.0.0-next.1", "5.0.0", None),
        ("*", "99.0.0", True),
        ("x", "1.0.0", True),
        ("", "1.0.0", True),
        (">*", "1.0.0", False),
        ("<*", "1.0.0", False),
        ("^*", "1.0.0", True),
        ("^5.0.0-rc.1", "5.0.0", None),
        ("workspace:*", "1.0.0", None),
        ("npm:other@^1", "1.0.0", None),
        ("https://example.test/x.tgz", "1.0.0", None),
        ("^4.0.0", "5.0.0-rc.1", None),
        ("^4.0.0", "5.0", None),
        ("^4.0.0", None, None),
        (None, "1.0.0", None),
        ("^" + "4" * 300, "1.0.0", None),
        ("^4.0.0\n", "4.0.0", None),
        ("^４", "4.0.0", None),
        ("^01.0.0", "1.0.0", None),
    ],
)
def test_ranges_are_read_as_npm_reads_them(text, version, expected):
    assert npm_range.satisfies(text, version) is expected


# --- the dependents of a package in the graph -------------------------------


def _graph():
    return trivy_graph.read(
        {
            "Packages": [
                {
                    "ID": "app@1.0.0",
                    "Relationship": "root",
                    "DependsOn": ["svelte@4.2.0", "plugin@2.4.0"],
                },
                {
                    "ID": "plugin@2.4.0",
                    "Relationship": "direct",
                    "DependsOn": ["svelte@4.2.0"],
                },
                {
                    "ID": "@s/kit@1.0.0",
                    "Relationship": "indirect",
                    "DependsOn": ["svelte@4.2.0"],
                },
                {"ID": "svelte@4.2.0", "Relationship": "direct"},
            ]
        }
    )


def test_the_dependents_are_named_without_the_project():
    assert trivy_graph.dependents(_graph(), "svelte@4.2.0") == (
        "@s/kit@1.0.0",
        "plugin@2.4.0",
    )
    assert not trivy_graph.dependents(_graph(), "plugin@2.4.0")
    assert not trivy_graph.dependents(None, "svelte@4.2.0")
    assert not trivy_graph.dependents(_graph(), None)
    assert not trivy_graph.dependents(_graph(), "missing@1.0.0")


def test_the_dependents_are_capped(monkeypatch):
    monkeypatch.setattr(trivy_graph, "MAX_DEPENDENTS", 1)
    assert trivy_graph.dependents(_graph(), "svelte@4.2.0") == ("@s/kit@1.0.0",)


def _report(target_packages):
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example.test/team/app:1",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": target,
                "Class": "lang-pkgs",
                "Type": "npm",
                "Packages": packages,
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "GHSA-aaaa-bbbb-cccc",
                        "PkgID": "svelte@4.2.0",
                        "PkgName": "svelte",
                        "InstalledVersion": "4.2.0",
                        "FixedVersion": "5.1.0",
                        "Severity": "HIGH",
                    }
                ],
            }
            for target, packages in target_packages
        ],
    }
    return trivy.parse(
        io.BytesIO(json.dumps(report).encode()), observed_at=_NOW
    )


def _packages(dependent):
    return [
        {"ID": "app@1.0.0", "Relationship": "root", "DependsOn": [dependent]},
        {
            "ID": dependent,
            "Relationship": "direct",
            "DependsOn": ["svelte@4.2.0"],
        },
        {"ID": "svelte@4.2.0", "Relationship": "indirect"},
    ]


def test_a_finding_keeps_the_dependents_of_every_target():
    scan = _report(
        [
            ("a/package-lock.json", _packages("plugin@2.4.0")),
            ("b/package-lock.json", _packages("@s/kit@1.0.0")),
        ]
    )
    (finding,) = scan.findings
    assert finding.dependents == ("@s/kit@1.0.0", "plugin@2.4.0")


def test_the_dependents_are_stored_and_read_back(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    scan = _report([("package-lock.json", _packages("plugin@2.4.0"))])
    repository.save_scan(
        con,
        records.ScanRecord(
            scan_id="scan-1",
            source_format=enums.SourceFormat.TRIVY_JSON,
            source_filename="report.json",
            scan_policy_name=None,
            ingested_at=_NOW,
            asset_count=1,
            finding_count=1,
        ),
        scan,
    )
    (stored,) = repository.latest_findings(con)
    assert stored.finding.dependents == ("plugin@2.4.0",)
    # Evaluation reads the direct parents too, for parent bumps (V4-D11).
    assert stored.finding.direct_parents == ("plugin@2.4.0",)
    # The registry is asked for the dependent, and the exclusion list
    # keeps a name back from that too.
    names = feed_service._registry_names  # pylint: disable=protected-access
    assert names(con)[0][_NPM] == {"svelte", "plugin"}
    assert names(con, ("plugin",))[0][_NPM] == {"svelte"}
    # Its ranges, and its dependent's (a chain's middle, V4-D33), are kept.
    assert names(con)[3] == {"svelte", "plugin"}


@pytest.mark.parametrize(
    ("package_id", "name"),
    [
        ("plugin@2.4.0", "plugin"),
        ("@s/kit@1.0.0", "@s/kit"),
        ("plugin", "plugin"),
        ("@s/kit", "@s/kit"),
    ],
)
def test_the_name_is_read_from_a_package_id(package_id, name):
    assert feed_service.package_name(package_id) == name


# --- the warning -------------------------------------------------------------


def test_a_dependent_pinned_below_the_fix_is_named():
    assert upgrade_warnings.dependent_warnings(
        "svelte",
        "4.2.0",
        "5.1.0",
        [
            ("plugin@2.4.0", "^4.0.0"),
            ("@s/kit@1.0.0", "^4.0.0 || ^5.0.0"),
            ("old@1.0.0", "^3.0.0"),
            ("odd@1.0.0", "workspace:*"),
        ],
    ) == ("dependent plugin@2.4.0 peer svelte ^4.0.0 excludes 5.1.0",)


def test_the_dependent_warnings_are_capped_in_id_order():
    reasons = upgrade_warnings.dependent_warnings(
        "svelte",
        "4.2.0",
        "5.1.0",
        [(f"p{n}@1.0.0", "^4") for n in range(7, 0, -1)],
    )
    assert reasons == tuple(
        f"dependent p{n}@1.0.0 peer svelte ^4 excludes 5.1.0"
        for n in range(1, 6)
    )


def _facts(ecosystem=_NPM):
    return lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id=None,
        package="svelte",
        arch="",
        installed="4.2.0",
        os=records.AssetOs(),
    )


def _result():
    return lifecycle.Result(
        enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
        enums.LifecycleReason.OSV_FIX_LATER_MAJOR,
        ceiling_note="ceiling 4.2.19",
    )


def test_stage_1_adds_the_dependent_warning():
    found = lifecycle._with_dependents(  # pylint: disable=protected-access
        _result(),
        _facts(),
        "5.1.0",
        lifecycle.Osv(dependent_peers=(("plugin@2.4.0", "^4.0.0"),)),
    )
    reason = "dependent plugin@2.4.0 peer svelte ^4.0.0 excludes 5.1.0"
    assert found.upgrade_warnings == (reason,)
    assert found.ceiling_note == f"ceiling 4.2.19, warning: {reason}"
    assert found.state == enums.LifecycleState.MAJOR_UPGRADE_REQUIRED


@pytest.mark.parametrize(
    ("facts", "data"),
    [
        (
            _facts(enums.PackageEcosystem.PYPI),
            lifecycle.Osv(dependent_peers=(("plugin@2.4.0", "^4.0.0"),)),
        ),
        (_facts(), lifecycle.Osv()),
        (
            _facts(),
            lifecycle.Osv(dependent_peers=(("plugin@2.4.0", "^5.0.0"),)),
        ),
    ],
    ids=["not-npm", "no-dependents", "range-holds-the-fix"],
)
def test_stage_1_adds_no_dependent_warning_otherwise(facts, data):
    result = _result()
    assert (
        lifecycle._with_dependents(  # pylint: disable=protected-access
            result, facts, "5.1.0", data
        )
        == result
    )
