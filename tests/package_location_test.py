"""Where a scanner found each package (V4-D81). Synthetic reports only."""

import datetime
import io
import json
import uuid

import plan_doc
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import trivy
from patchtrain.policy import upgrade_plan
from patchtrain.store import db
from patchtrain.store import locations
from patchtrain.store import repository

_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_L = records.PackageLocation
_RUN = records.EvaluationRun(
    run_id="run-plan",
    started_at=_NOW,
    rule_version="r1",
    fleet_rules_hash="none",
    included_scan_ids=("scan-1",),
    feed_snapshot_ids=(),
)


def _vulnerability(name="setuptools", version="70.3.0", **extra):
    return {
        "VulnerabilityID": "CVE-2099-0001",
        "PkgName": name,
        "InstalledVersion": version,
        "FixedVersion": "78.1.1",
        "Severity": "HIGH",
        **extra,
    }


def _scan(*results):
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example.test/team/app:1",
        "ArtifactType": "container_image",
        "Results": [
            {"Class": "lang-pkgs", "Type": kind, **result}
            for kind, result in results
        ],
    }
    return trivy.parse(
        io.BytesIO(json.dumps(report).encode()), observed_at=_NOW
    )


def test_a_program_is_found_at_its_target():
    (finding,) = _scan(
        (
            "gobinary",
            {
                "Target": "usr/local/bin/tool",
                "Vulnerabilities": [
                    _vulnerability("golang.org/x/net", "v0.30.0")
                ],
            },
        )
    ).findings

    assert finding.locations == (_L("usr/local/bin/tool", "", "gobinary"),)


def test_a_package_keeps_its_own_path():
    path = "usr/lib/python3/site-packages/pip/_vendor/setuptools"

    (finding,) = _scan(
        (
            "python-pkg",
            {
                "Target": "Python",
                "Vulnerabilities": [_vulnerability(PkgPath=path)],
            },
        )
    ).findings

    assert finding.locations == (_L("Python", path, "python-pkg"),)


def test_one_package_in_two_targets_keeps_both_places_sorted():
    (finding,) = _scan(
        (
            "gobinary",
            {
                "Target": "usr/local/bin/b",
                "Vulnerabilities": [_vulnerability("golang.org/x/net", "v1")],
            },
        ),
        (
            "gobinary",
            {
                "Target": "usr/local/bin/a",
                "Vulnerabilities": [_vulnerability("golang.org/x/net", "v1")],
            },
        ),
    ).findings

    assert finding.locations == (
        _L("usr/local/bin/a", "", "gobinary"),
        _L("usr/local/bin/b", "", "gobinary"),
    )


def test_at_most_eight_places_are_kept(monkeypatch):
    monkeypatch.setattr(records, "MAX_LOCATIONS", 2)
    results = [
        (
            "gobinary",
            {
                "Target": f"bin/{n}",
                "Vulnerabilities": [_vulnerability("golang.org/x/net", "v1")],
            },
        )
        for n in (3, 1, 2)
    ]

    (finding,) = _scan(*results).findings

    assert finding.locations == (
        _L("bin/1", "", "gobinary"),
        _L("bin/2", "", "gobinary"),
    )


@pytest.mark.parametrize(
    "target, extra, expected",
    [
        (None, {"PkgPath": "a/b"}, ()),
        ("x" * 513, {}, ()),
        ("Python", {"PkgPath": "a\nb"}, (_L("Python", "", "python-pkg"),)),
        ("Python", {"PkgPath": "p" * 513}, (_L("Python", "", "python-pkg"),)),
        ("Python", {"PkgPath": 7}, (_L("Python", "", "python-pkg"),)),
        ("x" * 512, {}, (_L("x" * 512, "", "python-pkg"),)),
    ],
    ids=[
        "no target",
        "target too long",
        "path unprintable",
        "path too long",
        "path not text",
        "longest target",
    ],
)
def test_an_unreadable_place_is_dropped_not_cut(target, extra, expected):
    result = {"Vulnerabilities": [_vulnerability(**extra)]}
    if target is not None:
        result["Target"] = target

    (finding,) = _scan(("python-pkg", result)).findings

    assert finding.locations == expected


def test_the_places_are_stored_and_read_back(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    path = "usr/lib/python3/site-packages/pip/_vendor/setuptools"
    scan = _scan(
        (
            "python-pkg",
            {
                "Target": "Python",
                "Vulnerabilities": [_vulnerability(PkgPath=path)],
            },
        )
    )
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

    assert stored.finding.locations == (_L("Python", path, "python-pkg"),)


@pytest.mark.parametrize(
    "stored, expected",
    [
        (None, ()),
        ("", ()),
        (
            '[["Python", "a/b", "pip"], ["bin/x", "", ""]]',
            (_L("Python", "a/b", "pip"), _L("bin/x", "", "")),
        ),
    ],
)
def test_the_stored_form_reads_back(stored, expected):
    assert locations.from_json(stored) == expected
    assert locations.from_json(locations.to_json(expected)) == expected


def _row(places, advisory="CVE-2099-1"):
    return records.ReportRow(
        finding_id=uuid.uuid5(uuid.NAMESPACE_URL, advisory),
        priority_tier=enums.PriorityTier.ACT_SOON,
        priority_rule=6,
        advisory_id=advisory,
        title=None,
        asset_id="a",
        package_key="setuptools",
        kev=False,
        epss=None,
        cvss=None,
        installed_version="70.3.0",
        package_target="78.1.1",
        package_ecosystem=enums.PackageEcosystem.PYPI,
        locations=places,
    )


def test_the_plan_and_brief_say_where_the_package_is():
    path = "usr/lib/python3/site-packages/pip/_vendor/setuptools"
    rows = [
        _row((_L("Python", path),)),
        _row((_L("bin/tool", ""), _L("Python", path)), "CVE-2099-2"),
    ]
    plan = plan_doc.document(_RUN, [plan_doc.asset_plan("a", "a", rows)])

    (package,) = plan["assets"][0]["packages"]
    plan_doc.validate(plan)
    lines = plan_doc.brief_body(plan).splitlines()

    assert package["locations"] == [
        {"target": "Python", "path": path, "type": ""},
        {"target": "bin/tool", "path": "", "type": ""},
    ]
    assert lines[-1] == (
        "- `setuptools` (pypi): 70.3.0 -> 78.1.1. Clears CVE-2099-1;"
        f" CVE-2099-2. In `{path}`, `bin/tool`."
    )


def test_the_brief_keeps_the_end_of_a_long_path():
    path = "a/" * 150 + "pip/_vendor/setuptools/METADATA"
    plan = plan_doc.document(
        _RUN, [plan_doc.asset_plan("a", "a", [_row((_L("Python", path),))])]
    )

    line = plan_doc.brief_body(plan).splitlines()[-1]

    assert line.endswith(" In `..." + path[-197:] + "`.")
    assert path[-197:].endswith("pip/_vendor/setuptools/METADATA")


def test_a_package_with_no_place_says_nothing_of_one():
    plan = plan_doc.document(_RUN, [plan_doc.asset_plan("a", "a", [_row(())])])

    (package,) = plan["assets"][0]["packages"]

    assert package["locations"] == []
    assert " In `" not in plan_doc.brief_body(plan)


def test_a_location_is_given_as_target_and_path():
    assert upgrade_plan.location_json(_L("Python", "a/b", "pip")) == {
        "target": "Python",
        "path": "a/b",
        "type": "pip",
    }


def test_a_type_the_reader_does_not_know_is_left_empty():
    (finding,) = _scan(
        ("made-up", {"Target": "x", "Vulnerabilities": [_vulnerability()]})
    ).findings

    assert finding.locations == (_L("x", "", ""),)
