"""The OSV-Scanner adapter (spec rows GO-D1 to GO-D7).

Every report is synthetic (`example.test`, `CVE-2099-*`, `GHSA-test-*`).
Messages must never repeat what a file says.
"""

import datetime
import io
import json

import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.ingest import common
from patchtrain.ingest import osv_scanner
from patchtrain.ingest import scanners
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_NOW = datetime.datetime(2099, 1, 3, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_V = enums.SourceSeverity
_E = enums.PackageEcosystem


def _record(
    osv_id, name="example-lib", eco="npm", fixed=("1.0.1",), aliases=()
):
    return {
        "id": osv_id,
        "modified": "2099-01-01T00:00:00Z",
        "aliases": list(aliases),
        "affected": [
            {
                "package": {"ecosystem": eco, "name": name},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}]
                        + [{"fixed": f} for f in fixed],
                    }
                ],
            }
        ],
    }


def _package(
    name="example-lib",
    version="1.0.0",
    eco="npm",
    groups=None,
    records=None,
):
    return {
        "package": {"name": name, "version": version, "ecosystem": eco},
        "vulnerabilities": records
        if records is not None
        else [_record("GHSA-test-0001", name, eco, aliases=["CVE-2099-50001"])],
        "groups": groups
        if groups is not None
        else [
            {
                "ids": ["GHSA-test-0001"],
                "aliases": ["CVE-2099-50001", "GHSA-test-0001"],
                "max_severity": "7.5",
            }
        ],
    }


def _report(*packages, paths=("/src/example-app/package-lock.json",)):
    return {
        "results": [
            {
                "source": {"path": path, "type": "lockfile"},
                "packages": list(packages) if packages else [_package()],
            }
            for path in paths
        ]
    }


def _parse(report):
    return osv_scanner.parse(
        io.BytesIO(json.dumps(report).encode("utf-8")), observed_at=_NOW
    )


def _one(*packages):
    (finding,) = _parse(_report(*packages)).findings
    return finding


def test_a_report_is_one_asset_named_by_its_folder():
    parsed = _parse(_report())
    (asset,) = parsed.assets
    (finding,) = parsed.findings
    assert (
        asset.asset_id,
        asset.asset_type,
        finding.advisory_id,
        finding.cve_id,
        finding.raw_plugin_id,
        finding.scanner_fixed_ver,
        finding.source_facts.severity,
        finding.package_ecosystem,
        parsed.coverage,
    ) == (
        "repo:/src/example-app",
        enums.AssetType.REPO,
        "CVE-2099-50001",
        "CVE-2099-50001",
        "GHSA-test-0001",
        "1.0.1",
        _V.HIGH,
        _E.NPM,
        (osv_scanner.records.AssetCoverage("repo:/src/example-app", True),),
    )


def test_the_asset_is_the_deepest_folder_holding_every_lockfile():
    parsed = _parse(
        _report(
            paths=(
                "/src/example-app/web/package-lock.json",
                "/src/example-app/api/requirements.txt",
            )
        )
    )
    assert parsed.assets[0].asset_id == "repo:/src/example-app"


@pytest.mark.parametrize(
    "report, message",
    [
        ({"results": {}}, "not an OSV-Scanner report"),
        ([], "not an OSV-Scanner report"),
        ({"results": [{"packages": []}]}, "no source path"),
        ({"results": [{"source": {"path": "/x/a"}}]}, "no source path"),
        ({"results": []}, "names no scanned file"),
        (_report(paths=("app/package-lock.json",)), "not absolute"),
    ],
)
def test_a_file_that_cannot_be_read_is_refused(report, message):
    with pytest.raises(common.ScanParseError, match=message):
        _parse(report)


def test_files_that_share_no_folder_are_refused_without_their_paths():
    # /a and /b once gave repo:/, one asset for
    # unrelated projects.
    report = _report(paths=("/alpha-secret/x.lock", "/beta-secret/y.lock"))
    with pytest.raises(
        common.ScanParseError,
        match="share no folder; scan one project at a time",
    ) as caught:
        _parse(report)
    assert "secret" not in str(caught.value)


def test_a_path_is_normalised_before_the_folder_is_chosen():
    parsed = _parse(_report(paths=("/bench/../srv/app/package-lock.json",)))
    assert parsed.assets[0].asset_id == "repo:/srv/app"


# --- groups and the advisory (GO-D1, GO-D2) --------------------------------


def test_one_finding_per_group_not_per_record():
    package = _package(
        records=[
            _record("GHSA-test-0001", aliases=["CVE-2099-50001"]),
            _record("PYSEC-test-0001", aliases=["CVE-2099-50001"]),
            _record("GHSA-test-0002", fixed=("2.0.0",)),
        ],
        groups=[
            {
                "ids": ["GHSA-test-0001", "PYSEC-test-0001"],
                "aliases": ["CVE-2099-50001"],
                "max_severity": "9.8",
            },
            {"ids": ["GHSA-test-0002"], "aliases": [], "max_severity": ""},
        ],
    )
    findings = sorted(
        (
            f.advisory_id,
            f.cve_id,
            f.raw_plugin_id,
            f.scanner_fixed_ver,
            f.source_facts.severity,
        )
        for f in _parse(_report(package)).findings
    )
    assert findings == [
        (
            "CVE-2099-50001",
            "CVE-2099-50001",
            "GHSA-test-0001",
            "1.0.1",
            _V.CRITICAL,
        ),
        ("GHSA-test-0002", None, None, "2.0.0", None),
    ]


def test_a_group_with_two_cves_keeps_its_own_id():
    package = _package(
        groups=[
            {
                "ids": ["GHSA-test-0001"],
                "aliases": ["CVE-2099-50001", "CVE-2099-50002"],
            }
        ]
    )
    finding = _one(package)
    assert (finding.advisory_id, finding.cve_id, finding.raw_plugin_id) == (
        "GHSA-test-0001",
        None,
        None,
    )


def test_a_cve_record_needs_no_own_id():
    package = _package(
        records=[_record("CVE-2099-50003")],
        groups=[{"ids": ["CVE-2099-50003"], "aliases": []}],
    )
    finding = _one(package)
    assert (finding.advisory_id, finding.raw_plugin_id) == (
        "CVE-2099-50003",
        None,
    )


# --- the fix (GO-D4) and severity -------------------------------------------


@pytest.mark.parametrize(
    "fixed, expected",
    [
        (("1.0.1", "2.0.1", "1.0.1"), "1.0.1, 2.0.1"),
        ((), None),
        (("1,0",), None),
    ],
)
def test_the_fix_comes_from_the_embedded_records(fixed, expected):
    package = _package(records=[_record("GHSA-test-0001", fixed=fixed)])
    assert _one(package).scanner_fixed_ver == expected


def test_a_record_for_another_package_gives_no_fix():
    package = _package(records=[_record("GHSA-test-0001", name="other-lib")])
    assert _one(package).scanner_fixed_ver is None


def test_an_unreadable_record_gives_no_fix_but_keeps_the_finding():
    package = _package(records=[{"id": "GHSA-test-0001"}])
    finding = _one(package)
    assert (finding.advisory_id, finding.scanner_fixed_ver) == (
        "CVE-2099-50001",
        None,
    )


@pytest.mark.parametrize(
    "score, expected",
    [
        ("10.0", _V.CRITICAL),
        ("9.0", _V.CRITICAL),
        ("8.9", _V.HIGH),
        ("7.0", _V.HIGH),
        ("4.0", _V.MEDIUM),
        ("3.9", _V.LOW),
        ("0.1", _V.LOW),
        ("0", None),
        ("11", None),
        ("high", None),
        ("nan", None),
        (7.5, None),
    ],
)
def test_max_severity_is_read_as_a_band(score, expected):
    package = _package(
        groups=[
            {"ids": ["GHSA-test-0001"], "aliases": [], "max_severity": score}
        ]
    )
    assert _one(package).source_facts.severity == expected


# --- packages ---------------------------------------------------------------


@pytest.mark.parametrize(
    "eco, expected",
    [
        ("PyPI", _E.PYPI),
        ("npm", _E.NPM),
        ("Maven", _E.MAVEN),
        ("Go", _E.GO),
        ("crates.io", _E.CARGO),
    ],
)
def test_ecosystems_are_mapped(eco, expected):
    assert _one(_package(eco=eco)).package_ecosystem == expected


def test_an_unknown_ecosystem_is_a_product_and_counted():
    parsed = _parse(_report(_package(eco="Packagist")))
    assert (parsed.findings[0].package_ecosystem, parsed.unmapped_findings) == (
        _E.PRODUCT,
        1,
    )


def test_the_same_package_in_two_lockfiles_is_one_finding():
    parsed = _parse(
        _report(paths=("/src/a/package-lock.json", "/src/b/yarn.lock"))
    )
    assert (len(parsed.findings), parsed.assets[0].asset_id) == (1, "repo:/src")


def test_two_versions_of_a_package_get_slots():
    parsed = _parse(
        _report(_package(version="1.0.0"), _package(version="1.1.0"))
    )
    assert sorted(
        (f.installed_version, f.package_slot) for f in parsed.findings
    ) == [
        ("1.0.0", "1.0.0"),
        ("1.1.0", "1.1.0"),
    ]


@pytest.mark.parametrize(
    "entry",
    [
        "not an object",
        {"package": "x"},
        _package(name=""),
        _package(version="x" * 129),
        {**_package(), "vulnerabilities": {}},
        {**_package(), "groups": {}},
    ],
)
def test_an_unusable_package_is_refused_and_counted(entry):
    parsed = _parse(_report(_package(), entry))
    assert (len(parsed.findings), parsed.refused_rows) == (1, 1)


@pytest.mark.parametrize(
    "group",
    [
        "not an object",
        {"ids": []},
        {"ids": ["bad id"]},
        {"ids": ["GHSA-test-0001"], "aliases": "CVE-2099-50001"},
    ],
)
def test_an_unusable_group_is_refused_and_counted(group):
    parsed = _parse(_report(_package(groups=[group])))
    assert (len(parsed.findings), parsed.refused_rows) == (0, 1)


# --- detection and ingest ---------------------------------------------------


def _write(tmp_path, report, name="osv.json", indent=None):
    path = tmp_path / name
    path.write_text(json.dumps(report, indent=indent), encoding="utf-8")
    return path


@pytest.mark.parametrize("indent", [None, 2])
def test_a_report_is_detected(tmp_path, indent):
    seen = scanners.sniff(_write(tmp_path, _report(), indent=indent))
    choice = scanners.choose(seen, scanners.AUTO, False)
    assert (seen.osv_scanner, seen.grype, choice.adapter.name) == (
        True,
        False,
        scanners.OSV_SCANNER,
    )


def test_scanner_osv_scanner_refuses_another_file(tmp_path):
    seen = scanners.sniff(_write(tmp_path, {"matches": []}))
    with pytest.raises(
        common.ScanParseError, match="does not look like an OSV-Scanner report"
    ):
        scanners.choose(seen, scanners.OSV_SCANNER, False)
    with pytest.raises(common.ScanParseError, match="this is an OSV-Scanner"):
        scanners.choose(
            scanners.sniff(_write(tmp_path, _report(), "o.json")),
            scanners.GENERIC,
            False,
        )


def test_ingest_and_the_cli_summary(tmp_path):
    path = _write(tmp_path, _report(_package(), _package(name="")))
    result = _RUNNER.invoke(
        cli.app, ["--db", str(tmp_path / "vr.duckdb"), "ingest", str(path)]
    )
    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert lines[0].endswith("(osv.json): 1 artifact, 1 findings.")
    assert lines[1:] == [
        "Read with the OSV-Scanner adapter (detected).",
        "1 refused: each package needs a name, a version and an ecosystem,"
        " and each group readable IDs.",
    ]
    con = db.connect(tmp_path / "vr.duckdb")
    assert con.execute(
        "SELECT s.source_format, f.advisory_id, f.raw_plugin_id"
        " FROM findings f JOIN finding_history h USING (finding_id)"
        " JOIN scans s USING (scan_id)"
    ).fetchall() == [("osv_scanner_json", "CVE-2099-50001", "GHSA-test-0001")]
    con.close()


def test_mapping_cannot_be_used_with_scanner_osv_scanner(tmp_path):
    with pytest.raises(Exception, match="--mapping applies to the generic"):
        ingest_service.ingest_file(
            db.connect(tmp_path / "vr.duckdb"),
            _write(tmp_path, _report()),
            now=_NOW,
            scanner=scanners.OSV_SCANNER,
            mapping_path=tmp_path / "m.yaml",
        )


def test_a_pypi_name_is_normalised_and_its_fix_still_found():
    # OSV-Scanner says MarkupSafe, Trivy says markupsafe; one key.
    # The fix is matched against the record's own spelling.
    finding = _one(_package(name="MarkupSafe", version="2.0.0", eco="PyPI"))
    assert (
        finding.package_name,
        finding.package_key,
        finding.scanner_fixed_ver,
    ) == ("markupsafe", "markupsafe", "1.0.1")


@pytest.mark.parametrize(
    "lockfile, record",
    [
        ("markup-safe", "markup-safe"),
        ("MarkupSafe", "MarkupSafe"),
        ("MarkupSafe", "markupsafe"),
    ],
)
def test_a_pypi_fix_is_found_whichever_way_the_name_is_spelled(
    lockfile, record
):
    # The third row once lost the fix.
    package = _package(
        name=lockfile,
        version="2.0.0",
        eco="PyPI",
        records=[
            _record(
                "GHSA-test-0001",
                record,
                "PyPI",
                fixed=("2.1.0",),
                aliases=["CVE-2099-50001"],
            )
        ],
    )
    assert _one(package).scanner_fixed_ver == "2.1.0"


def test_unmapped_findings_count_stored_findings_not_raw_packages():
    # One package in two lockfiles is one stored finding.
    parsed = _parse(
        _report(_package(eco="Packagist"), _package(eco="Packagist"))
    )
    assert (len(parsed.findings), parsed.unmapped_findings) == (1, 1)


def test_rubygems_is_the_rubygems_ecosystem():
    # Gems are no longer kept as products.
    parsed = _parse(_report(_package(eco="RubyGems")))
    assert (parsed.findings[0].package_ecosystem, parsed.unmapped_findings) == (
        _E.RUBYGEMS,
        0,
    )
