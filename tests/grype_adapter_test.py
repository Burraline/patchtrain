"""The Grype adapter (spec rows GO-D1 to GO-D7).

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
from patchtrain.ingest import grype
from patchtrain.ingest import scanners
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_NOW = datetime.datetime(2099, 1, 3, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_IMAGE_ID = "sha256:" + "8" * 64
_DIGEST = "sha256:" + "9" * 64
_S = enums.SourceStatus
_V = enums.SourceSeverity
_E = enums.PackageEcosystem


def _match(
    vid="CVE-2099-50001",
    name="example-lib",
    version="1.0.0",
    kind="npm",
    severity="High",
    fix=None,
    related=(),
    **artifact,
):
    return {
        "vulnerability": {
            "id": vid,
            "severity": severity,
            "fix": fix or {"versions": ["1.0.1"], "state": "fixed"},
            "description": "Example flaw",
        },
        "relatedVulnerabilities": [{"id": r} for r in related],
        "artifact": {
            "name": name,
            "version": version,
            "type": kind,
            "purl": f"pkg:{kind}/{name}@{version}",
            **artifact,
        },
    }


def _report(*matches, source=None, distro=None):
    return {
        "matches": list(matches) if matches else [_match()],
        "source": source
        or {
            "type": "image",
            "target": {
                "userInput": "registry.example.test/team/app:1",
                "imageID": _IMAGE_ID,
                "repoDigests": [f"registry.example.test/team/app@{_DIGEST}"],
            },
        },
        "distro": distro or {"name": "debian", "version": "12"},
        "descriptor": {"name": "grype", "version": "0.122.1"},
    }


def _parse(report):
    return grype.parse(
        io.BytesIO(json.dumps(report).encode("utf-8")), observed_at=_NOW
    )


def _one(*matches, **report):
    (finding,) = _parse(_report(*matches, **report)).findings
    return finding


# --- the source ---------------------------------------------------------


def test_an_image_is_one_asset_named_as_trivy_names_it():
    parsed = _parse(_report())
    (asset,) = parsed.assets
    assert (
        asset.asset_id,
        asset.asset_type,
        asset.cluster,
        asset.operating_system,
        asset.os_major_branch,
        parsed.image_digest,
        parsed.image_id,
        parsed.coverage,
    ) == (
        "image:registry.example.test/team/app:1",
        enums.AssetType.CONTAINER,
        "registry.example.test/team/app",
        "debian 12",
        "debian-12",
        _DIGEST,
        _IMAGE_ID,
        (
            grype.records.AssetCoverage(
                "image:registry.example.test/team/app:1", True
            ),
        ),
    )


def test_a_folder_is_a_repository_named_by_its_path():
    parsed = _parse(
        _report(source={"type": "directory", "target": "/src/example-app"})
    )
    (asset,) = parsed.assets
    assert (asset.asset_id, asset.os_major_branch, parsed.image_digest) == (
        "repo:/src/example-app",
        None,
        None,
    )


@pytest.mark.parametrize(
    "source, message",
    [
        ({"type": "file", "target": "/x"}, "source type is not read"),
        ({"type": "directory", "target": "app"}, "the source name:"),
        ({"type": "directory"}, "has no source name"),
        ({"type": "image", "target": {}}, "has no source name"),
        ("image", "source type is not read"),
    ],
)
def test_an_unusable_source_refuses_the_file(source, message):
    with pytest.raises(common.ScanParseError, match=message):
        _parse(_report(source=source))


@pytest.mark.parametrize(
    "report, message",
    [
        ([], "not a Grype report"),
        ({"matches": []}, "not a Grype report"),
        (
            {"matches": [], "descriptor": {"name": "other"}},
            "not a Grype report",
        ),
        (
            {"matches": {}, "descriptor": {"name": "grype"}},
            "matches is not a list",
        ),
    ],
)
def test_a_file_that_is_not_a_grype_report_is_refused(report, message):
    with pytest.raises(common.ScanParseError, match=message):
        _parse(report)


def test_nan_and_bad_json_are_refused_without_echo():
    for data in (b'{"matches": NaN}', b'{"matches": [SECRET'):
        with pytest.raises(common.ScanParseError) as caught:
            grype.parse(io.BytesIO(data), observed_at=_NOW)
        assert "SECRET" not in str(caught.value)
        assert str(caught.value) == "the report is not valid JSON"


# --- the advisory (GO-D1) ------------------------------------------------


@pytest.mark.parametrize(
    "vid, related, expected",
    [
        ("cve-2099-50001", (), ("CVE-2099-50001", "CVE-2099-50001", None)),
        (
            "GHSA-test-0001",
            ("CVE-2099-50002",),
            ("CVE-2099-50002", "CVE-2099-50002", "GHSA-test-0001"),
        ),
        (
            "GHSA-test-0001",
            ("CVE-2099-50002", "cve-2099-50002", "GHSA-test-0009"),
            ("CVE-2099-50002", "CVE-2099-50002", "GHSA-test-0001"),
        ),
        (
            "GHSA-test-0001",
            ("CVE-2099-50002", "CVE-2099-50003"),
            ("GHSA-test-0001", None, None),
        ),
        ("GHSA-test-0001", (), ("GHSA-test-0001", None, None)),
    ],
)
def test_a_non_cve_match_takes_its_one_cve(vid, related, expected):
    finding = _one(_match(vid=vid, related=related))
    assert (finding.advisory_id, finding.cve_id, finding.raw_plugin_id) == (
        expected
    )


# --- the fix state (GO-D3) ----------------------------------------------


@pytest.mark.parametrize(
    "fix, expected",
    [
        (
            {"versions": ["1.0.1", "2.0.0"], "state": "fixed"},
            ("1.0.1, 2.0.0", _S.FIXED),
        ),
        ({"versions": [], "state": "fixed"}, (None, _S.FIXED)),
        ({"versions": [], "state": "wont-fix"}, (None, _S.WILL_NOT_FIX)),
        ({"versions": [], "state": "not-fixed"}, (None, _S.AFFECTED)),
        ({"versions": [], "state": "unknown"}, (None, _S.UNKNOWN)),
        ({"versions": ["9.9"], "state": "other"}, (None, None)),
        ("fixed", (None, None)),
    ],
)
def test_the_fix_state_is_read(fix, expected):
    finding = _one(_match(fix=fix))
    assert (finding.scanner_fixed_ver, finding.source_facts.status) == expected


@pytest.mark.parametrize(
    "severity, expected",
    [
        ("Critical", _V.CRITICAL),
        ("High", _V.HIGH),
        ("Medium", _V.MEDIUM),
        ("Low", _V.LOW),
        ("Negligible", _V.LOW),
        ("Unknown", None),
        ("HIGH", None),
    ],
)
def test_severities_are_read(severity, expected):
    assert _one(_match(severity=severity)).source_facts.severity == expected


# --- packages and types (GO-D5) ------------------------------------------


def test_binary_matches_are_skipped_and_counted():
    parsed = _parse(
        _report(
            _match(), _match(name="node", kind="binary"), _match(kind="binary")
        )
    )
    assert (len(parsed.findings), parsed.skipped_results) == (1, 2)


def test_an_unknown_type_is_kept_as_a_product_and_counted():
    parsed = _parse(_report(_match(kind="php-composer")))
    (finding,) = parsed.findings
    assert (finding.package_ecosystem, parsed.unmapped_findings) == (
        _E.PRODUCT,
        1,
    )


@pytest.mark.parametrize(
    "kind, ecosystem",
    [
        ("deb", _E.DEB),
        ("rpm", _E.RPM),
        ("apk", _E.APK),
        ("npm", _E.NPM),
        ("python", _E.PYPI),
        ("go-module", _E.GO),
        ("rust-crate", _E.CARGO),
    ],
)
def test_types_map_to_ecosystems(kind, ecosystem):
    assert _one(_match(kind=kind)).package_ecosystem == ecosystem


def test_a_maven_package_is_named_group_and_artifact_as_trivy_names_it():
    finding = _one(
        _match(
            name="example-core",
            kind="java-archive",
            purl="pkg:maven/org.example.test/example-core@1.0.0",
        )
    )
    assert (finding.package_key, finding.package_ecosystem) == (
        "org.example.test:example-core",
        _E.MAVEN,
    )


def test_an_os_package_reads_its_arch_and_source():
    rpm = _one(
        _match(
            name="example-libs",
            version="2.0-1.el9",
            kind="rpm",
            purl="pkg:rpm/redhat/example-libs@2.0-1.el9?arch=x86_64",
            upstreams=[{"name": "example", "version": "2.0-1.el9"}],
        )
    )
    deb = _one(
        _match(
            name="example-bin",
            kind="deb",
            purl="pkg:deb/debian/example-bin@1.0?arch=amd64&upstream=example",
            upstreams=[{"name": "example"}],
        )
    )
    npm = _one(_match(purl="pkg:npm/example-lib@1.0.0?arch=amd64"))
    assert [
        (f.arch, f.source_component, f.source_version) for f in (rpm, deb, npm)
    ] == [
        ("x86_64", "example", "2.0-1.el9"),
        ("amd64", "example", "1.0.0"),  # V4-D73: the package's own version
        ("", None, None),
    ]


@pytest.mark.parametrize(
    "kind, upstream, expected",
    [
        ("deb", {"name": "example"}, ("example", "1.2-3+deb9u1")),
        (
            "deb",
            {"name": "example", "version": ""},
            ("example", "1.2-3+deb9u1"),
        ),
        ("apk", {"name": "example"}, ("example", "1.2-3+deb9u1")),
        ("deb", {"name": "example", "version": "0.9-1"}, ("example", "0.9-1")),
        ("deb", {"name": "example", "version": "bad version"}, (None, None)),
        ("deb", {"name": "bad name"}, (None, None)),
        ("deb", {"version": "1.0"}, (None, None)),
        ("rpm", {"name": "example"}, (None, None)),
    ],
)
def test_a_source_with_no_version_takes_the_package_version(
    kind, upstream, expected
):
    # Syft leaves the version out when it matches the binary's.
    finding = _one(
        _match(
            name="example-bin",
            version="1.2-3+deb9u1",
            kind=kind,
            purl=f"pkg:{kind}/debian/example-bin@1.2-3+deb9u1",
            upstreams=[upstream],
        )
    )
    assert (finding.source_component, finding.source_version) == expected


def test_two_versions_of_a_package_get_slots():
    parsed = _parse(_report(_match(version="1.0.0"), _match(version="1.1.0")))
    assert sorted(
        (f.installed_version, f.package_slot) for f in parsed.findings
    ) == [("1.0.0", "1.0.0"), ("1.1.0", "1.1.0")]


def test_the_same_finding_twice_is_one_finding():
    parsed = _parse(
        _report(
            _match(vid="GHSA-test-0001", related=("CVE-2099-50001",)),
            _match(vid="CVE-2099-50001"),
        )
    )
    assert len(parsed.findings) == 1


# --- refused matches -----------------------------------------------------


@pytest.mark.parametrize(
    "match",
    [
        "not an object",
        {"vulnerability": {}, "artifact": {}},
        _match(vid="bad id with spaces"),
        _match(name=""),
        _match(version="x" * 129),
        _match(severity=None),
        _match(fix={"versions": ["1.0,2.0"], "state": "fixed"}),
        _match(fix={"versions": ["\x07"], "state": "fixed"}),
        _match(kind="java-archive", purl="pkg:npm/x@1"),
    ],
)
def test_an_unusable_match_is_refused_and_counted(match):
    parsed = _parse(_report(_match(), match))
    assert (len(parsed.findings), parsed.refused_rows) == (1, 1)


def test_a_formula_like_description_is_neutralised():
    match = _match()
    match["vulnerability"]["description"] = "=HYPERLINK(1)"
    assert _one(match).title == "'=HYPERLINK(1)"


# --- detection and ingest ------------------------------------------------


def _write(tmp_path, report, name="grype.json", indent=None):
    path = tmp_path / name
    path.write_text(json.dumps(report, indent=indent), encoding="utf-8")
    return path


@pytest.mark.parametrize("indent", [None, 2])
def test_a_grype_report_is_detected(tmp_path, indent):
    seen = scanners.sniff(_write(tmp_path, _report(), indent=indent))
    choice = scanners.choose(seen, scanners.AUTO, False)
    assert (seen.grype, seen.trivy, choice.adapter.name, choice.how) == (
        True,
        False,
        scanners.GRYPE,
        scanners.DETECTED,
    )


def test_scanner_grype_refuses_another_file(tmp_path):
    seen = scanners.sniff(_write(tmp_path, {"results": []}))
    with pytest.raises(
        common.ScanParseError, match="does not look like a Grype"
    ):
        scanners.choose(seen, scanners.GRYPE, False)
    with pytest.raises(common.ScanParseError, match="this is a Grype report"):
        scanners.choose(
            scanners.sniff(_write(tmp_path, _report(), "g.json")),
            scanners.GENERIC,
            False,
        )


def test_ingest_stores_a_grype_report(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    path = _write(
        tmp_path,
        _report(
            _match(vid="GHSA-test-0001", related=("CVE-2099-50002",)),
            _match(kind="binary"),
            _match(name="example-other", severity=None),
        ),
    )
    result = ingest_service.ingest_file(con, path, now=_NOW)
    assert (
        result.adapter,
        result.source_format,
        result.findings,
        result.refused_rows,
        result.skipped_results,
    ) == (scanners.GRYPE, enums.SourceFormat.GRYPE_JSON, 1, 1, 1)
    assert con.execute(
        "SELECT advisory_id, raw_plugin_id, scanner_fixed_ver FROM findings"
    ).fetchall() == [("CVE-2099-50002", "GHSA-test-0001", "1.0.1")]
    con.close()


def test_a_pypi_name_is_normalised():
    finding = _one(_match(name="MarkupSafe", version="2.0.0", kind="python"))
    assert (finding.package_name, finding.package_key) == (
        "markupsafe",
        "markupsafe",
    )


def test_grype_and_trivy_name_one_pypi_package_as_one_finding(tmp_path):
    # Grype says MarkupSafe, Trivy says markupsafe; one finding.
    con = db.connect(tmp_path / "vr.duckdb")
    grype_path = _write(
        tmp_path,
        _report(_match(name="MarkupSafe", version="2.0.0", kind="python")),
    )
    trivy_path = _write(
        tmp_path,
        {
            "SchemaVersion": 2,
            "ArtifactName": "registry.example.test/team/app:1",
            "ArtifactType": "container_image",
            "Metadata": {
                "ImageID": _IMAGE_ID,
                "RepoDigests": [f"registry.example.test/team/app@{_DIGEST}"],
                "OS": {"Family": "debian", "Name": "12"},
            },
            "Results": [
                {
                    "Class": "lang-pkgs",
                    "Type": "python-pkg",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2099-50001",
                            "PkgName": "markupsafe",
                            "InstalledVersion": "2.0.0",
                            "FixedVersion": "1.0.1",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        },
        name="trivy.json",
    )
    ingest_service.ingest_file(con, grype_path, now=_NOW)
    ingest_service.ingest_file(
        con, trivy_path, now=_NOW + datetime.timedelta(minutes=1)
    )
    assert con.execute(
        "SELECT asset_id, package_key, package_name FROM findings"
    ).fetchall() == [
        ("image:registry.example.test/team/app:1", "markupsafe", "markupsafe")
    ]
    con.close()


def test_the_cli_says_what_was_skipped_and_refused(tmp_path):
    path = _write(
        tmp_path,
        _report(_match(), _match(kind="binary"), _match(severity=None)),
    )
    result = _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "ingest", str(path)],
    )
    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert lines[0].endswith("(grype.json): 1 artifact, 1 findings.")
    assert lines[1:] == [
        "Read with the Grype adapter (detected).",
        "1 match refused: each needs a vulnerability ID, a package name and"
        " version, a severity, and readable fix versions.",
        "1 match skipped: binary matches (a runtime found by its file) have"
        " no package ecosystem and are not read.",
    ]


def test_mapping_cannot_be_used_with_scanner_grype(tmp_path):
    with pytest.raises(Exception, match="--mapping applies to the generic"):
        ingest_service.ingest_file(
            db.connect(tmp_path / "vr.duckdb"),
            _write(tmp_path, _report()),
            now=_NOW,
            scanner=scanners.GRYPE,
            mapping_path=tmp_path / "m.yaml",
        )


def test_unmapped_findings_count_stored_findings_not_raw_matches():
    # Two matches of one package finding are one stored finding.
    parsed = _parse(
        _report(_match(kind="php-composer"), _match(kind="php-composer"))
    )
    assert (len(parsed.findings), parsed.unmapped_findings) == (1, 1)


def test_a_gem_is_the_rubygems_ecosystem():
    # Gems are no longer kept as products.
    parsed = _parse(_report(_match(kind="gem")))
    (finding,) = parsed.findings
    assert (finding.package_ecosystem, parsed.unmapped_findings) == (
        _E.RUBYGEMS,
        0,
    )
