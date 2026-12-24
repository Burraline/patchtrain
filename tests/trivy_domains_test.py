"""Trivy findings reach the right ecosystem, domain and facts (T5).

Spec v0.2b V2B-D3 and V2B-D4. The Type-to-ecosystem table, the fix version,
the source severity and the shipped domain rows were built with the adapter
 and the domains work; this pins them as a whole, and pins
that every Type Trivy writes is either mapped or knowingly kept as a product.
Synthetic reports only.
"""

import datetime
import io
import json
import pathlib

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.ingest import trivy
from patchtrain.policy import domain as domain_policy
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "trivy"
_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 1, 3, tzinfo=_UTC)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=_UTC)
_E = enums.PackageEcosystem
_D = enums.RemediationDomain

# Every `Type` Trivy writes (spec v0.2b section 3, read from Trivy's source on
# 2026-11-28, re-checked on 2026-12-06 against v0.77.0 and main 4670659),
# and where each goes. A Type in neither set fails the test, so a
# new one is a decision, not an accident. Trivy's six Kubernetes types
# (kubernetes, eks, gke, aks, rke, ocp) are left out: they name Kubernetes
# components from a cluster scan, an artifact type v0.2b does not read, and
# an unknown Type is kept as a product anyway.
_OS_TYPES = (
    "activestate alma alpine amazon azurelinux bottlerocket cbl-mariner"
    " centos centos-stream chainguard coreos debian echo fedora minimos"
    " opensuse opensuse-leap opensuse-tumbleweed oracle photon redhat rocky"
    " slem sles ubuntu wolfi"
).split()
_LANG_TYPES = (
    "bundler gemspec cargo rustbinary composer composer-vendor npm bun yarn"
    " pnpm node-pkg javascript nuget dotnet-core packages-props pip pipenv"
    " poetry uv pylock conda-pkg conda-environment python-pkg jar pom gradle"
    " sbt gobinary gomod conan cocoapods swift pub hex bitnami julia"
).split()
_KEPT_AS_PRODUCT = frozenset(
    {
        # No known package format, so no comparator: not guessed.
        "activestate",
        "echo",
        # No lifecycle source in v0.2b (V2B-D5 names PyPI, npm, Maven,
        # Go and Cargo for languages).
        "composer",
        "composer-vendor",
        "nuget",
        "dotnet-core",
        "packages-props",
        "conda-pkg",
        "conda-environment",
        "conan",
        "cocoapods",
        "swift",
        "pub",
        "hex",
        "bitnami",
        "julia",
    }
)


def test_every_trivy_type_is_mapped_or_knowingly_kept_as_a_product():
    everything = set(_OS_TYPES) | set(_LANG_TYPES)
    assert len(everything) == len(_OS_TYPES) + len(_LANG_TYPES)
    mapped = set(trivy.ECOSYSTEMS)
    assert mapped | _KEPT_AS_PRODUCT == everything
    assert not mapped & _KEPT_AS_PRODUCT
    # And nothing is mapped that Trivy does not write.
    assert mapped <= everything


@pytest.mark.parametrize(
    ("types", "ecosystem"),
    [
        (
            "redhat centos centos-stream rocky alma oracle amazon fedora"
            " photon azurelinux cbl-mariner sles slem opensuse opensuse-leap"
            " opensuse-tumbleweed bottlerocket coreos",
            _E.RPM,
        ),
        ("debian ubuntu", _E.DEB),
        ("alpine wolfi chainguard minimos", _E.APK),
        ("npm yarn pnpm node-pkg bun javascript", _E.NPM),
        ("pip pipenv poetry uv pylock python-pkg", _E.PYPI),
        ("jar pom gradle sbt", _E.MAVEN),
        ("gomod gobinary", _E.GO),
        ("cargo rustbinary", _E.CARGO),
    ],
)
def test_each_type_maps_to_its_ecosystem(types, ecosystem):
    for name in types.split():
        assert trivy.ECOSYSTEMS[name] == ecosystem, name


def _report(result_class, kind, artifact="container_image", **vuln):
    vulnerability = {
        "VulnerabilityID": "CVE-2099-10001",
        "PkgName": "pkg",
        "InstalledVersion": "1.0.0",
        "FixedVersion": "1.0.1",
        "Severity": "CRITICAL",
        "CVSS": {"nvd": {"V3Score": 9.8}},
    }
    vulnerability.update(vuln)
    name = {
        "container_image": "registry.example.test/team/app:1",
        "repository": "https://git.example.test/team/app.git",
        "filesystem": "/srv/app",
    }[artifact]
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": name,
            "ArtifactType": artifact,
            "Results": [
                {
                    "Class": result_class,
                    "Type": kind,
                    "Vulnerabilities": [vulnerability],
                }
            ],
        }
    ).encode()


def _parse(data):
    return trivy.parse(io.BytesIO(data), observed_at=_T0)


@pytest.mark.parametrize("kind", ["redhat", "debian", "alpine", "amazon"])
def test_an_os_package_in_an_image_is_container_image(kind):
    scan = _parse(_report("os-pkgs", kind))
    finding = scan.findings[0]
    result = domain_policy.classify(
        domain_policy.Inputs(
            scan.assets[0].asset_type, finding.package_ecosystem
        )
    )
    assert result.domain == _D.CONTAINER_IMAGE
    assert result.evidence.startswith("rule 5: ")


@pytest.mark.parametrize(
    ("artifact", "kind"),
    [
        ("container_image", "npm"),
        ("container_image", "gobinary"),
        ("repository", "gomod"),
        ("repository", "pip"),
        ("filesystem", "jar"),
        ("filesystem", "cargo"),
    ],
)
def test_a_language_package_is_an_application_dependency(artifact, kind):
    scan = _parse(_report("lang-pkgs", kind, artifact))
    finding = scan.findings[0]
    result = domain_policy.classify(
        domain_policy.Inputs(
            scan.assets[0].asset_type, finding.package_ecosystem
        )
    )
    assert result.domain == _D.APPLICATION_DEPENDENCY
    assert result.evidence.startswith("rule 4: ")


@pytest.mark.parametrize("kind", ["composer", "nuget", "echo"])
def test_a_type_with_no_ecosystem_is_an_unknown_product_and_counted(kind):
    scan = _parse(_report("lang-pkgs", kind))
    finding = scan.findings[0]
    assert finding.package_ecosystem == _E.PRODUCT
    assert scan.unmapped_findings == 1
    result = domain_policy.classify(
        domain_policy.Inputs(
            scan.assets[0].asset_type, finding.package_ecosystem
        )
    )
    assert result.domain == _D.UNKNOWN


def test_the_fix_version_the_severity_and_no_cvss():
    scan = _parse(_report("lang-pkgs", "npm"))
    finding = scan.findings[0]
    assert finding.scanner_fixed_ver == "1.0.1"
    assert finding.source_facts.severity == enums.SourceSeverity.CRITICAL
    assert finding.cvss_score is None  # Trivy's CVSS is a vendor's score.
    none = _parse(_report("lang-pkgs", "npm", FixedVersion=""))
    assert none.findings[0].scanner_fixed_ver is None
    absent = json.loads(_report("lang-pkgs", "npm"))
    del absent["Results"][0]["Vulnerabilities"][0]["FixedVersion"]
    assert (
        _parse(json.dumps(absent).encode()).findings[0].scanner_fixed_ver
        is None
    )


# --- end to end ----------------------------------------------------------


def test_evaluate_places_every_finding_of_five_artifacts(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    directory = tmp_path / "t.duckdb.snapshots"
    feed_service.sync_feeds(
        con,
        directory,
        now=_T0,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
    )
    for name in (
        "image_rhel9",
        "image_alpine",
        "image_debian",
        "repository",
        "filesystem",
    ):
        ingest_service.ingest_file(con, _FIXTURES / f"{name}.json", now=_T0)
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="run-1")
    rows = con.execute(
        "SELECT split_part(f.asset_id, ':', 1), f.package_ecosystem,"
        " d.remediation_domain, d.domain_evidence, count(*)"
        " FROM decisions d JOIN findings f USING (finding_id)"
        " GROUP BY ALL ORDER BY 1, 2"
    ).fetchall()
    assert rows == [
        (
            "fs",
            "maven",
            "APPLICATION_DEPENDENCY",
            "rule 4: maven dependency",
            1,
        ),
        (
            "image",
            "apk",
            "CONTAINER_IMAGE",
            "rule 5: apk package in a container image",
            1,
        ),
        (
            "image",
            "deb",
            "CONTAINER_IMAGE",
            "rule 5: deb package in a container image",
            1,
        ),
        ("image", "npm", "APPLICATION_DEPENDENCY", "rule 4: npm dependency", 2),
        (
            "image",
            "pypi",
            "APPLICATION_DEPENDENCY",
            "rule 4: pypi dependency",
            1,
        ),
        (
            "image",
            "rpm",
            "CONTAINER_IMAGE",
            "rule 5: rpm package in a container image",
            3,
        ),
        ("repo", "go", "APPLICATION_DEPENDENCY", "rule 4: go dependency", 1),
        (
            "repo",
            "pypi",
            "APPLICATION_DEPENDENCY",
            "rule 4: pypi dependency",
            1,
        ),
    ]
    con.close()
