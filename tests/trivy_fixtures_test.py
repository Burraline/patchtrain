"""The synthetic Trivy reports (spec v0.2b section 3).

The value sets below were read from Trivy's own source on 2026-11-28 (the
`main` branch of aquasecurity/trivy and aquasecurity/trivy-db): `pkg/types`
(`Report`, `Result`, `ResultClass`), `pkg/fanal/types` (`ArtifactType` and the
`OSType` and `LangType` target types), and trivy-db's `Status` and `Severity`.
The tests check that each fixture uses only documented values, that nothing in
it is real, and that each special case the adapter must handle is present, so
the adapter tests built on them start from a known format.
"""

import json
import pathlib
import re

import pytest

_DIR = pathlib.Path(__file__).parent / "fixtures" / "trivy"

ARTIFACT_TYPES = {
    "container_image",
    "filesystem",
    "repository",
    "cyclonedx",
    "spdx",
    "aws_account",
    "vm",
}
CLASSES = {
    "os-pkgs",
    "lang-pkgs",
    "config",
    "secret",
    "license",
    "license-file",
    "custom",
}
OS_TYPES = {
    "activestate", "alma", "alpine", "amazon", "azurelinux", "bottlerocket",
    "cbl-mariner", "centos", "centos-stream", "chainguard", "coreos",
    "debian", "echo", "fedora", "minimos", "opensuse", "opensuse-leap",
    "opensuse-tumbleweed", "oracle", "photon", "redhat", "rocky", "slem",
    "sles", "ubuntu", "wolfi",
}  # fmt: skip
LANG_TYPES = {
    "bundler", "gemspec", "cargo", "rustbinary", "composer", "composer-vendor",
    "npm", "bun", "yarn", "pnpm", "node-pkg", "javascript", "nuget",
    "dotnet-core", "packages-props", "pip", "pipenv", "poetry", "uv", "pylock",
    "conda-pkg", "conda-environment", "python-pkg", "jar", "pom", "gradle",
    "sbt", "gobinary", "gomod", "conan", "cocoapods", "swift", "pub", "hex",
    "bitnami", "julia",
}  # fmt: skip
CONFIG_TYPES = {"dockerfile", "kubernetes", "helm", "terraform", "yaml", "json"}
STATUSES = {
    "unknown",
    "not_affected",
    "affected",
    "fixed",
    "under_investigation",
    "will_not_fix",
    "fix_deferred",
    "end_of_life",
}
SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

_NOT_REPORTS = {
    "malformed.json",
    "not_trivy.json",
    "wrong_types.json",
    "wrong_vulnerabilities_type.json",
}
_FILES = sorted(p.name for p in _DIR.glob("*.json"))
_REPORTS = [name for name in _FILES if name not in _NOT_REPORTS]


def _load(name):
    return json.loads((_DIR / name).read_text(encoding="utf-8"))


def _vulnerabilities(report):
    for result in report["Results"]:
        yield from result.get("Vulnerabilities", [])


def test_the_fixtures_are_all_there():
    assert len(_FILES) == 17
    assert _NOT_REPORTS <= set(_FILES)


@pytest.mark.parametrize("name", _FILES)
def test_each_fixture_is_json_except_the_truncated_one(name):
    text = (_DIR / name).read_text(encoding="utf-8")
    if name == "malformed.json":
        with pytest.raises(json.JSONDecodeError):
            json.loads(text)
    else:
        assert isinstance(json.loads(text), dict)


@pytest.mark.parametrize("name", _REPORTS)
def test_a_report_uses_only_documented_values(name):
    report = _load(name)
    assert report["SchemaVersion"] == 2
    assert report["ArtifactType"] in ARTIFACT_TYPES
    os_info = report.get("Metadata", {}).get("OS")
    if os_info is not None:
        assert os_info["Family"] in OS_TYPES
    for result in report["Results"]:
        assert result["Class"] in CLASSES
        kind = result.get("Type")
        if result["Class"] == "os-pkgs":
            assert kind in OS_TYPES
        elif result["Class"] == "lang-pkgs":
            assert kind in LANG_TYPES
        elif result["Class"] == "config":
            assert kind in CONFIG_TYPES
    for vulnerability in _vulnerabilities(report):
        assert vulnerability.get("Status", "fixed") in STATUSES
        assert vulnerability.get("Severity", "LOW") in SEVERITIES


@pytest.mark.parametrize("name", _FILES)
def test_nothing_in_a_fixture_is_real(name):
    text = (_DIR / name).read_text(encoding="utf-8")
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", text))
    assert all(host.endswith("example.test") for host in hosts), hosts
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text.replace("1.0", ""))
    for identifier in re.findall(r'"VulnerabilityID": "([^"]*)"', text):
        assert re.fullmatch(r"(CVE|GHSA)-2099-[0-9a-z-]+", identifier) or (
            name == "hostile_values.json" and identifier == "not-an-advisory-id"
        ), identifier


def test_the_image_fixtures_cover_the_families_the_release_reads():
    families = {
        _load(name)["Metadata"]["OS"]["Family"]
        for name in (
            "image_rhel9.json",
            "image_amazon2023.json",
            "image_alpine.json",
            "image_debian.json",
        )
    }
    assert families == {"redhat", "amazon", "alpine", "debian"}


def test_a_rhel_image_has_os_and_language_results_and_a_finding_with_no_fix():
    report = _load("image_rhel9.json")
    assert [r["Class"] for r in report["Results"]] == ["os-pkgs", "lang-pkgs"]
    assert report["ArtifactName"] == "registry.example.test/team/app:1.4.2"
    assert report["Metadata"]["RepoTags"] == [report["ArtifactName"]]
    unfixed = [v for v in _vulnerabilities(report) if "FixedVersion" not in v]
    assert [v["PkgName"] for v in unfixed] == ["glibc"]
    assert unfixed[0]["Status"] == "affected"


def test_the_reference_forms_an_image_can_have():
    assert (
        ":" not in _load("image_no_tag.json")["ArtifactName"].rsplit("/", 1)[1]
    )
    assert "RepoTags" not in _load("image_no_tag.json")["Metadata"]
    digest_only = _load("image_digest_only.json")
    assert "@sha256:" in digest_only["ArtifactName"]
    assert "RepoTags" not in digest_only["Metadata"]


def test_a_repository_and_a_filesystem_have_no_image_fields():
    repository = _load("repository.json")
    assert repository["ArtifactType"] == "repository"
    assert set(repository["Metadata"]) == {"RepoURL", "Branch", "Commit"}
    assert _load("filesystem.json")["ArtifactType"] == "filesystem"


def test_results_with_no_vulnerabilities_and_other_classes_are_present():
    report = _load("no_vulnerabilities.json")
    classes = [r["Class"] for r in report["Results"]]
    assert classes == ["os-pkgs", "secret", "config", "license"]
    assert not any("Vulnerabilities" in r for r in report["Results"])


def test_the_same_package_at_two_versions_is_in_one_target():
    report = _load("two_versions.json")
    for result in report["Results"]:
        names = [v["PkgName"] for v in result["Vulnerabilities"]]
        versions = [v["InstalledVersion"] for v in result["Vulnerabilities"]]
        assert len(set(names)) == 1 and len(set(versions)) == 2


def test_each_required_field_is_missing_once():
    vulnerabilities = list(_vulnerabilities(_load("missing_fields.json")))
    required = ("VulnerabilityID", "PkgName", "InstalledVersion", "Severity")
    assert [
        [field for field in required if field not in v] for v in vulnerabilities
    ] == [
        [],
        ["VulnerabilityID"],
        ["PkgName"],
        ["InstalledVersion"],
        ["Severity"],
    ]


def test_every_status_and_severity_is_present_once():
    vulnerabilities = list(
        _vulnerabilities(_load("statuses_and_severities.json"))
    )
    assert {v["Status"] for v in vulnerabilities} == STATUSES
    assert {v["Severity"] for v in vulnerabilities} == SEVERITIES
    assert all(
        ("FixedVersion" in v) == (v["Status"] == "fixed")
        for v in vulnerabilities
    )


def test_the_hostile_values_are_there():
    text = (_DIR / "hostile_values.json").read_text(encoding="utf-8")
    report = json.loads(text)
    vulnerabilities = list(_vulnerabilities(report))
    assert vulnerabilities[0]["PkgName"].startswith("=")
    assert "\x1b" in vulnerabilities[1]["PkgName"]
    assert chr(0x202E) in vulnerabilities[1]["InstalledVersion"]
    assert len(vulnerabilities[2]["Title"]) == 3000
    assert len(vulnerabilities[3]["PkgName"]) == 3000


def test_the_wrong_shapes_are_wrong_in_the_ways_they_say():
    assert isinstance(_load("wrong_types.json")["Results"], dict)
    assert _load("wrong_types.json")["SchemaVersion"] == "two"
    results = _load("wrong_vulnerabilities_type.json")["Results"]
    assert results[0]["Vulnerabilities"] == "none"
    assert results[1]["Vulnerabilities"][:3] == [1, "two", None]
    assert "Results" not in _load("not_trivy.json")
