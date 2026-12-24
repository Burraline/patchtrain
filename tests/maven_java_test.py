"""Tests for the Maven Java level and known breaks (V4-D26)."""

import datetime
import json

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import registry
from patchtrain.policy import lifecycle
from patchtrain.policy import upgrade_warnings
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import repository

_MAVEN = enums.PackageEcosystem.MAVEN
_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_SPRING = "org.springframework:spring-web"


# --- the Gradle module file ------------------------------------------------


def _module(*levels):
    return json.dumps(
        {
            "formatVersion": "1.1",
            "variants": [
                {
                    "name": f"v{n}",
                    "attributes": {"org.gradle.jvm.version": level},
                }
                for n, level in enumerate(levels)
            ]
            + [
                {
                    "name": "sources",
                    "attributes": {"org.gradle.category": "doc"},
                }
            ],
        }
    ).encode()


@pytest.mark.parametrize(
    ("data", "level"),
    [
        (_module(17, 17), "17"),
        (_module(8), "8"),
        (_module(11, 17), ""),
        (_module(), ""),
        (_module(True), ""),
        (_module("17"), ""),
        (_module(0), ""),
        (_module(100), ""),
        (b'{"variants": []}', ""),
        (b'{"variants": [{"attributes": "x"}]}', ""),
    ],
)
def test_the_module_file_gives_one_clear_level(data, level):
    assert registry.parse_gradle_module(data) == level


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        b"[]",
        b'{"variants": "x"}',
        b'{"variants": ["x"]}',
        json.dumps({"variants": [{}] * 65}).encode(),
        b"[" * 100_000,
    ],
)
def test_a_bad_module_file_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.parse_gradle_module(data)


# --- the POM -----------------------------------------------------------------


def _pom(inside):
    return (
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        f"{inside}</project>"
    ).encode()


def _plugin(setting):
    return (
        "<build><plugins><plugin>"
        "<artifactId>maven-compiler-plugin</artifactId>"
        f"<configuration>{setting}</configuration>"
        "</plugin></plugins></build>"
    )


@pytest.mark.parametrize(
    ("inside", "level"),
    [
        (
            "<properties><maven.compiler.release>17</maven.compiler.release>"
            "</properties>",
            "17",
        ),
        (
            "<properties><maven.compiler.target>1.8</maven.compiler.target>"
            "</properties>",
            "8",
        ),
        (_plugin("<release>11</release>"), "11"),
        (_plugin("<target>1.8</target><source>1.8</source>"), "8"),
        (
            "<properties><maven.compiler.release>11</maven.compiler.release>"
            "</properties>" + _plugin("<release>17</release>"),
            "",
        ),
        (
            "<properties><maven.compiler.release>${java}"
            "</maven.compiler.release></properties>",
            "",
        ),
        (
            "<profiles><profile><properties><maven.compiler.release>17"
            "</maven.compiler.release></properties></profile></profiles>",
            "",
        ),
        (
            "<build><plugins><plugin><artifactId>other</artifactId>"
            "<configuration><release>17</release></configuration>"
            "</plugin></plugins></build>",
            "",
        ),
        ("", ""),
    ],
)
def test_the_pom_gives_one_clear_level_of_its_own(inside, level):
    assert registry.parse_pom_java(_pom(inside)) == level


@pytest.mark.parametrize(
    "data",
    [
        b"not xml",
        b'<!DOCTYPE p [<!ENTITY e "x">]><project>&e;</project>',
    ],
)
def test_a_bad_pom_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.parse_pom_java(data)


def test_the_files_are_on_maven_central():
    assert registry.maven_module_url(_SPRING, "6.0.0") == (
        "https://repo1.maven.org/maven2/org/springframework/spring-web/"
        "6.0.0/spring-web-6.0.0.module"
    )
    assert registry.maven_pom_url(_SPRING, "6.0.0").endswith(
        "/6.0.0/spring-web-6.0.0.pom"
    )


# --- which versions are read: line starts, whichever the fleet runs ---------

_PUBLISHED = (
    "5.3.0-RC1",
    "5.3.0",
    "5.3.39",
    "6.0.0-M1",
    "6.0.1",
    "6.0.0",
    "6.1.14",
    "x.y",
)


@pytest.mark.parametrize(
    ("version", "line"),
    [("6.1.14", "6.1"), ("6", "6.0"), ("4.3.0.RELEASE", "4.3"), ("x", None)],
)
def test_the_line_of_a_version(version, line):
    assert upgrade_warnings.maven_line(version) == line


def test_each_line_starts_at_its_first_release():
    assert upgrade_warnings.line_starts(_PUBLISHED, 20) == {
        "6.1": "6.1.14",
        "6.0": "6.0.0",
        "5.3": "5.3.0",
    }
    assert upgrade_warnings.line_starts(_PUBLISHED, 2) == {
        "6.1": "6.1.14",
        "6.0": "6.0.0",
    }


def _entry(runtime):
    return registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(_PUBLISHED, frozenset(), runtime=runtime),
    )


def test_only_packages_with_a_later_line_fix_are_read():
    missing = feed_service._mods_missing  # pylint: disable=protected-access
    entry = _entry({"6.1.14": "17"})
    assert missing(_MAVEN, entry) == ["6.0.0", "5.3.0"]
    assert not missing(_MAVEN, entry, needed=False)
    assert missing(_MAVEN, entry, lines=1) == []
    assert missing(_MAVEN, entry, lines=2) == ["6.0.0"]
    many = tuple(f"{major}.0.0" for major in range(1, 81))
    wide = registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(many, frozenset(), runtime={}),
    )
    assert len(missing(_MAVEN, wide, lines=75)) == 75


def _finding(installed, fixed, name=_SPRING):
    return records.FindingRecord(
        asset_id="repo:example.test/app",
        advisory_id="GHSA-aaaa-bbbb-cccc",
        cve_id=None,
        package_key=name,
        raw_plugin_id=None,
        title=None,
        cvss_score=None,
        package_name=name,
        installed_version=installed,
        scanner_fixed_ver=fixed,
        package_ecosystem=_MAVEN,
    )


def test_the_later_line_packages_are_read_from_the_findings(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    findings = (
        _finding("5.3.20", "5.3.39, 6.1.14"),
        _finding("2.7.0", "2.7.18", "org.springframework.boot:spring-boot"),
        _finding("1.0.0", None, "g:none"),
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
            finding_count=len(findings),
        ),
        records.ParsedScan(
            scan_policy_name=None,
            assets=(
                records.AssetRecord(
                    asset_id="repo:example.test/app",
                    asset_type=enums.AssetType.REPO,
                    identity_confidence=enums.IdentityConfidence.HIGH,
                    hostname=None,
                    fqdn=None,
                    ip_address=None,
                    operating_system=None,
                    first_seen=_NOW,
                    last_seen=_NOW,
                ),
            ),
            findings=findings,
        ),
    )
    later = feed_service._later_line(con)  # pylint: disable=protected-access
    assert later == frozenset({_SPRING})


class _Files:
    """A fake fetch that answers from a map and records the URLs."""

    def __init__(self, answers):
        self.answers = answers
        self.urls = []

    def __call__(self, url, max_bytes, accept):
        self.urls.append(url)
        answer = self.answers.get(url)
        if answer is None:
            raise feed_errors.NotFoundError(url)
        if isinstance(answer, Exception):
            raise answer
        return answer


def _floor(answers):
    files = _Files(answers)
    found = feed_service._version_floor(  # pylint: disable=protected-access
        registry.REGISTRIES[_MAVEN], _SPRING, "6.0.0", files, lambda: None
    )
    return found, [url.rsplit(".", 1)[1] for url in files.urls]


def test_the_module_file_is_read_first_then_the_pom():
    module = registry.maven_module_url(_SPRING, "6.0.0")
    pom = registry.maven_pom_url(_SPRING, "6.0.0")
    assert _floor({module: _module(17)}) == ("17", ["module"])
    release = "<properties><maven.compiler.release>17</maven.compiler.release>"
    assert _floor({pom: _pom(release + "</properties>")}) == (
        "17",
        ["module", "pom"],
    )
    assert _floor({}) == ("", ["module", "pom"])
    assert _floor({module: b"not json"}) == ("", ["module"])
    with pytest.raises(feed_errors.FetchError):
        _floor({module: feed_errors.FetchError("down")})


# --- the warnings --------------------------------------------------------


def test_a_version_takes_its_lines_java_level():
    warned = upgrade_warnings.runtime_warnings(
        _MAVEN,
        "5.3.39",
        "6.1.14",
        _PUBLISHED,
        {"5.3.0": "8", "6.0.0": "17", "6.1.14": "17"},
    )
    assert warned.reasons == ("java 8 -> 17 (the package's own Java level)",)


@pytest.mark.parametrize(
    ("runtime", "unreadable"),
    [
        ({"5.3.0": "8"}, 0),
        ({"5.3.0": "8", "6.1.14": ""}, 1),
        ({"5.3.0": "17", "6.1.14": "17"}, 0),
    ],
    ids=["fix-line-not-read", "fix-level-unreadable", "same-level"],
)
def test_no_java_warning_without_a_higher_known_level(runtime, unreadable):
    warned = upgrade_warnings.runtime_warnings(
        _MAVEN, "5.3.39", "6.1.14", _PUBLISHED, runtime
    )
    assert not warned.reasons
    assert warned.unreadable == unreadable


@pytest.mark.parametrize(
    ("name", "installed", "fix", "expected"),
    [
        (
            _SPRING,
            "5.3.39",
            "6.1.14",
            "Spring Framework 6 needs Java 17 and Jakarta EE 9 (javax.* to"
            " jakarta.*)",
        ),
        (_SPRING, "2.5.6", "7.0.9", "Spring Framework 6 needs Java 17"),
        (
            "org.springframework.boot:spring-boot",
            "2.7.0",
            "3.5.0",
            "Spring Boot 3 needs Java 17",
        ),
        (_SPRING, "6.0.0", "6.1.14", None),
        (_SPRING, "5.3.20", "5.3.39", None),
        ("org.springframework.boot:spring-boot", "2.7.0", "2.7.18", None),
        (
            "org.springframework.security:spring-security-core",
            "5.8.0",
            "6.0.0",
            "Spring Security 6 needs Java 17",
        ),
        (
            "org.springframework.data:spring-data-commons",
            "2.7.0",
            "3.0.0",
            None,
        ),
        (_SPRING, "x", "6.1.14", None),
        (_SPRING, "5.3.39", "y", None),
    ],
)
def test_a_known_break_is_named_when_the_fix_crosses_it(
    name, installed, fix, expected
):
    found = upgrade_warnings.known_breaks(_MAVEN, name, installed, fix)
    if expected is None:
        assert not found
    else:
        (reason,) = found
        assert reason.startswith(expected)


def test_no_known_break_outside_maven():
    assert not upgrade_warnings.known_breaks(
        enums.PackageEcosystem.NPM, _SPRING, "5.3.39", "6.1.14"
    )
    assert not upgrade_warnings.known_breaks(_MAVEN, None, "5.3.39", "6.1.14")


def test_every_known_break_has_a_source():
    for entries in upgrade_warnings.KNOWN_BREAKS.values():
        for first, warning, source in entries:
            assert first > 0 and warning and source.startswith("https://")


def test_a_boot_group_has_a_break_for_each_major_it_lists():
    boot = "org.springframework.boot:spring-boot"
    names = {
        first: warning
        for first, warning, _ in upgrade_warnings.KNOWN_BREAKS[
            "org.springframework.boot"
        ]
    }
    assert sorted(names) == [3, 4]
    assert "Jackson 3" in names[4]
    assert "Servlet 6.1" in names[4]
    found = upgrade_warnings.known_breaks(_MAVEN, boot, "3.5.14", "4.0.0")
    assert found == (names[4],)
    both = upgrade_warnings.known_breaks(_MAVEN, boot, "2.7.10", "4.0.0")
    assert both == (names[3], names[4])
    assert not upgrade_warnings.known_breaks(_MAVEN, boot, "4.0.0", "4.1.0")


def test_stage_1_adds_the_known_break():
    result = lifecycle.Result(
        enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
        enums.LifecycleReason.OSV_FIX_LATER_MAJOR,
        ceiling_note="ceiling 5.3.39",
    )
    facts = lifecycle.Facts(
        ecosystem=_MAVEN,
        cve_id=None,
        package=_SPRING,
        arch="",
        installed="5.3.20",
        os=records.AssetOs(),
    )
    found = lifecycle._with_known_breaks(  # pylint: disable=protected-access
        result, facts, "6.1.14"
    )
    (reason,) = found.upgrade_warnings
    assert reason.startswith("Spring Framework 6 needs Java 17")
    assert found.ceiling_note == f"ceiling 5.3.39, warning: {reason}"
    assert found.state == enums.LifecycleState.MAJOR_UPGRADE_REQUIRED
