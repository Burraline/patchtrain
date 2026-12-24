"""Tests for the app's own Java runtime (V4-D29 to V4-D31).

Synthetic build files and dates only (`example.test`, `CVE-2099-*`).
"""

import dataclasses
import datetime
import json

import feed_fakes
import pytest
from typer.testing import CliRunner

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import records
from patchtrain.ingest import build_files
from patchtrain.policy import java_runtime
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import repository

_D = datetime.date
_V = enums.JavaVendor
_K = enums.BuildFileKind
_POM_NS = "http://maven.apache.org/POM/4.0.0"


def _pom(inside):
    return f'<project xmlns="{_POM_NS}">{inside}</project>'.encode()


def _props(**values):
    items = "".join(f"<{k}>{v}</{k}>" for k, v in values.items())
    return f"<properties>{items}</properties>"


def _read(*files):
    return build_files.read_java(files)


# --- the build files -------------------------------------------------------


@pytest.mark.parametrize(
    ("pom", "level"),
    [
        (_pom(_props(**{"maven.compiler.release": "17"})), "17"),
        (_pom(_props(**{"maven.compiler.target": "1.8"})), "8"),
        (_pom(_props(**{"java.version": "1.8"})), "8"),
        (
            _pom(
                _props(**{"java.version": "11"}) + "<build><plugins><plugin>"
                "<artifactId>maven-compiler-plugin</artifactId>"
                "<configuration><release>${java.version}</release>"
                "</configuration></plugin></plugins></build>"
            ),
            "11",
        ),
        (
            _pom(
                _props(**{"java.version": "8", "maven.compiler.release": "17"})
            ),
            None,
        ),
        (_pom(_props(**{"maven.compiler.release": "${missing}"})), None),
        (_pom(_props(**{"maven.compiler.release": "seventeen"})), None),
        (_pom(""), None),
    ],
)
def test_the_pom_gives_one_level(pom, level):
    found = _read((_K.POM, pom))
    assert found.level == level
    assert found.level_from == (_K.POM if level else None)


@pytest.mark.parametrize(
    ("gradle", "level"),
    [
        (
            "java { toolchain {"
            " languageVersion = JavaLanguageVersion.of(17) } }",
            "17",
        ),
        (
            "java { toolchain {"
            " languageVersion.set(JavaLanguageVersion.of(21)) } }",
            "21",
        ),
        ("sourceCompatibility = JavaVersion.VERSION_1_8", "8"),
        ("sourceCompatibility = '1.8'\ntargetCompatibility = '1.8'", "8"),
        ("kotlin { jvmToolchain(17) }", "17"),
        ("// sourceCompatibility = 8\nsourceCompatibility = 11", "11"),
        ("/* JavaLanguageVersion.of(8) */ sourceCompatibility = 17", "17"),
        ("sourceCompatibility = 8\ntargetCompatibility = 11", None),
        ("plugins { id 'java' }", None),
    ],
)
def test_the_gradle_build_gives_one_level(gradle, level):
    assert _read((_K.GRADLE, gradle.encode())).level == level


@pytest.mark.parametrize(
    ("image", "vendor"),
    [
        ("eclipse-temurin:8-jre", _V.TEMURIN),
        ("docker.io/library/eclipse-temurin:17-jdk-alpine", _V.TEMURIN),
        ("registry.example.test:5000/eclipse-temurin", _V.TEMURIN),
        ("amazoncorretto:8", _V.CORRETTO),
        ("public.ecr.aws/amazoncorretto/amazoncorretto:17", _V.CORRETTO),
        ("registry.access.redhat.com/ubi8/openjdk-8:1.20", _V.REDHAT),
        ("registry.redhat.io/ubi9/openjdk-17-runtime", _V.REDHAT),
        ("container-registry.oracle.com/java/jdk:21", _V.ORACLE),
        ("eclipse-temurin@sha256:" + "a" * 64, _V.TEMURIN),
        ("openjdk:8-jre", None),
        ("debian:12", None),
        ("${BASE_IMAGE}", None),
    ],
)
def test_the_image_names_the_vendor(image, vendor):
    assert build_files.image_vendor(image) == vendor


def test_the_last_from_is_the_image_the_app_runs_in():
    dockerfile = (
        "FROM maven:3-eclipse-temurin-17 AS build\n"
        "RUN mvn package\n"
        "from --platform=linux/amd64 amazoncorretto:8 AS run\n"
        "COPY --from=build /app.jar /app.jar\n"
    )
    assert build_files.dockerfile_vendor(dockerfile) == _V.CORRETTO
    assert build_files.dockerfile_vendor("RUN echo no image") is None


def test_the_files_together():
    found = _read(
        (_K.POM, _pom(_props(**{"java.version": "1.8"}))),
        (_K.DOCKERFILE, b"FROM eclipse-temurin:8-jre\n"),
        (
            _K.GRADLE,
            b"java { toolchain { vendor = JvmVendorSpec.AMAZON } }",
        ),
    )
    assert found == records.JavaRuntime("8", _K.POM, _V.TEMURIN, _K.DOCKERFILE)
    gradle_only = _read(
        (
            _K.GRADLE,
            b"java { toolchain { languageVersion = JavaLanguageVersion.of(11)\n"
            b"vendor = JvmVendorSpec.ADOPTIUM } }",
        )
    )
    assert gradle_only == records.JavaRuntime(
        "11", _K.GRADLE, _V.TEMURIN, _K.GRADLE
    )
    disagree = _read(
        (_K.POM, _pom(_props(**{"java.version": "8"}))),
        (_K.GRADLE, b"sourceCompatibility = 17"),
    )
    assert disagree.level is None


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("pom.xml", _K.POM),
        ("app-1.0.pom", _K.POM),
        ("build.gradle", _K.GRADLE),
        ("build.gradle.kts", _K.GRADLE),
        ("Dockerfile", _K.DOCKERFILE),
        ("Containerfile", _K.DOCKERFILE),
        ("app.Dockerfile", _K.DOCKERFILE),
        ("Dockerfile.prod", _K.DOCKERFILE),
    ],
)
def test_the_kind_is_from_the_name(name, kind):
    assert build_files.kind_of(name) == kind


@pytest.mark.parametrize("name", ["settings.gradle", "package.json", "pom"])
def test_another_file_is_refused(name):
    with pytest.raises(build_files.BuildFileError):
        build_files.kind_of(name)


@pytest.mark.parametrize(
    "files",
    [
        [(_K.POM, b"not xml")],
        [(_K.POM, b'<!DOCTYPE p [<!ENTITY e "x">]><project>&e;</project>')],
        [(_K.GRADLE, b"\xff\xfe")],
        [(_K.DOCKERFILE, b"FROM x\n" + b"#" * build_files.MAX_BYTES)],
    ],
)
def test_a_bad_build_file_is_refused(files):
    with pytest.raises(build_files.BuildFileError):
        build_files.read_java(files)


# --- the status line -------------------------------------------------------


def _support(eol, extended=None):
    return records.ReleaseSupport("8", None, None, eol, extended)


_DATES = {
    _V.REDHAT: {"8": _support(_D(2099, 1, 31))},
    _V.TEMURIN: {"8": _support(_D(2099, 12, 31))},
    _V.ORACLE: {"8": _support(_D(2098, 3, 31), _D(2099, 6, 30))},
}
_JAVA_8 = records.JavaRuntime("8", _K.POM)


@pytest.mark.parametrize(
    ("vendor", "today", "text", "ended"),
    [
        (_V.REDHAT, _D(2099, 2, 1), "java 8 (Red Hat: ended 2099-01-31)", True),
        (
            _V.REDHAT,
            _D(2099, 1, 31),
            "java 8 (Red Hat: ended 2099-01-31)",
            True,
        ),
        (
            _V.REDHAT,
            _D(2099, 1, 30),
            "java 8 (Red Hat: supported to 2099-01-31)",
            False,
        ),
        (
            _V.ORACLE,
            _D(2099, 1, 1),
            "java 8 (Oracle: ended 2098-03-31, extended support to"
            " 2099-06-30)",
            True,
        ),
        (
            _V.CORRETTO,
            _D(2099, 1, 1),
            "java 8 (Corretto; end-of-life dates not synced)",
            False,
        ),
        (
            None,
            _D(2098, 1, 1),
            "java 8, vendor not detected: support ends between 2098-03-31"
            " (Oracle) and 2099-12-31 (Temurin)",
            False,
        ),
        (
            None,
            _D(2098, 4, 1),
            "java 8, vendor not detected: support ends between 2098-03-31"
            " (Oracle) and 2099-12-31 (Temurin)",
            True,
        ),
    ],
)
def test_the_status_line(vendor, today, text, ended):
    assert java_runtime.status(_JAVA_8, vendor, _DATES, today) == (
        java_runtime.Status(text, ended)
    )


def test_the_status_without_dates_or_a_level():
    assert java_runtime.status(_JAVA_8, None, {}, _D(2099, 1, 1)) == (
        java_runtime.Status(
            "java 8, vendor not detected; end-of-life dates not synced", False
        )
    )
    assert java_runtime.status(
        records.JavaRuntime("99", _K.POM), _V.REDHAT, _DATES, _D(2099, 1, 1)
    ) == java_runtime.Status("java 99 (Red Hat: no end date listed)", False)
    assert (
        java_runtime.status(records.JavaRuntime(), None, _DATES, _D(2099, 1, 1))
        is None
    )
    one = {_V.TEMURIN: _DATES[_V.TEMURIN]}
    assert java_runtime.status(_JAVA_8, None, one, _D(2099, 1, 1)).text == (
        "java 8, vendor not detected: support ends 2099-12-31 (Temurin)"
    )


def test_the_asset_s_setting_then_detected_then_the_team_s():
    detected = records.JavaRuntime("8", _K.POM, _V.TEMURIN, _K.DOCKERFILE)
    by_asset = {"repo:a": _V.REDHAT}
    by_team = {"payments": _V.CORRETTO}
    pick = java_runtime.vendor_for
    assert pick(detected, "repo:a", "payments", by_asset, by_team) == (
        _V.REDHAT
    )  # The asset's own setting corrects a mislabelled image.
    assert pick(detected, "repo:b", "payments", by_asset, by_team) == (
        _V.TEMURIN
    )  # Detected beats the team's setting.
    assert pick(_JAVA_8, "repo:a", "payments", by_asset, by_team) == _V.REDHAT
    assert pick(_JAVA_8, "repo:b", "payments", by_asset, by_team) == (
        _V.CORRETTO
    )
    assert pick(_JAVA_8, "repo:b", "other", by_asset, by_team) is None
    assert pick(_JAVA_8, "repo:b", None, by_asset, by_team) is None


# --- end to end ------------------------------------------------------------

_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=datetime.UTC)
_REPO = "/srv/example.test/billing"


def _trivy_report():
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": _REPO,
            "ArtifactType": "repository",
            "Results": [
                {
                    "Target": "pom.xml",
                    "Class": "lang-pkgs",
                    "Type": "pom",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2099-71001",
                            "PkgName": "org.example.test:lib",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "1.0.1",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
    ).encode()


def _eol(cycle, eol):
    return json.dumps(
        [{"cycle": cycle, "releaseDate": "2014-03-18", "eol": eol}]
    ).encode()


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    directory = tmp_path / "t.duckdb.snapshots"
    fetcher = feed_fakes.Fetcher()
    fetcher.overrides["redhat-build-of-openjdk"] = _eol("8", "2099-01-31")
    fetcher.overrides["eclipse-temurin"] = _eol("8", "2099-12-31")
    fetcher.overrides["amazon-corretto"] = _eol("8", "2099-11-30")
    fetcher.overrides["oracle-jdk"] = _eol("8", "2099-03-31")
    feed_service.sync_feeds(
        con, directory, now=_NOW, fetcher=fetcher, amazon_enabled=False
    )
    report = tmp_path / "report.json"
    report.write_bytes(_trivy_report())
    return con, directory, tmp_path, report


def _ingest(con, report, *build):
    java = ingest_service.read_build_files(build) if build else None
    return ingest_service.ingest_file(
        con, report, now=_NOW, scanner="trivy", java=java
    )


def _evaluate(con, directory, rules=None):
    return evaluate_service.evaluate(
        con,
        directory,
        now=_NOW,
        run_id=None,
        loaded_rules=(
            fleet_rules.LoadedRules(rules, "hash")
            if rules is not None
            else None
        ),
    )


def test_a_repo_on_an_ended_java_says_so_on_its_findings(env):
    con, directory, tmp_path, report = env
    pom = tmp_path / "pom.xml"
    pom.write_bytes(_pom(_props(**{"java.version": "1.8"})))
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_bytes(b"FROM registry.access.redhat.com/ubi8/openjdk-8\n")
    _ingest(con, report, pom, dockerfile)

    result = _evaluate(con, directory)

    line = "java 8 (Red Hat: ended 2099-01-31); build files read 2099-02-01"
    (decision,) = result.decisions
    assert decision.upgrade_warnings[-1] == line
    assert result.runtimes == ((result.rows[0].asset_id, line, True),)
    assert decision.priority_tier is not None
    stored = report_service.stored_report(con)
    assert stored.runtimes == result.runtimes
    document = json.loads(
        report_service.render(stored, report_service.ReportFormat.JSON)
    )
    asset = document["findings"][0]["asset"]
    assert asset["asset_id"] == result.rows[0].asset_id
    assert document["runtimes"] == [
        {
            "asset": asset,
            "runtime": "java",
            "line": line,
            "ended": True,
        }
    ]
    table = report_service.render(stored, report_service.ReportFormat.TABLE)
    assert f"{line} ENDED" in table
    assert "WARN" in table


def test_the_tier_is_the_same_with_or_without_the_note(env, tmp_path):
    con, directory, _, report = env
    _ingest(con, report)
    without = _evaluate(con, directory).decisions[0]
    pom = tmp_path / "pom.xml"
    pom.write_bytes(_pom(_props(**{"java.version": "8"})))
    _ingest(con, report, pom)
    with_note = _evaluate(con, directory).decisions[0]
    assert with_note.upgrade_warnings != without.upgrade_warnings
    for field in ("priority_tier", "lifecycle_state", "primary_queue"):
        assert getattr(with_note, field) == getattr(without, field)


def test_an_undetected_vendor_uses_the_rule_then_the_range(env, tmp_path):
    con, directory, _, report = env
    pom = tmp_path / "pom.xml"
    pom.write_bytes(_pom(_props(**{"java.version": "8"})))
    _ingest(con, report, pom)
    asset = repository.java_runtimes(con).popitem()[0]

    ranged = _evaluate(con, directory)
    assert ranged.runtimes == (
        (
            asset,
            "java 8, vendor not detected: support ends between 2099-01-31"
            " (Red Hat) and 2099-12-31 (Temurin); build files read 2099-02-01",
            True,
        ),
    )
    ruled = _evaluate(
        con,
        directory,
        fleet.FleetRules(java_vendors_by_asset={asset: _V.TEMURIN}),
    )
    assert ruled.runtimes == (
        (
            asset,
            "java 8 (Temurin: supported to 2099-12-31);"
            " build files read 2099-02-01",
            False,
        ),
    )
    assert not any(
        "java 8" in warning for warning in ruled.decisions[0].upgrade_warnings
    )


def test_without_build_files_nothing_changes(env):
    con, directory, _, report = env
    _ingest(con, report)
    result = _evaluate(con, directory)
    assert not result.runtimes
    assert not any(
        "jdk" in snapshot for snapshot in result.run.feed_snapshot_ids
    )
    stored = report_service.stored_report(con)
    table = report_service.render(stored, report_service.ReportFormat.TABLE)
    assert "Runtimes" not in table


def test_build_files_need_a_scan_of_one_asset():
    one = ingest_service._one_asset  # pylint: disable=protected-access
    assert one(["repo:a", "repo:a"]) == "repo:a"
    for many in (["repo:a", "repo:b"], []):
        with pytest.raises(errors.UserError, match="one repository or image"):
            one(many)


def test_a_missing_or_wrong_build_file_is_refused_by_name(tmp_path):
    with pytest.raises(errors.UserError, match="cannot read pom.xml"):
        ingest_service.read_build_files([tmp_path / "pom.xml"])
    other = tmp_path / "secrets.txt"
    other.write_text("token=abc")
    with pytest.raises(errors.UserError) as raised:
        ingest_service.read_build_files([other])
    assert "abc" not in str(raised.value)


def test_the_cli_reads_the_build_files(env, tmp_path):
    _, _, _, report = env
    database = tmp_path / "cli.duckdb"
    pom = tmp_path / "pom.xml"
    pom.write_bytes(_pom(_props(**{"java.version": "1.8"})))
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_bytes(b"FROM eclipse-temurin:8-jre\n")
    runner = CliRunner()
    assert (
        runner.invoke(cli.app, ["--db", str(database), "init-db"]).exit_code
        == 0
    )
    result = runner.invoke(
        cli.app,
        [
            "--db",
            str(database),
            "ingest",
            str(report),
            "--scanner",
            "trivy",
            "--build-file",
            str(pom),
            "--build-file",
            str(dockerfile),
        ],
    )
    assert result.exit_code == 0, result.output
    assert (
        "Build files: java 8 (pom), vendor temurin (dockerfile)."
        in result.output
    )


# --- review follow-ups -----------------------------------------------


def test_a_url_string_does_not_hide_a_gradle_level():
    gradle = (
        b'repositories { maven { url "https://repo.example.test/m2" } };'
        b" sourceCompatibility = 17 // was 11\n"
        b"/* JavaLanguageVersion.of(8) */\n"
        b"def s = 'http://x.example.test' // jvmToolchain(21)\n"
    )
    assert build_files.read_java([(_K.GRADLE, gradle)]) == records.JavaRuntime(
        "17", _K.GRADLE, None, None
    )


@pytest.mark.parametrize(
    ("image", "vendor"),
    [
        ("registry.example.test/ubi8/openjdk-17", _V.REDHAT),
        ("ubi9/openjdk-21-runtime:1.20", _V.REDHAT),
        ("registry.example.test/ubi/openjdk-17", None),
        ("registry.example.test/subi8/openjdk-17", None),
        ("registry.example.test/ubi8-mirror/openjdk-17", None),
        ("registry.example.test/ubi8/tools/openjdk-17", None),
    ],
)
def test_red_hat_needs_a_ubi_folder_right_above_openjdk(image, vendor):
    assert build_files.image_vendor(image) == vendor


def test_a_stored_reading_shows_the_day_it_was_read():
    stored = records.JavaRuntime("8", _K.POM, _V.REDHAT, _K.DOCKERFILE)
    stored = dataclasses.replace(stored, read_on=_D(2099, 1, 5))
    found = java_runtime.status(stored, _V.REDHAT, _DATES, _D(2099, 2, 1))
    assert found == java_runtime.Status(
        "java 8 (Red Hat: ended 2099-01-31); build files read 2099-01-05", True
    )
