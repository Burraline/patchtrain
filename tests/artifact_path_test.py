"""`ingest --artifact-path` for a Trivy report with a relative name (V4-D16).

Every report is synthetic (`example.test`, `CVE-2099-*`).
"""

# pylint: disable=missing-function-docstring

import datetime
import io
import json

import duckdb
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.ingest import common
from patchtrain.ingest import trivy
from patchtrain.services import errors
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_NOW = datetime.datetime(2099, 1, 3, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()


def _report(name=".", kind="filesystem"):
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": name,
            "ArtifactType": kind,
            "Results": [
                {
                    "Target": "package-lock.json",
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2099-50001",
                            "PkgName": "example-lib",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "1.0.1",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
    ).encode()


def _parse(data, artifact_path):
    return trivy.parse(
        io.BytesIO(data), observed_at=_NOW, artifact_path=artifact_path
    )


def _refusal(data, artifact_path):
    with pytest.raises(common.ScanParseError) as caught:
        _parse(data, artifact_path)
    return str(caught.value)


@pytest.mark.parametrize(
    ("kind", "path", "asset_id"),
    [
        ("filesystem", "/srv/Example/App", "fs:/srv/Example/App"),
        ("repository", "/srv/Example/App", "repo:/srv/example/app"),
        ("filesystem", "C:\\work\\app", "fs:C:\\work\\app"),
    ],
)
def test_the_path_names_the_asset_of_a_relative_report(kind, path, asset_id):
    (asset,) = _parse(_report(".", kind), path).assets
    assert asset.asset_id == asset_id


@pytest.mark.parametrize("name", [".", "./", "app", "../app"])
def test_any_relative_name_takes_the_path(name):
    (asset,) = _parse(_report(name), "/srv/app").assets
    assert asset.asset_id == "fs:/srv/app"


def test_without_the_option_the_refusal_names_it():
    assert _refusal(_report("."), None) == (
        "the artifact name: it is a relative path (such as `.`), which"
        " names a different folder depending on where Trivy ran, so two"
        " folders could become one asset; re-run Trivy with the folder's"
        " full path, from inside the folder: trivy fs --format json"
        ' --output report.json "$PWD"; or give the folder\'s full path to'
        " ingest instead: --artifact-path /full/path"
    )


def test_an_image_report_refuses_the_option():
    data = _report("registry.example.test/team/app:1", "container_image")
    assert _refusal(data, "/srv/app") == (
        "--artifact-path applies to a repository or filesystem report;"
        " this report is of a container image"
    )


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("/srv/app", "filesystem"),
        ("https://git.example.test/team/app", "repository"),
        ("git@git.example.test:team/app.git", "repository"),
    ],
)
def test_a_report_that_names_its_own_place_refuses_the_option(name, kind):
    assert _refusal(_report(name, kind), "/srv/other") == (
        "--artifact-path applies only when the report's artifact name is a"
        " relative path; this report names its own full path or URL, so"
        " leave the option out"
    )


@pytest.mark.parametrize(
    "path",
    ["", ".", "app", "~/app", "C:app", "https://git.example.test/a/b"],
)
def test_the_option_must_be_a_full_path(path):
    assert _refusal(_report("."), path) == (
        "--artifact-path must be the folder's full path, such as /srv/app"
    )


@pytest.mark.parametrize(
    ("path", "error"),
    [
        ("/srv/a\tb", "the artifact name has an unusable character"),
        ("/srv/a\u200bb", "the artifact name has an unusable character"),
        ("/" + "a" * 256, "the artifact name must be 1 to 256 characters"),
    ],
)
def test_the_path_is_checked_like_an_artifact_name(path, error):
    assert _refusal(_report("."), path) == f"--artifact-path: {error}"


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _given(con):
    return con.execute(
        "SELECT scan_id, artifact_path_given FROM scans ORDER BY scan_id"
    ).fetchall()


def test_the_scan_records_that_the_path_came_from_the_option(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    relative = _write(tmp_path, "rel.json", _report("."))
    full = _write(tmp_path, "full.json", _report("/srv/b"))
    one = ingest_service.ingest_file(
        con, relative, now=_NOW, artifact_path="/srv/a"
    )
    other = ingest_service.ingest_file(con, full, now=_NOW)
    assert dict(_given(con)) == {one.scan_id: True, other.scan_id: False}


def test_one_report_for_two_folders_is_two_scans(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    path = _write(tmp_path, "rel.json", _report("."))
    first = ingest_service.ingest_file(
        con, path, now=_NOW, artifact_path="/srv/a"
    )
    second = ingest_service.ingest_file(
        con, path, now=_NOW, artifact_path="/srv/b"
    )
    again = ingest_service.ingest_file(
        con, path, now=_NOW, artifact_path="/srv/a"
    )
    assert first.scan_id != second.scan_id
    assert (again.already_ingested, again.scan_id) == (True, first.scan_id)
    assets = con.execute("SELECT asset_id FROM assets ORDER BY 1").fetchall()
    assert assets == [("fs:/srv/a",), ("fs:/srv/b",)]


@pytest.mark.parametrize(
    ("scanner", "label"),
    [("auto", "Nessus"), ("generic", "generic")],
)
def test_the_option_is_refused_for_other_formats(tmp_path, scanner, label):
    con = db.connect(tmp_path / "t.duckdb")
    path = _write(tmp_path, "x.csv", b"plugin_id,host\n1,h\n")
    with pytest.raises(errors.UserError) as caught:
        ingest_service.ingest_file(
            con, path, now=_NOW, scanner=scanner, artifact_path="/srv/a"
        )
    assert str(caught.value) == (
        "--artifact-path applies to Trivy reports only; this file is read"
        f" with the {label} adapter"
    )


def test_a_database_from_before_the_option_reads_false(tmp_path):
    path = tmp_path / "t.duckdb"
    (first,) = [m for m in db.load_migrations() if m.version == 1]
    con = duckdb.connect(str(path))
    con.execute(first.sql)
    con.execute("INSERT INTO schema_migrations VALUES (1, 'initial', now())")
    con.execute(
        "INSERT INTO scans (scan_id, source_format, source_filename,"
        " ingested_at, asset_count, finding_count)"
        " VALUES ('scan-old', 'trivy_json', 'old.json', now(), 0, 0)"
    )
    con.close()
    con = db.connect(path)
    assert _given(con) == [("scan-old", False)]


def test_the_cli_stores_the_report_under_the_path(tmp_path):
    path = _write(tmp_path, "rel.json", _report("."))
    database = tmp_path / "t.duckdb"
    result = _RUNNER.invoke(
        cli.app,
        [
            "--db",
            str(database),
            "ingest",
            str(path),
            "--artifact-path",
            "/srv/example/app",
        ],
    )
    assert result.exit_code == 0, result.output
    con = db.connect(database)
    assets = con.execute("SELECT asset_id FROM assets").fetchall()
    assert assets == [("fs:/srv/example/app",)]


def test_the_cli_refuses_the_option_for_a_vex_file(tmp_path):
    vex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.test/vex/1",
        "author": "Example",
        "timestamp": "2099-01-01T00:00:00Z",
        "version": 1,
        "statements": [],
    }
    path = _write(tmp_path, "a.vex.json", json.dumps(vex).encode())
    result = _RUNNER.invoke(
        cli.app,
        [
            "--db",
            str(tmp_path / "t.duckdb"),
            "ingest",
            str(path),
            "--artifact-path",
            "/srv/a",
        ],
    )
    assert result.exit_code != 0
    assert "--lockfile and --artifact-path apply to scans only" in (
        result.output
    )


@pytest.mark.parametrize("name", ["", "   "])
@pytest.mark.parametrize("artifact_path", [None, "/srv/app"])
def test_a_missing_name_is_refused_with_or_without_the_option(
    name, artifact_path
):
    assert (
        _refusal(_report(name), artifact_path)
        == "the report has no artifact name"
    )


@pytest.mark.parametrize("path", [" /srv/app", "/srv/app ", "/srv/app\t"])
def test_white_space_around_the_path_is_refused_not_stripped(tmp_path, path):
    con = db.connect(tmp_path / "t.duckdb")
    report = _write(tmp_path, "rel.json", _report("."))
    ingest_service.ingest_file(con, report, now=_NOW, artifact_path="/srv/app")
    with pytest.raises(errors.UserError) as caught:
        ingest_service.ingest_file(con, report, now=_NOW, artifact_path=path)
    assert str(caught.value) == (
        "--artifact-path starts or ends with white space; give the path"
        " exactly"
    )
    assert len(_given(con)) == 1
