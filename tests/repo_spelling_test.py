"""Tests for noticing a repository path that differs only in case."""

# pylint: disable=missing-function-docstring,protected-access

import datetime
import json

from typer.testing import CliRunner

from patchtrain import cli
from patchtrain.domain import identity
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)


def _report(tmp_path, name, file):
    path = tmp_path / file
    path.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": name,
                "ArtifactType": "repository",
                "Results": [],
            }
        )
    )
    return path


def test_the_identity_keeps_the_name_as_typed():
    found = identity.repository_identity("/Users/Me/Repo")

    assert found.asset_id == "repo:/users/me/repo"
    assert found.spelling == "/Users/Me/Repo"


def test_a_url_spelling_leaves_out_the_credentials():
    found = identity.repository_identity(
        "https://user:token@Example.test/Org/Repo?x=1"
    )

    assert "token" not in (found.spelling or "")
    assert (found.spelling or "").endswith("Example.test/Org/Repo")


def test_the_same_spelling_again_says_nothing(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    for number in (1, 2):
        result = ingest_service.ingest_file(
            con, _report(tmp_path, "/Srv/App", f"r{number}.json"), now=_NOW
        )

    assert not result.history.case_spellings


def test_a_path_that_differs_only_in_case_is_noticed(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    first = ingest_service.ingest_file(
        con, _report(tmp_path, "/Srv/App", "r1.json"), now=_NOW
    )
    second = ingest_service.ingest_file(
        con, _report(tmp_path, "/srv/app", "r2.json"), now=_NOW
    )

    assert not first.history.case_spellings
    assert second.history.case_spellings == (
        ("repo:/srv/app", "/Srv/App", "/srv/app"),
    )
    assert con.execute(
        "SELECT count(*) FROM assets WHERE asset_id LIKE 'repo:%'"
    ).fetchone() == (1,)


def test_the_command_prints_the_warning(tmp_path):
    db_path = str(tmp_path / "t.duckdb")
    runner = CliRunner()
    runner.invoke(
        cli.app,
        [
            "--db",
            db_path,
            "ingest",
            str(_report(tmp_path, "/Srv/App", "a.json")),
        ],
    )

    ran = runner.invoke(
        cli.app,
        [
            "--db",
            db_path,
            "ingest",
            str(_report(tmp_path, "/srv/app", "b.json")),
        ],
    )

    assert ran.exit_code == 0, ran.output
    assert "repo:/srv/app was scanned as /Srv/App and /srv/app" in ran.output
    assert ran.output.endswith("their findings are merged.\n")
    assert "V4-D" not in ran.output
