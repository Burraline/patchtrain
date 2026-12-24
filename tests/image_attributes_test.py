"""Image scan attributes and name privacy (V2B-D2).

Synthetic reports only (`registry.example.test`, `sha256:` of repeated
digits). The image digest and `ImageID` are stored beside the scan, never in
the asset identity.
"""

import datetime
import io
import json
import pathlib

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.ingest import trivy
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "trivy"
_NOW = datetime.datetime(2099, 1, 3, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_A = "sha256:" + "a" * 64
_ONE = "sha256:" + "1" * 64
_NINE = "sha256:" + "9" * 64
_Z = "z" * 64


def _parse(name):
    with open(_FIXTURES / f"{name}.json", "rb") as stream:
        return trivy.parse(stream, observed_at=_NOW)


def _parse_report(**changes):
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example.test/team/app:1",
        "ArtifactType": "container_image",
        "Metadata": {},
        "Results": [],
    }
    report.update(changes)
    return trivy.parse(
        io.BytesIO(json.dumps(report).encode()), observed_at=_NOW
    )


@pytest.mark.parametrize(
    ("name", "digest", "image_id", "digest_only"),
    [
        ("image_rhel9", _A, _ONE, 0),
        ("image_digest_only", _NINE, "sha256:" + "3" * 64, 1),
        ("image_no_tag", "sha256:" + "f" * 64, "sha256:" + "2" * 64, 0),
        ("repository", None, None, 0),
        ("filesystem", None, None, 0),
    ],
)
def test_the_attributes_of_each_fixture(name, digest, image_id, digest_only):
    scan = _parse(name)
    assert (scan.image_digest, scan.image_id, scan.digest_only_images) == (
        digest,
        image_id,
        digest_only,
    )


def test_the_digest_is_not_part_of_the_identity():
    first = _parse("image_rhel9")
    assert "sha256" not in first.assets[0].asset_id
    assert first.assets[0].asset_id == (
        "image:registry.example.test/team/app:1.4.2"
    )


@pytest.mark.parametrize(
    ("metadata", "digest", "image_id"),
    [
        (
            {
                "ImageID": _ONE,
                "RepoDigests": [f"registry.example.test/team/app@{_A}"],
            },
            _A,
            _ONE,
        ),
        # The repository digest must be for this image's own name.
        (
            {"RepoDigests": [f"registry.example.test/other/app@{_A}"]},
            None,
            None,
        ),
        # The name is compared lower-cased, and the first match wins.
        (
            {
                "RepoDigests": [
                    f"x.example.test/team/app@{_NINE}",
                    f"REGISTRY.example.test/team/APP@{_A}",
                ]
            },
            _A,
            None,
        ),
        # Anything that is not exactly sha256 and 64 lower-case hex is dropped.
        ({"ImageID": "sha256:" + "A" * 64}, None, None),
        ({"ImageID": "sha256:" + "1" * 63}, None, None),
        ({"ImageID": "md5:" + "1" * 64}, None, None),
        ({"ImageID": _ONE + "\n"}, None, None),
        ({"ImageID": 5}, None, None),
        (
            {"RepoDigests": [f"registry.example.test/team/app@sha256:{_Z}"]},
            None,
            None,
        ),
        # An upper-case digest is dropped, never lower-cased.
        (
            {
                "RepoDigests": [
                    "registry.example.test/team/app@sha256:" + "A" * 64
                ]
            },
            None,
            None,
        ),
        (
            {
                "RepoDigests": [
                    "REGISTRY.example.test/team/app@sha256:" + "A" * 64,
                    f"registry.example.test/team/app@{_A}",
                ]
            },
            _A,
            None,
        ),
        ({"RepoDigests": ["no digest here", 7, None]}, None, None),
        ({"RepoDigests": "registry.example.test/team/app@" + _A}, None, None),
        ({"RepoDigests": {}}, None, None),
    ],
)
def test_digests_are_accepted_only_in_their_exact_form(
    metadata, digest, image_id
):
    scan = _parse_report(Metadata=metadata)
    assert (scan.image_digest, scan.image_id) == (digest, image_id)


def test_a_reference_digest_wins_over_repo_digests():
    scan = _parse_report(
        ArtifactName=f"registry.example.test/team/app@{_NINE}",
        Metadata={"RepoDigests": [f"registry.example.test/team/app@{_A}"]},
    )
    assert scan.image_digest == _NINE
    assert scan.digest_only_images == 1


def test_metadata_that_is_not_an_object_gives_none():
    scan = _parse_report(Metadata="text")
    assert (scan.image_digest, scan.image_id) == (None, None)


def test_a_repository_never_gets_image_attributes():
    scan = _parse_report(
        ArtifactType="repository",
        ArtifactName="https://git.example.test/team/app.git",
        Metadata={"ImageID": _ONE},
    )
    assert (scan.image_digest, scan.image_id, scan.digest_only_images) == (
        None,
        None,
        0,
    )


# --- stored --------------------------------------------------------------


def test_the_attributes_are_stored_beside_the_scan(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(con, _FIXTURES / "image_rhel9.json", now=_NOW)
    ingest_service.ingest_file(con, _FIXTURES / "repository.json", now=_NOW)
    rows = con.execute(
        "SELECT source_filename, image_digest, image_id FROM scans ORDER BY 1"
    ).fetchall()
    assert rows == [
        ("image_rhel9.json", _A, _ONE),
        ("repository.json", None, None),
    ]
    assert con.execute(
        "SELECT asset_id FROM assets WHERE asset_id LIKE 'image:%'"
    ).fetchall() == [("image:registry.example.test/team/app:1.4.2",)]


# --- the summary -----------------------------------------------------------


def _ingest(tmp_path, name):
    return _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "t.duckdb"), "ingest", str(_FIXTURES / name)],
    )


def test_a_digest_only_image_says_how_it_is_stored(tmp_path):
    run = _ingest(tmp_path, "image_digest_only.json")
    assert run.exit_code == 0
    assert (
        "The image was given by digest only, so it is stored with the tag @"
        " and the first 12 digits of its digest; a later scan of the same"
        " digest is the same asset."
    ) in run.output


@pytest.mark.parametrize(
    "name", ["image_rhel9.json", "image_no_tag.json", "repository.json"]
)
def test_other_artifacts_print_no_digest_line(tmp_path, name):
    run = _ingest(tmp_path, name)
    assert run.exit_code == 0
    assert "digest only" not in run.output


# --- names stay out of counts-only reports --------------------------------


@pytest.mark.parametrize("command", ["actions", "priority-vs-source"])
def test_counts_only_reports_never_print_an_image_or_repository_name(
    tmp_path, monkeypatch, command
):
    monkeypatch.setattr(feed_service, "default_fetcher", feed_fakes.Fetcher)
    database = str(tmp_path / "t.duckdb")
    assert (
        _RUNNER.invoke(cli.app, ["--db", database, "sync-feeds"]).exit_code == 0
    )
    for name in (
        "image_rhel9",
        "image_alpine",
        "image_digest_only",
        "repository",
        "filesystem",
    ):
        run = _RUNNER.invoke(
            cli.app,
            ["--db", database, "ingest", str(_FIXTURES / f"{name}.json")],
        )
        assert run.exit_code == 0, run.output
    evaluated = _RUNNER.invoke(cli.app, ["--db", database, "evaluate"])
    assert evaluated.exit_code == 0, evaluated.output
    for extra in ([], ["--format", "json"]):
        result = _RUNNER.invoke(cli.app, ["--db", database, command, *extra])
        assert result.exit_code == 0, result.output
        for leak in (
            "registry.example.test",
            "git.example.test",
            "team/app",
            "tools/runner",
            "image:",
            "repo:",
            "fs:",
            "/srv/app",
            "sha256:",
        ):
            assert leak not in result.output
