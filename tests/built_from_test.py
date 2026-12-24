"""Tests for linking an image to its repository (V4-D54, V4-D55)."""

# pylint: disable=missing-function-docstring,protected-access

import datetime
import io
import json

import pytest
from typer.testing import CliRunner
from upgrade_plan_test import _RUN
from upgrade_plan_test import _row

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.ingest import trivy
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import links

_T0 = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_LABEL = "org.opencontainers.image.source"
_REPO_URL = "https://github.com/Example-Org/Shop"
_REPO = "repo:https://github.com/example-org/shop"
_IMAGE = "image:registry.example.test/shop/api:1.4"


def _image_report(label=_REPO_URL, labels=True):
    config = {"Labels": {_LABEL: label}} if labels else {}
    return {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example.test/shop/api:1.4",
        "ArtifactType": "container_image",
        "Metadata": {"ImageConfig": {"config": config}},
        "Results": [],
    }


def _write(tmp_path, name, report):
    path = tmp_path / name
    path.write_text(json.dumps(report))
    return path


def _repo_report(url=_REPO_URL):
    return {
        "SchemaVersion": 2,
        "ArtifactName": url,
        "ArtifactType": "repository",
        "Results": [],
    }


@pytest.mark.parametrize(
    ("label", "asset_id"),
    [
        ("https://github.com/Example-Org/Shop", _REPO),
        ("https://github.com/example-org/shop.git", _REPO),
        ("https://github.com/example-org/shop/", _REPO),
        ("https://user:token@github.com/example-org/shop", _REPO),
        ("https://github.com/example-org/shop?x=1#y", _REPO),
    ],
)
def test_a_source_label_becomes_the_repository_identity(label, asset_id):
    found = identity.source_repository_identity(label)

    assert found is not None
    assert found.asset_id == asset_id


@pytest.mark.parametrize(
    "label",
    [
        "git@github.com:example-org/shop.git",
        "ssh://git@github.com/example-org/shop",
        "http://github.com/example-org/shop",
        "https://github.com/shop",
        "https:///example-org/shop",
        "https://github.com/example-org/sh\x1bop",
        "https://github.com/" + "a" * 200 + "/b",
        "",
        "not a url",
    ],
)
def test_a_label_that_is_not_a_usable_https_url_is_refused(label):
    assert identity.source_repository_identity(label) is None


def test_the_trivy_reader_takes_the_label_of_an_image():
    data = json.dumps(_image_report()).encode()

    parsed = trivy.parse(io.BytesIO(data), observed_at=_T0)

    assert parsed.sources == ((_IMAGE, _REPO),)
    assert parsed.ignored_sources == 0


def test_a_label_that_cannot_be_used_is_counted_and_never_kept():
    data = json.dumps(_image_report("git@github.com:o/r.git")).encode()

    parsed = trivy.parse(io.BytesIO(data), observed_at=_T0)

    assert not parsed.sources
    assert parsed.ignored_sources == 1


def test_an_image_without_a_label_has_nothing_to_count():
    data = json.dumps(_image_report(labels=False)).encode()

    parsed = trivy.parse(io.BytesIO(data), observed_at=_T0)

    assert (parsed.sources, parsed.ignored_sources) == ((), 0)


def test_a_repository_report_never_reads_a_label():
    report = _repo_report()
    report["Metadata"] = {"ImageConfig": {"config": {"Labels": {_LABEL: "x"}}}}

    parsed = trivy.parse(
        io.BytesIO(json.dumps(report).encode()), observed_at=_T0
    )

    assert (parsed.sources, parsed.ignored_sources) == ((), 0)


def test_the_link_is_made_when_the_repository_is_already_stored(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(
        con, _write(tmp_path, "repo.json", _repo_report()), now=_T0
    )

    result = ingest_service.ingest_file(
        con, _write(tmp_path, "image.json", _image_report()), now=_T0
    )

    assert con.execute(
        "SELECT parent_asset_id, child_asset_id, relation FROM asset_links"
    ).fetchall() == [(_IMAGE, _REPO, "built_from")]
    assert (
        result.history.built_from_linked,
        result.history.built_from_unlinked,
    ) == (
        1,
        0,
    )


def test_no_asset_is_made_from_a_label(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")

    result = ingest_service.ingest_file(
        con, _write(tmp_path, "image.json", _image_report()), now=_T0
    )

    assert con.execute("SELECT count(*) FROM asset_links").fetchone() == (0,)
    assert con.execute(
        "SELECT count(*) FROM assets WHERE asset_id LIKE 'repo:%'"
    ).fetchone() == (0,)
    assert result.history.built_from_unlinked == 1


def test_the_next_scan_of_the_image_makes_a_link_that_was_missing(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(
        con, _write(tmp_path, "i1.json", _image_report()), now=_T0
    )
    ingest_service.ingest_file(
        con, _write(tmp_path, "repo.json", _repo_report()), now=_T0
    )

    ingest_service.ingest_file(
        con,
        _write(
            tmp_path,
            "i2.json",
            _image_report("https://github.com/Example-Org/Shop/"),
        ),
        now=_T0,
    )

    assert con.execute("SELECT count(*) FROM asset_links").fetchone() == (1,)


def test_counts_are_per_asset_and_leave_out_a_stale_link(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(
        con, _write(tmp_path, "repo.json", _repo_report()), now=_T0
    )
    ingest_service.ingest_file(
        con, _write(tmp_path, "image.json", _image_report()), now=_T0
    )

    into, came_from = links.built_counts(con, [_REPO, _IMAGE])

    assert into == {_REPO: 1}
    assert came_from == {_IMAGE: 1}
    con.execute(
        "UPDATE assets SET last_seen = last_seen + INTERVAL 40 DAY"
        " WHERE asset_id = ?",
        [_REPO],
    )
    assert links.built_counts(con, [_REPO])[0] == {}


def test_the_report_gives_counts_and_no_names():
    rows = [
        _row(
            "CVE-2099-1",
            "g:a",
            enums.PackageEcosystem.MAVEN,
            built_into_images=3,
        ),
        _row(
            "CVE-2099-2",
            "g:b",
            enums.PackageEcosystem.MAVEN,
            built_from_repos=1,
        ),
    ]
    data = report_service.ReportData(_RUN, rows, True)

    found = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )

    by_package = {f["package"]: f for f in found["findings"]}
    assert by_package["g:a"]["built_into_images"] == 3
    assert by_package["g:b"]["built_from_repos"] == 1
    assert "registry.example.test" not in json.dumps(found)


def test_the_command_says_how_many_labels_it_linked_and_ignored(tmp_path):
    db_path = str(tmp_path / "t.duckdb")
    runner = CliRunner()
    runner.invoke(
        cli.app,
        [
            "--db",
            db_path,
            "ingest",
            str(_write(tmp_path, "r.json", _repo_report())),
        ],
    )

    ran = runner.invoke(
        cli.app,
        [
            "--db",
            db_path,
            "ingest",
            str(_write(tmp_path, "i.json", _image_report())),
        ],
    )
    bad = runner.invoke(
        cli.app,
        [
            "--db",
            db_path,
            "ingest",
            str(
                _write(
                    tmp_path, "j.json", _image_report("git@github.com:o/r.git")
                )
            ),
        ],
    )

    assert "1 repository link made" in ran.output
    assert "1 source repository reference not used" in bad.output
    assert "git@github.com" not in bad.output
