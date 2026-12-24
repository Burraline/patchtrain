"""Tests for tracing a repository finding across links (V4-D59)."""

# pylint: disable=missing-function-docstring,protected-access

import datetime
import json

from upgrade_plan_test import _RUN
from upgrade_plan_test import _row

from patchtrain.domain import enums
from patchtrain.domain import trace
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import links

_T0 = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_MAVEN = enums.PackageEcosystem.MAVEN
_LABEL = "org.opencontainers.image.source"
_REPO = "repo:https://github.com/example-org/shop"
_IMAGE = "image:registry.example.test/shop/api:1.4"
_HOST = "fqdn:web-01.example.test"
_LINKED = {
    _REPO: trace.Linked(images=frozenset({_IMAGE}), hosts=frozenset({_HOST}))
}


def _finding(asset, advisory="CVE-2099-1", version="2.3", name="g:lib"):
    return _row(
        advisory,
        name,
        _MAVEN,
        asset_id=asset,
        installed_version=version,
    )


def test_a_linked_image_with_the_same_version_is_reached():
    rows = [_finding(_REPO), _finding(_IMAGE)]

    found = trace.reach(rows, _LINKED)

    repo = next(r for r in found if r.asset_id == _REPO)
    assert (repo.reaches_images, repo.reaches_hosts) == (1, 0)
    assert (repo.other_version_images, repo.other_version_hosts) == (0, 0)


def test_a_linked_host_is_counted_apart_from_an_image():
    rows = [_finding(_REPO), _finding(_HOST)]

    repo = trace.reach(rows, _LINKED)[0]

    assert (repo.reaches_images, repo.reaches_hosts) == (0, 1)


def test_the_same_package_at_another_version_is_counted_apart():
    rows = [_finding(_REPO), _finding(_IMAGE, version="2.5"), _finding(_HOST)]

    repo = trace.reach(rows, _LINKED)[0]

    assert (repo.reaches_images, repo.other_version_images) == (0, 1)
    assert (repo.reaches_hosts, repo.other_version_hosts) == (1, 0)


def test_another_advisory_or_package_is_not_a_match():
    rows = [
        _finding(_REPO),
        _finding(_IMAGE, advisory="CVE-2099-2"),
        _finding(_HOST, name="g:other"),
    ]

    repo = trace.reach(rows, _LINKED)[0]

    assert (
        repo.reaches_images,
        repo.reaches_hosts,
        repo.other_version_images,
        repo.other_version_hosts,
    ) == (0, 0, 0, 0)


def test_an_asset_not_linked_to_the_repository_is_not_counted():
    rows = [_finding(_REPO), _finding("image:other.example.test/x:1")]

    assert trace.reach(rows, _LINKED)[0].reaches_images == 0


def test_only_repositories_with_links_are_changed():
    rows = [_finding(_IMAGE), _finding(_REPO)]

    found = trace.reach(rows, {})

    assert found == rows


def test_two_versions_in_one_image_count_the_image_once_each_way():
    rows = [
        _finding(_REPO),
        _finding(_IMAGE),
        _finding(_IMAGE, version="2.5"),
    ]

    repo = trace.reach(rows, _LINKED)[0]

    assert (repo.reaches_images, repo.other_version_images) == (1, 1)


def test_a_finding_with_no_package_makes_no_match():
    repo = _finding(_REPO)
    plain = _row("CVE-2099-1", "g:lib", None, asset_id=_IMAGE)

    found = trace.reach([repo, plain], _LINKED)

    assert found[0].reaches_images == 0


# --- the store --------------------------------------------------------------


def _repo_scan(tmp_path):
    path = tmp_path / "repo.json"
    path.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "https://github.com/Example-Org/Shop",
                "ArtifactType": "repository",
                "Results": [],
            }
        )
    )
    return path


def _image_scan(tmp_path):
    path = tmp_path / "image.json"
    path.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "registry.example.test/shop/api:1.4",
                "ArtifactType": "container_image",
                "Metadata": {
                    "ImageConfig": {
                        "config": {
                            "Labels": {
                                _LABEL: "https://github.com/Example-Org/Shop"
                            }
                        }
                    }
                },
                "Results": [],
            }
        )
    )
    return path


def test_live_links_give_each_repository_its_images_and_hosts(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(con, _repo_scan(tmp_path), now=_T0)
    ingest_service.ingest_file(con, _image_scan(tmp_path), now=_T0)

    found = links.live_sources(con, [_REPO, _IMAGE])

    assert found == {
        _REPO: trace.Linked(images=frozenset({_IMAGE}), hosts=frozenset())
    }


def test_a_stale_link_is_left_out(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(con, _repo_scan(tmp_path), now=_T0)
    ingest_service.ingest_file(con, _image_scan(tmp_path), now=_T0)
    con.execute(
        "UPDATE assets SET last_seen = last_seen + INTERVAL 40 DAY"
        " WHERE asset_id = ?",
        [_REPO],
    )

    assert not links.live_sources(con, [_REPO])


# --- the report ------------------------------------------------------------


def test_the_report_gives_the_four_counts_and_no_names():
    rows = [
        _row(
            "CVE-2099-1",
            "g:a",
            _MAVEN,
            reaches_images=2,
            reaches_hosts=1,
            other_version_images=3,
            other_version_hosts=0,
        )
    ]
    data = report_service.ReportData(_RUN, rows, True)

    found = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )

    row = found["findings"][0]
    assert (row["reaches_images"], row["reaches_hosts"]) == (2, 1)
    assert (row["other_version_images"], row["other_version_hosts"]) == (3, 0)
    assert "github.com" not in json.dumps(found)
