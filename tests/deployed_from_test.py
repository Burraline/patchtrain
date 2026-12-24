"""Tests for linking a host or function to its repository (V4-D58)."""

# pylint: disable=missing-function-docstring,protected-access

import datetime
import io
import json

from typer.testing import CliRunner
from upgrade_plan_test import _RUN
from upgrade_plan_test import _row

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.ingest import generic_csv
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import links

_T0 = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_REPO_URL = "https://github.com/Example-Org/Shop"
_REPO = "repo:https://github.com/example-org/shop"
_HOST = "fqdn:web-01.example.test"
_MAPPING = (
    "columns:\n  host: [Host]\n  cve: [CVE]\n  vendor: [Vendor]\n"
    "  product: [Product]\n  version: [Version]\n"
    "  source_repository: [Repo]\n"
)
_HEAD = "Host,CVE,Vendor,Product,Version,Repo\n"


def _parse(*rows):
    text = _HEAD + "".join(f"{row}\n" for row in rows)
    return generic_csv.parse(
        io.BytesIO(text.encode()),
        observed_at=_T0,
        mapping=generic_csv.parse_mapping(_MAPPING.encode()),
    )


def _row_text(repo, host="web-01.example.test"):
    return f"{host},CVE-2099-1,,openssl,3.0.1,{repo}"


def test_a_usable_cell_links_the_host_to_the_repository():
    parsed = _parse(_row_text(_REPO_URL))

    assert parsed.deployed == ((_HOST, _REPO),)
    assert parsed.ignored_sources == 0


def test_a_cell_that_cannot_be_used_is_counted_and_never_kept():
    parsed = _parse(
        _row_text("git@github.com:o/r.git"), _row_text("https://x/y")
    )

    assert not parsed.deployed
    assert parsed.ignored_sources == 2


def test_an_empty_cell_or_no_column_makes_no_link():
    empty = _parse(_row_text(""))
    assert (empty.deployed, empty.ignored_sources) == ((), 0)
    mapping = generic_csv.parse_mapping(
        b"columns:\n  host: [Host]\n  cve: [CVE]\n  product: [Product]\n"
        b"  version: [Version]\n"
    )
    plain = generic_csv.parse(
        io.BytesIO(
            b"Host,CVE,Product,Version\nh.example.test,CVE-2099-1,x,1\n"
        ),
        observed_at=_T0,
        mapping=mapping,
    )
    assert not plain.deployed


def test_the_column_is_a_known_mapping_field():
    assert "source_repository" in generic_csv._FIELDS


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text)
    return path


def _mapping(tmp_path):
    return _write(tmp_path, "map.yaml", _MAPPING)


def _ingest_csv(con, tmp_path, name, *rows):
    path = _write(tmp_path, name, _HEAD + "".join(f"{r}\n" for r in rows))
    return ingest_service.ingest_file(
        con, path, now=_T0, mapping_path=_mapping(tmp_path)
    )


def _repo_scan(tmp_path):
    return _write(
        tmp_path,
        "repo.json",
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": _REPO_URL,
                "ArtifactType": "repository",
                "Results": [],
            }
        ),
    )


def test_the_link_is_made_when_the_repository_is_already_stored(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(con, _repo_scan(tmp_path), now=_T0)

    result = _ingest_csv(con, tmp_path, "a.csv", _row_text(_REPO_URL))

    assert con.execute(
        "SELECT parent_asset_id, child_asset_id, relation FROM asset_links"
    ).fetchall() == [(_HOST, _REPO, "deployed_from")]
    assert result.history.built_from_linked == 1


def test_no_asset_is_made_from_a_cell(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")

    result = _ingest_csv(con, tmp_path, "a.csv", _row_text(_REPO_URL))

    assert con.execute("SELECT count(*) FROM asset_links").fetchone() == (0,)
    assert con.execute(
        "SELECT count(*) FROM assets WHERE asset_id LIKE 'repo:%'"
    ).fetchone() == (0,)
    assert result.history.built_from_unlinked == 1


def test_counts_name_hosts_per_repository_and_repositories_per_host(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    ingest_service.ingest_file(con, _repo_scan(tmp_path), now=_T0)
    _ingest_csv(
        con,
        tmp_path,
        "a.csv",
        _row_text(_REPO_URL),
        _row_text(_REPO_URL, host="web-02.example.test"),
    )

    into, came_from = links.deployed_counts(
        con, [_REPO, _HOST, "fqdn:web-02.example.test"]
    )

    assert into == {_REPO: 2}
    assert came_from == {_HOST: 1, "fqdn:web-02.example.test": 1}
    assert links.built_counts(con, [_REPO, _HOST]) == ({}, {})


def test_the_report_gives_counts_and_no_names():
    rows = [
        _row(
            "CVE-2099-1",
            "g:a",
            enums.PackageEcosystem.MAVEN,
            deployed_to_hosts=3,
        ),
        _row(
            "CVE-2099-2",
            "g:b",
            enums.PackageEcosystem.MAVEN,
            deployed_from_repos=1,
        ),
    ]
    data = report_service.ReportData(_RUN, rows, True)

    found = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )

    by_package = {f["package"]: f for f in found["findings"]}
    assert by_package["g:a"]["deployed_to_hosts"] == 3
    assert by_package["g:b"]["deployed_from_repos"] == 1
    assert "github.com" not in json.dumps(found)


def test_the_command_says_how_many_links_it_made_and_what_it_did_not_use(
    tmp_path,
):
    db_path = str(tmp_path / "t.duckdb")
    runner = CliRunner()
    runner.invoke(
        cli.app, ["--db", db_path, "ingest", str(_repo_scan(tmp_path))]
    )
    good = _write(tmp_path, "g.csv", _HEAD + _row_text(_REPO_URL) + "\n")
    bad = _write(
        tmp_path, "b.csv", _HEAD + _row_text("git@github.com:o/r.git") + "\n"
    )
    mapping = str(_mapping(tmp_path))

    ran = runner.invoke(
        cli.app, ["--db", db_path, "ingest", str(good), "--mapping", mapping]
    )
    unused = runner.invoke(
        cli.app, ["--db", db_path, "ingest", str(bad), "--mapping", mapping]
    )

    assert "1 repository link made" in ran.output
    assert "1 source repository reference not used" in unused.output
    assert "git@github.com" not in unused.output
