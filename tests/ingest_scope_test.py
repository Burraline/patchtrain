"""Tests for `ingest --scope` (OS-D28, OS-D29)."""

from __future__ import annotations

import json
import pathlib

import pytest
from typer.testing import CliRunner

import acceptance_support as support
from patchtrain import cli
from patchtrain.services import ingest_scope
from patchtrain.store import db

_RUNNER = CliRunner()
_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_GENERIC = (
    "HostName,IPAddress,CveId,ProductVendor,ProductName,ProductVersion\n"
    "web1.web.example.test,10.20.0.5,CVE-2099-10001,acme,widget,1.0\n"
    "db1.db.example.test,10.30.0.7,CVE-2099-10002,acme,widget,1.0\n"
)


def _run(tmp_path, *args):
    return _RUNNER.invoke(
        cli.app, ["--db", str(tmp_path / "p.duckdb"), "ingest", *args]
    )


def _write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def _counts(tmp_path):
    con = db.connect(tmp_path / "p.duckdb")
    try:
        return tuple(
            con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in ("scans", "assets", "findings")
        )
    finally:
        con.close()


def _asset_ids(tmp_path):
    con = db.connect(tmp_path / "p.duckdb")
    try:
        rows = con.execute(
            "SELECT asset_id FROM assets ORDER BY asset_id"
        ).fetchall()
        return [row[0] for row in rows]
    finally:
        con.close()


# --- matching ---------------------------------------------------------------


@pytest.mark.parametrize(
    "values, asset_id, allowed",
    [
        (["host:web1.example.test"], "fqdn:web1.example.test", True),
        (["host:WEB1.example.test"], "fqdn:web1.EXAMPLE.test", True),
        (["host:web1"], "host:web1", True),
        (["host:web1"], "fqdn:web1.example.test", False),
        (["host:*.example.test"], "fqdn:web1.example.test", True),
        (["host:*.example.test"], "fqdn:a.b.example.test", True),
        (["host:*.example.test"], "fqdn:example.test", False),
        (["host:*.example.test"], "fqdn:badexample.test", False),
        (["host:*.example.test"], "host:example.test", False),
        (["cidr:10.20.0.0/16"], "ip:10.20.255.1", True),
        (["cidr:10.20.0.0/16"], "ip:10.21.0.1", False),
        (["cidr:2001:db8::/32"], "ip:2001:db8::1", True),
        (["cidr:10.20.0.0/16"], "ip:not-an-address", False),
        (["cidr:10.20.0.0/16"], "cloud:i-0123456789abcdef0", False),
        (["host:web1"], "agent:0123", False),
        (["image:team/app"], "image:team/app:1.4.2", True),
        (["image:team/app"], "image:team/app:@0123456789ab", True),
        (["image:Team/App"], "image:team/app:latest", True),
        (["image:team/app"], "image:team/app-two:1.0", False),
        (
            ["image:registry:5000/team/app"],
            "image:registry:5000/team/app:1",
            True,
        ),
        (["image:registry:5000/team/app"], "image:team/app:1", False),
        (
            ["repo:https://git.example.test/Org/Repo"],
            "repo:https://git.example.test/org/repo",
            True,
        ),
        (["repo:/srv/src/app"], "repo:/srv/src/app", True),
        (["repo:/srv/src/app"], "fs:/srv/src/app", False),
        (["host:web1", "cidr:10.0.0.0/8"], "ip:10.1.2.3", True),
    ],
)
def test_an_asset_matches_by_its_id(values, asset_id, allowed):
    scope = ingest_scope.parse(values)
    assert scope is not None
    assert scope.allows(asset_id) is allowed


def test_no_value_is_no_scope():
    assert ingest_scope.parse([]) is None


def test_outside_counts_each_asset_once():
    scope = ingest_scope.parse(["host:web1"])
    assert (
        scope.outside(["host:web1", "host:db1", "host:db1", "ip:1.2.3.4"]) == 2
    )


def test_a_repo_value_drops_credentials_as_asset_ids_do():
    scope = ingest_scope.parse(["repo:https://user:token@git.example.test/o/r"])
    assert scope.repos == frozenset({"https://git.example.test/o/r"})


@pytest.mark.parametrize(
    "value, message",
    [
        ("web1", "each value is host:NAME"),
        ("site:web1", "each value is host:NAME"),
        ("host: ", "each value is host:NAME"),
        ("host:web 1", "a host: value is a host name"),
        ("host:*.test", "a host: value is a host name"),
        ("host:*", "a host: value is a host name"),
        ("host:a.*.test", "a host: value is a host name"),
        ("cidr:10.20.0.1", "a cidr: value is a network with a prefix length"),
        ("cidr:10.20.0.1/16", "no host bits"),
        ("cidr:300.0.0.0/8", "no host bits"),
        ("image:team/app:1.0", "with no tag or digest"),
        ("image:team/app@sha256:" + "0" * 64, "with no tag or digest"),
        ("image:Team//App", "not a valid image name"),
        ("repo:relative/path", "a repo: value is a repository URL"),
    ],
)
def test_a_bad_value_is_refused_without_repeating_it(value, message):
    with pytest.raises(ValueError) as refused:
        ingest_scope.parse([value])
    assert message in str(refused.value)
    assert value not in str(refused.value)


# --- ingest -----------------------------------------------------------------


def test_a_file_inside_the_scope_is_stored(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(
        tmp_path,
        str(path),
        "--scope",
        "host:*.web.example.test",
        "--scope",
        "host:db1.db.example.test",
    )
    assert result.exit_code == 0, result.output
    assert _asset_ids(tmp_path) == [
        "fqdn:db1.db.example.test",
        "fqdn:web1.web.example.test",
    ]


def test_a_file_with_one_asset_outside_is_refused_whole(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(tmp_path, str(path), "--scope", "host:*.web.example.test")
    assert (result.exit_code, result.stdout) == (1, "")
    assert result.stderr == (
        "error: g.csv: 1 of the file's 2 assets is outside --scope, so"
        " nothing was stored\n"
    )
    assert "db1" not in result.stderr
    assert _counts(tmp_path) == (0, 0, 0)


def test_the_refusal_is_an_error_document_with_out_of_scope(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(
        tmp_path, str(path), "--scope", "cidr:10.20.0.0/16", "--format", "json"
    )
    assert result.exit_code == 1
    document = json.loads(result.stdout)
    assert (document["schema"], document["status"]) == ("ingest/1", "error")
    assert document["error"]["code"] == "OUT_OF_SCOPE"


def test_an_address_beside_the_name_does_not_widen_the_scope(tmp_path):
    """Both hosts have an FQDN, so their IDs are names, not addresses."""
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(tmp_path, str(path), "--scope", "cidr:10.0.0.0/8")
    assert result.exit_code == 1
    assert "2 of the file's 2 assets are outside --scope" in result.stderr


def test_a_stored_file_is_checked_again(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    assert _run(tmp_path, str(path)).exit_code == 0
    result = _run(tmp_path, str(path), "--scope", "host:web1.web.example.test")
    assert result.exit_code == 1
    assert "1 of the file's 2 assets is outside --scope" in result.stderr
    again = _run(
        tmp_path,
        str(path),
        "--scope",
        "host:*.web.example.test",
        "--scope",
        "host:*.db.example.test",
    )
    assert again.exit_code == 0, again.output
    assert "Already ingested" in again.stdout


def test_a_trivy_image_report_matches_any_tag(tmp_path):
    report = _FIXTURES / "trivy" / "image_rhel9.json"
    name = json.loads(report.read_text(encoding="utf-8"))["ArtifactName"]
    repository = (
        name.rsplit(":", 1)[0] if ":" in name.rsplit("/", 1)[-1] else name
    )
    result = _run(tmp_path, str(report), "--scope", f"image:{repository}")
    assert result.exit_code == 0, result.output
    other = _run(tmp_path, str(report), "--scope", "image:other/app")
    assert other.exit_code == 1


def test_a_vex_file_is_refused_with_a_scope(tmp_path):
    vex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.test/vex/1",
        "author": "Example",
        "timestamp": "2099-01-01T00:00:00Z",
        "version": 1,
        "statements": [],
    }
    path = _write(tmp_path, "a.vex.json", json.dumps(vex))
    result = _run(tmp_path, str(path), "--scope", "host:web1")
    assert (result.exit_code, result.stdout) == (1, "")
    assert "is a VEX document, which applies to every asset" in result.stderr
    assert "cannot be given with --scope" in result.stderr
    assert not (tmp_path / "p.duckdb").exists() or _vex_count(tmp_path) == 0


def _vex_count(tmp_path):
    con = db.connect(tmp_path / "p.duckdb")
    try:
        return con.execute("SELECT count(*) FROM vex_documents").fetchone()[0]
    finally:
        con.close()


def test_a_bad_value_is_a_usage_error(tmp_path):
    path = _write(tmp_path, "g.csv", _GENERIC)
    result = _run(tmp_path, str(path), "--scope", "cidr:10.20.0.1")
    assert result.exit_code == 2
    assert "a cidr: value is a network with a prefix length" in result.stderr
    assert "10.20.0.1" not in result.stderr


# --- merges (a scan must not reach another asset through a merge) ----------


def _nessus(tmp_path, stem, name, address, fqdn=True):
    items = [
        support.scan_info(True),
        support.item(900001, "Widget flaw", cves=("CVE-2099-10001",)),
    ]
    return support.scan(
        tmp_path / f"{stem}.nessus",
        [support.host(name, address, items, fqdn=fqdn)],
    )


def _merged(tmp_path):
    con = db.connect(tmp_path / "p.duckdb")
    try:
        return con.execute(
            "SELECT asset_id, merged_into_asset_id FROM assets"
            " ORDER BY asset_id"
        ).fetchall()
    finally:
        con.close()


def test_a_merge_folding_in_an_asset_outside_the_scope_is_refused(tmp_path):
    """The case from review: an address stored first, then its name."""
    first = _nessus(tmp_path, "a", "192.0.2.5", "192.0.2.5", fqdn=False)
    stored = _run(tmp_path, str(first), "--scope", "cidr:192.0.2.0/24")
    assert stored.exit_code == 0, stored.output
    second = _nessus(tmp_path, "b", "e.example.test", "192.0.2.5")
    result = _run(tmp_path, str(second), "--scope", "host:*.example.test")
    assert (result.exit_code, result.stdout) == (1, "")
    assert result.stderr == (
        "error: b.nessus: 1 stored asset outside --scope is or would be"
        " merged with an asset of the file, so nothing was stored\n"
    )
    assert "192.0.2.5" not in result.stderr
    assert _merged(tmp_path) == [("ip:192.0.2.5", None)]
    assert _counts(tmp_path)[0] == 1


def test_the_same_merge_is_stored_when_both_are_in_scope(tmp_path):
    first = _nessus(tmp_path, "a", "192.0.2.5", "192.0.2.5", fqdn=False)
    assert _run(tmp_path, str(first)).exit_code == 0
    second = _nessus(tmp_path, "b", "e.example.test", "192.0.2.5")
    result = _run(
        tmp_path,
        str(second),
        "--scope",
        "host:*.example.test",
        "--scope",
        "cidr:192.0.2.0/24",
    )
    assert result.exit_code == 0, result.output
    assert _merged(tmp_path) == [
        ("fqdn:e.example.test", None),
        ("ip:192.0.2.5", "fqdn:e.example.test"),
    ]


def test_a_file_asset_joining_a_group_with_an_outside_member_is_refused(
    tmp_path,
):
    """Merged before: the address is in scope, but its group is not."""
    first = _nessus(tmp_path, "a", "192.0.2.5", "192.0.2.5", fqdn=False)
    second = _nessus(tmp_path, "b", "e.example.test", "192.0.2.5")
    assert _run(tmp_path, str(first)).exit_code == 0
    assert _run(tmp_path, str(second)).exit_code == 0
    third = _nessus(tmp_path, "c", "192.0.2.5", "192.0.2.5", fqdn=False)
    result = _run(tmp_path, str(third), "--scope", "cidr:192.0.2.0/24")
    assert result.exit_code == 1
    assert "1 stored asset outside --scope" in result.stderr
    assert _counts(tmp_path)[0] == 2


def test_a_link_to_an_asset_outside_the_scope_is_refused(tmp_path):
    """A host that runs an image names the image too."""
    path = _write(
        tmp_path,
        "l.csv",
        "HostName,Image,CveId,ProductVendor,ProductName,ProductVersion\n"
        "web1.web.example.test,other/app:1.0,CVE-2099-10001,acme,widget,1.0\n",
    )
    mapping = _write(
        tmp_path,
        "m.yaml",
        "columns:\n  host: [HostName]\n  container_image: [Image]\n"
        "  cve: [CveId]\n  vendor: [ProductVendor]\n"
        "  product: [ProductName]\n  version: [ProductVersion]\n",
    )
    scope = ("--scope", "host:*.web.example.test")
    result = _run(tmp_path, str(path), "--mapping", str(mapping), *scope)
    assert result.exit_code == 1, result.output
    assert "1 of the file's 2 assets is outside --scope" in result.stderr
    assert _counts(tmp_path) == (0, 0, 0)
    both = _run(
        tmp_path,
        str(path),
        "--mapping",
        str(mapping),
        *scope,
        "--scope",
        "image:other/app",
    )
    assert both.exit_code == 0, both.output


def test_a_stored_file_whose_asset_was_merged_since_is_refused(tmp_path):
    first = _nessus(tmp_path, "a", "192.0.2.5", "192.0.2.5", fqdn=False)
    second = _nessus(tmp_path, "b", "e.example.test", "192.0.2.5")
    assert _run(tmp_path, str(first)).exit_code == 0
    assert _run(tmp_path, str(second)).exit_code == 0
    again = _run(tmp_path, str(first), "--scope", "cidr:192.0.2.0/24")
    assert again.exit_code == 1
    assert "1 stored asset outside --scope" in again.stderr


def test_an_address_after_its_name_stays_a_separate_asset(tmp_path):
    """The other direction: the name is stored, then the address arrives.

    Core merges only when the stronger identity arrives, so the address
    stands alone and the stored name is not touched.
    """
    named = _nessus(tmp_path, "a", "e.example.test", "192.0.2.5")
    assert _run(tmp_path, str(named)).exit_code == 0
    address = _nessus(tmp_path, "b", "192.0.2.5", "192.0.2.5", fqdn=False)
    result = _run(tmp_path, str(address), "--scope", "cidr:192.0.2.0/24")
    assert result.exit_code == 0, result.output
    assert _merged(tmp_path) == [
        ("fqdn:e.example.test", None),
        ("ip:192.0.2.5", None),
    ]
