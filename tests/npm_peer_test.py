"""Tests for the npm peer-range warning (V4-D14)."""

import datetime
import io
import json

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import registry
from patchtrain.ingest import trivy
from patchtrain.ingest import trivy_graph
from patchtrain.policy import ceiling
from patchtrain.policy import lifecycle
from patchtrain.policy import upgrade_warnings
from patchtrain.store import db
from patchtrain.store import repository

_NPM = enums.PackageEcosystem.NPM
_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)


def _npm(versions):
    return json.dumps({"name": "x", "versions": versions}).encode()


def _parse(versions):
    return registry.REGISTRIES[_NPM].parse(_npm(versions))


# --- the registry keeps peer ranges ----------------------------------------


def test_the_registry_keeps_each_versions_peer_ranges():
    published = _parse(
        {
            "6.3.0": {"peerDependencies": {"react": ">=16.8"}},
            "7.0.0": {
                "peerDependencies": {"react": ">=18", "react-dom": ">=18"}
            },
            "7.1.0": {},
        }
    )
    assert published.peers == {
        "6.3.0": {"react": ">=16.8"},
        "7.0.0": {"react": ">=18", "react-dom": ">=18"},
    }


@pytest.mark.parametrize(
    "stated",
    [
        "react",
        ["react"],
        {},
        {"bad name": ">=1"},
        {"react": 18},
        {"react": ""},
        {"react": "x" * 257},
        {"react": ">=18\n"},
        {f"p{n}": ">=1" for n in range(registry.MAX_PEERS + 1)},
    ],
    ids=[
        "text",
        "list",
        "empty",
        "name",
        "number",
        "blank",
        "long",
        "newline",
        "too-many",
    ],
)
def test_unusable_peer_ranges_are_left_out(stated):
    published = _parse({"1.0.0": {"peerDependencies": stated}})
    assert published.versions == ("1.0.0",)
    assert published.peers == {}


def _entry(peers):
    return registry.Entry(
        "2099-01-03T08:00:00Z",
        True,
        registry.Published(("1", "2"), frozenset(), {}, peers),
    )


def test_peer_ranges_round_trip_in_the_snapshot():
    entry = _entry({"2": {"react": ">=18", "@scope/a": "^1"}})
    data = registry.encode_snapshot(_NPM, {"a": entry})
    assert b'"peers":{"2":{"@scope/a":"^1","react":">=18"}}' in data
    assert registry.decode_snapshot(data, _NPM) == {"a": entry}


def test_an_older_snapshot_has_no_peer_ranges():
    data = registry.encode_snapshot(_NPM, {"a": _entry(None)})
    assert b"peers" not in data
    assert registry.decode_snapshot(data, _NPM)["a"].published.peers is None


@pytest.mark.parametrize(
    "peers",
    [
        [],
        {"9": {"react": ">=18"}},
        {"2": "react"},
        {"2": {"react": 18}},
        {"2": {}},
        {"2": {"bad name": ">=1"}},
    ],
)
def test_a_damaged_peer_range_refuses_the_snapshot(peers):
    document = json.loads(
        registry.encode_snapshot(_NPM, {"a": _entry({"2": {"react": "1"}})})
    )
    document["packages"]["a"]["peers"] = peers
    with pytest.raises(feed_errors.FeedFormatError) as error:
        registry.decode_snapshot(json.dumps(document).encode(), _NPM)
    assert str(error.value) == "registry: a snapshot peer range is not usable"


# --- the warning ------------------------------------------------------------

_PUBLISHED = ("6.3.0", "6.30.2", "7.18.3")
_PEERS = {
    "6.30.2": {"react": ">=16.8", "react-dom": ">=16.8"},
    "7.18.3": {"react": ">=18", "react-dom": ">=18"},
}


@pytest.mark.parametrize(
    ("fix", "installed", "expected"),
    [
        (
            "7.18.3",
            {"react": ("17.0.2",), "react-dom": ("17.0.2",)},
            (
                "peer react >=18 (installed 17.0.2)",
                "peer react-dom >=18 (installed 17.0.2)",
            ),
        ),
        # Only the versions below the floor are named.
        (
            "7.18.3",
            {"react": ("17.0.2", "18.2.0")},
            ("peer react >=18 (installed 17.0.2)",),
        ),
        ("7.18.3", {"react": ("18.0.0",), "react-dom": ("19.1.0",)}, ()),
        # A peer that is not installed gives none: npm installs it.
        ("7.18.3", {"other": ("1.0.0",)}, ()),
        ("6.30.2", {"react": ("17.0.2",)}, ()),
        # A fix the registry does not list, or one with no peers.
        ("9.9.9", {"react": ("17.0.2",)}, ()),
        ("6.3.0", {"react": ("17.0.2",)}, ()),
    ],
)
def test_a_peer_installed_below_the_fixs_floor_is_named(
    fix, installed, expected
):
    assert (
        upgrade_warnings.peer_warnings(fix, _PUBLISHED, _PEERS, installed)
        == expected
    )


@pytest.mark.parametrize(
    ("stated", "version", "warned"),
    [
        ("^16.8 || ^17 || ^18", "17.0.2", False),
        ("^18 || ^19", "17.0.2", True),
        (">=18 <20", "17.0.2", True),
        ("*", "0.1.0", False),
        ("", "0.1.0", False),
        ("latest", "0.1.0", False),
        (">=18", "not-a-version", False),
        ("~18.2.0", "18.1.9", True),
    ],
)
def test_each_range_is_read_by_its_floor(stated, version, warned):
    found = upgrade_warnings.peer_warnings(
        "2", ("2",), {"2": {"p": stated}}, {"p": (version,)}
    )
    assert found == (
        (f"peer p {stated} (installed {version})",) if warned else ()
    )


def test_the_peer_warnings_are_capped_in_name_order():
    stated = {f"p{n}": ">=2" for n in range(8)}
    installed = {name: ("1.0.0",) for name in stated}
    found = upgrade_warnings.peer_warnings(
        "2", ("2",), {"2": stated}, installed
    )
    assert found == tuple(f"peer p{n} >=2 (installed 1.0.0)" for n in range(5))


# --- what a Trivy report lists as installed ---------------------------------


def _report(packages, result_type="npm"):
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example.test/team/app:1",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": result_type,
                "Packages": packages,
            }
        ],
    }
    return trivy.parse(
        io.BytesIO(json.dumps(report).encode()), observed_at=_NOW
    )


def test_the_npm_packages_of_a_report_are_listed_as_installed():
    scan = _report(
        [
            {"ID": "react@17.0.2", "Name": "react", "Version": "17.0.2"},
            {"ID": "@s/a@1.0.0", "Name": "@s/a", "Version": "1.0.0"},
            {"Name": "bad name", "Version": "1.0.0"},
            {"Name": "x", "Version": " 1"},
            {"Name": "y"},
            "text",
        ]
    )
    asset = scan.assets[0].asset_id
    assert scan.installed == (
        (asset, "npm", "@s/a", "1.0.0"),
        (asset, "npm", "react", "17.0.2"),
    )


def test_other_ecosystems_list_nothing_installed():
    scan = _report([{"Name": "flask", "Version": "2.0.0"}], result_type="pip")
    assert not scan.installed


def test_the_installed_list_is_capped(monkeypatch):
    monkeypatch.setattr(trivy, "MAX_PACKAGES", 2)
    scan = _report([{"Name": f"p{n}", "Version": "1.0.0"} for n in range(5)])
    assert len(scan.installed) == 2


def test_npm_packages_skips_what_it_cannot_read():
    assert trivy_graph.npm_packages({"Packages": "x"}) == set()
    assert trivy_graph.npm_packages({}) == set()


# --- the store keeps each asset's newest list --------------------------------


def _scan(installed):
    return records.ParsedScan(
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
        findings=(),
        installed=tuple(
            ("repo:example.test/app", "npm", name, version)
            for name, version in installed
        ),
    )


def test_evaluate_reads_each_assets_newest_installed_list(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    for index, installed in enumerate(
        ([("react", "17.0.2")], [("react", "18.2.0"), ("react", "17.0.2")])
    ):
        repository.save_scan(
            con,
            records.ScanRecord(
                scan_id=f"scan-{index}",
                source_format=enums.SourceFormat.TRIVY_JSON,
                source_filename="report.json",
                scan_policy_name=None,
                ingested_at=_NOW + datetime.timedelta(hours=index),
                asset_count=1,
                finding_count=0,
            ),
            _scan(installed),
        )
    assert repository.installed_packages(con) == {
        "repo:example.test/app": {("npm", "react"): ("17.0.2", "18.2.0")}
    }


# --- Stage 1 adds the warning ----------------------------------------------


def _result():
    return lifecycle.Result(
        enums.LifecycleState.PATCH_AVAILABLE,
        enums.LifecycleReason.OSV_FIX_AVAILABLE,
        ceiling_note="ceiling 6.30.3",
    )


def _data(installed, stated=True):
    return lifecycle.Osv(
        published=ceiling.Published(
            _PUBLISHED,
            frozenset(),
            "registry_npm-1",
            None,
            _PEERS if stated else None,
        ),
        installed=installed,
    )


def test_stage_1_adds_the_peer_warning_to_an_npm_fix():
    found = lifecycle._with_peers(  # pylint: disable=protected-access
        _result(), _NPM, "7.18.3", _data({"react": ("17.0.2",)})
    )
    assert found.upgrade_warnings == ("peer react >=18 (installed 17.0.2)",)
    assert found.ceiling_note == (
        "ceiling 6.30.3, warning: peer react >=18 (installed 17.0.2)"
    )
    assert found.state == enums.LifecycleState.PATCH_AVAILABLE


@pytest.mark.parametrize(
    ("ecosystem", "data"),
    [
        (enums.PackageEcosystem.PYPI, _data({"react": ("17.0.2",)})),
        (_NPM, _data({})),
        (_NPM, _data({"react": ("17.0.2",)}, stated=False)),
        (_NPM, lifecycle.Osv(installed={"react": ("17.0.2",)})),
    ],
    ids=["not-npm", "nothing-installed", "no-peer-data", "no-registry"],
)
def test_stage_1_adds_no_peer_warning_without_the_data(ecosystem, data):
    result = _result()
    assert (
        lifecycle._with_peers(  # pylint: disable=protected-access
            result, ecosystem, "7.18.3", data
        )
        == result
    )


def test_a_newer_scan_without_a_package_list_hides_the_older_list(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    for index, installed in enumerate(([("react", "17.0.2")], [])):
        repository.save_scan(
            con,
            records.ScanRecord(
                scan_id=f"scan-{index}",
                source_format=enums.SourceFormat.TRIVY_JSON,
                source_filename="report.json",
                scan_policy_name=None,
                ingested_at=_NOW + datetime.timedelta(hours=index),
                asset_count=1,
                finding_count=0,
            ),
            _scan(installed),
        )
    assert not repository.installed_packages(con)


@pytest.mark.parametrize(
    ("version", "warned"),
    [
        ("18.0.0-rc.1", True),
        ("18.0.0", False),
        ("18.0.1-rc.1", False),
        ("17.9.9", True),
    ],
)
def test_a_pre_release_of_the_floor_is_below_it(version, warned):
    reasons = upgrade_warnings.peer_warnings(
        "7.18.3", _PUBLISHED, _PEERS, {"react": (version,)}
    )
    assert bool(reasons) is warned
