"""Tests for the demo scan (examples/demo): it must keep working offline.

The demo uses real public CVE IDs, so a live run shows every tier. These
tests never touch the feeds: they feed the engine small KEV and EPSS files
that give those CVEs the values the demo README describes.
"""

import datetime
import gzip
import ipaddress
import json
import pathlib
import re

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_ROOT = pathlib.Path(__file__).parent.parent / "examples"
_DEMO = _ROOT / "demo" / "demo.nessus"
_RULES = _ROOT / "fleet_rules.example.yaml"
_NOW = datetime.datetime(2026, 11, 25, 8, 0, tzinfo=datetime.timezone.utc)
_T = enums.PriorityTier

# What the live feeds said on 2026-11-25. Only the shape matters here: one
# KEV entry and EPSS values on each side of the thresholds.
_EPSS = {
    "CVE-2021-44228": 0.99999,
    "CVE-2023-38545": 0.78317,
    "CVE-2022-4450": 0.2859,
    "CVE-2023-3817": 0.03047,
}


def _kev():
    entry = {"cveID": "CVE-2021-44228"}
    return json.dumps(
        {
            "catalogVersion": "v",
            "dateReleased": "d",
            "count": 1,
            "vulnerabilities": [entry],
        }
    ).encode()


def _epss():
    text = "#model_version:v1,score_date:2026-11-25T00:00:00Z\n"
    text += "cve,epss,percentile\n"
    text += "".join(f"{c},{e},0.5\n" for c, e in _EPSS.items())
    return gzip.compress(text.encode(), mtime=0)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    ingest_service.ingest_file(con, _DEMO, now=_NOW)
    fetcher = feed_fakes.Fetcher()
    fetcher.overrides = {"known_exploited": _kev(), "epss": _epss()}
    feed_service.sync_feeds(con, directory, now=_NOW, fetcher=fetcher)
    yield con, directory
    con.close()


def _tiers(env, rules=None):
    con, directory = env
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, dry_run=True, fleet_rules_path=rules
    )
    return {
        (
            r.asset_id.split(":")[1].split(".")[0],
            r.advisory_id,
            r.package_key,
        ): (
            r.priority_tier,
            r.priority_rule,
        )
        for r in result.rows
    }


def test_the_demo_scan_is_synthetic_apart_from_public_cve_ids():
    text = _DEMO.read_text()
    documentation = [
        ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ]
    for found in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        address = ipaddress.ip_address(found)
        assert any(address in net for net in documentation), found
    for host in re.findall(r'(?:name|fqdn)">?([\w.-]+\.test)', text):
        assert host.endswith(".example.test"), host
    assert set(re.findall(r"CVE-\d{4}-\d+", text)) == set(_EPSS)


def test_the_demo_ingests_cleanly(env):
    con, _ = env
    assert con.execute("SELECT count(*) FROM findings").fetchone() == (12,)
    assert con.execute("SELECT count(*) FROM assets").fetchone() == (4,)


def test_without_rules_every_asset_is_internet_facing_production(env):
    tiers = _tiers(env)
    assert tiers[("dev-app-01", "CVE-2021-44228", "log4j")] == (_T.ACT_NOW, 1)
    assert tiers[("ext-web-01", "CVE-2021-44228", "log4j")] == (_T.ACT_NOW, 1)
    assert {tier for tier, _ in tiers.values()} == {
        _T.ACT_NOW,
        _T.ACT_SOON,
        _T.TRACK,
        _T.UNSCORED,
    }


def test_the_example_rules_change_the_outcome_and_show_every_tier(env):
    plain = _tiers(env)
    ruled = _tiers(env, _RULES)
    # The same KEV CVE: internet-facing production, then internal dev.
    assert ruled[("ext-web-01", "CVE-2021-44228", "log4j")] == (_T.ACT_NOW, 1)
    assert ruled[("dev-app-01", "CVE-2021-44228", "log4j")] == (_T.ACT_SOON, 4)
    assert (
        plain[("dev-app-01", "CVE-2021-44228", "log4j")]
        != ruled[("dev-app-01", "CVE-2021-44228", "log4j")]
    )
    # High EPSS on the override host, and the other rules of the table.
    assert ruled[("legacy-pay-01", "CVE-2023-38545", "curl")] == (_T.ACT_NOW, 5)
    assert ruled[("prod-db-01", "CVE-2022-4450", "openssl-libs")] == (
        _T.ACT_SOON,
        7,
    )
    assert ruled[("dev-app-01", "CVE-2022-4450", "openssl-libs")] == (
        _T.TRACK,
        8,
    )
    assert ruled[("dev-app-01", "CVE-2023-3817", "openssl-libs")] == (
        _T.DEFER,
        12,
    )
    assert ruled[("legacy-pay-01", "NESSUS-700009", "700009")] == (
        _T.UNSCORED,
        15,
    )
    assert {tier for tier, _ in ruled.values()} == set(_T)


def test_one_cve_on_one_host_from_two_plugins_is_two_rows_with_two_packages(
    env,
):
    ruled = _tiers(env, _RULES)
    rows = [key for key in ruled if key[:2] == ("ext-web-01", "CVE-2022-4450")]
    assert sorted(key[2] for key in rows) == ["openssl", "openssl-libs"]
