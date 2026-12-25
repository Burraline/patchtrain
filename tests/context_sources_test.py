"""What sets an asset's own context (OS-D20), and the merged-asset sums.

Every host name and address is synthetic.
"""

import datetime
import ipaddress
import re

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.policy import fleet_context
from patchtrain.services import asset_list

_S = fleet_context.Source
_HOST = fleet.AssetFacts(fqdn="web-001.example.test", ip_address="192.0.2.10")
_T = enums.PriorityTier


def _rules(**kwargs):
    return fleet.FleetRules(**kwargs)


def test_rules_are_named_by_list_and_place_counted_from_one():
    rules = _rules(
        exposure_rules=(
            fleet.ExposureRule(
                fleet.Matcher(hostname_regex=re.compile("^db-")),
                enums.Exposure.INTERNAL,
            ),
            fleet.ExposureRule(
                fleet.Matcher(cidr=ipaddress.ip_network("192.0.2.0/24")),
                enums.Exposure.INTERNET,
            ),
        ),
        default_environment=enums.Environment.PRODUCTION,
    )
    got = fleet_context.explain(rules, _HOST)
    assert got == fleet_context.ContextSources(
        _S("internet", "rule", "exposure_rules", 2),
        _S("production", "default"),
        _S("unknown", "none"),
    )


def test_an_override_beats_the_rules_field_by_field():
    rules = _rules(
        asset_overrides=(
            fleet.AssetOverride(
                fqdn="web-001.example.test", owner="named-team"
            ),
        ),
        environment_rules=(
            fleet.EnvironmentRule(
                fleet.Matcher(hostname_regex=re.compile("^web-")),
                enums.Environment.NON_PRODUCTION,
            ),
        ),
    )
    got = fleet_context.explain(rules, _HOST)
    assert got.owner == _S("named-team", "asset_override")
    assert got.environment == _S(
        "non-production", "rule", "environment_rules", 1
    )
    assert got.exposure == _S("unknown", "none")


def test_the_own_owner_skips_rules_limited_to_some_domains():
    rules = _rules(
        asset_ownership_rules=(
            fleet.OwnershipRule(
                "deps",
                "app-team",
                match_hostname=re.compile("^web-"),
                domains=frozenset({enums.RemediationDomain.OS_PACKAGE}),
            ),
            fleet.OwnershipRule(
                "web hosts", "web-team", match_hostname=re.compile("^web-")
            ),
        ),
    )
    got = fleet_context.explain(rules, _HOST)
    assert got.owner == _S(
        "web-team", "rule", "asset_ownership_rules", 2, "web hosts"
    )
    # The values are those resolve gives with no domain (OS-D4).
    assert fleet_context.resolve(rules, _HOST).owner == "web-team"


def test_a_merged_asset_sums_counts_and_keeps_the_newest_scan():
    roots = {"alias": "root"}
    counts = asset_list._counts(  # pylint: disable=protected-access
        {"root": {_T.ACT_NOW: 1}, "alias": {_T.ACT_NOW: 2, _T.TRACK: 3}},
        roots,
    )
    assert counts == {"root": {_T.ACT_NOW: 3, _T.TRACK: 3}}
    early = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
    late = datetime.datetime(2099, 1, 2, tzinfo=datetime.UTC)
    scans = asset_list._scans(  # pylint: disable=protected-access
        {"root": ("scan-a", early), "alias": ("scan-b", late)}, roots
    )
    assert scans == {"root": ("scan-b", late)}
