"""Domain-aware ownership (V2-D6).

Owner precedence: asset_overrides, asset_ownership_rules, domain_owners,
ecosystem_owners, unknown. Every host name and product is synthetic.
"""

import datetime
import ipaddress
import re

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.policy import fleet_context
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_D = enums.RemediationDomain
_A = enums.AssetType
_E = enums.PackageEcosystem
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_HOST = fleet.AssetFacts(fqdn="host-001.example.test")


def _rules(**kwargs):
    return fleet.FleetRules(**kwargs)


def _owner(rules, asset=_HOST, ecosystem=None, domain=None):
    return fleet_context.resolve(
        rules, asset, ecosystem=ecosystem, domain=domain
    ).owner


# --- the precedence ---------------------------------------------------------


def test_an_override_beats_every_other_source():
    rules = _rules(
        asset_overrides=(
            fleet.AssetOverride(fqdn="host-001.example.test", owner="named"),
        ),
        asset_ownership_rules=(
            fleet.OwnershipRule(
                "r", "by-rule", match_hostname=re.compile("host")
            ),
        ),
        domain_owners={_D.OS_PACKAGE: "by-domain"},
        ecosystem_owners={_E.RPM: "by-ecosystem"},
    )
    assert _owner(rules, ecosystem=_E.RPM, domain=_D.OS_PACKAGE) == "named"


@pytest.mark.parametrize(
    "rule, asset",
    [
        (
            fleet.OwnershipRule(
                "r", "by-rule", match_hostname=re.compile("host")
            ),
            _HOST,
        ),
        (
            fleet.OwnershipRule("r", "by-rule", match_cpe="cpe:/a:example:gw"),
            fleet.AssetFacts(cpes=("cpe:/a:example:gw:1",)),
        ),
        (
            fleet.OwnershipRule("r", "by-rule", match_application="billing"),
            fleet.AssetFacts(asset_type=_A.REPO, cluster="billing"),
        ),
    ],
)
def test_an_ownership_rule_beats_a_domain_and_an_ecosystem_entry(rule, asset):
    rules = _rules(
        asset_ownership_rules=(rule,),
        domain_owners={_D.OS_PACKAGE: "by-domain"},
        ecosystem_owners={_E.RPM: "by-ecosystem"},
    )
    assert _owner(rules, asset, _E.RPM, _D.OS_PACKAGE) == "by-rule"


def test_a_domain_entry_beats_an_ecosystem_entry():
    rules = _rules(
        domain_owners={_D.OS_PACKAGE: "by-domain"},
        ecosystem_owners={_E.RPM: "by-ecosystem"},
    )
    assert _owner(rules, ecosystem=_E.RPM, domain=_D.OS_PACKAGE) == "by-domain"


def test_the_ecosystem_entry_is_used_when_the_domain_has_none():
    rules = _rules(
        domain_owners={_D.APPLIANCE: "by-domain"},
        ecosystem_owners={_E.PRODUCT: "by-ecosystem"},
    )
    assert (
        _owner(rules, ecosystem=_E.PRODUCT, domain=_D.INSTALLED_SOFTWARE)
        == "by-ecosystem"
    )


def test_an_unplaced_finding_gets_no_domain_owner():
    rules = _rules(
        domain_owners={_D.OS_PACKAGE: "by-domain"},
        ecosystem_owners={_E.RPM: "by-ecosystem"},
    )
    # UNKNOWN has no entry, so the ecosystem fallback still applies.
    assert _owner(rules, ecosystem=_E.RPM, domain=_D.UNKNOWN) == "by-ecosystem"
    assert (
        _owner(rules, ecosystem=None, domain=_D.UNKNOWN) == fleet.UNKNOWN_OWNER
    )


def test_nothing_matching_is_unknown_and_none_skips_a_step():
    rules = _rules(domain_owners={_D.OS_PACKAGE: "by-domain"})
    assert _owner(rules) == fleet.UNKNOWN_OWNER
    assert _owner(rules, domain=None) == fleet.UNKNOWN_OWNER
    assert _owner(rules, domain=_D.OS_PACKAGE) == "by-domain"
    assert _owner(_rules(), domain=_D.OS_PACKAGE) == fleet.UNKNOWN_OWNER


# --- match_application ------------------------------------------------------


@pytest.mark.parametrize(
    "asset, expected",
    [
        (
            fleet.AssetFacts(asset_type=_A.REPO, cluster="billing"),
            "billing-dev",
        ),
        (
            fleet.AssetFacts(asset_type=_A.CONTAINER, cluster="billing"),
            "billing-dev",
        ),
        # A host matches too (owner decision 2026-11-27, V2-D6).
        (
            fleet.AssetFacts(asset_type=_A.HOST, cluster="billing"),
            "billing-dev",
        ),
        # No application, another application and a different case do not.
        (fleet.AssetFacts(asset_type=_A.HOST, cluster=None), "unknown"),
        (fleet.AssetFacts(asset_type=_A.REPO, cluster=None), "unknown"),
        (fleet.AssetFacts(asset_type=_A.REPO, cluster="payroll"), "unknown"),
        (fleet.AssetFacts(asset_type=_A.REPO, cluster="Billing"), "unknown"),
    ],
)
def test_match_application_covers_any_asset_with_the_application_name(
    asset, expected
):
    rules = _rules(
        asset_ownership_rules=(
            fleet.OwnershipRule(
                "App", "billing-dev", match_application="billing"
            ),
        )
    )
    assert _owner(rules, asset) == expected


def test_an_ownership_rule_needs_exactly_one_matcher():
    with pytest.raises(ValueError, match="exactly one of"):
        fleet.OwnershipRule("r", "o")
    with pytest.raises(ValueError, match="exactly one of"):
        fleet.OwnershipRule(
            "r", "o", match_cpe="cpe:/a:x", match_application="billing"
        )


# --- the file ---------------------------------------------------------------


def _load(text):
    return fleet_rules.parse(text.encode("utf-8")).rules


def _refused(text):
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(text.encode("utf-8"))
    return str(caught.value)


def test_a_file_with_the_new_keys_loads_into_the_rules():
    rules = _load(
        "domain_owners:\n  os_package: linux-platform\n  appliance: net-ops\n"
        "asset_ownership_rules:\n  - name: App\n"
        "    match_application: billing\n    owner: billing-dev\n"
    )
    assert rules.domain_owners == {
        _D.OS_PACKAGE: "linux-platform",
        _D.APPLIANCE: "net-ops",
    }
    assert rules.asset_ownership_rules[0].match_application == "billing"


def test_a_file_without_the_new_keys_loads_as_before():
    rules = _load("defaults:\n  environment: production\n")
    assert not dict(rules.domain_owners)
    assert not rules.asset_ownership_rules


@pytest.mark.parametrize(
    "key", ["unknown", "UNKNOWN", "OS_PACKAGE", "os-package", "package", ""]
)
def test_only_the_four_lower_case_domain_names_are_keys(key):
    message = _refused(f'domain_owners:\n  "{key}": team\n')
    assert "each key must be a domain: os_package, appliance" in message
    assert f'"{key}"' not in message


def test_domain_owner_values_are_checked_like_other_owners():
    assert "domain_owners" in _refused("domain_owners:\n  os_package: 5\n")
    assert "domain_owners" in _refused("domain_owners:\n  os_package: ''\n")
    assert "domain_owners" in _refused("domain_owners: [os_package]\n")
    assert "duplicate key" in _refused(
        "domain_owners:\n  os_package: a\n  os_package: b\n"
    )


def test_a_wrong_type_under_a_known_domain_names_its_location():
    assert "domain_owners.os_package:" in _refused(
        "domain_owners:\n  os_package: [a]\n"
    )


def test_a_key_the_file_chose_is_never_echoed():
    message = _refused('domain_owners:\n  "\\x1b[31mevil": [a]\n')
    assert "evil" not in message
    assert not [c for c in message if ord(c) < 0x20 and c != "\n"]
    assert "(unknown key)" in message


def test_a_rule_with_two_matchers_or_a_bad_application_is_refused():
    assert "set exactly one of" in _refused(
        "asset_ownership_rules:\n  - name: r\n    owner: o\n"
        "    match_application: billing\n    match_hostname: x\n"
    )
    assert "asset_ownership_rules" in _refused(
        "asset_ownership_rules:\n  - name: r\n    owner: o\n"
        "    match_application: ''\n"
    )


def test_a_repeated_application_rule_is_a_duplicate():
    assert "duplicate rule" in _refused(
        "asset_ownership_rules:\n"
        "  - name: a\n    owner: o\n    match_application: billing\n"
        "  - name: b\n    owner: p\n    match_application: billing\n"
    )


# --- through evaluate -------------------------------------------------------

_NESSUS = (
    "Plugin ID,CVE,Risk,Host,Name,Plugin Output\n"
    "900001,CVE-2099-10001,High,host-001.example.test,Example update,"
    '"Remote package installed : openssl-1.1.1k-9.el8.x86_64\n'
    'Should be                : openssl-1.1.1k-12.el8.x86_64\n"\n'
)
_GENERIC = (
    "HostName,CveId,ProductName,ProductVersion,FindingId\n"
    "host-002.example.test,CVE-2099-10001,Widget,1.0,\n"
    "host-003.example.test,CVE-2099-10001,,,F-1\n"
)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    nessus = tmp_path / "n.csv"
    nessus.write_text(_NESSUS, encoding="utf-8")
    ingest_service.ingest_file(con, nessus, now=_T0)
    generic = tmp_path / "g.csv"
    generic.write_text(_GENERIC, encoding="utf-8")
    ingest_service.ingest_file(con, generic, now=_T0, scanner="generic")
    yield con, directory, tmp_path
    con.close()


def _owners(con, directory, tmp_path, text, run_id="r1"):
    path = tmp_path / f"{run_id}.yaml"
    path.write_text(text, encoding="utf-8")
    evaluate_service.evaluate(
        con, directory, now=_NOW, run_id=run_id, fleet_rules_path=path
    )
    return dict(
        con.execute(
            "SELECT split_part(f.asset_id, ':', 2), d.evaluated_owner"
            " FROM decisions d JOIN findings f USING (finding_id)"
            " WHERE d.run_id = ?",
            [run_id],
        ).fetchall()
    )


def test_each_finding_gets_the_owner_of_its_domain(env):
    con, directory, tmp_path = env
    owners = _owners(
        con,
        directory,
        tmp_path,
        "domain_owners:\n  os_package: linux-platform\n"
        "  installed_software: endpoint-ops\n",
    )
    assert owners == {
        "host-001.example.test": "linux-platform",
        "host-002.example.test": "endpoint-ops",
        "host-003.example.test": "unknown",  # No domain, so no domain owner.
    }


def test_an_asset_override_and_an_ownership_rule_beat_the_domain_owner(env):
    con, directory, tmp_path = env
    owners = _owners(
        con,
        directory,
        tmp_path,
        "asset_overrides:\n  - fqdn: host-001.example.test\n"
        "    owner: named-team\n"
        "asset_ownership_rules:\n  - name: By name\n"
        '    match_hostname: "host-002"\n    owner: rule-team\n'
        "domain_owners:\n  os_package: linux-platform\n"
        "  installed_software: endpoint-ops\n",
    )
    assert owners["host-001.example.test"] == "named-team"
    assert owners["host-002.example.test"] == "rule-team"


def test_the_ecosystem_owner_now_applies_when_no_domain_owner_does(env):
    """The `ecosystem_owners` fallback was once ignored by evaluate."""
    con, directory, tmp_path = env
    owners = _owners(
        con,
        directory,
        tmp_path,
        "ecosystem_owners:\n  rpm: rpm-team\n  product: product-team\n",
    )
    assert owners == {
        "host-001.example.test": "rpm-team",
        "host-002.example.test": "product-team",
        "host-003.example.test": "unknown",
    }


def test_an_appliance_asset_takes_the_appliance_owner(env):
    con, directory, tmp_path = env
    con.execute(
        "UPDATE assets SET asset_type = 'appliance'"
        " WHERE asset_id = 'fqdn:host-001.example.test'"
    )
    owners = _owners(
        con,
        directory,
        tmp_path,
        "domain_owners:\n  os_package: linux-platform\n"
        "  appliance: middleware-ops\n",
    )
    assert owners["host-001.example.test"] == "middleware-ops"


def test_the_owner_is_frozen_and_unknown_context_follows_it(env):
    con, directory, tmp_path = env
    _owners(
        con,
        directory,
        tmp_path,
        "domain_owners:\n  os_package: linux-platform\n",
    )
    row = con.execute(
        "SELECT d.evaluated_owner, d.decided_on_unknown_context"
        " FROM decisions d JOIN findings f USING (finding_id)"
        " WHERE f.asset_id = 'fqdn:host-001.example.test'"
    ).fetchone()
    # The owner is known, but the environment and exposure still are not.
    assert row == ("linux-platform", True)


@pytest.mark.parametrize("asset_type", ["repo", "host"])
def test_an_asset_is_owned_by_its_application(env, asset_type):
    con, directory, tmp_path = env
    con.execute(
        f"UPDATE assets SET asset_type = '{asset_type}', cluster = 'billing'"
        " WHERE asset_id = 'fqdn:host-002.example.test'"
    )
    owners = _owners(
        con,
        directory,
        tmp_path,
        "asset_ownership_rules:\n  - name: Billing\n"
        "    match_application: billing\n    owner: billing-dev\n"
        "domain_owners:\n  installed_software: endpoint-ops\n",
    )
    assert owners["host-002.example.test"] == "billing-dev"


def test_ip_override_still_works_beside_the_new_keys():
    rules = fleet_rules.parse(
        b"asset_overrides:\n  - ip_address: 192.0.2.7\n    owner: edge-ops\n"
        b"domain_owners:\n  os_package: linux-platform\n"
    ).rules
    asset = fleet.AssetFacts(ip_address=str(ipaddress.ip_address("192.0.2.7")))
    assert _owner(rules, asset, domain=_D.OS_PACKAGE) == "edge-ops"


# --- which layer chose the owner (OS-D18) -------------------------------------


def _source(rules, ecosystem=None, domain=None):
    return fleet_context.resolve(
        rules, _HOST, ecosystem=ecosystem, domain=domain
    ).owner_source


_S = enums.OwnerSource


@pytest.mark.parametrize(
    "rules, source",
    [
        (
            _rules(
                asset_overrides=(
                    fleet.AssetOverride(
                        fqdn="host-001.example.test", owner="named"
                    ),
                ),
                domain_owners={_D.OS_PACKAGE: "by-domain"},
            ),
            _S.ASSET_OVERRIDE,
        ),
        (
            _rules(
                asset_ownership_rules=(
                    fleet.OwnershipRule(
                        "r", "by-rule", match_hostname=re.compile("host")
                    ),
                ),
                domain_owners={_D.OS_PACKAGE: "by-domain"},
            ),
            _S.OWNERSHIP_RULE,
        ),
        (
            _rules(
                domain_owners={_D.OS_PACKAGE: "by-domain"},
                ecosystem_owners={_E.RPM: "by-ecosystem"},
            ),
            _S.DOMAIN_OWNER,
        ),
        (_rules(ecosystem_owners={_E.RPM: "by-ecosystem"}), _S.ECOSYSTEM_OWNER),
        (_rules(), _S.NONE),
    ],
)
def test_the_context_names_the_layer_that_chose_the_owner(rules, source):
    assert _source(rules, ecosystem=_E.RPM, domain=_D.OS_PACKAGE) == source


def test_an_override_with_no_owner_falls_through_to_the_next_layer():
    rules = _rules(
        asset_overrides=(
            fleet.AssetOverride(
                fqdn="host-001.example.test",
                environment=enums.Environment.PRODUCTION,
            ),
        ),
        domain_owners={_D.OS_PACKAGE: "by-domain"},
    )
    assert _source(rules, domain=_D.OS_PACKAGE) == _S.DOMAIN_OWNER
    assert _owner(rules, domain=_D.OS_PACKAGE) == "by-domain"
