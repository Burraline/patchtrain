"""The `domains` filter on ownership rules (V2-D15).

One server can have a different owner per layer: its OS packages with the
platform team, its application's software with the developers. Every host
name and product is synthetic (`example.test`).
"""

import datetime

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.policy import fleet_context
from patchtrain.services import context_coverage
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_D = enums.RemediationDomain
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_ASSET = fleet.AssetFacts(fqdn="srv-01.example.test", cluster="billing")


def _rule(**kwargs):
    base = {
        "name": "Billing",
        "owner": "billing-dev",
        "match_application": "billing",
    }
    return fleet.OwnershipRule(**{**base, **kwargs})


def _owner(rules, domain):
    return fleet_context.resolve(
        fleet.FleetRules(
            asset_ownership_rules=tuple(rules),
            domain_owners={_D.OS_PACKAGE: "platform"},
        ),
        _ASSET,
        domain=domain,
    ).owner


# --- the rule --------------------------------------------------------------


def test_a_rule_without_a_filter_claims_every_domain_as_before():
    for domain in (*fleet.DOMAIN_KEYS.values(), _D.UNKNOWN, None):
        assert _owner([_rule()], domain) == "billing-dev"


def test_a_filtered_rule_claims_only_its_domains():
    rule = _rule(domains=frozenset({_D.INSTALLED_SOFTWARE}))
    assert _owner([rule], _D.INSTALLED_SOFTWARE) == "billing-dev"
    # The other layers fall through to the next source.
    assert _owner([rule], _D.OS_PACKAGE) == "platform"
    assert _owner([rule], _D.APPLICATION_DEPENDENCY) == fleet.UNKNOWN_OWNER


def test_a_filtered_rule_claims_neither_the_unplaced_domain_nor_no_domain():
    rule = _rule(domains=frozenset(fleet.DOMAIN_KEYS.values()))
    assert _owner([rule], _D.UNKNOWN) == fleet.UNKNOWN_OWNER
    assert _owner([rule], None) == fleet.UNKNOWN_OWNER


def test_the_first_rule_that_claims_wins_so_one_matcher_can_split_layers():
    rules = [
        _rule(
            name="App software",
            domains=frozenset({_D.INSTALLED_SOFTWARE}),
            owner="billing-dev",
        ),
        _rule(
            name="App OS",
            domains=frozenset({_D.OS_PACKAGE}),
            owner="billing-ops",
        ),
    ]
    assert _owner(rules, _D.INSTALLED_SOFTWARE) == "billing-dev"
    assert _owner(rules, _D.OS_PACKAGE) == "billing-ops"


def test_an_earlier_rule_that_does_not_claim_does_not_block_a_later_one():
    rules = [
        _rule(name="Narrow", domains=frozenset({_D.APPLIANCE}), owner="a"),
        _rule(name="Wide", owner="b"),
    ]
    assert _owner(rules, _D.OS_PACKAGE) == "b"
    assert _owner(rules, _D.APPLIANCE) == "a"


def test_an_override_still_beats_a_filtered_rule():
    rules = fleet.FleetRules(
        asset_overrides=(
            fleet.AssetOverride(fqdn="srv-01.example.test", owner="pinned"),
        ),
        asset_ownership_rules=(_rule(domains=frozenset({_D.OS_PACKAGE})),),
    )
    got = fleet_context.resolve(rules, _ASSET, domain=_D.OS_PACKAGE)
    assert got.owner == "pinned" and got.owner_pinned


def test_the_cpe_that_makes_an_appliance_ignores_the_filter():
    rule = fleet.OwnershipRule(
        name="Firewall",
        owner="net-ops",
        match_cpe="cpe:/o:acme:fwos",
        domains=frozenset({_D.APPLIANCE}),
    )
    asset = fleet.AssetFacts(cpes=("cpe:/o:acme:fwos:9.1",))
    assert fleet_context.matching_cpe_rule([rule], asset) == "Firewall"
    narrow = fleet.OwnershipRule(
        name="Firewall OS",
        owner="net-ops",
        match_cpe="cpe:/o:acme:fwos",
        domains=frozenset({_D.OS_PACKAGE}),
    )
    assert fleet_context.matching_cpe_rule([narrow], asset) == "Firewall OS"


# --- the loader ------------------------------------------------------------

_BASE = (
    "asset_ownership_rules:\n  - name: Billing\n"
    "    match_application: billing\n"
    "    owner: billing-dev\n"
)


def _parse(text):
    return fleet_rules.parse(text.encode("utf-8")).rules


def test_a_file_without_domains_loads_as_before():
    (rule,) = _parse(_BASE).asset_ownership_rules
    assert rule.domains is None


def test_a_domains_list_loads_into_a_set():
    (rule,) = _parse(
        _BASE + "    domains: [installed_software, os_package, os_package]\n"
    ).asset_ownership_rules
    assert rule.domains == {_D.INSTALLED_SOFTWARE, _D.OS_PACKAGE}


@pytest.mark.parametrize(
    "value",
    [
        "[]",
        "[nope]",
        "[unknown]",
        "[UNKNOWN]",
        "[OS_PACKAGE]",
        "os_package",
        "{os_package: 1}",
        "[1]",
        "[os_package, os_package, appliance, installed_software, "
        "application_dependency, application_code, container_image]",
        "null",
    ],
)
def test_a_bad_domains_value_is_refused_at_its_location(value):
    text = _BASE + f"    domains: {value}\n"
    if value == "null":
        # `null` is the same as leaving it out.
        assert _parse(text).asset_ownership_rules[0].domains is None
        return
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        _parse(text)
    assert "asset_ownership_rules.0.domains" in str(caught.value)
    assert "nope" not in str(caught.value)


def test_two_rules_with_one_matcher_may_differ_in_domains_only():
    text = (
        "asset_ownership_rules:\n"
        "  - name: App software\n    match_application: billing\n"
        "    domains: [installed_software]\n    owner: dev\n"
        "  - name: App OS\n    match_application: billing\n"
        "    domains: [os_package]\n    owner: ops\n"
    )
    assert len(_parse(text).asset_ownership_rules) == 2
    same = text.replace(
        "domains: [os_package]", "domains: [installed_software]"
    )
    with pytest.raises(fleet_rules.FleetRulesError, match="duplicate"):
        _parse(same)
    unfiltered_twice = (
        "asset_ownership_rules:\n"
        "  - name: One\n    match_application: billing\n    owner: dev\n"
        "  - name: Two\n    match_application: billing\n    owner: ops\n"
    )
    with pytest.raises(fleet_rules.FleetRulesError, match="duplicate"):
        _parse(unfiltered_twice)


def test_the_order_of_domains_does_not_make_a_rule_different():
    text = (
        "asset_ownership_rules:\n"
        "  - name: One\n    match_application: billing\n"
        "    domains: [os_package, appliance]\n    owner: dev\n"
        "  - name: Two\n    match_application: billing\n"
        "    domains: [appliance, os_package]\n    owner: ops\n"
    )
    with pytest.raises(fleet_rules.FleetRulesError, match="duplicate"):
        _parse(text)


# --- the layered server, through evaluate ----------------------------------

_NESSUS = (
    "Plugin ID,CVE,Risk,Host,Name,Plugin Output\n"
    "900001,CVE-2099-10001,High,srv-01.example.test,Example update,"
    '"Remote package installed : openssl-1.1.1k-9.el8.x86_64\n'
    'Should be                : openssl-1.1.1k-12.el8.x86_64\n"\n'
)
_APP = (
    "HostName,CveId,ProductVendor,ProductName,ProductVersion,Application\n"
    "srv-01.example.test,CVE-2099-10001,Example Corp,Widget,1.0,billing\n"
)
_RULES_ALL = (
    "asset_ownership_rules:\n  - name: Billing\n"
    "    match_application: billing\n"
    "    owner: billing-dev\n"
    "domain_owners:\n  os_package: platform\n"
)
_RULES_LAYERED = _RULES_ALL.replace(
    "    owner: billing-dev\n",
    "    domains: [installed_software]\n    owner: billing-dev\n",
)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    # One minute apart: two scans of one host at the same instant would leave
    # "the latest" to a hash tie-break.
    for minute, (name, text, kwargs) in enumerate(
        (
            ("n.csv", _NESSUS, {}),
            ("a.csv", _APP, {"scanner": "generic"}),
        )
    ):
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        ingest_service.ingest_file(
            con, path, now=_T0 + datetime.timedelta(minutes=minute), **kwargs
        )
    yield con, directory, tmp_path
    con.close()


def _owners(env, rules_text, run_id):
    con, directory, tmp_path = env
    path = tmp_path / f"{run_id}.yaml"
    path.write_text(rules_text, encoding="utf-8")
    evaluate_service.evaluate(
        con, directory, now=_NOW, run_id=run_id, fleet_rules_path=path
    )
    return dict(
        con.execute(
            "SELECT f.package_key, d.evaluated_owner FROM decisions d"
            " JOIN findings f USING (finding_id) WHERE d.run_id = ?",
            [run_id],
        ).fetchall()
    )


def test_without_the_filter_the_application_takes_the_whole_server(env):
    # The problem the filter solves: the OS package goes to the developers.
    assert _owners(env, _RULES_ALL, "r1") == {
        "openssl": "billing-dev",
        "example corp/widget": "billing-dev",
    }


def test_with_the_filter_each_layer_has_its_own_owner(env):
    assert _owners(env, _RULES_LAYERED, "r2") == {
        "openssl": "platform",
        "example corp/widget": "billing-dev",
    }


def test_the_coverage_report_agrees_with_evaluate(env):
    con, _, tmp_path = env
    path = tmp_path / "layered.yaml"
    path.write_text(_RULES_LAYERED, encoding="utf-8")
    data = context_coverage.build(con, context_coverage.load_rules(path))
    owner = {c.field: c for c in data.coverage}["owner"]
    assert (owner.known_findings, owner.unknown_findings) == (2, 0)
    assert (owner.known_assets, owner.unknown_assets) == (1, 0)
    # Without the platform entry the OS finding has no owner, and the report
    # sees it, though the asset still has an owner for the application layer.
    path.write_text(
        _RULES_LAYERED.replace("domain_owners:\n  os_package: platform\n", ""),
        encoding="utf-8",
    )
    data = context_coverage.build(con, context_coverage.load_rules(path))
    owner = {c.field: c for c in data.coverage}["owner"]
    assert (owner.known_findings, owner.unknown_findings) == (1, 1)
    assert (owner.known_assets, owner.unknown_assets) == (1, 0)


def test_an_old_rules_file_evaluates_as_before(env):
    assert _owners(env, _RULES_ALL, "r1") == _owners(env, _RULES_ALL, "r2")
