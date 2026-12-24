"""The remediation domain classifier and its place in a decision.

Spec v0.2 V2-D5, ADR 0019. Every host name and product is synthetic
(`example.test`).
"""

import datetime
import re

import feed_fakes
import pytest

from patchtrain.domain import domains
from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.policy import domain as remediation_domain
from patchtrain.policy import fleet_context
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_D = enums.RemediationDomain
_A = enums.AssetType
_E = enums.PackageEcosystem
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)


# --- the rule table ---------------------------------------------------------


@pytest.mark.parametrize(
    "inputs, domain, evidence",
    [
        # Rule 1: asset-level evidence.
        (
            remediation_domain.Inputs(_A.APPLIANCE, None),
            _D.APPLIANCE,
            "rule 1: the asset is an appliance",
        ),
        (
            remediation_domain.Inputs(_A.APPLIANCE, _E.RPM),
            _D.APPLIANCE,  # An rpm on an appliance routes to the appliance.
            "rule 1: the asset is an appliance",
        ),
        (
            remediation_domain.Inputs(_A.HOST, _E.RPM, "Example Gateway"),
            _D.APPLIANCE,
            'rule 1: ownership rule "Example Gateway" matches the asset CPE',
        ),
        (
            remediation_domain.Inputs(_A.HOST, _E.APPLIANCE),
            _D.APPLIANCE,
            "rule 1: the package ecosystem is appliance",
        ),
        # Rule 2: an OS package on a host.
        (
            remediation_domain.Inputs(_A.HOST, _E.RPM),
            _D.OS_PACKAGE,
            "rule 2: rpm package on a host",
        ),
        (
            remediation_domain.Inputs(_A.HOST, _E.DEB),
            _D.OS_PACKAGE,
            "rule 2: deb package on a host",
        ),
        (
            remediation_domain.Inputs(_A.HOST, _E.APK),
            _D.OS_PACKAGE,
            "rule 2: apk package on a host",
        ),
        # Rule 3: installed software with no package manager, on a host.
        (
            remediation_domain.Inputs(_A.HOST, _E.PRODUCT),
            _D.INSTALLED_SOFTWARE,
            "rule 3: a product with no package manager on a host",
        ),
        # Rule 4: a language ecosystem, or an SBOM source.
        (
            remediation_domain.Inputs(_A.REPO, _E.PYPI),
            _D.APPLICATION_DEPENDENCY,
            "rule 4: pypi dependency",
        ),
        (
            remediation_domain.Inputs(_A.CONTAINER, _E.NPM),
            _D.APPLICATION_DEPENDENCY,
            "rule 4: npm dependency",
        ),
        (
            remediation_domain.Inputs(_A.HOST, _E.MAVEN),
            _D.APPLICATION_DEPENDENCY,
            "rule 4: maven dependency",
        ),
        (
            remediation_domain.Inputs(_A.REPO, _E.GO),
            _D.APPLICATION_DEPENDENCY,
            "rule 4: go dependency",
        ),
        (
            remediation_domain.Inputs(_A.REPO, _E.CARGO),
            _D.APPLICATION_DEPENDENCY,
            "rule 4: cargo dependency",
        ),
        (
            remediation_domain.Inputs(
                _A.CONTAINER, None, None, enums.SourceFormat.CYCLONEDX_JSON
            ),
            _D.APPLICATION_DEPENDENCY,
            "rule 4: reported by an SBOM source",
        ),
        # An operating-system package in a container image (V2B-D4, rule 5).
        (
            remediation_domain.Inputs(_A.CONTAINER, _E.RPM),
            _D.CONTAINER_IMAGE,
            "rule 5: rpm package in a container image",
        ),
        (
            remediation_domain.Inputs(_A.CONTAINER, _E.APK),
            _D.CONTAINER_IMAGE,
            "rule 5: apk package in a container image",
        ),
        # Nothing places these: UNKNOWN, never guessed.
        (
            remediation_domain.Inputs(_A.HOST, None),
            _D.UNKNOWN,
            "no rule places it",
        ),
        (
            remediation_domain.Inputs(_A.CONTAINER, _E.PRODUCT),
            _D.UNKNOWN,  # Rule 3 needs a host, and rule 5 an OS package.
            "no rule places it",
        ),
        (
            remediation_domain.Inputs(_A.REPO, _E.PRODUCT),
            _D.UNKNOWN,  # Rule 3 needs a host.
            "no rule places it",
        ),
        (
            remediation_domain.Inputs(
                _A.HOST, None, None, enums.SourceFormat.NESSUS_CSV
            ),
            _D.UNKNOWN,  # A Nessus scan is not an SBOM source.
            "no rule places it",
        ),
    ],
)
def test_each_rule_places_a_finding_with_its_evidence(inputs, domain, evidence):
    assert remediation_domain.classify(inputs) == (domain, evidence)


def test_the_first_matching_rule_wins():
    both = remediation_domain.Inputs(
        _A.HOST, _E.PYPI, "Example Gateway", enums.SourceFormat.CYCLONEDX_JSON
    )
    assert remediation_domain.classify(both).domain == _D.APPLIANCE


def test_every_domain_but_unknown_has_a_rule_and_the_numbers_are_in_order():
    rules = domains.DEFAULT.rules
    assert [rule.domain for rule in rules] == [
        _D.APPLIANCE,
        _D.OS_PACKAGE,
        _D.INSTALLED_SOFTWARE,
        _D.APPLICATION_DEPENDENCY,
        _D.CONTAINER_IMAGE,
    ]
    # APPLICATION_CODE has no rule: SARIF findings are placed before them.
    assert {rule.domain for rule in rules} | {
        _D.UNKNOWN,
        _D.APPLICATION_CODE,
    } == set(_D)


def test_a_sarif_finding_is_code_before_any_rule():
    for asset_type in (_A.REPO, _A.HOST, _A.APPLIANCE):
        placed = remediation_domain.classify(
            remediation_domain.Inputs(
                asset_type,
                None,
                "a-cpe-rule",
                enums.SourceFormat.SARIF_JSON,
            )
        )
        assert placed == (
            _D.APPLICATION_CODE,
            "a code scanner's result (SARIF): the fix is in the code",
        )


def test_evidence_never_carries_a_host_name():
    for inputs in (
        remediation_domain.Inputs(_A.APPLIANCE, _E.RPM),
        remediation_domain.Inputs(_A.HOST, _E.PRODUCT),
    ):
        assert (
            "example.test" not in remediation_domain.classify(inputs).evidence
        )


# --- the CPE rule helper ----------------------------------------------------


def _rule(name, cpe=None, host=None):
    return fleet.OwnershipRule(
        name,
        "team-a",
        match_cpe=cpe,
        match_hostname=re.compile(host) if host else None,
    )


def test_matching_cpe_rule_names_the_first_cpe_rule_that_matches():
    asset = fleet.AssetFacts(cpes=("cpe:/a:example:gateway:3.1",))
    rules = [
        _rule("Other", cpe="cpe:/a:example:other"),
        _rule("Gateway", cpe="cpe:/a:example:gateway"),
        _rule("Gateway again", cpe="cpe:/a:example:gateway:3.1"),
    ]
    assert fleet_context.matching_cpe_rule(rules, asset) == "Gateway"


def test_matching_cpe_rule_ignores_hostname_rules_and_no_match():
    asset = fleet.AssetFacts(
        fqdn="gw-01.example.test", cpes=("cpe:/a:example:gateway",)
    )
    assert (
        fleet_context.matching_cpe_rule([_rule("By name", host="gw")], asset)
        is None
    )
    assert fleet_context.matching_cpe_rule([], asset) is None
    assert (
        fleet_context.matching_cpe_rule(
            [_rule("Other", cpe="cpe:/a:example:other")], asset
        )
        is None
    )


# --- through the store ------------------------------------------------------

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


def _domains(con, run_id):
    return dict(
        con.execute(
            "SELECT split_part(f.asset_id, ':', 2), d.remediation_domain"
            " FROM decisions d JOIN findings f USING (finding_id)"
            " WHERE d.run_id = ?",
            [run_id],
        ).fetchall()
    )


def test_a_decision_freezes_the_domain_and_the_evidence(env):
    con, directory, _ = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    assert _domains(con, "r1") == {
        "host-001.example.test": "OS_PACKAGE",
        "host-002.example.test": "INSTALLED_SOFTWARE",
        "host-003.example.test": "UNKNOWN",
    }
    evidence = dict(
        con.execute(
            "SELECT split_part(f.asset_id, ':', 2), d.domain_evidence"
            " FROM decisions d JOIN findings f USING (finding_id)"
        ).fetchall()
    )
    assert evidence == {
        "host-001.example.test": "rule 2: rpm package on a host",
        "host-002.example.test": (
            "rule 3: a product with no package manager on a host"
        ),
        "host-003.example.test": "no rule places it",
    }


def test_an_appliance_asset_beats_the_package_and_changes_nothing_else(env):
    con, directory, _ = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    con.execute(
        "UPDATE assets SET asset_type = 'appliance'"
        " WHERE asset_id = 'fqdn:host-001.example.test'"
    )
    evaluate_service.evaluate(
        con, directory, now=_NOW + datetime.timedelta(days=1), run_id="r2"
    )
    assert _domains(con, "r2")["host-001.example.test"] == "APPLIANCE"
    rows = con.execute(
        "SELECT run_id, priority_tier, priority_rule, lifecycle_state,"
        " primary_queue, requires_compensating_control, sla_hours"
        " FROM decisions d JOIN findings f USING (finding_id)"
        " WHERE f.asset_id = 'fqdn:host-001.example.test' ORDER BY run_id"
    ).fetchall()
    # The domain moved the finding to another owner's route, and nothing else.
    assert rows[0][1:] == rows[1][1:]


def test_a_cpe_ownership_rule_places_the_asset_as_an_appliance(env):
    con, directory, tmp_path = env
    con.execute(
        "INSERT INTO asset_cpes (asset_id, cpe)"
        " VALUES ('fqdn:host-001.example.test', 'cpe:/a:example:gateway:3.1')"
    )
    rules = tmp_path / "fleet.yaml"
    rules.write_text(
        "asset_ownership_rules:\n"
        '  - name: "Example Gateway"\n'
        '    match_cpe: "cpe:/a:example:gateway"\n'
        '    owner: "middleware-ops"\n',
        encoding="utf-8",
    )
    evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r1", fleet_rules_path=rules
    )
    assert _domains(con, "r1")["host-001.example.test"] == "APPLIANCE"
    assert con.execute(
        "SELECT domain_evidence FROM decisions d JOIN findings f USING"
        " (finding_id) WHERE f.asset_id = 'fqdn:host-001.example.test'"
    ).fetchone() == (
        'rule 1: ownership rule "Example Gateway" matches the asset CPE',
    )


def test_a_dry_run_decides_the_same_domains_and_writes_nothing(env):
    con, directory, _ = env
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r1", dry_run=True
    )
    assert {d.remediation_domain for d in result.decisions} == {
        _D.OS_PACKAGE,
        _D.INSTALLED_SOFTWARE,
        _D.UNKNOWN,
    }
    assert con.execute("SELECT count(*) FROM decisions").fetchone() == (0,)


# --- the migration ----------------------------------------------------------


# --- the component and the appliance product (V2-D7) ----------


@pytest.mark.parametrize(
    "cpes, expected",
    [
        (("cpe:/o:acme:fwos:9.1",), "acme/fwos"),
        # Only the operating-system part names an appliance.
        (("cpe:2.3:h:acme:fw-9000:-:*:*:*:*:*:*:*",), None),
        (("CPE:2.3:O:Acme:FWOS:9.1:*:*:*:*:*:*:*",), "acme/fwos"),
        (("cpe:2.3:o:acme:fwos:9.1:*:*:*:*:*:*:*",), "acme/fwos"),
        (("garbage", "cpe:/o:acme:fwos:9.1"), "acme/fwos"),
        # An application CPE listed first (CPEs are sorted) must not win.
        (("cpe:/a:openssl:openssl:1.0.2", "cpe:/o:acme:fwos:9.1"), "acme/fwos"),
        (("cpe:/a:acme:agent:1.0",), None),
        # Unnamed vendor or product never names an appliance.
        (("cpe:2.3:o:*:*:9.1:*:*:*:*:*:*:*",), None),
        (("cpe:2.3:o:-:fwos:9.1",), None),
        (("cpe:2.3:o:acme:-:9.1",), None),
        (("cpe:/o::fwos",), None),
        (("cpe:/o:acme:",), None),
        (("cpe:/o:acme",), None),
        (("cpe:2.3:o:acme",), None),
        # A later usable o CPE is used when an earlier one is unnamed.
        (("cpe:2.3:o:*:*", "cpe:/o:acme:fwos"), "acme/fwos"),
        # An escaped colon belongs to the name.
        ((r"cpe:2.3:o:ci\:sco:ios:15.1",), "ci:sco/ios"),
        (("not a cpe", ""), None),
        ((), None),
    ],
)
def test_appliance_product_comes_from_the_first_usable_cpe(cpes, expected):
    assert remediation_domain.appliance_product(cpes) == expected


_D = enums.RemediationDomain


@pytest.mark.parametrize(
    "domain, product, expected",
    [
        (_D.APPLIANCE, "acme/fwos", "acme/fwos"),
        # No product known: keep the embedded component, do not merge.
        (_D.APPLIANCE, None, "openssl"),
        (_D.INSTALLED_SOFTWARE, None, "acme/widget"),
        (_D.OS_PACKAGE, "acme/fwos", "openssl"),
        (_D.APPLICATION_DEPENDENCY, None, "openssl"),
        (_D.UNKNOWN, None, "openssl"),
    ],
)
def test_the_component_depends_on_the_domain(domain, product, expected):
    assert (
        remediation_domain.component(
            domain, "openssl", "acme/widget", "CVE-2099-1", product
        )
        == expected
    )


def test_the_component_falls_back_to_the_advisory():
    assert (
        remediation_domain.component(
            _D.UNKNOWN, None, "plugin-1", "CVE-2099-1", None
        )
        == "CVE-2099-1"
    )
