"""Configurable remediation domains (V2B-D4 and V2B-D10).

The shipped table is the classifier of v0.2a plus `CONTAINER_IMAGE`; a
`domains.yaml` adds domains and rules after it. Every host is synthetic
(`example.test`).
"""

import json
import pathlib

import pytest
import remediation_domain_test as base

from patchtrain.domain import domains
from patchtrain.domain import enums
from patchtrain.policy import domain as classifier
from patchtrain.services import domains as domain_service
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import fleet_rules
from patchtrain.services import teams as team_service

_D = enums.RemediationDomain
_A = enums.AssetType
_E = enums.PackageEcosystem
_EXAMPLE = (
    pathlib.Path(__file__).parent.parent / "examples" / "domains.example.yaml"
)
_NOW = base._NOW  # pylint: disable=protected-access
_env = base._env  # pylint: disable=protected-access

_GOOD = b"""
domains:
  - name: SOURCE_FINDING
    description: A finding with no package.
rules:
  - domain: SOURCE_FINDING
    cases:
      - when: {source_format: [generic_csv]}
        because: "a {source_format} finding with no package"
"""


def _parse(text: bytes = _GOOD):
    return domain_service.parse(text)


def _error(text: bytes) -> str:
    with pytest.raises(domain_service.DomainsError) as caught:
        _parse(text)
    return str(caught.value)


# --- the shipped table ------------------------------------------------------


def test_seven_domains_ship_and_unknown_has_no_key():
    assert [str(d) for d in domains.DEFAULT.names] == [
        "OS_PACKAGE",
        "APPLIANCE",
        "INSTALLED_SOFTWARE",
        "APPLICATION_DEPENDENCY",
        "APPLICATION_CODE",
        "CONTAINER_IMAGE",
        "UNKNOWN",
    ]
    assert list(domains.DEFAULT.keys) == [
        "os_package",
        "appliance",
        "installed_software",
        "application_dependency",
        "application_code",
        "container_image",
    ]
    assert list(_D) == list(domains.DEFAULT.names)


def test_a_domain_is_its_name():
    assert _D.OS_PACKAGE == "OS_PACKAGE" and _D.OS_PACKAGE.value == "OS_PACKAGE"
    assert _D("SOURCE_FINDING") == "SOURCE_FINDING"
    assert str(_D.UNKNOWN) == "UNKNOWN" and _D.UNKNOWN.name == "UNKNOWN"
    assert {_D.APPLIANCE: 1}["APPLIANCE"] == 1


def test_every_shipped_case_has_a_checked_evidence_template():
    for rule in domains.DEFAULT.rules:
        for case in rule.cases:
            assert domains.check_because(case) is None
            assert case.has_condition()


def test_the_example_lists_every_shipped_domain_and_rule():
    text = _EXAMPLE.read_text(encoding="utf-8")
    flat = " ".join(text.replace("#", " ").split())
    for name in domains.DEFAULT.names:
        assert str(name) in flat
    for rule in domains.DEFAULT.rules:
        for case in rule.cases:
            assert " ".join(case.because.split()) in flat, case.because


# --- placing findings -------------------------------------------------------


def test_the_shipped_numbers_and_evidence_are_unchanged():
    placed = classifier.classify(classifier.Inputs(_A.HOST, _E.RPM))
    assert placed == (_D.OS_PACKAGE, "rule 2: rpm package on a host")
    image = classifier.classify(classifier.Inputs(_A.CONTAINER, _E.DEB))
    assert image == (
        _D.CONTAINER_IMAGE,
        "rule 5: deb package in a container image",
    )


def test_a_rule_the_file_adds_comes_after_the_shipped_ones():
    table = _parse().table
    # Nothing shipped places a generic finding with no package.
    inputs = classifier.Inputs(
        _A.HOST, None, None, enums.SourceFormat.GENERIC_CSV
    )
    assert classifier.classify(inputs) == classifier.UNPLACED
    assert classifier.classify(inputs, table) == (
        _D("SOURCE_FINDING"),
        "rule 6: a generic_csv finding with no package",
    )
    # A finding the shipped rules place never moves.
    shipped = classifier.Inputs(
        _A.HOST, _E.RPM, None, enums.SourceFormat.GENERIC_CSV
    )
    assert classifier.classify(shipped, table).domain == _D.OS_PACKAGE


def test_every_condition_of_a_case_must_hold_and_none_may_be_skipped():
    text = b"""
domains: [{name: ONLY_REPO_PRODUCT}]
rules:
  - domain: ONLY_REPO_PRODUCT
    cases:
      - when: {asset_type: [repo], ecosystem: [product], source_class: [x-1]}
        because: "{asset_type} {ecosystem} {source_class}"
"""
    table = _parse(text).table
    right = classifier.Inputs(_A.REPO, _E.PRODUCT, None, None, "x-1")
    assert classifier.classify(right, table) == (
        _D("ONLY_REPO_PRODUCT"),
        "rule 6: repo product x-1",
    )
    for wrong in (
        classifier.Inputs(_A.CONTAINER, _E.PRODUCT, None, None, "x-1"),
        classifier.Inputs(_A.REPO, _E.PRODUCT, None, None, "x-2"),
        classifier.Inputs(_A.REPO, _E.PRODUCT, None, None, None),
        classifier.Inputs(_A.REPO, None, None, None, "x-1"),
    ):
        assert classifier.classify(wrong, table).domain == _D.UNKNOWN
    # A host with a product is placed by shipped rule 3, whatever the file says.
    shipped = classifier.Inputs(_A.HOST, _E.PRODUCT, None, None, "x-1")
    assert classifier.classify(shipped, table).domain == _D.INSTALLED_SOFTWARE


def test_cpe_rule_false_and_a_true_rule_the_shipped_table_already_takes():
    text = b"""
domains: [{name: BY_CPE}, {name: NO_CPE}]
rules:
  - domain: BY_CPE
    cases:
      - when: {cpe_rule: true, asset_type: [repo]}
        because: "matched by {cpe_rule}"
  - domain: NO_CPE
    cases:
      - when: {cpe_rule: false, asset_type: [repo]}
        because: "no ownership rule by CPE"
"""
    table = _parse(text).table
    with_rule = classifier.Inputs(_A.REPO, None, "Gateway")
    without = classifier.Inputs(_A.REPO, None, None)
    # Shipped rule 1 takes every CPE match first, so the file's rule never runs.
    assert classifier.classify(with_rule, table).domain == _D.APPLIANCE
    assert classifier.classify(without, table) == (
        _D("NO_CPE"),
        "rule 7: no ownership rule by CPE",
    )


# --- the file ---------------------------------------------------------------


def test_the_example_loads_and_adds_after_the_shipped_table():
    loaded = domain_service.load(_EXAMPLE)
    assert len(loaded.table.rules) == len(domains.DEFAULT.rules) + 1
    assert loaded.table.rules[: len(domains.DEFAULT.rules)] == (
        domains.DEFAULT.rules
    )
    assert "source_finding" in loaded.table.keys
    assert loaded.table.descriptions[_D("SOURCE_FINDING")].startswith(
        "A finding"
    )
    assert len(loaded.file_hash) == 64


def _rule(when: str, because: str = "x", domain: str = "APPLIANCE") -> bytes:
    """Builds a one-rule file around a `when` mapping and a `because`."""
    return (
        f"rules: [{{domain: {domain}, cases: [{{when: {when},"
        f" because: {because}}}]}}]"
    ).encode()


_BAD = [
    (b"{}", "(file): Value error, the file adds no domain and no rule"),
    (b"domains: [{name: lower}]", "domains.0.name: Value error, a domain name"),
    (
        b"domains: [{name: OS_PACKAGE}]",
        "this name is one of the shipped domains",
    ),
    (b"domains: [{name: A}, {name: A}]", "two domains have the same name"),
    (
        _rule("{cpe_rule: true}", domain="NOPE"),
        "rules.0.domain: must be a shipped",
    ),
    (
        _rule("{cpe_rule: true}", domain="UNKNOWN"),
        "rules.0.domain: must be a shipped domain (not UNKNOWN)",
    ),
    (_rule("{}"), "a case needs at least one condition"),
    (_rule("{cpe_rule: true}", "' '"), "needs a reason"),
    (
        _rule("{cpe_rule: true}", "'{ecosystem}'"),
        "a placeholder its conditions do not set",
    ),
    (
        _rule("{ecosystem: [npm]}", "'{ecosystem!r}'"),
        "only plain {name} placeholders",
    ),
    (
        _rule("{ecosystem: [npm]}", "'{ecosystem.value}'"),
        "placeholder that is not allowed",
    ),
    (_rule("{ecosystem: [npm]}", "'{bad'"), "unmatched brace"),
    (_rule("{ecosystem: [nope]}"), "each ecosystem must be one of"),
    (_rule("{asset_type: []}"), "each asset type must be one of"),
    (_rule("{source_class: ['Bad Class']}"), "each source_class is lower case"),
    (_rule("{cpe_rule: yes_please}"), "cpe_rule"),
    (
        b"rules: [{domain: APPLIANCE, extra: 1, cases: []}]",
        "rules.0.(unknown key): Extra inputs are not permitted",
    ),
]


_INVISIBLE = ["\x1b", "\u202e", "\u200b", "\n", "\r", "\t", "\x00"]


@pytest.mark.parametrize("char", _INVISIBLE)
def test_because_refuses_control_and_invisible_characters(char):
    # Probed on 2026-11-28, all of these were accepted.
    text = json.dumps(
        {
            "rules": [
                {
                    "domain": "APPLIANCE",
                    "cases": [
                        {"when": {"cpe_rule": True}, "because": f"a{char}b"}
                    ],
                }
            ]
        }
    ).encode()
    shown = _error(text)
    assert "because has a control or invisible character" in shown
    assert f"a{char}b" not in shown


@pytest.mark.parametrize("char", _INVISIBLE)
def test_a_description_refuses_control_and_invisible_characters(char):
    text = json.dumps(
        {"domains": [{"name": "EXTRA", "description": f"a{char}b"}]}
    ).encode()
    shown = _error(text)
    assert "domains.0.description" in shown
    assert "has a control or invisible character" in shown
    assert f"a{char}b" not in shown


def test_printable_text_with_accents_and_spaces_is_kept():
    text = json.dumps(
        {
            "domains": [{"name": "EXTRA", "description": "Équipe réseau 1"}],
            "rules": [
                {
                    "domain": "EXTRA",
                    "cases": [
                        {"when": {"cpe_rule": True}, "because": "café rule"}
                    ],
                }
            ],
        }
    ).encode()
    table = _parse(text).table
    assert table.descriptions[enums.RemediationDomain("EXTRA")] == (
        "Équipe réseau 1"
    )


@pytest.mark.parametrize("text, message", _BAD)
def test_a_bad_file_is_refused_at_its_location_and_never_echoed(text, message):
    shown = _error(text)
    assert message in shown
    for secret in ("nope", "Bad Class", "yes_please", "lower}"):
        assert secret not in shown.replace("must be one of", "")


def test_a_file_that_is_not_a_mapping_or_valid_text_is_refused():
    assert "must be a mapping" in _error(b"- a\n- b\n")
    assert "not valid UTF-8" in _error(b"\xff\xfe")
    assert "not valid YAML" in _error(b"domains: [unclosed")
    assert "larger than" in _error(b"x" * (domain_service.MAX_FILE_BYTES + 1))
    assert "not valid YAML" in _error(b"a: &x 1\nb: *x\n")  # No aliases.
    assert "not valid YAML" in _error(
        b"a: !!python/object/apply:os.system [1]\n"
    )
    assert "not valid YAML" in _error(b"domains: []\ndomains: []\n")


def test_the_limits_are_enforced():
    many = b"domains:\n" + b"".join(
        f"  - name: D{n}\n".encode()
        for n in range(domain_service.MAX_DOMAINS + 1)
    )
    assert "domains" in _error(many)
    rule = (
        b"  - domain: APPLIANCE\n    cases:\n"
        b"      - when: {cpe_rule: true}\n        because: x\n"
    )
    assert "rules" in _error(
        b"rules:\n" + rule * (domain_service.MAX_RULES + 1)
    )


def test_an_unreadable_file_is_named_without_its_content(tmp_path):
    with pytest.raises(
        domain_service.DomainsError, match="cannot read domains file"
    ):
        domain_service.load(tmp_path / "missing.yaml")


# --- the other files name the domains ---------------------------------------

_RULES = b"domain_owners:\n  source_finding: scanner-team\n"
_TEAMS = b"teams:\n  - name: scanner-team\n    accepts: [source_finding]\n"


def test_domain_owners_and_accepts_need_the_domain_to_exist():
    table = _parse().table
    assert fleet_rules.parse(_RULES, table).rules.domain_owners == {
        _D("SOURCE_FINDING"): "scanner-team"
    }
    with pytest.raises(fleet_rules.FleetRulesError, match="domain_owners"):
        fleet_rules.parse(_RULES)  # The shipped table has no such domain.
    assert team_service.parse(_TEAMS, table).teams.get(
        "scanner-team"
    ).accepts == {_D("SOURCE_FINDING")}
    with pytest.raises(team_service.TeamsError, match="accepts"):
        team_service.parse(_TEAMS)


def test_the_shipped_domains_still_work_with_a_table_and_the_error_lists_them():
    table = _parse().table
    ok = fleet_rules.parse(
        b"domain_owners:\n  container_image: img-team\n", table
    )
    assert ok.rules.domain_owners == {_D.CONTAINER_IMAGE: "img-team"}
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(b"domain_owners:\n  unknown: x\n", table)
    assert "source_finding" in str(caught.value)
    assert "unknown" not in str(caught.value).split("domain:")[1]


def test_an_ownership_rule_may_name_a_domain_the_file_added():
    text = (
        b"asset_ownership_rules:\n"
        b"  - name: Rule\n    match_hostname: '^host-'\n    owner: o\n"
        b"    domains: [source_finding, os_package]\n"
    )
    rules = fleet_rules.parse(text, _parse().table).rules
    assert rules.asset_ownership_rules[0].domains == {
        _D("SOURCE_FINDING"),
        _D.OS_PACKAGE,
    }
    with pytest.raises(fleet_rules.FleetRulesError):
        fleet_rules.parse(text)


def test_the_team_report_lists_domains_in_the_tables_order():
    table = _parse().table
    team = team_service.parse(
        b"teams:\n  - name: t\n    accepts: [source_finding, os_package]\n",
        table,
    ).teams.get("t")
    assert team_service.domain_names(team, table) == [
        "os_package",
        "source_finding",
    ]


# --- through evaluate -------------------------------------------------------


def _decisions(con, run_id):
    return dict(
        con.execute(
            "SELECT split_part(f.asset_id, ':', 2), d.remediation_domain"
            " FROM decisions d JOIN findings f USING (finding_id)"
            " WHERE d.run_id = ?",
            [run_id],
        ).fetchall()
    )


def test_evaluate_places_an_unplaced_finding_with_the_files_rule(env):
    con, directory, _ = env
    loaded = _parse()
    evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r1", loaded_domains=loaded
    )
    assert _decisions(con, "r1")["host-003.example.test"] == "SOURCE_FINDING"
    assert con.execute(
        "SELECT domain_evidence FROM decisions d JOIN findings f USING"
        " (finding_id) WHERE f.asset_id = 'fqdn:host-003.example.test'"
    ).fetchone() == ("rule 6: a generic_csv finding with no package",)
    # The findings the shipped rules place are unchanged.
    assert _decisions(con, "r1")["host-001.example.test"] == "OS_PACKAGE"


def test_without_a_file_the_same_finding_stays_unknown(env):
    con, directory, _ = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    assert _decisions(con, "r1")["host-003.example.test"] == "UNKNOWN"


def test_the_owner_follows_the_domain_the_file_added(env):
    con, directory, _ = env
    table = _parse().table
    rules = fleet_rules.parse(_RULES, table)
    teams = team_service.parse(_TEAMS, table)
    result = evaluate_service.evaluate(
        con,
        directory,
        now=_NOW,
        run_id="r1",
        loaded_rules=rules,
        loaded_teams=teams,
        loaded_domains=_parse(),
    )
    owners = {
        str(d.remediation_domain): d.evaluated_owner for d in result.decisions
    }
    assert owners["SOURCE_FINDING"] == "scanner-team"


def test_a_stored_decision_still_reads_after_the_file_is_gone(env):
    con, directory, _ = env
    evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r1", loaded_domains=_parse()
    )
    # The next run has no domains file: the old decision reads as written.
    stored = con.execute(
        "SELECT remediation_domain FROM decisions"
        " WHERE remediation_domain = 'SOURCE_FINDING'"
    ).fetchall()
    assert stored == [("SOURCE_FINDING",)]
    from patchtrain.services import report  # pylint: disable=import-outside-toplevel

    rows = report.stored_report(con).rows
    assert len(rows) == 3
