"""Tests for fleet rules: regex safety, the loader, and context resolution.

All hosts and addresses are synthetic (RFC 5737 ranges, `example.test`).
"""

import hashlib
import ipaddress
import pathlib
import re
import time

import pytest
import yaml

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.policy import fleet_context
from patchtrain.services import errors
from patchtrain.services import fleet_rules

_E = enums.Environment
_X = enums.Exposure

_FULL = """
defaults:
  environment: unknown
  exposure: unknown
asset_overrides:
  - fqdn: Legacy-Pay-01.Example.Test
    environment: production
    exposure: internet
    owner: payments
exposure_rules:
  - cidr: 192.0.2.0/25
    exposure: internal
  - cidr: 192.0.2.0/24
    exposure: internet
  - hostname_regex: "^(ext|dmz)-.*"
    exposure: internet
environment_rules:
  - hostname_regex: "^(prod|prd)-.*"
    environment: production
  - hostname_regex: "^(dev|qa)-.*"
    environment: non-production
asset_ownership_rules:
  - name: Gateway
    match_cpe: "cpe:/a:example:gateway"
    owner: middleware
  - name: Scheduler
    match_hostname: ".*ctm-(srv|agt).*"
    owner: automation
ecosystem_owners:
  rpm: os-platform
"""


def _load(text):
    return fleet_rules.parse(text.encode()).rules


def _facts(**kwargs):
    return fleet.AssetFacts(**kwargs)


# --- regex safety --------------------------------------------------------


@pytest.mark.parametrize(
    "pattern",
    [
        "^(prod|prd)-.*",
        ".*ctm-(srv|agt).*",
        "^(?:a|b)-[a-z0-9]{1,20}$",
        r"^web\d+\.example\.test$",
        "[]a]+x",
        "a{",
        "(a|b){2}",
    ],
)
def test_safe_patterns_are_accepted(pattern):
    fleet.check_pattern(pattern)


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        "a" * (fleet.MAX_PATTERN_LENGTH + 1),
        "(a+)+$",
        "(a*)*",
        "(a+){2}",
        "(a|aa)+$",
        "((a|b))*",
        "a*a*a*a*",
        ".*.*.*x",
        "a*a*a*b",
        "(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)",
        r"(a)\1",
        "(?=a)b",
        "(?P<n>a)",
        "a{1,1000}",
        "a{500}",
        "(unclosed",
        "closed)",
        "[unclosed",
        "trailing\\",
        "*bad",
    ],
)
def test_unsafe_patterns_are_rejected(pattern):
    with pytest.raises(fleet.UnsafePatternError):
        fleet.check_pattern(pattern)


def test_compile_pattern_ignores_case():
    assert fleet.compile_pattern("^prod-").search("PROD-1")


# --- loader: valid input -------------------------------------------------


def test_loader_builds_rules_and_hashes_the_file_bytes():
    loaded = fleet_rules.parse(_FULL.encode())
    assert loaded.file_hash == hashlib.sha256(_FULL.encode()).hexdigest()
    rules = loaded.rules
    assert rules.asset_overrides[0].fqdn == "legacy-pay-01.example.test"
    assert len(rules.exposure_rules) == 3
    assert rules.ecosystem_owners == {enums.PackageEcosystem.RPM: "os-platform"}


def test_hash_changes_with_one_byte():
    a = fleet_rules.parse(b"defaults: {}\n")
    b = fleet_rules.parse(b"defaults: {}\n\n")
    assert a.file_hash != b.file_hash


def test_empty_sections_use_defaults():
    rules = _load("defaults:\n  exposure: internal\n")
    assert rules.default_exposure == _X.INTERNAL
    assert rules.default_environment == _E.UNKNOWN
    assert not rules.exposure_rules


def test_load_reads_a_file(tmp_path):
    path = tmp_path / "fleet_rules.yaml"
    path.write_text(_FULL)
    assert fleet_rules.load(path).rules.asset_ownership_rules[1].owner == (
        "automation"
    )


# --- loader: malformed, partial, hostile ---------------------------------


@pytest.mark.parametrize(
    "text, fragment",
    [
        ("", "mapping"),
        ("- a\n- b\n", "mapping"),
        ("just text\n", "mapping"),
        ("defaults: [\n", "not valid YAML"),
        ("a: 1\na: 2\n", "duplicate key"),
        ("base: &x [1]\ncopy: *x\n", "aliases"),
        ("x: !!python/object/apply:os.system ['id']\n", "not valid YAML"),
        ("x: !!python/name:os.system\n", "not valid YAML"),
        ("? [a]\n: 1\n", "plain text"),
        ("unknown_section: []\n", "(unknown key)"),
        ("defaults:\n  colour: red\n", "defaults.(unknown key)"),
        ("defaults: yes\n", "defaults"),
        ("defaults:\n  exposure: 5\n", "defaults.exposure"),
        ("defaults:\n  exposure: sideways\n", "defaults.exposure"),
        ("exposure_rules: {}\n", "exposure_rules"),
        ("exposure_rules: [1]\n", "exposure_rules.0"),
        ("exposure_rules:\n  - cidr: 10.0.0.0/8\n", "exposure"),
        (
            "exposure_rules:\n  - cidr: 10.0.0.0/8\n    exposure: internal\n"
            "    extra: 1\n",
            "exposure_rules.0.(unknown key)",
        ),
        (
            "exposure_rules:\n  - cidr: bad-net\n    exposure: internal\n",
            "not a valid network",
        ),
        (
            "exposure_rules:\n  - cidr: 10.0.0.1/8\n    exposure: internal\n",
            "not a valid network",
        ),
        (
            "exposure_rules:\n  - cidr: 10.0.0.0/8\n    hostname_regex: a\n"
            "    exposure: internal\n",
            "exactly one",
        ),
        ("exposure_rules:\n  - exposure: internal\n", "exactly one"),
        (
            "exposure_rules:\n  - cidr: 10.0.0.0/8\n    exposure: internal\n"
            "  - cidr: 10.0.0.0/8\n    exposure: internet\n",
            "duplicate rule",
        ),
        (
            "environment_rules:\n  - hostname_regex: '^A-'\n"
            "    environment: production\n"
            "  - hostname_regex: '^a-'\n    environment: non-production\n",
            "duplicate rule",
        ),
        (
            "environment_rules:\n  - hostname_regex: '(a+)+$'\n"
            "    environment: production\n",
            "nested repeats",
        ),
        (
            "asset_overrides:\n  - fqdn: a.example.test\n    owner: x\n"
            "  - fqdn: A.example.test\n    owner: y\n",
            "duplicate rule",
        ),
        ("asset_overrides:\n  - fqdn: a.example.test\n", "none of"),
        ("asset_overrides:\n  - owner: x\n", "exactly one"),
        (
            "asset_overrides:\n  - ip_address: 999.1.1.1\n    owner: x\n",
            "asset_overrides.0.ip_address",
        ),
        ("asset_overrides:\n  - fqdn: 7\n    owner: x\n", "fqdn"),
        (
            "asset_overrides:\n  - fqdn: a.example.test\n    owner: ''\n",
            "owner",
        ),
        (
            "asset_ownership_rules:\n  - name: A\n    owner: x\n"
            "    match_cpe: not-a-cpe\n",
            "not a CPE",
        ),
        (
            "asset_ownership_rules:\n  - name: A\n    owner: x\n"
            "    match_cpe: 'cpe:/a:e:p'\n    match_hostname: x\n",
            "exactly one",
        ),
        (
            "asset_ownership_rules:\n  - name: A\n    owner: x\n"
            "    match_cpe: 'cpe:/a:e:p'\n"
            "  - name: a\n    owner: y\n    match_cpe: 'cpe:/a:e:q'\n",
            "names",
        ),
        (
            'asset_ownership_rules:\n  - name: A\n    owner: "bad\\x07"\n'
            "    match_cpe: 'cpe:/a:e:p'\n",
            "printable",
        ),
        ("ecosystem_owners:\n  cobol: x\n", "ecosystem_owners"),
        ("ecosystem_owners:\n  rpm: [x]\n", "ecosystem_owners"),
        ("minor_releases_may_break:\n  go: [x]\n", "maven, npm, pypi"),
        ("minor_releases_may_break:\n  npm: x\n", "minor_releases_may_break"),
        ("minor_releases_may_break:\n  npm: [1]\n", "minor_releases_may_break"),
        (
            "minor_releases_may_break:\n  npm: ['../x']\n",
            "a npm name is not a valid package name",
        ),
        (
            "minor_releases_may_break:\n  maven: [no-colon]\n",
            "a maven name is not a valid package name",
        ),
    ],
)
def test_bad_files_give_a_user_error_not_a_traceback(text, fragment):
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(text.encode())
    assert isinstance(caught.value, errors.UserError)
    assert fragment in str(caught.value)


def test_binary_and_oversize_input_are_refused():
    with pytest.raises(fleet_rules.FleetRulesError, match="UTF-8"):
        fleet_rules.parse(b"\xff\xfe\x00bad")
    big = b"#" * (fleet_rules.MAX_FILE_BYTES + 1)
    with pytest.raises(fleet_rules.FleetRulesError, match="larger than"):
        fleet_rules.parse(big)


def test_deep_nesting_is_refused_without_a_traceback():
    with pytest.raises(fleet_rules.FleetRulesError):
        fleet_rules.parse(b"x: " + b"[" * 50000 + b"]" * 50000)


def test_too_many_rules_are_refused():
    rows = "".join(
        f"  - cidr: 10.{i // 256}.{i % 256}.0/24\n    exposure: internal\n"
        for i in range(fleet_rules.MAX_RULES + 1)
    )
    with pytest.raises(fleet_rules.FleetRulesError, match="exposure_rules"):
        fleet_rules.parse(("exposure_rules:\n" + rows).encode())


_SECRET = "S3CRET-VALUE"


def _rule(key, value):
    return f"exposure_rules:\n  - {key}: {value}\n    exposure: internal\n"


@pytest.mark.parametrize(
    "text",
    [
        f"defaults:\n  exposure: {_SECRET}\n",
        f"{_SECRET}: 1\n{_SECRET}: 2\n",
        f"exposure_rules:\n  - cidr: {_SECRET}\n    exposure: internal\n",
        _rule("cidr", f"192.0.2.1/{_SECRET}"),
        f"asset_overrides:\n  - ip_address: {_SECRET}\n    owner: x\n",
        _rule("hostname_regex", f"'{_SECRET}('"),
        _rule("hostname_regex", f"'{_SECRET}\\\\q['"),
        f"x: !{_SECRET} 1\n",
        f"{_SECRET}: 1\n",
        f"defaults:\n  {_SECRET}: red\n",
        f"ecosystem_owners:\n  {_SECRET}: someone\n",
        f"minor_releases_may_break:\n  npm: ['{_SECRET} x']\n",
        f"minor_releases_may_break:\n  {_SECRET}: [x]\n",
        _rule("cidr", "10.0.0.0/8") + f"    {_SECRET}: 1\n",
        f"x: !!python/name:{_SECRET}\n",
        f"base: &{_SECRET} [1]\ncopy: *{_SECRET}\n",
        f"? [{_SECRET}]\n: 1\n",
        f"defaults: [{_SECRET}\n",
        f"defaults:\n\t{_SECRET}: 1\n",
        f"defaults: {{{_SECRET}\n",
    ],
)
def test_errors_do_not_echo_file_content(text):
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(text.encode())
    assert _SECRET not in str(caught.value)


def test_schema_names_are_shown_and_file_chosen_keys_are_not():
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(b"defaults:\n  exposure: sideways\n  zzz: x\n")
    message = str(caught.value)
    assert "defaults.exposure" in message  # a schema name: shown
    assert "defaults.(unknown key)" in message
    assert "zzz" not in message
    assert "examples/fleet_rules.example.yaml" in message  # where to look


def test_a_duplicate_key_error_names_the_line_only():
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(b"a: 1\nb: 2\na: 3\n")
    message = str(caught.value)
    assert "duplicate key" in message and "line 3" in message


def test_two_unbounded_repeats_stay_fast_on_the_longest_hostname():
    pattern = fleet.compile_pattern(".*.*x")
    started = time.perf_counter()
    assert pattern.search("a" * fleet.MAX_HOSTNAME_LENGTH) is None
    assert time.perf_counter() - started < 1.0  # about 14 ms; was 900 ms at 3


def test_error_list_is_capped():
    rows = "".join(
        f"  - cidr: bad{i}\n    exposure: internal\n" for i in range(50)
    )
    with pytest.raises(fleet_rules.FleetRulesError, match="more") as caught:
        fleet_rules.parse(("exposure_rules:\n" + rows).encode())
    assert str(caught.value).count("\n") <= 12


def test_load_reports_missing_and_unreadable_files(tmp_path):
    with pytest.raises(fleet_rules.FleetRulesError, match="cannot read"):
        fleet_rules.load(tmp_path / "missing.yaml")
    with pytest.raises(fleet_rules.FleetRulesError, match="cannot read"):
        fleet_rules.load(tmp_path)


# --- resolution ----------------------------------------------------------


def test_no_rules_gives_unknown_everything():
    context = fleet_context.resolve(fleet.FleetRules(), _facts(hostname="a"))
    assert context == fleet.FleetContext()
    assert context.has_unknown


def test_first_matching_exposure_rule_wins():
    rules = _load(_FULL)
    inner = fleet_context.resolve(rules, _facts(ip_address="192.0.2.10"))
    outer = fleet_context.resolve(rules, _facts(ip_address="192.0.2.200"))
    assert inner.exposure == _X.INTERNAL
    assert outer.exposure == _X.INTERNET


def test_exposure_and_environment_are_independent():
    rules = _load(_FULL)
    context = fleet_context.resolve(
        rules, _facts(hostname="prod-web-1", ip_address="192.0.2.200")
    )
    assert (context.environment, context.exposure) == (
        _E.PRODUCTION,
        _X.INTERNET,
    )
    by_name = fleet_context.resolve(rules, _facts(hostname="ext-qa-1"))
    assert (by_name.environment, by_name.exposure) == (
        _E.UNKNOWN,
        _X.INTERNET,
    )


def test_defaults_apply_when_nothing_matches():
    rules = _load(
        "defaults:\n  environment: production\n  exposure: internal\n"
    )
    context = fleet_context.resolve(rules, _facts(hostname="x"))
    assert (context.environment, context.exposure) == (
        _E.PRODUCTION,
        _X.INTERNAL,
    )


def test_cidr_ignores_other_ip_versions_and_bad_addresses():
    rules = _load(_FULL)
    for address in ("2001:db8::1", "not-an-ip", "", None):
        context = fleet_context.resolve(rules, _facts(ip_address=address))
        assert context.exposure == _X.UNKNOWN


def test_ipv6_cidr_matches():
    rules = _load(
        "exposure_rules:\n  - cidr: '2001:db8::/32'\n    exposure: internal\n"
    )
    context = fleet_context.resolve(rules, _facts(ip_address="2001:db8::5"))
    assert context.exposure == _X.INTERNAL


def test_override_beats_pattern_rules_per_field():
    rules = _load(_FULL)
    context = fleet_context.resolve(
        rules,
        _facts(fqdn="LEGACY-PAY-01.example.test", ip_address="192.0.2.10"),
    )
    assert context == fleet.FleetContext(_E.PRODUCTION, _X.INTERNET, "payments")


def test_partial_override_falls_through_for_unset_fields():
    rules = _load(
        "asset_overrides:\n  - ip_address: 192.0.2.50\n    owner: lab\n"
        "exposure_rules:\n  - cidr: 192.0.2.0/24\n    exposure: internal\n"
    )
    context = fleet_context.resolve(rules, _facts(ip_address="192.0.2.50"))
    assert (context.exposure, context.owner) == (_X.INTERNAL, "lab")


def test_override_ip_matches_after_normalizing():
    rules = _load(
        "asset_overrides:\n  - ip_address: '2001:DB8:0::5'\n    owner: lab\n"
    )
    context = fleet_context.resolve(rules, _facts(ip_address="2001:db8::5"))
    assert context.owner == "lab"


def test_owner_precedence_override_then_rules_then_ecosystem():
    rules = _load(_FULL)
    by_cpe = _facts(cpes=("cpe:/a:example:gateway:9.0",), hostname="ctm-srv-1")
    # CPE rule is listed before the hostname rule, so it wins.
    assert fleet_context.resolve(rules, by_cpe).owner == "middleware"
    by_host = _facts(hostname="app-ctm-agt-2.example.test")
    assert fleet_context.resolve(rules, by_host).owner == "automation"
    plain = _facts(hostname="plain")
    assert fleet_context.resolve(rules, plain).owner == "unknown"
    assert (
        fleet_context.resolve(rules, plain, enums.PackageEcosystem.RPM).owner
        == "os-platform"
    )
    assert (
        fleet_context.resolve(rules, plain, enums.PackageEcosystem.NPM).owner
        == "unknown"
    )
    overridden = _facts(fqdn="legacy-pay-01.example.test", hostname="ctm-srv")
    assert (
        fleet_context.resolve(
            rules, overridden, enums.PackageEcosystem.RPM
        ).owner
        == "payments"
    )


def test_cpe_match_is_exact_or_field_extension_only():
    rules = _load(_FULL)
    for cpes, owner in [
        (("CPE:/A:EXAMPLE:GATEWAY",), "middleware"),
        (("cpe:/a:example:gateway:1:2",), "middleware"),
        (("cpe:/a:example:gateway2",), "unknown"),
        (("cpe:/a:example",), "unknown"),
        ((), "unknown"),
    ]:
        assert fleet_context.resolve(rules, _facts(cpes=cpes)).owner == owner


def test_hostname_regex_checks_hostname_and_fqdn_with_a_length_cap():
    rules = _load(_FULL)
    assert (
        fleet_context.resolve(
            rules, _facts(fqdn="prd-db.example.test")
        ).environment
        == _E.PRODUCTION
    )
    long_name = "prod-" + "a" * fleet.MAX_HOSTNAME_LENGTH
    assert (
        fleet_context.resolve(rules, _facts(hostname=long_name)).environment
        == _E.UNKNOWN
    )


def test_matcher_and_rule_types_need_exactly_one_matcher():
    network = ipaddress.ip_network("192.0.2.0/24")
    with pytest.raises(ValueError):
        fleet.Matcher()
    with pytest.raises(ValueError):
        fleet.Matcher(network, fleet.compile_pattern("a"))
    with pytest.raises(ValueError):
        fleet.AssetOverride(owner="x")
    with pytest.raises(ValueError):
        fleet.OwnershipRule("n", "o")


# --- the example file (examples/fleet_rules.example.yaml) -----------------

_EXAMPLE = (
    pathlib.Path(__file__).parent.parent
    / "examples"
    / "fleet_rules.example.yaml"
)


def test_the_example_loads_with_the_real_loader_and_uses_every_section():
    loaded = fleet_rules.load(_EXAMPLE)
    # The schema is private on purpose; the test must see every section it
    # accepts, so a new section cannot be left out of the example.
    sections = (
        fleet_rules._Document.model_fields  # pylint: disable=protected-access
    )
    document = yaml.safe_load(_EXAMPLE.read_text())
    assert set(document) == set(sections)  # a new section needs an example
    rules = loaded.rules
    assert len(rules.asset_overrides) == 2
    assert {o.fqdn is not None for o in rules.asset_overrides} == {True, False}
    assert {r.matcher.cidr is not None for r in rules.exposure_rules} == {
        True,
        False,
    }
    assert len(rules.environment_rules) == 3
    assert rules.epss_hysteresis == 0.02
    assert {r.match_cpe is not None for r in rules.asset_ownership_rules} == {
        True,
        False,
    }
    assert set(rules.ecosystem_owners) == {
        enums.PackageEcosystem.RPM,
        enums.PackageEcosystem.APPLIANCE,
    }


def test_the_example_resolves_as_its_comments_say():
    rules = fleet_rules.load(_EXAMPLE).rules
    override = fleet_context.resolve(
        rules, _facts(fqdn="legacy-pay-01.example.test", ip_address="192.0.2.5")
    )
    assert (override.exposure, override.environment, override.owner) == (
        _X.INTERNET,
        _E.PRODUCTION,
        "payments-platform",
    )
    by_name = fleet_context.resolve(rules, _facts(hostname="dev-web-01"))
    assert by_name.environment == _E.NON_PRODUCTION
    by_network = fleet_context.resolve(rules, _facts(ip_address="192.0.2.9"))
    assert by_network.exposure == _X.INTERNAL
    nothing = fleet_context.resolve(rules, _facts(hostname="other"))
    assert nothing.exposure == _X.UNKNOWN


def test_the_example_holds_only_synthetic_names_and_addresses():
    text = _EXAMPLE.read_text()
    documentation = [
        ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ]
    for found in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        address = ipaddress.ip_address(found)
        assert any(address in net for net in documentation), found
    for host in re.findall(
        r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.[a-z]{2,}", text
    ):
        assert host.endswith(".example.test") or host.endswith(".yaml"), host


# --- the `policy:` section -----------------------------------------


def test_policy_defaults_to_the_design_margin():
    assert fleet_rules.parse(b"defaults: {}\n").rules.epss_hysteresis == 0.02
    assert fleet.FleetRules().epss_hysteresis == 0.02


@pytest.mark.parametrize(
    "text, margin",
    [("0", 0.0), ("0.0", 0.0), ("0.03", 0.03), ("0.05", 0.05), ("0.01", 0.01)],
)
def test_policy_margin_in_range_is_accepted(text, margin):
    rules = fleet_rules.parse(f"policy:\n  epss_hysteresis: {text}\n".encode())
    assert rules.rules.epss_hysteresis == margin
    assert isinstance(rules.rules.epss_hysteresis, float)


@pytest.mark.parametrize(
    "text",
    ["0.0501", "0.06", "1", "-0.01", ".nan", ".inf", "'0.02'", "true", "[]"],
)
def test_policy_margin_out_of_range_or_wrong_type_is_refused(text):
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(f"policy:\n  epss_hysteresis: {text}\n".encode())
    message = str(caught.value)
    assert "policy.epss_hysteresis" in message
    assert "(unknown key)" not in message  # The real key path.


def test_policy_refuses_unknown_keys_and_never_echoes_the_file():
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(b"policy:\n  hysteresis_secret_key: 0.01\n")
    assert "policy.(unknown key)" in str(caught.value)
    assert "hysteresis_secret_key" not in str(caught.value)
    assert "0.01" not in str(caught.value)
    with pytest.raises(fleet_rules.FleetRulesError) as caught:
        fleet_rules.parse(b"policy:\n  epss_hysteresis: 0.123456789\n")
    assert "0.123456789" not in str(caught.value)
    with pytest.raises(fleet_rules.FleetRulesError):
        fleet_rules.parse(b"policy: 0.02\n")


def test_minor_releases_may_break_adds_normalised_names():
    """UE-D2: a team adds packages to the shipped list."""
    rules = _load(
        "minor_releases_may_break:\n"
        "  pypi: [Example_Lib, numpy]\n"
        "  npm: ['@scope/Widget']\n"
        "  maven: ['com.example:core']\n"
    )
    assert rules.minor_releases_may_break == frozenset(
        {
            (enums.PackageEcosystem.PYPI, "example-lib"),
            (enums.PackageEcosystem.PYPI, "numpy"),
            (enums.PackageEcosystem.NPM, "@scope/Widget"),
            (enums.PackageEcosystem.MAVEN, "com.example:core"),
        }
    )
    assert _load("defaults: {}\n").minor_releases_may_break == frozenset()
