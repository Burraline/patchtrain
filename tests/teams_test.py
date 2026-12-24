"""Registering teams: `teams.yaml` and the owner check (V2-D10)."""

import hashlib
import pathlib
import re

import pytest

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import teams as team_types
from patchtrain.services import fleet_rules
from patchtrain.services import teams as team_service

_EXAMPLE = (
    pathlib.Path(__file__).parent.parent / "examples" / "teams.example.yaml"
)
_RULES_EXAMPLE = (
    pathlib.Path(__file__).parent.parent
    / "examples"
    / "fleet_rules.example.yaml"
)
_D = enums.RemediationDomain


def _load(text: str):
    return team_service.parse(text.encode("utf-8"))


def _error(text: str) -> str:
    with pytest.raises(team_service.TeamsError) as caught:
        _load(text)
    return str(caught.value)


_GOOD = "teams:\n  - name: linux-platform\n    accepts: [os_package]\n"


def test_the_example_loads_with_the_real_loader():
    loaded = team_service.load(_EXAMPLE)
    assert [t.name for t in loaded.teams.teams] == [
        "linux-platform",
        "middleware-ops",
        "endpoint-ops",
        "app-platform",
        "payments-platform",
        "edge-ops",
        "workload-automation-ops",
        "billing-dev",
        "network-ops",
    ]
    endpoint = loaded.teams.get("endpoint-ops")
    assert endpoint is not None
    assert endpoint.accepts == {_D.INSTALLED_SOFTWARE, _D.OS_PACKAGE}
    assert loaded.teams.get("middleware-ops").output_dir == (
        "exports/middleware-ops"
    )


def test_the_two_examples_work_together():
    rules = fleet_rules.load(_RULES_EXAMPLE)
    registered = team_service.load(_EXAMPLE).teams
    # Raises TeamsError when any owner in the rules is not registered.
    team_service.check_owners(rules.rules, registered)


def test_a_team_has_the_defaults_and_the_hash_is_the_files():
    loaded = _load(_GOOD)
    (team,) = loaded.teams.teams
    assert team == team_types.Team(
        "linux-platform", frozenset({_D.OS_PACKAGE}), "csv_export", None
    )
    assert loaded.file_hash == hashlib.sha256(_GOOD.encode()).hexdigest()
    assert loaded.teams.get("Linux-Platform") is None  # An exact match.


@pytest.mark.parametrize(
    "name",
    ["a", "A1", "linux-platform", "team_2", "ops.eu", "x" * 64, "9lives"],
)
def test_a_safe_team_name_is_accepted(name):
    assert team_types.check_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        " a",
        "a b",
        ".hidden",
        "-flag",
        "_x",
        ".",
        "..",
        "...",
        "a..b",
        "ops.",
        "a.b.",
        "a/b",
        "a\\b",
        "a\nb",
        "a\x1bb",
        "x" * 65,
        "équipe",
        "unknown",
        "UNASSIGNED",
        "unassigned",
    ],
)
def test_an_unsafe_or_reserved_team_name_is_refused(name):
    with pytest.raises(ValueError) as caught:
        team_types.check_name(name)
    # One of two fixed messages: the name is never part of it.
    assert str(caught.value) in {
        "a team name is 1 to 64 letters, digits, '.', '_' or '-', starting"
        " with a letter or digit, not ending with '.', with no '..'",
        "this name is reserved and cannot be a team",
    }


def test_a_bad_name_in_the_file_is_refused_with_its_location():
    message = _error("teams:\n  - name: .hidden\n    accepts: [os_package]\n")
    assert "teams.0.name" in message
    assert ".hidden" not in message


@pytest.mark.parametrize(
    "text, where",
    [
        ("teams: []\n", "teams"),
        ("teams:\n  - name: a\n    accepts: []\n", "teams.0.accepts"),
        ("teams:\n  - name: a\n    accepts: [nope]\n", "teams.0.accepts"),
        ("teams:\n  - name: a\n    accepts: [unknown]\n", "teams.0.accepts"),
        (
            "teams:\n  - name: a\n    accepts: [os_package]\n"
            "    destination: jira\n",
            "teams.0.destination",
        ),
        (
            "teams:\n  - name: a\n    accepts: [os_package]\n"
            "    output_dir: ''\n",
            "teams.0.output_dir",
        ),
        (
            "teams:\n  - name: a\n    accepts: [os_package]\n"
            '    output_dir: "x\\ny"\n',
            "teams.0.output_dir",
        ),
        ("teams:\n  - name: a\n", "teams.0.accepts"),
        ("teams:\n  - accepts: [os_package]\n", "teams.0.name"),
        (
            "teams:\n  - name: a\n    accepts: [os_package]\n    secret: 1\n",
            "teams.0.(unknown key)",
        ),
    ],
)
def test_a_bad_entry_is_refused_at_its_location(text, where):
    assert where in _error(text)


def test_two_teams_with_one_name_are_refused_whatever_the_case():
    text = (
        "teams:\n  - name: Ops\n    accepts: [os_package]\n"
        "  - name: ops\n    accepts: [appliance]\n"
    )
    assert "two teams have the same name" in _error(text)


def test_an_unknown_key_is_never_echoed():
    message = _error(
        "teams:\n  - name: a\n    accepts: [os_package]\n    ev1l-key: 1\n"
    )
    assert "ev1l-key" not in message and "(unknown key)" in message


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"- a\n- b\n", "must be a mapping"),
        (b"teams: [\n", "not valid YAML"),
        (b"teams: !!python/object:os.system x\n", "not valid YAML"),
        (b"\xff\xfe", "not valid UTF-8"),
        (b"a: &x 1\nb: *x\n", "not valid YAML"),
        (b"teams: 1\nteams: 2\n", "not valid YAML"),
        (b"#" * (team_service.MAX_FILE_BYTES + 1), "larger than"),
    ],
)
def test_a_hostile_file_is_refused_cleanly(data, expected):
    with pytest.raises(team_service.TeamsError, match=expected):
        team_service.parse(data)


def test_a_missing_file_is_a_user_error_that_names_the_path(tmp_path):
    with pytest.raises(team_service.TeamsError, match="cannot read teams file"):
        team_service.load(tmp_path / "nope.yaml")


def test_too_many_problems_are_summarised():
    entries = "".join(
        f"  - name: .bad{i}\n    accepts: [os_package]\n" for i in range(15)
    )
    message = _error("teams:\n" + entries)
    assert (
        len(re.findall(r"teams\.\d+\.name", message)) == 10
        and "...and 5 more" in message
    )


# --- the owner check against the fleet rules -------------------------------

_TEAMS = _load(
    "teams:\n  - name: linux-platform\n    accepts: [os_package]\n"
    "  - name: ops\n    accepts: [appliance]\n"
).teams


def _rules(text: str) -> fleet.FleetRules:
    return fleet_rules.parse(text.encode("utf-8")).rules


def test_registered_unknown_and_unassigned_owners_pass():
    rules = _rules(
        "asset_overrides:\n  - fqdn: a.example.test\n    owner: ops\n"
        "asset_ownership_rules:\n  - name: R\n    match_hostname: '^a'\n"
        "    owner: linux-platform\n"
        "domain_owners:\n  appliance: unassigned\n"
        "ecosystem_owners:\n  rpm: unknown\n"
    )
    team_service.check_owners(rules, _TEAMS)


def test_rules_with_no_owners_pass():
    team_service.check_owners(
        _rules("defaults:\n  environment: production\n"), _TEAMS
    )


def test_an_unregistered_owner_is_refused_with_each_location():
    rules = _rules(
        "asset_overrides:\n  - fqdn: a.example.test\n    owner: ops\n"
        "  - fqdn: b.example.test\n    owner: ghost-one\n"
        "asset_ownership_rules:\n  - name: R\n    match_hostname: '^a'\n"
        "    owner: ops\n  - name: S\n    match_hostname: '^b'\n"
        "    owner: ghost-two\n"
        "domain_owners:\n  os_package: ghost-three\n"
        "ecosystem_owners:\n  npm: ghost-four\n"
    )
    with pytest.raises(team_service.TeamsError) as caught:
        team_service.check_owners(rules, _TEAMS)
    lines = str(caught.value).splitlines()
    assert lines[0] == (
        "the fleet rules name owners that teams.yaml does not register:"
    )
    assert lines[1:] == [
        "  asset_overrides.1.owner: owner 'ghost-one' is not a registered team",
        "  asset_ownership_rules.1.owner: owner 'ghost-two' is not a"
        " registered team",
        "  domain_owners.os_package: owner 'ghost-three' is not a registered"
        " team",
        "  ecosystem_owners.npm: owner 'ghost-four' is not a registered team",
    ]
    # Locations hold no host name.
    assert "example.test" not in str(caught.value)


def test_the_owner_match_is_exact_and_the_name_is_shortened():
    rules = _rules("domain_owners:\n  os_package: LINUX-PLATFORM\n")
    with pytest.raises(team_service.TeamsError, match="LINUX-PLATFORM"):
        team_service.check_owners(rules, _TEAMS)
    long_owner = "x" * 100
    with pytest.raises(team_service.TeamsError) as caught:
        team_service.check_owners(
            _rules(f"domain_owners:\n  os_package: {long_owner}\n"), _TEAMS
        )
    assert long_owner not in str(caught.value)


def test_a_long_list_of_unregistered_owners_is_summarised():
    entries = "".join(
        f"  - fqdn: h{i}.example.test\n    owner: ghost{i}\n" for i in range(14)
    )
    rules = _rules("asset_overrides:\n" + entries)
    with pytest.raises(team_service.TeamsError) as caught:
        team_service.check_owners(rules, _TEAMS)
    assert "...and 4 more" in str(caught.value)


def test_domain_names_follow_the_file_order_of_domains():
    team = team_types.Team(
        "t", frozenset({_D.INSTALLED_SOFTWARE, _D.OS_PACKAGE})
    )
    assert team_service.domain_names(team) == [
        "os_package",
        "installed_software",
    ]
