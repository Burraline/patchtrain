"""Teams decide where a finding goes (V2-D10).

Built on the v0.2a acceptance fixtures (`tests/fixtures/generic/`): the same
twelve findings, evaluated with and without a `teams.yaml`. Every host name
is synthetic (`example.test`).
"""

import datetime
import pathlib

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import teams as team_types
from patchtrain.policy import fleet_context
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import teams as team_service
from patchtrain.store import db
from patchtrain.store import runs

GENERIC = pathlib.Path(__file__).parent / "fixtures" / "generic"
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_D = enums.RemediationDomain
TEAMS = """
teams:
  - name: linux-platform
    accepts: [os_package]
  - name: endpoint-ops
    accepts: [os_package]
  - name: billing-team
    accepts: [installed_software]
  - name: override-team
    accepts: [os_package]
  - name: appliance-ops
    accepts: [appliance]
  - name: app-platform
    accepts: [application_dependency]
"""


def build(tmp_path):
    """Builds the acceptance database and returns it with its snapshots."""
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    for name, kwargs in (
        ("inventory.csv", {"scanner": "generic"}),
        ("appliance.csv", {"scanner": "generic"}),
        ("dependency.csv", {"scanner": "generic"}),
        ("os_packages.csv", {}),
        (
            "short_hosts.csv",
            {
                "scanner": "generic",
                "mapping_path": GENERIC / "mapping_suffix.yaml",
            },
        ),
    ):
        ingest_service.ingest_file(con, GENERIC / name, now=_T0, **kwargs)
    con.execute(
        "INSERT INTO asset_cpes (asset_id, cpe) VALUES"
        " ('fqdn:fw-01.example.test', 'cpe:/o:acme:fwos:9.1')"
    )
    con.execute(
        "UPDATE findings SET package_ecosystem = 'npm'"
        " WHERE asset_id = 'fqdn:app-01.example.test'"
    )
    return con, directory


@pytest.fixture(name="env")
def _env(tmp_path):
    con, directory = build(tmp_path)
    yield con, directory, tmp_path
    con.close()


def _evaluate(env, run_id, teams_text=None, rules="fleet_rules.yaml"):
    con, directory, tmp_path = env
    from patchtrain.services import fleet_rules  # pylint: disable=C0415

    loaded = fleet_rules.load(GENERIC / rules)
    teams = None
    if teams_text is not None:
        path = tmp_path / "teams.yaml"
        path.write_text(teams_text, encoding="utf-8")
        teams = team_service.load(path)
    return evaluate_service.evaluate(
        con,
        directory,
        now=_NOW,
        run_id=run_id,
        loaded_rules=loaded,
        loaded_teams=teams,
    )


def _by_asset(env, result):
    """Maps (host, package) to each decision, by looking the finding up."""
    names = {
        uuid_text: (host, package)
        for uuid_text, host, package in env[0]
        .execute(
            "SELECT finding_id::VARCHAR, split_part(asset_id, ':', 2),"
            " package_key FROM findings"
        )
        .fetchall()
    }
    return {names[str(d.finding_id)]: d for d in result.decisions}


# --- the pure rule ---------------------------------------------------------


def _teams():
    return team_types.Teams(
        (
            team_types.Team("ops", frozenset({_D.OS_PACKAGE})),
            team_types.Team("all", frozenset(fleet.DOMAIN_KEYS.values())),
        )
    )


def _context(owner, pinned=False):
    return fleet.FleetContext(
        enums.Environment.PRODUCTION,
        enums.Exposure.INTERNAL,
        owner,
        "billing",
        pinned,
    )


def test_an_accepted_domain_changes_nothing():
    got = fleet_context.assign_team(_context("ops"), _D.OS_PACKAGE, _teams())
    assert got == (_context("ops"), "", False)


def test_a_domain_the_team_does_not_accept_goes_to_unassigned():
    got = fleet_context.assign_team(_context("ops"), _D.APPLIANCE, _teams())
    assert got.context.owner == fleet.UNASSIGNED_OWNER
    assert got.context.owner_source == enums.OwnerSource.TEAM_REGISTRY
    assert got.note == (
        "owner ops does not accept APPLIANCE, so the finding is unassigned"
    )
    assert not got.pinned_mismatch
    # Only the owner changed.
    assert got.context.environment == enums.Environment.PRODUCTION
    assert got.context.exposure == enums.Exposure.INTERNAL
    assert got.context.cluster == "billing"


def test_the_unplaced_domain_is_accepted_by_no_team():
    got = fleet_context.assign_team(_context("ops"), _D.UNKNOWN, _teams())
    assert got.context.owner == fleet.UNASSIGNED_OWNER


def test_a_pinned_owner_stays_and_is_flagged():
    got = fleet_context.assign_team(
        _context("ops", pinned=True), _D.APPLIANCE, _teams()
    )
    assert got.context.owner == "ops"
    assert got.note == "" and got.pinned_mismatch


@pytest.mark.parametrize(
    "owner",
    [fleet.UNKNOWN_OWNER, fleet.UNASSIGNED_OWNER, "not-registered"],
)
def test_an_owner_that_is_no_team_is_left_alone(owner):
    got = fleet_context.assign_team(_context(owner), _D.APPLIANCE, _teams())
    assert got == (_context(owner), "", False)


def test_no_registry_changes_nothing():
    got = fleet_context.assign_team(_context("ops"), _D.APPLIANCE, None)
    assert got == (_context("ops"), "", False)


# --- through evaluate ------------------------------------------------------


def test_without_teams_nothing_changes_and_the_hash_is_none(env):
    before = _evaluate(env, "r0")
    assert before.run.teams_hash == "none"
    assert not before.owner_mismatches
    owners = {d.evaluated_owner for d in before.decisions}
    assert "unassigned" not in owners
    assert runs.latest_run(env[0]).teams_hash == "none"


def test_a_domain_not_accepted_gives_unassigned_without_changing_the_queue(env):
    without = _by_asset(env, _evaluate(env, "r0"))
    with_teams = _by_asset(env, _evaluate(env, "r1", TEAMS))
    changed = {
        key
        for key, d in with_teams.items()
        if d.evaluated_owner != without[key].evaluated_owner
    }
    # endpoint-ops accepts only os_package: its two installed-software
    # findings go to unassigned. The unplaced finding has no owner to change.
    assert changed == {
        ("alpha.corp.example.test", "widget"),
        ("beta.corp.example.test", "widget"),
    }
    for key in changed:
        after, before = with_teams[key], without[key]
        assert after.evaluated_owner == "unassigned"
        assert before.evaluated_owner == "endpoint-ops"
        # The tier, lifecycle, queue, SLA and exception are untouched.
        for field in (
            "priority_tier",
            "priority_rule",
            "lifecycle_state",
            "primary_queue",
            "requires_compensating_control",
            "sla_hours",
            "sla_due_at",
            "exception_id",
        ):
            assert getattr(after, field) == getattr(before, field), field
        assert after.remediation_domain == _D.INSTALLED_SOFTWARE
        assert after.domain_evidence == (
            "rule 3: a product with no package manager on a host; owner"
            " endpoint-ops does not accept INSTALLED_SOFTWARE, so the finding"
            " is unassigned"
        )
        # The grouping key follows the owner it is stored with.
        assert after.remediation_key.startswith("unassigned:installed_software")


def test_accepted_findings_and_non_team_owners_are_untouched(env):
    without = _by_asset(env, _evaluate(env, "r0"))
    with_teams = _by_asset(env, _evaluate(env, "r1", TEAMS))
    for key in (
        ("srv-01.example.test", "openssl"),
        ("fw-01.example.test", "example corp/zlib"),
        ("web-01.example.test", "example corp/gadget"),
        ("app-01.example.test", "example corp/leftpad"),
        ("db-01.example.test", "F-100"),
    ):
        assert with_teams[key].evaluated_owner == without[key].evaluated_owner
        assert with_teams[key].domain_evidence == without[key].domain_evidence


def test_an_owner_a_person_chose_stays_and_a_warning_counts_it(env):
    result = _evaluate(env, "r1", TEAMS)
    web02 = _by_asset(env, result)[
        ("web-02.example.test", "example corp/widget")
    ]
    # override-team accepts only os_package, but a person chose it for web-02.
    assert web02.evaluated_owner == "override-team"
    assert web02.domain_evidence == (
        "rule 3: a product with no package manager on a host"
    )
    assert result.owner_mismatches == (
        ("override-team", "INSTALLED_SOFTWARE", 1),
    )
    # Counts and team and domain names only: no asset name anywhere.
    assert "example.test" not in repr(result.owner_mismatches)


def test_the_teams_hash_is_stored_and_read_back(env):
    result = _evaluate(env, "r1", TEAMS)
    assert len(result.run.teams_hash) == 64
    assert runs.latest_run(env[0]).teams_hash == result.run.teams_hash
    again = _evaluate(env, "r2", TEAMS)
    assert again.run.teams_hash == result.run.teams_hash
    changed = _evaluate(
        env, "r3", TEAMS + "  - name: extra\n    accepts: [appliance]\n"
    )
    assert changed.run.teams_hash != result.run.teams_hash


def test_an_unregistered_owner_stops_the_run_before_anything_is_written(env):
    con = env[0]
    text = TEAMS.replace(
        "  - name: override-team\n    accepts: [os_package]\n", ""
    )
    with pytest.raises(team_service.TeamsError) as caught:
        _evaluate(env, "r1", text)
    assert "asset_overrides.0.owner: owner 'override-team'" in str(caught.value)
    assert con.execute("SELECT count(*) FROM evaluation_runs").fetchone() == (
        0,
    )


def test_a_dry_run_applies_the_same_teams_and_writes_nothing(env):
    con, directory, tmp_path = env
    from patchtrain.services import fleet_rules  # pylint: disable=C0415

    path = tmp_path / "teams.yaml"
    path.write_text(TEAMS, encoding="utf-8")
    result = evaluate_service.evaluate(
        con,
        directory,
        now=_NOW,
        dry_run=True,
        loaded_rules=fleet_rules.load(GENERIC / "fleet_rules.yaml"),
        loaded_teams=team_service.load(path),
    )
    assert sum(d.evaluated_owner == "unassigned" for d in result.decisions) == 2
    assert con.execute("SELECT count(*) FROM evaluation_runs").fetchone() == (
        0,
    )
