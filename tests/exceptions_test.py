"""Table tests for Stage 4, scoped exceptions (policy/exceptions.py)."""

import datetime
import itertools

import pytest

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.policy import domain as remediation_domain
from patchtrain.policy import evaluation
from patchtrain.policy import exceptions as stage4
from patchtrain.policy import lifecycle
from patchtrain.policy import matrix
from patchtrain.policy import sla
from patchtrain.policy import upgrade_warnings

_UTC = datetime.timezone.utc
_NOW = datetime.datetime(2026, 11, 25, 8, 0, tzinfo=_UTC)
_S = enums.ScopeType
_T = enums.ExceptionType
_ST = enums.ExceptionStatus
_Q = enums.PrimaryQueue


def _at(hours):
    return _NOW + datetime.timedelta(hours=hours)


def _exc(
    exc_id="exc-1",
    scope=_S.ADVISORY_OWNER,
    kind=_T.RISK_ACCEPTED,
    root=None,
    advisory="CVE-2099-1",
    package=None,
    target="team-a",
    created=-24,
    expires=100,
    revoked=None,
):
    return records.ExceptionRecord(
        exception_id=exc_id,
        scope_type=scope,
        finding_id=None,
        finding_root_id=root,
        advisory_id=advisory,
        package_name=package,
        scope_target=target,
        exception_type=kind,
        approved_by="someone",
        reason="because",
        created_at=_at(created),
        expires_at=None if expires is None else _at(expires),
        revoked_at=None if revoked is None else _at(revoked),
    )


def _target(
    root="root-1",
    advisory="CVE-2099-1",
    package="openssl",
    owner="team-a",
    cluster=None,
):
    return stage4.Target(root, advisory, package, owner, cluster)


# --- states -------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs, status",
    [
        ({}, _ST.ACTIVE),
        ({"created": 0}, _ST.ACTIVE),  # Added at this very instant.
        ({"created": 1}, _ST.FUTURE),
        ({"expires": 1}, _ST.ACTIVE),  # One hour left.
        ({"expires": 0}, _ST.EXPIRED),  # The expiry instant itself.
        ({"expires": -1}, _ST.EXPIRED),
        ({"revoked": -1}, _ST.REVOKED),
        ({"revoked": 5}, _ST.REVOKED),  # Revoked at any time: not applied.
        ({"expires": None, "kind": _T.FALSE_POSITIVE}, _ST.ACTIVE),
        ({"expires": 0, "revoked": -1}, _ST.REVOKED),
    ],
)
def test_status_at_the_run_time(kwargs, status):
    assert stage4.status(_exc(**kwargs), _NOW) == status


def test_one_second_before_expiry_is_still_active():
    exc = _exc()
    just_before = exc.expires_at - datetime.timedelta(seconds=1)
    assert stage4.status(exc, just_before) == _ST.ACTIVE
    assert stage4.status(exc, exc.expires_at) == _ST.EXPIRED


@pytest.mark.parametrize(
    "kwargs",
    [{"expires": 0}, {"revoked": -1}, {"created": 1}],
    ids=["expired", "revoked", "future"],
)
def test_an_exception_that_is_not_active_never_applies(kwargs):
    assert stage4.apply(_target(), [_exc(**kwargs)], _NOW) is None


# --- scopes ------------------------------------------------------------------


@pytest.mark.parametrize(
    "exc, target, applies",
    [
        # Owner scope: advisory and owner must both match.
        (_exc(), _target(), True),
        (_exc(), _target(owner="team-b"), False),
        (_exc(), _target(advisory="CVE-2099-2"), False),
        (_exc(target="team-b"), _target(), False),
        # Package narrowing.
        (_exc(package="openssl"), _target(), True),
        (_exc(package="curl"), _target(), False),
        (_exc(package="openssl"), _target(package=None), False),
        (_exc(package=None), _target(package=None), True),
        # Finding scope: by merge root, whatever the owner or advisory.
        (
            _exc(scope=_S.FINDING, root="root-1", advisory=None, target=None),
            _target(),
            True,
        ),
        (
            _exc(scope=_S.FINDING, root="root-2", advisory=None, target=None),
            _target(),
            False,
        ),
        (
            _exc(scope=_S.FINDING, root=None, advisory=None, target=None),
            _target(),
            False,
        ),
        # Cluster scope matches nothing until a cluster exists.
        (_exc(scope=_S.ADVISORY_CLUSTER, target="c1"), _target(), False),
        (
            _exc(scope=_S.ADVISORY_CLUSTER, target="c1"),
            _target(cluster="c1"),
            True,
        ),
        (
            _exc(scope=_S.ADVISORY_CLUSTER, target="c1"),
            _target(cluster="c2"),
            False,
        ),
    ],
)
def test_scope_matching(exc, target, applies):
    result = stage4.apply(target, [exc], _NOW)
    assert (result is not None) == applies


def test_an_exception_for_one_asset_owner_never_applies_to_another():
    exc = _exc(target="team-a")
    assert stage4.apply(_target(owner="team-b"), [exc], _NOW) is None
    assert stage4.apply(_target(owner="team-a"), [exc], _NOW) is not None


def test_a_finding_exception_follows_the_merge_root():
    """A legacy finding merged into the root shares its exception."""
    exc = _exc(scope=_S.FINDING, root="canonical", advisory=None, target=None)
    legacy = _target(root="canonical")
    assert stage4.apply(legacy, [exc], _NOW) is not None


# --- precedence -----------------------------------------------------------


def test_the_most_specific_scope_wins():
    owner = _exc("exc-owner", created=-1)
    cluster = _exc(
        "exc-cluster", scope=_S.ADVISORY_CLUSTER, target="c1", created=-2
    )
    finding = _exc(
        "exc-finding",
        scope=_S.FINDING,
        root="root-1",
        advisory=None,
        target=None,
        created=-3,
    )
    target = _target(cluster="c1")
    for others in itertools.permutations([owner, cluster, finding]):
        assert stage4.select(target, others, _NOW).exception_id == "exc-finding"
    assert (
        stage4.select(target, [owner, cluster], _NOW).exception_id
        == "exc-cluster"
    )


def test_equal_scope_goes_to_the_latest_created_at():
    old = _exc("exc-old", created=-48)
    new = _exc("exc-new", created=-1)
    assert stage4.select(_target(), [old, new], _NOW).exception_id == "exc-new"
    assert stage4.select(_target(), [new, old], _NOW).exception_id == "exc-new"


def test_a_full_tie_goes_to_the_larger_id_in_any_order():
    a, b = _exc("exc-a"), _exc("exc-b")
    assert stage4.select(_target(), [a, b], _NOW).exception_id == "exc-b"
    assert stage4.select(_target(), [b, a], _NOW).exception_id == "exc-b"


def test_an_inactive_specific_exception_lets_a_broader_one_apply():
    expired_finding = _exc(
        "f",
        scope=_S.FINDING,
        root="root-1",
        advisory=None,
        target=None,
        expires=0,
    )
    owner = _exc("o")
    assert (
        stage4.select(_target(), [expired_finding, owner], _NOW).exception_id
        == "o"
    )


# --- effects on every stage 3 outcome ------------------------------------

_STATES = list(enums.LifecycleState)
# Inputs that reach each priority tier with an unknown context.
_TIER_INPUTS = {
    enums.PriorityTier.ACT_NOW: {"kev": True, "epss": None},
    enums.PriorityTier.ACT_SOON: {"kev": False, "epss": 0.10},
    enums.PriorityTier.TRACK: {"kev": False, "epss": 0.01},
    enums.PriorityTier.UNSCORED: {"kev": False, "epss": None, "cvss": None},
    enums.PriorityTier.DEFER: {"kev": False, "epss": 0.01, "calm": True},
}


def _decide(tier, state, exceptions, cvss=None):
    finding = records.FindingRecord(
        asset_id="fqdn:a.example.test",
        advisory_id="CVE-2099-1",
        cve_id="CVE-2099-1",
        package_key="openssl",
        raw_plugin_id="1",
        title="T",
        cvss_score=cvss,
        package_name="openssl",
    )
    stored = records.StoredFinding(
        identity.finding_id(*finding.natural_key), "scan-1", finding
    )
    inputs = _TIER_INPUTS[tier]
    context = fleet.FleetContext(
        owner="team-a",
        **(
            {
                "exposure": enums.Exposure.INTERNAL,
                "environment": enums.Environment.NON_PRODUCTION,
            }
            if inputs.get("calm")
            else {}
        ),
    )
    return evaluation.decide(
        stored,
        run_id="run-1",
        kev_ids={"CVE-2099-1"} if inputs["kev"] else set(),
        epss_scores={"CVE-2099-1": inputs["epss"]}
        if inputs["epss"] is not None
        else {},
        context=context,
        stage1=lifecycle.Result(state, enums.LifecycleReason.NOT_RPM),
        clock=sla.Clock(_NOW),
        finding_root_id="root-1",
        exceptions=exceptions,
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )


_CASES = list(itertools.product(_TIER_INPUTS, _STATES, list(_T)))


@pytest.mark.parametrize("tier, state, kind", _CASES)
def test_every_stage_3_outcome_under_every_exception_type(tier, state, kind):
    base = _decide(tier, state, [])
    assert base.priority_tier == tier  # The inputs reach the tier asked for.
    exc = _exc(kind=kind, expires=72)
    got = _decide(tier, state, [exc])
    # Lifecycle and priority are still computed and stored.
    assert (got.lifecycle_state, got.priority_tier, got.priority_rule) == (
        base.lifecycle_state,
        base.priority_tier,
        base.priority_rule,
    )
    assert got.exception_id == "exc-1"
    assert f"exception exc-1 ({kind.value}, advisory_owner)" in got.rationale
    assert got.rationale.endswith(base.rationale.split("; ")[-1])
    assert got.sla_hours is None
    if kind == _T.COMPENSATING_CONTROL:
        assert got.primary_queue == _Q.COMPENSATING_CONTROL
        assert got.requires_compensating_control
        assert got.sla_due_at == _at(72)
    else:
        assert got.primary_queue == _Q.SUPPRESSED
        assert not got.requires_compensating_control
        assert got.sla_due_at is None


def test_every_tier_and_state_is_covered():
    assert {(t, s) for t, s, _ in _CASES} >= {
        (t, s) for t in _TIER_INPUTS for s in _STATES
    }
    assert set(stage4.EFFECTS) == set(_T)


@pytest.mark.parametrize("kind", list(_T))
def test_without_an_active_exception_the_matrix_stands(kind):
    base = _decide(
        enums.PriorityTier.ACT_NOW, enums.LifecycleState.PATCH_AVAILABLE, []
    )
    cell = matrix.lookup(
        enums.PriorityTier.ACT_NOW, enums.LifecycleState.PATCH_AVAILABLE
    )
    assert base.primary_queue == cell.queue and base.exception_id is None
    for kwargs in ({"expires": 0}, {"revoked": -1}, {"created": 1}):
        got = _decide(
            enums.PriorityTier.ACT_NOW,
            enums.LifecycleState.PATCH_AVAILABLE,
            [_exc(kind=kind, **kwargs)],
        )
        assert (got.primary_queue, got.sla_hours, got.sla_due_at) == (
            base.primary_queue,
            base.sla_hours,
            base.sla_due_at,
        )
        assert got.exception_id is None


def test_the_free_text_reason_never_reaches_the_rationale():
    exc = _exc()
    exc = records.ExceptionRecord(**{**exc.__dict__, "reason": "SECRET-REASON"})
    got = _decide(
        enums.PriorityTier.ACT_NOW, enums.LifecycleState.UNKNOWN, [exc]
    )
    assert "SECRET-REASON" not in got.rationale


def test_the_breach_flag_of_stage_3_is_kept_under_an_exception():
    base = records.SlaBaseline(48, _at(-5), True, _at(-24))
    finding = _decide(
        enums.PriorityTier.ACT_NOW, enums.LifecycleState.UNKNOWN, []
    )
    stored = records.StoredFinding(
        finding.finding_id,
        "s",
        records.FindingRecord(
            "fqdn:a.example.test",
            "CVE-2099-1",
            "CVE-2099-1",
            "openssl",
            "1",
            "T",
            None,
            package_name="openssl",
        ),
    )
    got = evaluation.decide(
        stored,
        run_id="r",
        kev_ids={"CVE-2099-1"},
        epss_scores={},
        context=fleet.FleetContext(owner="team-a"),
        stage1=lifecycle.Result(
            enums.LifecycleState.UNKNOWN, enums.LifecycleReason.NOT_RPM
        ),
        clock=sla.Clock(_NOW, base),
        finding_root_id="root-1",
        exceptions=[_exc()],
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )
    assert got.prior_sla_breached and got.sla_due_at is None


def test_an_unowned_finding_matches_no_owner_exception():
    """Owner 'unknown' is every unowned finding: it must match nothing."""
    exc = _exc(target=fleet.UNKNOWN_OWNER)
    unowned = _target(owner=fleet.UNKNOWN_OWNER)
    assert stage4.apply(unowned, [exc], _NOW) is None
    assert stage4.apply(_target(owner="team-a"), [exc], _NOW) is None


# --- PyPI names ------------------------

_PYPI = enums.PackageEcosystem.PYPI


def _pypi_target(package, ecosystem=_PYPI):
    return stage4.Target(
        "root-1",
        "CVE-2099-1",
        package,
        "team-a",
        None,
        ecosystem,
    )


@pytest.mark.parametrize(
    "typed",
    ["Werkzeug", "WERKZEUG", "werkzeug", "Flask_Login", "flask.login"],
)
def test_a_pypi_package_matches_whichever_way_the_exception_spells_it(typed):
    name = "flask-login" if "lask" in typed else "werkzeug"
    exc = _exc(package=typed)
    assert stage4.apply(_pypi_target(name), [exc], _NOW) is not None


def test_a_pypi_exception_spelled_with_runs_of_separators_still_matches():
    exc = _exc(package="Zope__Interface")
    assert stage4.apply(_pypi_target("zope-interface"), [exc], _NOW)


def test_a_different_pypi_package_is_not_matched_by_the_normal_form():
    exc = _exc(package="Flask_Login")
    assert stage4.apply(_pypi_target("flask"), [exc], _NOW) is None


@pytest.mark.parametrize(
    "ecosystem",
    [
        enums.PackageEcosystem.NPM,
        enums.PackageEcosystem.MAVEN,
        enums.PackageEcosystem.GO,
        enums.PackageEcosystem.RPM,
        None,
    ],
)
def test_only_pypi_names_are_normalised(ecosystem):
    # A Maven artifact `Foo_Bar` and `foo-bar` are different packages.
    exc = _exc(package="Foo_Bar")
    target = _pypi_target("foo-bar", ecosystem)
    assert stage4.apply(target, [exc], _NOW) is None
    exact = _pypi_target("Foo_Bar", ecosystem)
    assert stage4.apply(exact, [exc], _NOW) is not None


@pytest.mark.parametrize(
    "ecosystem, name, other",
    [
        (
            enums.PackageEcosystem.MAVEN,
            "org.apache.logging.log4j:log4j-core",
            "org.apache.logging.log4j:log4j-api",
        ),
        (enums.PackageEcosystem.NPM, "@acme/widget", "@other/widget"),
        (enums.PackageEcosystem.GO, "golang.org/x/net", "golang.org/x/text"),
    ],
)
def test_a_name_with_a_colon_slash_or_at_matches_exactly(
    ecosystem, name, other
):
    exc = _exc(package=name)
    assert stage4.apply(_pypi_target(name, ecosystem), [exc], _NOW)
    assert stage4.apply(_pypi_target(other, ecosystem), [exc], _NOW) is None
    upper = _pypi_target(name.upper(), ecosystem)
    assert stage4.apply(upper, [exc], _NOW) is None


def test_an_exception_with_no_package_still_matches_any_package():
    assert stage4.apply(_pypi_target("werkzeug"), [_exc()], _NOW) is not None
    assert stage4.apply(_pypi_target(None), [_exc()], _NOW) is not None


def test_a_package_exception_never_matches_a_finding_with_no_package():
    exc = _exc(package="Werkzeug")
    assert stage4.apply(_pypi_target(None), [exc], _NOW) is None


def test_the_listed_key_is_the_shared_pypi_name():
    for name in ("Flask_Login", "a..b", "X-Y_z.w"):
        assert upgrade_warnings.listed_key(_PYPI, name) == identity.pypi_name(
            name
        )


def _decide_pypi(package_name, ecosystem, exceptions):
    stored = records.StoredFinding(
        "fid",
        "s",
        records.FindingRecord(
            "repo:https://git.example.test/team/app.git",
            "CVE-2099-1",
            "CVE-2099-1",
            package_name,
            None,
            "T",
            None,
            package_name=package_name,
            package_ecosystem=ecosystem,
        ),
    )
    return evaluation.decide(
        stored,
        run_id="r",
        kev_ids={"CVE-2099-1"},
        epss_scores={},
        context=fleet.FleetContext(owner="team-a"),
        stage1=lifecycle.Result(
            enums.LifecycleState.UNKNOWN, enums.LifecycleReason.NOT_RPM
        ),
        clock=sla.Clock(_NOW, None),
        finding_root_id="root-1",
        exceptions=exceptions,
        prior=None,
        epss_margin=0.02,
        domain=remediation_domain.UNPLACED,
    )


def test_a_decision_passes_the_findings_ecosystem_to_the_match():
    exc = _exc(package="Flask_Login")
    suppressed = _decide_pypi("flask-login", _PYPI, [exc])
    assert suppressed.exception_id == "exc-1"
    # Not PyPI: the names are different packages, so the finding shows.
    shown = _decide_pypi("flask-login", enums.PackageEcosystem.NPM, [exc])
    assert shown.exception_id is None
