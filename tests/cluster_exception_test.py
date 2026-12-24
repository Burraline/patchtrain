"""The advisory_cluster exception scope (V2-D11).

A cluster-scoped exception covers one advisory (and optionally one package)
on every asset whose cluster, the application name a source gave, equals its
target exactly. Every host name and product is synthetic (`example.test`).
"""

import datetime

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import exceptions as exception_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report
from patchtrain.store import db

_S = enums.ScopeType
_X = enums.ExceptionType
_Q = enums.PrimaryQueue
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_CVE = "CVE-2099-10001"  # In the sample KEV file, so ACT_NOW.
_EXPIRES = "2026-12-20"
_HEAD = "HostName,CveId,ProductVendor,ProductName,ProductVersion,Application\n"
_ROWS = (
    "host-001.example.test,CVE-2099-10001,Example Corp,Widget,1.0,billing\n"
    "host-001.example.test,CVE-2099-10001,Example Corp,Gadget,1.0,billing\n"
    "host-002.example.test,CVE-2099-10001,Example Corp,Widget,1.0,payroll\n"
    "host-003.example.test,CVE-2099-10001,Example Corp,Widget,1.0,\n"
)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    path = tmp_path / "g.csv"
    path.write_text(_HEAD + _ROWS, encoding="utf-8")
    ingest_service.ingest_file(con, path, now=_T0, scanner="generic")
    yield con, directory, tmp_path
    con.close()


def _add(con, scope=_S.ADVISORY_CLUSTER, target="billing", **kwargs):
    base = {
        "exception_type": _X.RISK_ACCEPTED,
        "reason": "accepted for this application",
        "approved_by": "alice",
        "expires": _EXPIRES,
        "advisory": _CVE,
        "now": _NOW,
    }
    return exception_service.add_exception(
        con, scope=scope, target=target, **{**base, **kwargs}
    )


def _queues(con, directory, run_id, rules=None):
    evaluate_service.evaluate(
        con, directory, now=_NOW, run_id=run_id, fleet_rules_path=rules
    )
    return {
        (host, package): (queue, exc)
        for host, package, queue, exc in con.execute(
            "SELECT split_part(f.asset_id, ':', 2), f.package_key,"
            " d.primary_queue, d.exception_id"
            " FROM decisions d JOIN findings f USING (finding_id)"
            " WHERE d.run_id = ?",
            [run_id],
        ).fetchall()
    }


# --- adding one -------------------------------------------------------------


def test_a_cluster_exception_is_stored_with_its_application_name(env):
    con, _, _ = env
    exc = _add(con, package="widget")
    row = con.execute(
        "SELECT scope_type, finding_id, advisory_id, package_name,"
        " scope_target, exception_type, approved_by FROM exceptions"
    ).fetchone()
    assert row == (
        "advisory_cluster",
        None,
        _CVE,
        "widget",
        "billing",
        "risk_accepted",
        "alice",
    )
    assert exc.scope_target == "billing"


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"target": "   "}, "the application name is required"),
        ({"target": "x" * 129}, "plain text of at most 128 characters"),
        ({"target": "bill\ning"}, "plain text of at most 128 characters"),
        ({"target": "bill\x1b[31ming"}, "plain text of at most 128"),
        ({"advisory": None}, "needs --advisory"),
        ({"advisory": "not-a-cve"}, "needs --advisory"),
        ({"package": "bad package!"}, "the package name is not valid"),
        ({"expires": None}, "an expiry is required"),
    ],
)
def test_bad_cluster_input_is_refused_and_stores_nothing(env, kwargs, message):
    con, _, _ = env
    with pytest.raises(errors.UserError, match=message):
        _add(con, **kwargs)
    assert con.execute("SELECT count(*) FROM exceptions").fetchone() == (0,)


def test_the_finding_scope_still_refuses_advisory_and_package(env):
    con, _, _ = env
    finding = con.execute("SELECT finding_id FROM findings LIMIT 1").fetchone()
    with pytest.raises(errors.UserError, match="advisory_owner and"):
        _add(con, scope=_S.FINDING, target=str(finding[0]))


def test_a_cluster_exception_is_listed_and_revoked_like_the_others(env):
    con, directory, _ = env
    exc = _add(con)
    rows = exception_service.list_exceptions(con, now=_NOW)
    assert [(e.exception_id, state) for e, state in rows] == [
        (exc.exception_id, enums.ExceptionStatus.ACTIVE)
    ]
    shown = exception_service.render_list(rows, report.ReportFormat.JSON)
    assert '"scope": "advisory_cluster"' in shown
    assert '"target": "billing"' in shown
    exception_service.revoke_exception(
        con, exc.exception_id, revoked_by="alice", reason="no longer", now=_NOW
    )
    rows = exception_service.list_exceptions(con, now=_NOW)
    assert [state for _, state in rows] == [enums.ExceptionStatus.REVOKED]
    queues = _queues(con, directory, "r1")
    assert {q for q, _ in queues.values()} == {_Q.TRIAGE_REVIEW}


# --- matching ---------------------------------------------------------------


def test_the_exception_covers_the_cluster_and_no_other_asset(env):
    con, directory, _ = env
    before = _queues(con, directory, "r0")
    assert {q for q, _ in before.values()} == {_Q.TRIAGE_REVIEW}
    exc = _add(con)
    after = _queues(con, directory, "r1")
    suppressed = {k for k, (q, e) in after.items() if q == _Q.SUPPRESSED}
    assert suppressed == {
        ("host-001.example.test", "example corp/widget"),
        ("host-001.example.test", "example corp/gadget"),
    }
    assert {e for k, (q, e) in after.items() if k in suppressed} == {
        exc.exception_id
    }
    # Another application, and an asset with no application, are untouched.
    assert after[("host-002.example.test", "example corp/widget")] == (
        _Q.TRIAGE_REVIEW,
        None,
    )
    assert after[("host-003.example.test", "example corp/widget")] == (
        _Q.TRIAGE_REVIEW,
        None,
    )


def test_the_name_is_compared_exactly_and_an_unset_cluster_never_matches(env):
    con, directory, _ = env
    _add(con, target="Billing")  # A different case.
    _add(con, target="unknown")  # Just text: no asset has this cluster.
    queues = _queues(con, directory, "r1")
    assert {q for q, _ in queues.values()} == {_Q.TRIAGE_REVIEW}


def test_the_package_narrows_the_exception(env):
    con, directory, _ = env
    _add(con, package="gadget")
    queues = _queues(con, directory, "r1")
    assert queues[("host-001.example.test", "example corp/gadget")][0] == (
        _Q.SUPPRESSED
    )
    assert queues[("host-001.example.test", "example corp/widget")][0] == (
        _Q.TRIAGE_REVIEW
    )


def test_a_cluster_exception_for_another_advisory_does_not_apply(env):
    con, directory, _ = env
    _add(con, advisory="CVE-2099-10002")
    queues = _queues(con, directory, "r1")
    assert {q for q, _ in queues.values()} == {_Q.TRIAGE_REVIEW}


# --- precedence (finding, then cluster, then owner) -------------------------


def _owner_rules(tmp_path):
    path = tmp_path / "fleet.yaml"
    path.write_text(
        "asset_overrides:\n  - fqdn: host-001.example.test\n"
        "    owner: team-a\n",
        encoding="utf-8",
    )
    return path


def test_a_finding_exception_beats_a_cluster_exception(env):
    con, directory, _ = env
    _add(con)  # risk_accepted: SUPPRESSED.
    finding = con.execute(
        "SELECT finding_id FROM findings WHERE asset_id ="
        " 'fqdn:host-001.example.test' AND package_key = 'example corp/widget'"
    ).fetchone()
    _add(
        con,
        scope=_S.FINDING,
        target=str(finding[0]),
        advisory=None,
        exception_type=_X.COMPENSATING_CONTROL,
    )
    queues = _queues(con, directory, "r1")
    assert queues[("host-001.example.test", "example corp/widget")][0] == (
        _Q.COMPENSATING_CONTROL
    )
    # The same asset's other finding has only the cluster exception.
    assert queues[("host-001.example.test", "example corp/gadget")][0] == (
        _Q.SUPPRESSED
    )


def test_a_cluster_exception_beats_an_owner_exception(env):
    con, directory, tmp_path = env
    rules = _owner_rules(tmp_path)
    _add(
        con,
        scope=_S.ADVISORY_OWNER,
        target="team-a",
        exception_type=_X.COMPENSATING_CONTROL,
    )
    only_owner = _queues(con, directory, "r1", rules)
    assert only_owner[("host-001.example.test", "example corp/widget")][0] == (
        _Q.COMPENSATING_CONTROL
    )
    _add(con)  # risk_accepted for the cluster: more specific, so it wins.
    both = _queues(con, directory, "r2", rules)
    assert both[("host-001.example.test", "example corp/widget")][0] == (
        _Q.SUPPRESSED
    )
