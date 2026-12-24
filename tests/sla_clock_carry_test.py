"""The SLA clock carries over when a version slot changes (V2-D2).

Owner decisions: "don't reset the clock" (2026-11-27, confirmed
2026-12-11), through a separate link, not `finding_merges` (2026-12-06), so
the replaced finding still goes to needs_review. All names are synthetic.
"""

import datetime

import component_identity_test as identity_case
import feed_fakes
import pytest

from patchtrain.domain import records
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import clock_links
from patchtrain.store import db

_T0 = identity_case._T0  # pylint: disable=protected-access
_HOUR = datetime.timedelta(hours=1)
_DAY = datetime.timedelta(days=1)
_DUE = datetime.datetime(2026, 11, 29, 9, 0)  # First run + 48 hours.


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con,
        directory,
        now=_T0,
        fetcher=feed_fakes.Fetcher(),
        sleep=lambda _: None,
    )
    yield con, tmp_path, directory
    con.close()


def _scan(env, name, versions, day, product="Widget"):
    con, tmp_path, _ = env
    # pylint: disable-next=protected-access
    identity_case._scan(con, tmp_path, name, versions, day, product)


def _evaluate(env, at):
    con, _, directory = env
    run = evaluate_service.evaluate(con, directory, now=at).run
    return {
        (slot, version): (due, breached)
        for slot, version, due, breached in con.execute(
            "SELECT f.package_slot, f.installed_version, d.sla_due_at,"
            " d.prior_sla_breached FROM decisions d"
            " JOIN findings f USING (finding_id) WHERE d.run_id = ?",
            [run.run_id],
        ).fetchall()
    }


def _statuses(env):
    # pylint: disable-next=protected-access
    return identity_case._findings(env[0])


def test_upgrading_one_of_two_versions_keeps_the_survivors_clock(env):
    _scan(env, "a", ["1.0", "1.1"], day=0)
    assert _evaluate(env, _T0 + _HOUR) == {
        ("1.0", "1.0"): (_DUE, False),
        ("1.1", "1.1"): (_DUE, False),
    }
    _scan(env, "b", ["1.1"], day=1)
    # The survivor is a new finding (empty slot) with the old 1.1 clock, not
    # a fresh 48 hours from this run.
    second = _evaluate(env, _T0 + _DAY + _HOUR)
    assert second[("", "1.1")] == (_DUE, False)
    # Past the due date, the breach is the old clock's.
    third = _evaluate(env, _T0 + 3 * _DAY)
    assert third[("", "1.1")] == (_DUE, True)
    # The replaced findings keep their history and go to needs_review.
    assert _statuses(env) == [
        ("", "1.1", ["open"]),
        ("1.0", "1.0", ["open", "needs_review"]),
        ("1.1", "1.1", ["open", "needs_review"]),
    ]
    assert [
        (str(link[0]), str(link[1]), link[2])
        for link in env[0]
        .execute(
            "SELECT n.package_slot, o.package_slot, l.reason"
            " FROM finding_clock_baselines l"
            " JOIN findings n ON n.finding_id = l.finding_id"
            " JOIN findings o ON o.finding_id = l.baseline_finding_id"
        )
        .fetchall()
    ] == [("", "1.1", "version slot changed")]


def test_a_second_version_appearing_keeps_the_first_versions_clock(env):
    _scan(env, "a", ["1.0"], day=0)
    assert _evaluate(env, _T0 + _HOUR) == {("", "1.0"): (_DUE, False)}
    _scan(env, "b", ["1.0", "1.1"], day=1)
    second = _evaluate(env, _T0 + _DAY + _HOUR)
    # 1.0 was already there: its clock carries over. 1.1 was never seen on
    # the asset: a new clock, 48 hours from this run.
    assert second[("1.0", "1.0")] == (_DUE, False)
    assert second[("1.1", "1.1")] == (
        datetime.datetime(2026, 11, 30, 9, 0),
        False,
    )
    assert _statuses(env) == [
        ("", "1.0", ["open", "needs_review"]),
        ("1.0", "1.0", ["open"]),
        ("1.1", "1.1", ["open"]),
    ]


def test_a_version_never_seen_gets_a_new_clock(env):
    _scan(env, "a", ["1.0", "1.1"], day=0)
    _evaluate(env, _T0 + _HOUR)
    _scan(env, "b", ["2.0"], day=1)
    second = _evaluate(env, _T0 + _DAY + _HOUR)
    assert second[("", "2.0")] == (datetime.datetime(2026, 11, 30, 9, 0), False)
    assert (
        not env[0].execute("SELECT * FROM finding_clock_baselines").fetchall()
    )


def test_another_product_is_never_linked(env):
    _scan(env, "a", ["1.0", "1.1"], day=0)
    _evaluate(env, _T0 + _HOUR)
    _scan(env, "b", ["1.1"], day=1, product="Gadget")
    second = _evaluate(env, _T0 + _DAY + _HOUR)
    assert second[("", "1.1")] == (datetime.datetime(2026, 11, 30, 9, 0), False)


def test_a_slot_flip_back_and_forth_keeps_the_first_clock(env):
    _scan(env, "a", ["1.0", "1.1"], day=0)
    _evaluate(env, _T0 + _HOUR)
    _scan(env, "b", ["1.1"], day=1)
    _scan(env, "c", ["1.1", "1.2"], day=2)
    # The "1.1" finding is the original one again: it has its own baseline.
    third = _evaluate(env, _T0 + 3 * _DAY)
    assert third[("1.1", "1.1")] == (_DUE, True)


def test_a_link_with_no_evaluation_yet_falls_back_to_a_new_clock(env):
    # Neither finding was ever evaluated, so there is no clock to keep.
    _scan(env, "a", ["1.0", "1.1"], day=0)
    _scan(env, "b", ["1.1"], day=1)
    second = _evaluate(env, _T0 + _DAY + _HOUR)
    assert second[("", "1.1")] == (datetime.datetime(2026, 11, 30, 9, 0), False)


def _baseline(day):
    return records.SlaBaseline(48, _T0 + day * _DAY, False, _T0)


def test_carry_over_follows_a_chain_and_stops_at_cycles_and_the_cap():
    own, old = _baseline(1), _baseline(0)
    assert clock_links.carry_over(
        {"a": old, "c": own}, {"b": "a", "c": "a", "d": "b", "e": "e"}
    ) == {"a": old, "b": old, "c": own, "d": old}
    # A cycle with no baseline gives nothing, and never loops.
    assert not clock_links.carry_over({}, {"x": "y", "y": "x"})
    chain = {f"n{i}": f"n{i + 1}" for i in range(clock_links.MAX_CHAIN + 1)}
    far = {f"n{clock_links.MAX_CHAIN + 1}": old}
    assert "n0" not in clock_links.carry_over(far, chain)
    assert clock_links.carry_over(far, chain)["n1"] == old


def _asset(con):
    con.execute(
        "INSERT INTO assets (asset_id, asset_type, identity_confidence,"
        " first_seen, last_seen) VALUES ('host:a', 'host', 'high', ?, ?)",
        [_T0.replace(tzinfo=None), _T0.replace(tzinfo=None)],
    )


def test_nessus_and_trivy_findings_are_never_linked(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    _asset(con)
    for slot, ecosystem in (("1", "rpm"), ("", "rpm"), ("2", None)):
        con.execute(
            "INSERT INTO findings (finding_id, asset_id, advisory_id,"
            " package_key, package_slot, installed_version, package_ecosystem)"
            " VALUES (uuid(), 'host:a', 'CVE-2099-1', 'kernel', ?, '1', ?)",
            [slot, ecosystem],
        )
    ids = [
        str(r[0]) for r in con.sql("SELECT finding_id FROM findings").fetchall()
    ]
    assert clock_links.link_new(con, ids, _T0) == 0
    con.close()


def test_an_ambiguous_match_is_not_linked(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    _asset(con)
    for slot in ("", "x", "y"):
        con.execute(
            "INSERT INTO findings (finding_id, asset_id, advisory_id,"
            " package_key, package_slot, installed_version, package_ecosystem)"
            " VALUES (uuid(), 'host:a', 'CVE-2099-1', 'w', ?, '1', 'product')",
            [slot],
        )
    new = con.execute(
        "SELECT CAST(finding_id AS VARCHAR) FROM findings"
        " WHERE package_slot = ''"
    ).fetchone()[0]
    assert clock_links.link_new(con, [new], _T0) == 0
    con.close()


def test_a_database_written_before_has_no_links_and_evaluates_as_before(env):
    _scan(env, "a", ["1.0"], day=0)
    assert clock_links.links(env[0]) == {}
    assert _evaluate(env, _T0 + _HOUR) == {("", "1.0"): (_DUE, False)}


# --- a link survives an asset merge ---------------------------

_MERGE_HEAD = (
    "HostName,EC2 Instance ID,AWS Account ID,AWS Region,CveId,"
    "ProductVendor,ProductName,ProductVersion,Title\n"
)
_INSTANCE = "i-0123456789abcdef0,111122223333,ap-southeast-2"


def _merge_scan(env, name, versions, at, instance=",,"):
    con, tmp_path, _ = env
    path = tmp_path / f"{name}.csv"
    path.write_text(
        _MERGE_HEAD
        + "".join(
            f"{identity_case._HOST},{instance},"  # pylint: disable=protected-access
            f"{identity_case._CVE},Example Corp,Widget,{v},scan {name}\n"  # pylint: disable=protected-access
            for v in versions
        ),
        encoding="utf-8",
    )
    return ingest_service.ingest_file(con, path, now=at, scanner="generic")


def test_a_slot_change_then_an_asset_merge_keeps_the_clock(env):
    """The new finding of a slot change is merged into the instance's
    finding before any run decides it. The instance's finding takes the
    replaced finding's clock through the link, not a new 48 hours."""
    _merge_scan(env, "a", ["1.0", "1.1"], _T0)
    assert _evaluate(env, _T0 + _HOUR) == {
        ("1.0", "1.0"): (_DUE, False),
        ("1.1", "1.1"): (_DUE, False),
    }
    # The slot changes on the host name asset: a link, no run yet.
    _merge_scan(env, "b", ["1.1"], _T0 + _DAY)
    # The same host, now with its instance: the name asset merges into the
    # instance asset, and the new finding into the instance's finding.
    merged = _merge_scan(env, "c", ["1.1"], _T0 + _DAY + _HOUR, _INSTANCE)
    assert [m.findings_merged for m in merged.history.merges] == [1]
    second = _evaluate(env, _T0 + _DAY + 2 * _HOUR)
    assert second[("", "1.1")] == (_DUE, False)
    third = _evaluate(env, _T0 + 3 * _DAY)
    assert third[("", "1.1")] == (_DUE, True)


def test_carry_over_starts_from_the_root_of_a_linked_finding():
    linked = {"new": "old"}
    roots = {"new": "canonical", "old": "old", "canonical": "canonical"}
    found = clock_links.carry_over({"old": _baseline(0)}, linked, roots)
    assert found == {
        "old": _baseline(0),
        "new": _baseline(0),
        "canonical": _baseline(0),
    }
    # The canonical finding's own clock wins, and its own link wins over a
    # merged finding's link.
    own = clock_links.carry_over(
        {"old": _baseline(0), "canonical": _baseline(1)}, linked, roots
    )
    assert own["canonical"] == _baseline(1)
    both = clock_links.carry_over(
        {"old": _baseline(0), "older": _baseline(2)},
        {"new": "old", "canonical": "older"},
        roots,
    )
    assert both["canonical"] == _baseline(2)
