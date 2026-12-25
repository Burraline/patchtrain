"""Asset merges by pointer (V1B-D15 and V1B-D28), end to end.

Every host name and address is synthetic (`example.test`, RFC 5737).
"""

import datetime
import json

import feed_fakes
import pytest
import run_documents_test as documents
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.services import coverage_review
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import exceptions as exception_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db
from patchtrain.store import merges
from patchtrain.store import repository
from patchtrain.store import runs

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=_UTC)
_NOW = datetime.datetime(2026, 11, 24, 8, 15, tzinfo=_UTC)
_IP = "192.0.2.30"
_LEGACY = f"ip:{_IP}"
_CANON = "fqdn:host-030.example.test"
_CVE = "CVE-2099-10001"  # In the sample KEV file.


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    yield con, directory, tmp_path
    con.close()


def _csv(tmp_path, name, rows):
    path = tmp_path / name
    lines = ["Plugin ID,CVE,Risk,Host,Name"]
    lines += [f"900001,{cve},High,{host},Example finding" for host, cve in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _nessus(tmp_path, name, hosts):
    """Writes a .nessus file. `hosts` holds (fqdn or None, ip, CVEs)."""
    parts = []
    for fqdn, ip, cves in hosts:
        tags = f'<tag name="host-ip">{ip}</tag>'
        if fqdn:
            tags += f'<tag name="host-fqdn">{fqdn}</tag>'
        items = "".join(
            '<ReportItem port="0" svc_name="general" protocol="tcp"'
            ' severity="3" pluginID="900001" pluginName="Example finding"'
            f' pluginFamily="General"><cve>{c}</cve></ReportItem>'
            for c in cves
        )
        parts.append(
            f'<ReportHost name="{fqdn or ip}"><HostProperties>{tags}'
            f"</HostProperties>{items}</ReportHost>"
        )
    path = tmp_path / name
    path.write_text(
        '<?xml version="1.0" ?><NessusClientData_v2><Report name="r">'
        + "".join(parts)
        + "</Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    return path


def _ingest(con, path, when=_T0):
    return ingest_service.ingest_file(con, path, now=when)


def _pointer(con, asset_id):
    row = con.execute(
        "SELECT merged_into_asset_id FROM assets WHERE asset_id = ?",
        [asset_id],
    ).fetchone()
    return row[0] if row else "missing"


def _merge_rows(con):
    return con.execute("SELECT count(*) FROM finding_merges").fetchone()[0]


def _legacy_then_pair(con, tmp_path, cves=(_CVE,)):
    """A CSV scan of the IP alone, then a .nessus scan of the pair."""
    _ingest(con, _csv(tmp_path, "a.csv", [(_IP, c) for c in cves]))
    return _ingest(
        con,
        _nessus(tmp_path, "b.nessus", [("host-030.example.test", _IP, cves)]),
        _T0 + datetime.timedelta(days=1),
    )


# --- the rule fires -------------------------------------------------------


def test_the_pair_in_one_scan_merges_the_ip_asset_into_the_fqdn_asset(env):
    con, _, tmp_path = env
    result = _legacy_then_pair(con, tmp_path)
    assert _pointer(con, _LEGACY) == _CANON
    assert _pointer(con, _CANON) is None
    assert [(m.legacy_id, m.canonical_id) for m in result.history.merges] == [
        (_LEGACY, _CANON)
    ]
    assert result.history.merges[0].findings_merged == 1
    assert result.history.merges_skipped == 0
    roots = dict(con.execute("SELECT * FROM asset_root").fetchall())
    assert roots[_LEGACY] == roots[_CANON] == _CANON
    # Nothing was deleted or rewritten.
    assert con.execute("SELECT count(*) FROM assets").fetchone()[0] == 2
    legacy_finding = identity.finding_id(_LEGACY, _CVE, "900001")
    canon_finding = identity.finding_id(_CANON, _CVE, "900001")
    assert con.execute(
        "SELECT CAST(finding_id AS VARCHAR), CAST(merged_into_finding_id AS"
        " VARCHAR) FROM finding_merges"
    ).fetchall() == [(str(legacy_finding), str(canon_finding))]


def test_a_legacy_finding_with_no_match_stays_canonical_and_resolves_up(env):
    con, _, tmp_path = env
    _ingest(
        con, _csv(tmp_path, "a.csv", [(_IP, _CVE), (_IP, "CVE-2099-10002")])
    )
    _ingest(
        con,
        _nessus(tmp_path, "b.nessus", [("host-030.example.test", _IP, [_CVE])]),
        _T0 + datetime.timedelta(days=1),
    )
    assert _merge_rows(con) == 1
    open_ids = {
        s.finding.advisory_id: s.finding.asset_id
        for s in repository.latest_findings(con)
    }
    # The matched legacy finding is merged away (no duplicate), the other
    # stays on the legacy asset, which resolves to the survivor.
    assert open_ids[_CVE] == _CANON
    assert open_ids["CVE-2099-10002"] == _LEGACY
    assert len(repository.latest_findings(con)) == 2
    # The root's scan covers the legacy asset too: the unreported legacy
    # finding is judged (no policy name to prove it gone, so needs_review),
    # and the merged-away one is not.
    statuses = dict(
        con.execute(
            "SELECT f.advisory_id, h.status FROM finding_history h"
            " JOIN findings f USING (finding_id)"
            " WHERE f.asset_id = ? AND h.status = 'needs_review'",
            [_LEGACY],
        ).fetchall()
    )
    assert statuses == {"CVE-2099-10002": "needs_review"}


# --- the rule does not fire ----------------------------------------------


def test_an_ip_alone_never_merges(env):
    con, _, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [(_IP, _CVE)]))
    result = _ingest(
        con,
        _nessus(tmp_path, "b.nessus", [(None, _IP, [_CVE])]),
        _T0 + datetime.timedelta(days=1),
    )
    assert _pointer(con, _LEGACY) is None
    assert not result.history.merges and result.history.merges_skipped == 0
    assert con.execute("SELECT count(*) FROM asset_aliases").fetchone()[0] == 0


def test_an_fqdn_reported_without_the_ip_does_not_merge(env):
    con, _, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [(_IP, _CVE)]))
    result = _ingest(
        con,
        _nessus(tmp_path, "b.nessus", [("host-030.example.test", "", [_CVE])]),
        _T0 + datetime.timedelta(days=1),
    )
    assert _pointer(con, _LEGACY) is None
    assert not result.history.merges


def test_an_ip_seen_with_a_different_fqdn_earlier_is_skipped_and_counted(env):
    con, _, tmp_path = env
    _ingest(
        con,
        _nessus(tmp_path, "a.nessus", [("host-other.example.test", _IP, [])]),
    )
    _ingest(con, _csv(tmp_path, "b.csv", [(_IP, _CVE)]), _T0 + _day(1))
    result = _ingest(
        con,
        _nessus(tmp_path, "c.nessus", [("host-030.example.test", _IP, [_CVE])]),
        _T0 + _day(2),
    )
    assert _pointer(con, _LEGACY) is None
    assert not result.history.merges and result.history.merges_skipped == 1


def test_two_fqdns_on_one_ip_in_one_scan_both_skip(env):
    con, _, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [(_IP, _CVE)]))
    result = _ingest(
        con,
        _nessus(
            tmp_path,
            "b.nessus",
            [
                ("host-030.example.test", _IP, [_CVE]),
                ("host-031.example.test", _IP, [_CVE]),
            ],
        ),
        _T0 + _day(1),
    )
    assert _pointer(con, _LEGACY) is None
    assert result.history.merges_skipped == 2


def test_a_pair_with_no_legacy_asset_records_an_alias_and_nothing_else(env):
    con, _, tmp_path = env
    result = _ingest(
        con,
        _nessus(tmp_path, "a.nessus", [("host-030.example.test", _IP, [_CVE])]),
    )
    assert not result.history.merges and result.history.merges_skipped == 0
    assert con.execute(
        "SELECT alias_value, asset_id FROM asset_aliases"
    ).fetchall() == [(_IP, _CANON)]


def _day(days):
    return datetime.timedelta(days=days)


# --- idempotence, aliases, chains ------------------------------------------


def test_a_later_scan_of_the_pair_changes_no_merge_and_moves_last_seen(env):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    before = con.execute(
        "SELECT first_seen_at, last_seen_at FROM asset_aliases"
        " WHERE alias_value = ?",
        [_IP],
    ).fetchone()
    result = _ingest(
        con,
        _nessus(
            tmp_path,
            "c.nessus",
            [
                ("host-030.example.test", _IP, [_CVE]),
                ("host-099.example.test", "192.0.2.99", []),
            ],
        ),
        _T0 + _day(5),
    )
    after = con.execute(
        "SELECT first_seen_at, last_seen_at FROM asset_aliases"
        " WHERE alias_value = ?",
        [_IP],
    ).fetchone()
    assert not result.history.merges and result.history.merges_skipped == 0
    assert after[0] == before[0] and after[1] > before[1]
    assert _pointer(con, _LEGACY) == _CANON
    assert _merge_rows(con) == 1
    assert con.execute("SELECT count(*) FROM asset_aliases").fetchone()[0] == 2


def test_the_same_file_again_is_a_no_op(env):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    again = _ingest(con, tmp_path / "b.nessus", _T0 + _day(9))
    assert again.already_ingested
    assert _merge_rows(con) == 1


def test_no_chain_or_cycle_can_form(env):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    # Offer the merge the other way round, and a merge into a merged asset.
    other = "fqdn:host-031.example.test"
    _ingest(
        con,
        _nessus(tmp_path, "c.nessus", [("host-031.example.test", "", [_CVE])]),
        _T0 + _day(2),
    )
    con.execute("BEGIN")
    merged, skipped = merges.merge_assets(con, [(_IP, other)], _T0 + _day(2))
    con.execute("COMMIT")
    assert not merged and skipped == 1  # legacy is already merged
    assert _pointer(con, _LEGACY) == _CANON
    depth = con.execute(
        "SELECT count(*) FROM asset_root a JOIN asset_root b"
        " ON a.root_asset_id = b.asset_id AND a.asset_id <> b.asset_id"
        " WHERE b.root_asset_id <> b.asset_id"
    ).fetchone()[0]
    assert depth == 0
    assert con.execute("SELECT count(*) FROM asset_root").fetchone()[0] == 3
    # A canonical that is itself merged is refused.
    con.execute(
        "UPDATE assets SET merged_into_asset_id = ? WHERE asset_id = ?",
        [other, _CANON],
    )
    _ingest(con, _csv(tmp_path, "d.csv", [("192.0.2.31", _CVE)]), _T0 + _day(3))
    con.execute("BEGIN")
    merged, skipped = merges.merge_assets(
        con, [("192.0.2.31", _CANON)], _T0 + _day(3)
    )
    con.execute("COMMIT")
    assert not merged and skipped == 1


# --- undo ------------------------------------------------------------------


def _naive(offset):
    """The stored (naive UTC) form of `_T0 + offset`."""
    return (_T0 + offset).replace(tzinfo=None)


def _undo(con, legacy):
    return merges.undo_asset_merge(
        con, legacy, actor="kim", reason="dhcp churn", at=_naive(_day(2))
    )


def test_undo_restores_the_previous_resolution(env):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    assert con.execute(
        "SELECT merged_at FROM assets WHERE asset_id = ?", [_LEGACY]
    ).fetchone() == (_naive(_day(1)),)
    assert _undo(con, _LEGACY)
    assert _pointer(con, _LEGACY) is None
    assert con.execute(
        "SELECT merged_at FROM assets WHERE asset_id = ?", [_LEGACY]
    ).fetchone() == (None,)
    assert con.execute("SELECT * FROM asset_unmerges").fetchall() == [
        (_LEGACY, _CANON, "kim", "dhcp churn", _naive(_day(2)))
    ]
    assert _merge_rows(con) == 0
    roots = dict(con.execute("SELECT * FROM asset_root").fetchall())
    assert roots[_LEGACY] == _LEGACY and roots[_CANON] == _CANON
    assert {s.finding.asset_id for s in repository.latest_findings(con)} == {
        _LEGACY,
        _CANON,
    }
    assert not _undo(con, _LEGACY)  # nothing left to undo
    # A new scan of the pair does not merge it again.
    again = _ingest(
        con,
        _nessus(
            tmp_path,
            "e.nessus",
            [
                ("host-030.example.test", _IP, [_CVE]),
                ("host-099.example.test", "192.0.2.99", []),
            ],
        ),
        _T0 + _day(3),
    )
    assert not again.history.merges
    assert again.history.merges_skipped == 1
    assert _pointer(con, _LEGACY) is None
    assert not _undo(con, "ip:198.51.100.9")
    assert con.execute("SELECT count(*) FROM asset_unmerges").fetchone() == (1,)


def test_an_unmerge_blocks_only_its_own_pair(env):
    """The same IP reported with another FQDN may still merge."""
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    assert _undo(con, _LEGACY)
    other = _ingest(
        con,
        _nessus(
            tmp_path,
            "f.nessus",
            [
                ("host-031.example.test", _IP, [_CVE]),
                ("host-099.example.test", "192.0.2.99", []),
            ],
        ),
        _T0 + _day(40),
    )
    assert [(m.legacy_id, m.canonical_id) for m in other.history.merges] == [
        (_LEGACY, "fqdn:host-031.example.test")
    ]


# --- everything resolves through the root -----------------------------------


def test_facts_cpes_and_os_of_a_merged_asset_come_from_the_root(env):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    con.execute(
        "INSERT INTO asset_cpes (asset_id, cpe) VALUES (?, 'cpe:/h:e:app')",
        [_CANON],
    )
    facts = repository.asset_facts(con)
    assert facts[_LEGACY] == facts[_CANON]
    assert facts[_LEGACY].cpes == ("cpe:/h:e:app",)
    assert facts[_LEGACY].fqdn == "host-030.example.test"
    assert repository.asset_os(con)[_LEGACY] == repository.asset_os(con)[_CANON]


def test_the_sla_baseline_and_an_exception_follow_the_merge(env):
    con, directory, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [(_IP, _CVE)]))
    first = evaluate_service.evaluate(con, directory, now=_NOW, run_id="run-1")
    legacy_row = first.rows[0]
    assert legacy_row.asset_id == _LEGACY
    exception_service.add_exception(
        con,
        scope=enums.ScopeType.FINDING,
        target=str(legacy_row.finding_id),
        exception_type=enums.ExceptionType.RISK_ACCEPTED,
        reason="synthetic",
        approved_by="tester",
        expires="2026-12-31",
        now=_NOW,
    )
    _ingest(
        con,
        _nessus(tmp_path, "b.nessus", [("host-030.example.test", _IP, [_CVE])]),
        _T0 + _day(5),
    )
    canon_id = identity.finding_id(_CANON, _CVE, "900001")
    baseline = runs.baselines(con)[str(canon_id)]
    assert (
        baseline.sla_due_at
        == runs.baselines(con)[str(legacy_row.finding_id)].sla_due_at
    )
    second = evaluate_service.evaluate(
        con, directory, now=_NOW + _day(1), run_id="run-2"
    )
    assert [(r.asset_id, r.advisory_id) for r in second.rows] == [
        (_CANON, _CVE)
    ]
    assert second.rows[0].exception_id is not None


def test_ingest_prints_each_merge_and_the_skipped_count(env):
    con, _, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [(_IP, _CVE)]))
    path = _nessus(
        tmp_path, "b.nessus", [("host-030.example.test", _IP, [_CVE])]
    )
    result = testing.CliRunner().invoke(
        cli.app, ["--db", str(tmp_path / "vr.duckdb"), "ingest", str(path)]
    )
    assert result.exit_code == 0, result.output
    assert (
        "Merged 1 IP-only asset into FQDN assets (1 finding); skipped 0."
        in (result.stdout)
    )
    assert f"{_LEGACY} -> {_CANON}" in result.stdout


# --- the dated rule (V1B-D28): only a valid alias blocks ----------------------


def _other_host_then_pair(env, days_later):
    """The IP was on another host at _T0; the pair arrives `days_later`."""
    con, _, tmp_path = env
    _ingest(
        con,
        _nessus(tmp_path, "a.nessus", [("host-other.example.test", _IP, [])]),
    )
    _ingest(con, _csv(tmp_path, "b.csv", [(_IP, _CVE)]), _T0 + _day(1))
    return con, _ingest(
        con,
        _nessus(tmp_path, "c.nessus", [("host-030.example.test", _IP, [_CVE])]),
        _T0 + _day(days_later),
    )


@pytest.mark.parametrize(
    "days_later, merges_now",
    [(2, False), (29, False), (30, True), (31, True), (400, True)],
)
def test_an_alias_blocks_only_while_it_is_valid(env, days_later, merges_now):
    con, result = _other_host_then_pair(env, days_later)
    if merges_now:
        assert _pointer(con, _LEGACY) == _CANON
        assert len(result.history.merges) == 1
        assert result.history.merges_skipped == 0
    else:
        assert _pointer(con, _LEGACY) is None
        assert result.history.merges_skipped == 1


def test_the_limit_is_the_coverage_review_default():
    assert coverage_review.DEFAULT_STALE_DAYS == 30


def test_a_valid_alias_of_the_other_host_still_blocks_after_an_old_one_ended(
    env,
):
    con, _, tmp_path = env
    _ingest(
        con,
        _nessus(tmp_path, "a.nessus", [("host-old.example.test", _IP, [])]),
    )
    _ingest(
        con,
        _nessus(tmp_path, "b.nessus", [("host-new.example.test", _IP, [])]),
        _T0 + _day(60),
    )
    _ingest(con, _csv(tmp_path, "c.csv", [(_IP, _CVE)]), _T0 + _day(61))
    result = _ingest(
        con,
        _nessus(tmp_path, "d.nessus", [("host-030.example.test", _IP, [_CVE])]),
        _T0 + _day(62),
    )
    assert _pointer(con, _LEGACY) is None and result.history.merges_skipped == 1


# --- the unmerge command (V1B-D33) -------------------------------


def _unmerge(tmp_path, *args):
    return testing.CliRunner().invoke(
        cli.app, ["--db", str(tmp_path / "vr.duckdb"), "unmerge", *args]
    )


def test_unmerge_command_undoes_a_merge_and_says_what_it_did(env):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    con.close()
    result = _unmerge(
        tmp_path, _LEGACY, "--reason", "dhcp churn", "--actor", "kim"
    )
    assert result.exit_code == 0
    assert result.stdout == (
        f"Unmerged {_LEGACY} from {_CANON} (1 finding).\n"
        "Actor: kim. Reason: dhcp churn.\n"
        "Run evaluate again: the report shows the change after it.\n"
    )
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        assert _pointer(con, _LEGACY) is None and _merge_rows(con) == 0
        # The unmerge is recorded, and the same pair in a new scan
        # does not merge again.
        assert con.execute(
            "SELECT legacy_asset_id, canonical_asset_id, actor, reason"
            " FROM asset_unmerges"
        ).fetchall() == [(_LEGACY, _CANON, "kim", "dhcp churn")]
        again = _ingest(
            con,
            _nessus(
                tmp_path,
                "again.nessus",
                [
                    ("host-030.example.test", _IP, [_CVE]),
                    ("host-099.example.test", "192.0.2.99", []),
                ],
            ),
            _T0 + _day(3),
        )
        assert not again.history.merges
        assert _pointer(con, _LEGACY) is None
    finally:
        con.close()


def test_unmerge_command_prints_the_actor_and_a_clipped_reason(
    env, monkeypatch
):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    con.close()
    monkeypatch.setattr(cli, "_current_user", lambda: "os-user")
    result = _unmerge(tmp_path, _LEGACY, "--reason", "RED " + "y" * 300)
    assert result.exit_code == 0
    # The default actor is the current user; the reason is clipped at 200
    # on screen and stored whole.
    clipped = "RED " + "y" * 195 + "…"
    assert f"Actor: os-user. Reason: {clipped}." in result.stdout
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        assert con.execute(
            "SELECT actor, reason FROM asset_unmerges"
        ).fetchall() == [("os-user", "RED " + "y" * 300)]
    finally:
        con.close()


@pytest.mark.parametrize(
    "option, value, message",
    [
        ("--reason", "\x1b[31mRED", "a reason must be plain text"),
        ("--reason", "a\u202eb", "a reason must be plain text"),
        ("--reason", "y" * 501, "a reason must be plain text of at most 500"),
        (
            "--actor",
            "k\u200bim",
            "--actor (default: the current user name) must be plain text",
        ),
        (
            "--actor",
            "k" * 101,
            "--actor (default: the current user name) must be plain text"
            " of at most 100",
        ),
    ],
)
def test_unmerge_command_refuses_text_it_cannot_store(
    env, option, value, message
):
    """The actor and reason are stored, so they are checked like an
    exception's, and the message never echoes them."""
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    con.close()
    other = {"--reason": "r", "--actor": "kim"}
    other[option] = value
    result = _unmerge(
        tmp_path,
        _LEGACY,
        "--reason",
        other["--reason"],
        "--actor",
        other["--actor"],
    )
    assert result.exit_code == 2
    assert message in result.stderr
    assert value not in result.stderr
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        assert _pointer(con, _LEGACY) == _CANON  # Nothing was undone.
        assert con.execute(
            "SELECT count(*) FROM asset_unmerges"
        ).fetchone() == (0,)
    finally:
        con.close()


def test_unmerge_command_with_no_os_user_exits_with_a_message(env, monkeypatch):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    con.close()

    def no_user():
        raise OSError("no passwd entry")

    monkeypatch.setattr(cli.getpass, "getuser", no_user)
    result = _unmerge(tmp_path, _LEGACY, "--reason", "r")
    assert result.exit_code == 1
    assert "cannot tell which user this is; pass --actor" in result.stderr
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        assert _pointer(con, _LEGACY) == _CANON  # Nothing was undone.
    finally:
        con.close()


def test_an_unusable_os_user_name_names_the_actor_option(env, monkeypatch):
    """A login name the check refuses says which option fixes it."""
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    con.close()
    monkeypatch.setattr(cli.getpass, "getuser", lambda: "k\u200bim")
    result = _unmerge(tmp_path, _LEGACY, "--reason", "r")
    assert result.exit_code == 2
    assert (
        "--actor (default: the current user name) must be plain text of at"
        " most 100 characters"
    ) in " ".join(result.stderr.split())
    assert "k\u200bim" not in result.stderr


def test_unmerge_command_refuses_what_is_not_merged(env):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    con.close()
    for target in (_CANON, "ip:198.51.100.9", "ip:x\x1b[31m"):
        result = _unmerge(tmp_path, target, "--reason", "r", "--actor", "kim")
        assert result.exit_code == 1
        assert "is not a merged asset" in result.stderr
        assert "\x1b" not in result.stderr
    # The reason is required, and a blank one is refused.
    assert _unmerge(tmp_path, _LEGACY).exit_code == 2
    blank = _unmerge(tmp_path, _LEGACY, "--reason", " ", "--actor", "kim")
    assert blank.exit_code == 2
    assert "needs an actor and a reason" in blank.stderr
    no_actor = _unmerge(tmp_path, _LEGACY, "--reason", "r", "--actor", " ")
    assert no_actor.exit_code == 2
    assert "needs an actor and a reason" in no_actor.stderr
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        assert _pointer(con, _LEGACY) == _CANON  # Nothing was undone.
    finally:
        con.close()


def test_unmerge_json_prints_change_1(env):
    con, _, tmp_path = env
    _legacy_then_pair(con, tmp_path)
    con.close()
    result = _unmerge(
        tmp_path,
        _LEGACY,
        "--reason",
        "dhcp churn",
        "--actor",
        "kim",
        "--format",
        "json",
    )
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    documents.check_change(document)
    assert document["changed"] == [{"kind": "asset", "id": _LEGACY}]
    assert (document["action"], document["actor"], document["reason"]) == (
        "unmerge",
        "kim",
        "dhcp churn",
    )
    assert document["unmerge"] == {
        "asset_id": _LEGACY,
        "merged_into": _CANON,
        "findings_unmerged": 1,
    }


def test_a_failed_unmerge_prints_the_change_1_error_document(env):
    con, _, tmp_path = env
    con.close()
    result = _unmerge(
        tmp_path, _LEGACY, "--reason", "r", "--actor", "kim", "--format", "json"
    )
    assert result.exit_code == 1
    document = json.loads(result.stdout)
    documents.check_change(document)
    assert document["error"]["code"] == "ASSET_NOT_MERGED"
