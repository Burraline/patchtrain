"""Exceptions through the service, the store, evaluate, and the CLI."""

import datetime
import json
import sys
import unicodedata

import feed_fakes
import pytest
from typer.testing import CliRunner

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import exceptions as service
from patchtrain.services import feeds as feed_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import repository

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_HOUR = datetime.timedelta(hours=1)
_KEV = "CVE-2099-10001"
_A = "fqdn:a.example.test"
_B = "fqdn:b.example.test"
_S = enums.ScopeType
_T = enums.ExceptionType
_Q = enums.PrimaryQueue


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    yield con, directory, tmp_path / "vr.duckdb"
    con.close()


def _finding(asset, cve=_KEV, package="900001"):
    return records.FindingRecord(
        asset_id=asset,
        advisory_id=cve,
        cve_id=cve,
        package_key=package,
        raw_plugin_id="900001",
        title="T",
        cvss_score=9.0,
        package_name=None,
    )


def _asset(asset_id, when):
    return records.AssetRecord(
        asset_id=asset_id,
        asset_type=enums.AssetType.HOST,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn=asset_id.split(":", 1)[1],
        ip_address=None,
        operating_system=None,
        first_seen=when,
        last_seen=when,
    )


def _scan(con, *findings):
    assets = sorted({f.asset_id for f in findings})
    parsed = records.ParsedScan(
        "P1",
        tuple(_asset(a, _T0) for a in assets),
        tuple(findings),
        coverage=tuple(records.AssetCoverage(a, True) for a in assets),
    )
    scan = records.ScanRecord(
        "scan-1",
        enums.SourceFormat.NESSUS_XML,
        "x",
        "P1",
        _T0,
        len(assets),
        len(findings),
    )
    repository.save_scan(con, scan, parsed)
    return {f.asset_id: str(identity_id(f)) for f in findings}


def identity_id(finding):
    """The finding's stored ID."""
    from patchtrain.domain import identity  # pylint: disable=import-outside-toplevel

    return identity.finding_id(*finding.natural_key)


def _add(con, hours=0, **kwargs):
    params = {
        "scope": _S.ADVISORY_OWNER,
        "target": "unknown-owner",
        "exception_type": _T.RISK_ACCEPTED,
        "reason": "accepted by the team",
        "approved_by": "alice",
        "expires": (_T0 + 72 * _HOUR).isoformat(),
        "advisory": _KEV,
    }
    params.update(kwargs)
    return service.add_exception(con, now=_T0 + hours * _HOUR, **params)


def _evaluate(env, hours):
    con, directory, _ = env
    return {
        d.finding_id: d
        for d in evaluate_service.evaluate(
            con, directory, now=_T0 + hours * _HOUR
        ).decisions
    }


# --- validation at the boundary --------------------------------------------


def _count(con):
    return con.execute("SELECT count(*) FROM exceptions").fetchone()[0]


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"reason": "   "}, "a reason is required"),
        ({"reason": "x" * 501}, "plain text"),
        ({"reason": "line\nbreak"}, "plain text"),
        ({"approved_by": ""}, "approved-by is required"),
        ({"expires": None}, "an expiry is required"),
        ({"expires": "tomorrow"}, "expiry must be"),
        ({"expires": "2099-01-31"}, "in the future"),
        ({"expires": "2099-08-01"}, "at most 180 days"),
        ({"advisory": None}, "needs --advisory"),
        ({"advisory": "not-a-cve"}, "needs --advisory"),
        ({"package": "bad name!"}, "package name is not valid"),
        ({"target": "unknown"}, "owner 'unknown'"),
        ({"target": "  "}, "the owner is required"),
        (
            {"scope": _S.FINDING, "target": "not-a-uuid", "advisory": None},
            "needs a finding ID",
        ),
        (
            {
                "scope": _S.FINDING,
                "target": "00000000-0000-0000-0000-000000000000",
                "advisory": None,
            },
            "no finding has that ID",
        ),
    ],
)
def test_bad_input_is_refused_and_stores_nothing(env, kwargs, message):
    con, _, _ = env
    with pytest.raises(errors.UserError, match=message):
        _add(con, **kwargs)
    assert _count(con) == 0


@pytest.mark.parametrize(
    "name",
    [
        "org.apache.logging.log4j:log4j-core",
        "@acme/widget",
        "golang.org/x/net",
        "a" * 214,
    ],
)
def test_maven_npm_and_go_names_are_accepted_as_typed(env, name):
    con, _, _ = env
    assert _add(con, package=f"  {name} ").package_name == name


@pytest.mark.parametrize(
    "name",
    ["a" * 215, "@acme/ widget", "golang.org/x\tnet", "a\x1bb", "café", ""],
)
def test_other_package_names_are_still_refused(env, name):
    con, _, _ = env
    with pytest.raises(errors.UsageError) as caught:
        _add(con, package=name)
    assert str(caught.value) == "the package name is not valid"
    assert _count(con) == 0


def test_a_false_positive_may_have_no_expiry_but_others_may_not(env):
    con, _, _ = env
    exc = _add(con, exception_type=_T.FALSE_POSITIVE, expires=None)
    assert exc.expires_at is None
    with pytest.raises(errors.UserError):
        _add(con, exception_type=_T.COMPENSATING_CONTROL, expires=None)


def test_the_180_day_limit_is_exact(env):
    con, _, _ = env
    limit = (_T0 + datetime.timedelta(days=180)).isoformat()
    assert _add(con, expires=limit).expires_at == _T0 + datetime.timedelta(
        days=180
    )
    over = (_T0 + datetime.timedelta(days=180, seconds=1)).isoformat()
    with pytest.raises(errors.UserError, match="at most 180 days"):
        _add(con, expires=over)


def test_errors_never_repeat_what_was_typed(env):
    con, _, _ = env
    for bad in (
        {"advisory": "ZZZ-INJECT"},
        {"expires": "ZZZ-INJECT"},
        {"package": "ZZZ INJECT"},
    ):
        with pytest.raises(errors.UserError) as caught:
            _add(con, **bad)
        assert "ZZZ" not in str(caught.value)


def test_a_date_only_expiry_means_midnight_utc():
    parsed = service.parse_expiry("2099-03-01")
    assert parsed == datetime.datetime(2099, 3, 1, tzinfo=_UTC)
    offset = service.parse_expiry("2099-03-01T01:00:00+01:00")
    assert offset == parsed


# --- evaluate -----------------------------------------------------------------


def test_an_exception_applies_at_the_next_evaluate_and_only_to_its_owner(env):
    con, _, _ = env
    ids = _scan(con, _finding(_A), _finding(_B))
    first = _evaluate(env, 1)
    assert all(d.exception_id is None for d in first.values())
    # Without fleet rules every owner is "unknown": scope to the finding.
    exc = _add(con, hours=2, scope=_S.FINDING, target=ids[_A], advisory=None)
    second = _evaluate(env, 3)
    by_asset = {a: second[_uuid(i)] for a, i in ids.items()}
    assert by_asset[_A].exception_id == exc.exception_id
    assert by_asset[_A].primary_queue == _Q.SUPPRESSED
    assert by_asset[_A].sla_due_at is None
    assert by_asset[_B].exception_id is None
    assert by_asset[_B].primary_queue == _Q.TRIAGE_REVIEW


def _uuid(text):
    import uuid  # pylint: disable=import-outside-toplevel

    return uuid.UUID(text)


def test_expiry_stops_the_exception_at_exactly_its_instant(env):
    con, _, _ = env
    ids = _scan(con, _finding(_A))
    key = _uuid(ids[_A])
    exc = _add(
        con,
        hours=1,
        scope=_S.FINDING,
        target=ids[_A],
        advisory=None,
        exception_type=_T.COMPENSATING_CONTROL,
        expires=(_T0 + 50 * _HOUR).isoformat(),
    )
    before = _evaluate(env, 49)[key]
    assert before.exception_id == exc.exception_id
    assert before.primary_queue == _Q.COMPENSATING_CONTROL
    assert before.requires_compensating_control
    assert before.sla_due_at == _T0 + 50 * _HOUR
    at = _evaluate(env, 50)[key]  # The expiry instant itself.
    assert at.exception_id is None
    assert at.primary_queue == _Q.TRIAGE_REVIEW
    assert at.sla_hours == 48  # The clock restarts: the baseline had none.
    assert at.sla_due_at == _T0 + 98 * _HOUR


def test_a_revoked_exception_stops_at_the_next_evaluate(env):
    con, _, _ = env
    ids = _scan(con, _finding(_A))
    key = _uuid(ids[_A])
    exc = _add(con, scope=_S.FINDING, target=ids[_A], advisory=None)
    assert _evaluate(env, 1)[key].exception_id == exc.exception_id
    service.revoke_exception(
        con,
        exc.exception_id,
        revoked_by="bob",
        reason="no longer true",
        now=_T0 + 2 * _HOUR,
    )
    assert _evaluate(env, 3)[key].exception_id is None
    with pytest.raises(errors.UserError, match="already revoked"):
        service.revoke_exception(
            con,
            exc.exception_id,
            revoked_by="bob",
            reason="again",
            now=_T0 + 4 * _HOUR,
        )


def test_an_exception_added_with_a_later_clock_is_not_applied_early(env):
    con, _, _ = env
    ids = _scan(con, _finding(_A))
    _add(con, hours=10, scope=_S.FINDING, target=ids[_A], advisory=None)
    assert _evaluate(env, 5)[_uuid(ids[_A])].exception_id is None
    assert _evaluate(env, 11)[_uuid(ids[_A])].exception_id is not None


def test_the_run_is_stamped_0_1b_and_dry_run_matches(env):
    con, directory, _ = env
    ids = _scan(con, _finding(_A))
    _add(con, scope=_S.FINDING, target=ids[_A], advisory=None)
    real = evaluate_service.evaluate(con, directory, now=_T0 + _HOUR)
    dry = evaluate_service.evaluate(
        con, directory, now=_T0 + _HOUR, dry_run=True
    )
    assert real.run.rule_version == "0.1b"
    assert [(d.primary_queue, d.exception_id) for d in real.decisions] == [
        (d.primary_queue, d.exception_id) for d in dry.decisions
    ]
    stored = con.execute(
        "SELECT exception_id, primary_queue FROM decisions"
    ).fetchall()
    assert stored[0][1] == "SUPPRESSED" and stored[0][0].startswith("exc-")


def test_the_report_shows_the_exception(env):
    con, directory, _ = env
    ids = _scan(con, _finding(_A))
    exc = _add(con, scope=_S.FINDING, target=ids[_A], advisory=None)
    result = evaluate_service.evaluate(con, directory, now=_T0 + _HOUR)
    data = report_service.ReportData(result.run, result.rows, stored=True)
    table = report_service.render(data, report_service.ReportFormat.TABLE)
    assert exc.exception_id in table and "EXCEPTION" in table
    parsed = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )
    assert parsed["findings"][0]["exception_id"] == exc.exception_id
    assert parsed["findings"][0]["finding_id"] == ids[_A]
    assert "priority rules 0.1b" in table and "not applied" not in table


def test_an_owner_exception_follows_the_frozen_owner(env, tmp_path):
    con, directory, _ = env
    _scan(con, _finding(_A))
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "asset_overrides:\n  - fqdn: a.example.test\n    owner: team-a\n"
    )
    exc = _add(con, target="team-a")
    other = _add(con, target="team-b")
    result = evaluate_service.evaluate(
        con, directory, now=_T0 + _HOUR, fleet_rules_path=rules
    )
    assert [d.exception_id for d in result.decisions] == [exc.exception_id]
    assert other.exception_id != exc.exception_id


# --- list ---------------------------------------------------------------------


def test_list_shows_active_and_past_states(env):
    con, _, _ = env
    active = _add(con)
    expiring = _add(
        con, advisory="CVE-2099-0002", expires=(_T0 + _HOUR).isoformat()
    )
    revoked = _add(con, advisory="CVE-2099-0003")
    service.revoke_exception(
        con, revoked.exception_id, revoked_by="b", reason="r", now=_T0
    )
    states = {
        e.exception_id: s
        for e, s in service.list_exceptions(con, now=_T0 + 2 * _HOUR)
    }
    assert states == {
        active.exception_id: enums.ExceptionStatus.ACTIVE,
        expiring.exception_id: enums.ExceptionStatus.EXPIRED,
        revoked.exception_id: enums.ExceptionStatus.REVOKED,
    }
    future = {
        e.exception_id: s
        for e, s in service.list_exceptions(con, now=_T0 - _HOUR)
    }
    assert set(future.values()) == {
        enums.ExceptionStatus.FUTURE,
        enums.ExceptionStatus.REVOKED,
    }


def test_list_cleans_control_characters_from_stored_text(env):
    con, _, _ = env
    exc = _add(con)
    con.execute(
        "UPDATE exceptions SET reason = ?, approved_by = ?",
        ["bad\x1b[31mred", "who\x07"],
    )
    rows = service.list_exceptions(con, now=_T0)
    text = service.render_list(rows, report_service.ReportFormat.TABLE)
    assert "\x1b" not in text and "\x07" not in text
    assert exc.exception_id in text


# --- CLI ----------------------------------------------------------------------


def test_cli_add_list_revoke_and_errors_without_tracebacks(env):
    con, _, path = env
    con.close()
    runner = CliRunner()

    def run(*args):
        return runner.invoke(cli.app, ["--db", str(path), "exception", *args])

    expires = (datetime.datetime.now(_UTC) + datetime.timedelta(days=30)).date()
    added = run(
        "add",
        "advisory_owner",
        "team-a",
        "risk_accepted",
        "--advisory",
        _KEV,
        "--reason",
        "ok",
        "--approved-by",
        "alice",
        "--expires",
        expires.isoformat(),
    )
    assert added.exit_code == 0, added.output
    exc_id = added.stdout.split()[1]
    listed = run("list")
    assert listed.exit_code == 0 and exc_id in listed.stdout
    assert (
        json.loads(run("list", "--format", "json").stdout)["exceptions"][0][
            "status"
        ]
        == "active"
    )
    for args, code in (
        (
            (
                "add",
                "advisory_cluster",
                "c1",
                "risk_accepted",
                "--reason",
                "x",
                "--expires",
                expires.isoformat(),
            ),
            2,
        ),
        (
            (
                "add",
                "advisory_owner",
                "team-a",
                "risk_accepted",
                "--reason",
                "x",
            ),
            2,
        ),
        (("revoke", "exc-nope", "--reason", "x"), 1),
    ):
        bad = run(*args)
        assert bad.exit_code == code
        assert (
            bad.stderr.startswith("error: ") and "Traceback" not in bad.output
        )
    assert run("revoke", exc_id, "--reason", "done").exit_code == 0
    assert "revoked" in run("list").stdout
    missing = run("add", "advisory_owner", "team-a", "risk_accepted")
    assert missing.exit_code == 2  # --reason is required.
    db.connect(path).close()


def test_an_unknown_owner_row_written_directly_matches_nothing(env):
    """A script or a restored backup cannot suppress every unowned finding."""
    con, directory, _ = env
    ids = _scan(con, _finding(_A))
    con.execute(
        "INSERT INTO exceptions (exception_id, scope_type, advisory_id,"
        " scope_target, exception_type, approved_by, reason, created_at,"
        " expires_at) VALUES ('exc-raw', 'advisory_owner', ?, 'unknown',"
        " 'risk_accepted', 'x', 'x', ?, ?)",
        [
            _KEV,
            (_T0 - _HOUR).replace(tzinfo=None),
            (_T0 + 72 * _HOUR).replace(tzinfo=None),
        ],
    )
    result = evaluate_service.evaluate(con, directory, now=_T0 + _HOUR)
    decision = result.decisions[0]
    assert str(decision.finding_id) == ids[_A]
    assert decision.evaluated_owner == "unknown"
    assert decision.exception_id is None
    assert decision.primary_queue == _Q.TRIAGE_REVIEW


def test_a_format_character_is_refused_in_free_text(env):
    con, _, _ = env
    with pytest.raises(errors.UserError, match="plain text"):
        _add(con, reason="harmless \u202etxt.exe")


def test_every_unicode_format_character_is_control():
    """`report.CONTROL` matches each character of category Cf, and `clean_text`
    replaces it."""
    format_chars = [
        chr(code)
        for code in range(sys.maxunicode + 1)
        if unicodedata.category(chr(code)) == "Cf"
    ]
    assert format_chars
    missed = [c for c in format_chars if not report_service.CONTROL.match(c)]
    assert missed == []
    assert report_service.clean_text("a\u2060b\ufeffc\u00add", 20) == "a?b?c?d"


def test_every_control_character_is_control_in_every_plane():
    """The class is built from planes 0, 1 and 14; this scans them all, so a
    newer Unicode that puts a Cc or Cf character elsewhere fails here."""
    missed = [
        code
        for code in range(sys.maxunicode + 1)
        if unicodedata.category(chr(code)) in ("Cc", "Cf")
        and not report_service.CONTROL.match(chr(code))
    ]
    assert missed == []


# Every character `report.CONTROL` matches outside categories Cc and Cf, by
# name, in the three batches they were added in.
_INVISIBLE = {
    "\u2028": "LINE SEPARATOR",
    "\u2029": "PARAGRAPH SEPARATOR",
    "\u034f": "COMBINING GRAPHEME JOINER",
    "\u3164": "HANGUL FILLER",
    "\u115f": "HANGUL CHOSEONG FILLER",
    "\u1160": "HANGUL JUNGSEONG FILLER",
    "\uffa0": "HALFWIDTH HANGUL FILLER",
    "\u2800": "BRAILLE PATTERN BLANK",
    "\u17b4": "KHMER VOWEL INHERENT AQ",
    "\u17b5": "KHMER VOWEL INHERENT AA",
    "\u180b": "MONGOLIAN FREE VARIATION SELECTOR ONE",
    "\u180c": "MONGOLIAN FREE VARIATION SELECTOR TWO",
    "\u180d": "MONGOLIAN FREE VARIATION SELECTOR THREE",
    "\u180f": "MONGOLIAN FREE VARIATION SELECTOR FOUR",
    "\U00016fe4": "KHITAN SMALL SCRIPT FILLER",
    "\U00013441": "EGYPTIAN HIEROGLYPH FULL BLANK",
    "\U00013442": "EGYPTIAN HIEROGLYPH HALF BLANK",
    "\U0001d159": "MUSICAL SYMBOL NULL NOTEHEAD",
}


def test_outside_cc_and_cf_exactly_the_named_characters_are_control():
    """Scans all of Unicode, so adding or dropping one fails here."""
    matched = {
        chr(code)
        for code in range(sys.maxunicode + 1)
        if unicodedata.category(chr(code)) not in ("Cc", "Cf")
        and report_service.CONTROL.match(chr(code))
    }
    assert {c: unicodedata.name(c) for c in matched} == _INVISIBLE


@pytest.mark.parametrize(
    "character",
    [
        "\ufe00",  # Variation selectors: genuine emoji and CJK text
        "\ufe0f",  # (owner, 2026-12-04), so kept.
        "\U000e0100",
        "\U000e01ef",
    ],
)
def test_variation_selectors_are_kept(character):
    assert report_service.clean_text(f"a{character}b", 20) == f"a{character}b"


@pytest.mark.parametrize("character", sorted(_INVISIBLE), ids=_INVISIBLE.get)
def test_invisible_characters_outside_cf_are_cleaned(character, env):
    """Invisible characters that are not in category Cf."""
    assert unicodedata.category(character) != "Cf"
    assert report_service.clean_text(f"a{character}b", 20) == "a?b"
    con, _, _ = env
    with pytest.raises(errors.UserError, match="plain text"):
        _add(con, reason=f"harmless {character}text")


def test_ordinary_text_is_not_cleaned():
    text = "caf\u00e9 \U0001f600 \u4e2d\u6587 plain"
    assert report_service.clean_text(text, 40) == text


# --- duplicates (OS-D34) ------------------------------------------------------


def test_an_identical_exception_in_force_is_refused_and_named(env):
    con, _, _ = env
    first = _add(con, package="werkzeug")
    with pytest.raises(errors.UserError) as caught:
        _add(
            con,
            hours=1,
            package="werkzeug",
            reason="another reason",
            approved_by="bob",
            expires=(_T0 + 96 * _HOUR).isoformat(),
        )
    assert caught.value.code == "EXCEPTION_ALREADY_ACTIVE"
    assert str(caught.value) == (
        f"{first.exception_id} is already in force with the same scope,"
        " target, advisory, package and type; revoke it first to change its"
        " reason, approver or expiry"
    )
    assert _count(con) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"package": "flask"},
        {"package": "Werkzeug"},
        {"package": None},
        {"advisory": "CVE-2099-0002"},
        {"target": "other-owner"},
        {"scope": _S.ADVISORY_CLUSTER},
        {"exception_type": _T.COMPENSATING_CONTROL},
    ],
)
def test_an_exception_differing_in_a_matched_field_is_stored(env, change):
    con, _, _ = env
    _add(con, package="werkzeug")
    _add(con, hours=1, **{"package": "werkzeug", **change})
    assert _count(con) == 2


def test_an_identical_finding_exception_is_refused(env):
    con, _, _ = env
    ids = _scan(con, _finding(_A), _finding(_B))
    kwargs = {"scope": _S.FINDING, "advisory": None}
    _add(con, target=ids[_A], **kwargs)
    with pytest.raises(errors.UserError, match="already in force"):
        _add(con, hours=1, target=ids[_A], **kwargs)
    _add(con, hours=1, target=ids[_B], **kwargs)
    assert _count(con) == 2


def test_a_revoked_exception_never_blocks_a_new_one(env):
    con, _, _ = env
    first = _add(con)
    service.revoke_exception(
        con,
        first.exception_id,
        revoked_by="alice",
        reason="done",
        now=_T0 + _HOUR,
    )
    _add(con, hours=2)
    assert _count(con) == 2


def test_an_expired_exception_never_blocks_a_new_one(env):
    con, _, _ = env
    _add(con, expires=(_T0 + 2 * _HOUR).isoformat())
    with pytest.raises(errors.UserError, match="already in force"):
        _add(con, hours=1)
    _add(con, hours=2)  # exactly at the expiry it is expired
    assert _count(con) == 2
