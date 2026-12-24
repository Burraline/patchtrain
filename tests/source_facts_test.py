"""The source's own severity and SLA, and the priority comparison.

Spec v0.2 V2-D4. Every host name and product is synthetic (`example.test`).
"""

import datetime
import io
import json

import duckdb
import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import generic_csv
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import source_facts

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=_UTC)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=_UTC)
_HEAD = "HostName,CveId,ProductName,Severity,SLA,Breached\n"
_ACT_NOW = "CVE-2099-10001"  # In the sample KEV file: rule 1, ACT_NOW.
_ACT_SOON = "CVE-2099-10003"  # EPSS 0.10: rule 6, ACT_SOON.
_TRACK = "CVE-2099-10002"  # EPSS 0.0499: TRACK.
_runner = testing.CliRunner()


# --- reading the three source cells -----------------------------------------


@pytest.mark.parametrize(
    "severity, expected",
    [
        ("Critical", enums.SourceSeverity.CRITICAL),
        (" HIGH ", enums.SourceSeverity.HIGH),
        ("medium", enums.SourceSeverity.MEDIUM),
        ("Low", enums.SourceSeverity.LOW),
        ("Informational", enums.SourceSeverity.INFORMATIONAL),
        # The usual short form, in any case; nothing else is guessed.
        ("Info", enums.SourceSeverity.INFORMATIONAL),
        (" INFO ", enums.SourceSeverity.INFORMATIONAL),
        ("inf", None),
        ("information", None),
        ("Info.", None),
        ("Severe", None),
        ("", None),
        (None, None),
    ],
)
def test_the_severity_is_one_of_five_words_or_nothing(severity, expected):
    facts = generic_csv._source_facts(  # pylint: disable=protected-access
        severity, "30", None
    )
    assert facts.severity == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        ("0", 0),
        ("60", 60),
        (" 45 ", 45),
        ("3650", 3650),
        ("3651", None),
        ("-1", None),
        ("45 days", None),
        ("4.5", None),
        ("٤٥", None),  # Arabic-Indic digits are not accepted.
        ("", None),
        (None, None),
    ],
)
def test_the_sla_is_whole_days_in_range_or_nothing(value, expected):
    facts = generic_csv._source_facts(  # pylint: disable=protected-access
        "high", value, None
    )
    assert facts.sla_days == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        ("TRUE", True),
        ("yes", True),
        ("Y", True),
        ("1", True),
        ("False", False),
        ("no", False),
        ("n", False),
        ("0", False),
        ("maybe", None),
        ("", None),
        (None, None),
    ],
)
def test_the_breach_flag_is_true_false_or_unknown(value, expected):
    facts = generic_csv._source_facts(  # pylint: disable=protected-access
        "high", None, value
    )
    assert facts.sla_breached is expected


def test_a_row_the_source_said_nothing_usable_about_gives_empty_facts():
    facts = generic_csv._source_facts(  # pylint: disable=protected-access
        "severe", "soon", "maybe"
    )
    assert facts == records.SourceFacts()


@pytest.mark.parametrize("length", [5, 4300, 4301, 5000, 20000])
def test_an_oversized_sla_cell_is_ignored_and_the_rest_is_kept(length):
    """Python refuses `int()` of a very long digit string (limit 4300)."""
    facts = generic_csv._source_facts(  # pylint: disable=protected-access
        "high", "9" * length, "FALSE"
    )
    assert facts.sla_days is None
    assert facts.severity == enums.SourceSeverity.HIGH
    assert facts.sla_breached is False


def test_an_oversized_sla_cell_does_not_stop_the_ingest():
    parsed = generic_csv.parse(
        io.BytesIO(
            (
                _HEAD
                + f"host-001.example.test,{_ACT_NOW},Widget,Medium,"
                + "9" * 5000
                + ",FALSE\n"
                + f"host-002.example.test,{_ACT_NOW},Widget,Low,30,TRUE\n"
            ).encode("utf-8")
        ),
        observed_at=_NOW,
    )
    facts = sorted(
        (f.asset_id, f.source_facts) for f in parsed.findings if f.source_facts
    )
    assert facts == [
        (
            "fqdn:host-001.example.test",
            records.SourceFacts(enums.SourceSeverity.MEDIUM, None, False),
        ),
        (
            "fqdn:host-002.example.test",
            records.SourceFacts(enums.SourceSeverity.LOW, 30, True),
        ),
    ]


@pytest.mark.parametrize(
    "value, expected",
    [("0045", 45), ("0" * 5000, 0), ("03650", 3650), ("03651", None)],
)
def test_leading_zeros_do_not_change_the_value_or_the_limit(value, expected):
    facts = generic_csv._source_facts(  # pylint: disable=protected-access
        "high", value, None
    )
    assert facts.sla_days == expected


def test_negative_sla_days_are_refused_by_the_record():
    with pytest.raises(ValueError, match="must not be negative"):
        records.SourceFacts(sla_days=-1)


# --- storing and migrating --------------------------------------------------


def _csv(tmp_path, name, rows):
    path = tmp_path / name
    path.write_text(_HEAD + "\n".join(rows) + "\n", encoding="utf-8")
    return path


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    yield con, directory, tmp_path
    con.close()


def _ingest(con, path, when=_NOW):
    return ingest_service.ingest_file(con, path, now=when, scanner="generic")


def test_facts_are_stored_per_finding_and_scan(env):
    con, _, tmp_path = env
    _ingest(
        con,
        _csv(
            tmp_path,
            "a.csv",
            [
                f"host-001.example.test,{_ACT_NOW},Widget,Medium,90,FALSE",
                f"host-002.example.test,{_ACT_NOW},Widget,,,",
            ],
        ),
    )
    rows = con.execute(
        "SELECT f.asset_id, s.severity, s.sla_days, s.sla_breached"
        " FROM finding_source_facts s JOIN findings f USING (finding_id)"
    ).fetchall()
    # A row the source said nothing about is stored too, with empty facts, so
    # this scan (and not an older one) is what judges the finding.
    assert sorted(rows) == [
        ("fqdn:host-001.example.test", "medium", 90, False),
        ("fqdn:host-002.example.test", None, None, None),
    ]


def test_a_later_scan_adds_a_row_and_the_newest_wins(env):
    con, directory, tmp_path = env
    row = "host-001.example.test,{cve},Widget,{sev},{sla},FALSE"
    _ingest(
        con,
        _csv(tmp_path, "a.csv", [row.format(cve=_ACT_NOW, sev="Low", sla=90)]),
        _NOW,
    )
    _ingest(
        con,
        _csv(
            tmp_path,
            "b.csv",
            [row.format(cve=_ACT_NOW, sev="Critical", sla=10)],
        ),
        _NOW + datetime.timedelta(days=1),
    )
    assert con.execute(
        "SELECT count(*) FROM finding_source_facts"
    ).fetchone() == (2,)
    run = evaluate_service.evaluate(
        con, directory, now=_NOW + datetime.timedelta(days=2), run_id="r1"
    ).run
    counts = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    # The newest facts (Critical, 10 days) apply, so the old Low does not count.
    assert (counts.findings, counts.medium_or_low, counts.long_sla) == (1, 0, 0)


def test_a_later_scan_that_says_nothing_hides_the_older_facts(env):
    """ "Newest" means the newest scan that contained the finding.

    The later scan's blank cells are stored as an empty row, so the facts an
    earlier scan gave no longer count and the finding is "No source data".
    """
    con, directory, tmp_path = env
    _ingest(
        con,
        _csv(
            tmp_path,
            "a.csv",
            [f"host-001.example.test,{_ACT_NOW},Widget,Medium,90,FALSE"],
        ),
        _NOW,
    )
    _ingest(
        con,
        _csv(
            tmp_path,
            "b.csv",
            [f"host-001.example.test,{_ACT_NOW},Widget,,,"],
        ),
        _NOW + datetime.timedelta(days=1),
    )
    assert con.execute(
        "SELECT count(*) FROM finding_source_facts"
    ).fetchone() == (2,)
    run = evaluate_service.evaluate(
        con, directory, now=_NOW + datetime.timedelta(days=2), run_id="r1"
    ).run
    counts = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    assert (
        counts.findings,
        counts.medium_or_low,
        counts.not_breached,
        counts.long_sla,
        counts.no_source_data,
    ) == (1, 0, 0, 0, 1)


def test_a_later_scan_that_gives_new_facts_replaces_the_old_ones(env):
    con, directory, tmp_path = env
    _ingest(
        con,
        _csv(
            tmp_path,
            "a.csv",
            [f"host-001.example.test,{_ACT_NOW},Widget,Medium,90,FALSE"],
        ),
        _NOW,
    )
    _ingest(
        con,
        _csv(
            tmp_path,
            "b.csv",
            [f"host-001.example.test,{_ACT_NOW},Widget,Critical,10,TRUE"],
        ),
        _NOW + datetime.timedelta(days=1),
    )
    run = evaluate_service.evaluate(
        con, directory, now=_NOW + datetime.timedelta(days=2), run_id="r1"
    ).run
    counts = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    assert (
        counts.medium_or_low,
        counts.not_breached,
        counts.no_source_data,
    ) == (
        0,
        0,
        0,
    )


def test_a_nessus_scan_writes_no_facts_so_older_generic_facts_stay(env):
    """Known caveat (V2-D4): only generic scans write facts rows.

    A finding whose newest scan is a Nessus export (no facts at all) keeps
    the facts an earlier generic scan gave. The two sources reporting one
    finding is rare. The generic row below uses a finding ID and no product,
    so its key is the same as the Nessus plugin finding's.
    """
    con, directory, tmp_path = env
    generic = tmp_path / "g.csv"
    generic.write_text(
        "HostName,CveId,FindingId,Severity,SLA,Breached\n"
        f"host-001.example.test,{_ACT_NOW},900001,Medium,90,FALSE\n",
        encoding="utf-8",
    )
    _ingest(con, generic, _NOW)
    nessus = tmp_path / "n.csv"
    nessus.write_text(
        "Plugin ID,CVE,Risk,Host,Name\n"
        f"900001,{_ACT_NOW},High,host-001.example.test,x\n",
        encoding="utf-8",
    )
    ingest_service.ingest_file(
        con, nessus, now=_NOW + datetime.timedelta(days=1)
    )
    assert con.execute("SELECT count(*) FROM findings").fetchone() == (1,)
    assert con.execute(
        "SELECT count(*) FROM finding_source_facts"
    ).fetchone() == (1,)
    run = evaluate_service.evaluate(
        con, directory, now=_NOW + datetime.timedelta(days=2), run_id="r1"
    ).run
    counts = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    assert (counts.findings, counts.medium_or_low, counts.no_source_data) == (
        1,
        1,
        0,
    )


# --- the comparison ---------------------------------------------------------

_ROWS = [
    # ACT_NOW: medium at the source, long SLA, not breached.
    f"host-001.example.test,{_ACT_NOW},Widget,Medium,90,FALSE",
    # ACT_NOW: critical, short SLA, breached.
    f"host-002.example.test,{_ACT_NOW},Widget,Critical,30,TRUE",
    # ACT_NOW: the source said nothing.
    f"host-003.example.test,{_ACT_NOW},Widget,,,",
    # ACT_SOON: low, exactly the 60 day line, not breached.
    f"host-001.example.test,{_ACT_SOON},Gadget,Low,60,FALSE",
    # ACT_SOON: high, 59 days (one under the line), breach unknown.
    f"host-002.example.test,{_ACT_SOON},Gadget,High,59,",
    # TRACK: low, so as urgent as the source (V2B-D26).
    f"host-001.example.test,{_TRACK},Widget,Low,90,FALSE",
]


def _evaluated(env):
    con, directory, tmp_path = env
    _ingest(con, _csv(tmp_path, "r.csv", _ROWS))
    return evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="run-1"
    ).run


def test_the_comparison_counts_each_tier_exactly(env):
    con, _, _ = env
    run = _evaluated(env)
    counts = source_facts.comparison(con, run.run_id)
    assert counts[enums.PriorityTier.ACT_NOW] == source_facts.TierCounts(
        findings=3,
        cves=1,
        assets=3,
        no_source_data=1,
        medium_or_low=1,
        not_breached=1,
        long_sla=1,
        urgent_at_source=1,
        sla_breached=1,
        as_urgent=1,
    )
    assert counts[enums.PriorityTier.ACT_SOON] == source_facts.TierCounts(
        findings=2,
        cves=1,
        assets=2,
        no_source_data=0,
        medium_or_low=1,
        not_breached=1,
        long_sla=1,
        urgent_at_source=1,
        as_urgent=1,
    )
    # V2B-D26: TRACK is counted too. A source Low in TRACK is as urgent.
    assert counts[enums.PriorityTier.TRACK] == source_facts.TierCounts(
        findings=1,
        cves=1,
        assets=1,
        no_source_data=0,
        medium_or_low=1,
        not_breached=1,
        long_sla=1,
        as_urgent=1,
    )
    assert counts[enums.PriorityTier.DEFER] == source_facts.TierCounts(
        0, 0, 0, 0, 0, 0, 0
    )


def test_a_finding_with_no_source_data_is_not_counted_as_a_zero(env):
    con, directory, tmp_path = env
    # The same findings from a Nessus-style source: no facts at all.
    path = tmp_path / "n.csv"
    path.write_text(
        "Plugin ID,CVE,Risk,Host,Name\n"
        f"900001,{_ACT_NOW},High,host-001.example.test,x\n",
        encoding="utf-8",
    )
    ingest_service.ingest_file(con, path, now=_NOW)
    run = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r").run
    counts = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    assert counts.findings == 1
    assert counts.no_source_data == 1
    assert (counts.medium_or_low, counts.not_breached, counts.long_sla) == (
        0,
        0,
        0,
    )


def test_a_tier_with_no_findings_gives_zeros(env):
    con, directory, tmp_path = env
    _ingest(
        con,
        _csv(
            tmp_path,
            "t.csv",
            [f"host-001.example.test,{_TRACK},Widget,Low,90,"],
        ),
    )
    run = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r").run
    counts = source_facts.comparison(con, run.run_id)
    zero = source_facts.TierCounts(0, 0, 0, 0, 0, 0, 0)
    # The one finding is TRACK; every other tier is a true zero.
    assert counts[enums.PriorityTier.TRACK].findings == 1
    assert [
        counts[t]
        for t in (
            enums.PriorityTier.ACT_NOW,
            enums.PriorityTier.ACT_SOON,
            enums.PriorityTier.DEFER,
        )
    ] == [zero, zero, zero]


# --- the command ------------------------------------------------------------


def _run_cli(tmp_path, *args):
    return _runner.invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "priority-vs-source", *args],
    )


def test_the_command_prints_the_table_and_no_host_or_finding_id(env):
    con, _, tmp_path = env
    _evaluated(env)
    con.close()
    result = _run_cli(tmp_path)
    assert result.exit_code == 0
    # The two existing columns keep their values and widths; V2B-D26 adds
    # the TRACK and DEFER columns and the last four rows.
    expected = [
        "Priority against the source's own urgency (run run-1)",
        "",
        "                                  ACT_NOW    ACT_SOON       TRACK"
        "       DEFER",
        "Findings                                3           2           1"
        "           0",
        "CVEs                                    1           1           1"
        "           0",
        "Assets                                  3           2           1"
        "           0",
        "Medium or Low at the source             1           1           1"
        "           0",
        "Not yet past the source SLA             1           1           1"
        "           0",
        "Source SLA of 60 days or more           1           1           1"
        "           0",
        "No source data                          1           0           0"
        "           0",
        "Status: not affected                    0           0           0"
        "           0",
        "Status: will not fix                    0           0           0"
        "           0",
        "Critical or High at source              1           1           0"
        "           0",
        "Past the source SLA                     1           0           0"
        "           0",
        "As urgent as the source                 1           1           1"
        "           0",
        "Less urgent than the source             0           0           0"
        "           0",
    ]
    assert result.stdout.splitlines()[: len(expected)] == expected
    assert "'No source data'" in result.stdout
    for leak in ("example.test", "host-00", "Widget", "Gadget", "fqdn:"):
        assert leak not in result.stdout


def test_the_json_has_the_same_counts_and_no_host_or_finding_id(env):
    con, _, tmp_path = env
    _evaluated(env)
    con.close()
    result = _run_cli(tmp_path, "--format", "json")
    assert result.exit_code == 0
    document = json.loads(result.stdout)
    assert document["schema"] == "priority-vs-source/1"
    assert document["run"]["run_id"] == "run-1"
    assert "note" not in document
    assert document["long_sla_days"] == 60
    assert document["tiers"]["ACT_NOW"] == {
        "findings": 3,
        "cves": 1,
        "assets": 3,
        "no_source_data": 1,
        "medium_or_low": 1,
        "not_breached": 1,
        "long_sla": 1,
        "status_not_affected": 0,
        "status_no_fix": 0,
        "urgent_at_source": 1,
        "sla_breached": 1,
        "as_urgent": 1,
        "less_urgent": 0,
    }
    assert list(document["tiers"]) == ["ACT_NOW", "ACT_SOON", "TRACK", "DEFER"]
    for leak in ("example.test", "host-00", "Widget", "fqdn:"):
        assert leak not in result.stdout


def test_the_command_with_no_run_says_so(tmp_path):
    db.connect(tmp_path / "vr.duckdb").close()
    result = _run_cli(tmp_path)
    assert result.exit_code == 1
    assert "no evaluation run yet; run evaluate first" in result.stderr


def test_the_command_does_not_write(env):
    con, _, tmp_path = env
    _evaluated(env)
    before = con.execute("SELECT count(*) FROM finding_source_facts").fetchone()
    con.close()
    _run_cli(tmp_path)
    con = duckdb.connect(str(tmp_path / "vr.duckdb"), read_only=True)
    try:
        assert (
            con.execute("SELECT count(*) FROM finding_source_facts").fetchone()
            == before
        )
    finally:
        con.close()


# --- several rows for one finding (V2-D18) --------------------


def _tier_counts(env, rows, tier=enums.PriorityTier.ACT_NOW, name="m.csv"):
    """Ingests `rows`, evaluates, and returns the counts for one tier."""
    con, directory, tmp_path = env
    _ingest(con, _csv(tmp_path, name, rows))
    run = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id=f"run-{name}"
    ).run
    return source_facts.comparison(con, run.run_id)[tier]


def _row(severity, sla, breached, host="host-001.example.test"):
    return f"{host},{_ACT_NOW},Widget,{severity},{sla},{breached}"


def test_every_rows_facts_are_stored_in_file_order(env):
    con, _, tmp_path = env
    _ingest(
        con,
        _csv(
            tmp_path,
            "a.csv",
            [
                _row("Medium", 90, "FALSE"),
                _row("High", 30, "TRUE"),
                _row("Low", 60, "FALSE"),
            ],
        ),
    )
    assert con.execute(
        "SELECT row_number, severity, sla_days, sla_breached"
        " FROM finding_source_facts ORDER BY row_number"
    ).fetchall() == [
        (0, "medium", 90, False),
        (1, "high", 30, True),
        (2, "low", 60, False),
    ]


@pytest.mark.parametrize(
    ("rows", "medium_or_low", "not_breached", "long_sla", "no_data"),
    [
        # One urgent row means the source did rate it urgent.
        ([_row("Medium", 90, "FALSE"), _row("High", 90, "FALSE")], 0, 1, 1, 0),
        ([_row("High", 90, "FALSE"), _row("Medium", 90, "FALSE")], 0, 1, 1, 0),
        ([_row("Medium", 90, "FALSE"), _row("Low", 90, "FALSE")], 1, 1, 1, 0),
        (
            [_row("Medium", 90, "FALSE"), _row("Medium", 59, "FALSE")],
            1,
            1,
            0,
            0,
        ),
        ([_row("Medium", 90, "FALSE"), _row("Medium", 90, "TRUE")], 1, 0, 1, 0),
        # An unknown breach flag on one row is not "not breached".
        ([_row("Medium", 90, "FALSE"), _row("Medium", 90, "")], 1, 0, 1, 0),
        # A blank row beside a non-blank one adds nothing, either order.
        ([_row("Medium", 90, "FALSE"), _row("", "", "")], 1, 1, 1, 0),
        ([_row("", "", ""), _row("Medium", 90, "FALSE")], 1, 1, 1, 0),
        ([_row("High", 30, "TRUE"), _row("", "", "")], 0, 0, 0, 0),
        # Only blank rows: no source data, and one stored row.
        ([_row("", "", ""), _row("", "", "")], 0, 0, 0, 1),
    ],
)
def test_the_least_urgent_reading_of_every_row_is_used(
    env, rows, medium_or_low, not_breached, long_sla, no_data
):
    counts = _tier_counts(env, rows)
    assert counts.findings == 1
    assert (
        counts.medium_or_low,
        counts.not_breached,
        counts.long_sla,
        counts.no_source_data,
    ) == (medium_or_low, not_breached, long_sla, no_data)


def test_blank_rows_beside_a_fact_are_not_stored(env):
    con, _, tmp_path = env
    _ingest(
        con,
        _csv(tmp_path, "b.csv", [_row("", "", ""), _row("Low", 90, "FALSE")]),
    )
    assert con.execute(
        "SELECT row_number, severity FROM finding_source_facts"
    ).fetchall() == [(0, "low")]


def test_a_blank_row_written_outside_the_cli_is_still_neutral(env):
    con, directory, tmp_path = env
    _ingest(con, _csv(tmp_path, "g.csv", [_row("Medium", 90, "FALSE")]))
    finding_id, scan_id, observed = con.execute(
        "SELECT finding_id, scan_id, observed_at FROM finding_source_facts"
    ).fetchone()
    con.execute(
        "INSERT INTO finding_source_facts (finding_id, scan_id, row_number,"
        " observed_at) VALUES (?, ?, 1, ?)",
        [finding_id, scan_id, observed],
    )
    run = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="guard"
    ).run
    counts = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    assert (counts.medium_or_low, counts.not_breached, counts.long_sla) == (
        1,
        1,
        1,
    )
    assert counts.no_source_data == 0


def test_a_later_scan_replaces_all_the_rows_of_an_older_one(env):
    con, _, tmp_path = env
    _ingest(
        con,
        _csv(
            tmp_path,
            "old.csv",
            [_row("High", 30, "TRUE"), _row("High", 30, "TRUE")],
        ),
        when=_T0,
    )
    counts = _tier_counts(env, [_row("Low", 90, "FALSE")], name="new.csv")
    assert counts.medium_or_low == 1
    assert counts.not_breached == 1


def test_a_merged_finding_counts_with_the_one_it_was_merged_into(env):
    con, directory, tmp_path = env
    _ingest(
        con,
        _csv(
            tmp_path,
            "pair.csv",
            [
                _row("Low", 90, "FALSE", host="host-001.example.test"),
                _row("High", 30, "TRUE", host="host-002.example.test"),
            ],
        ),
    )
    ids = dict(
        con.execute("SELECT asset_id, finding_id FROM findings").fetchall()
    )
    survivor = ids["fqdn:host-001.example.test"]
    merged = ids["fqdn:host-002.example.test"]
    run = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="before"
    ).run
    before = source_facts.comparison(con, run.run_id)[
        enums.PriorityTier.ACT_NOW
    ]
    # Apart: the Low finding counts as medium or low, the High one does not.
    assert (before.findings, before.medium_or_low) == (2, 1)
    con.execute(
        "INSERT INTO finding_merges (finding_id, merged_into_finding_id)"
        " VALUES (?, ?)",
        [merged, survivor],
    )
    after = source_facts.comparison(con, run.run_id)[enums.PriorityTier.ACT_NOW]
    # Together every row of both is judged: one urgent row, so neither is
    # medium or low. The stored rows are untouched. The run was evaluated
    # before the merge, so it still holds both decisions; the merged-away
    # one is judged through its root, not as having no source data.
    assert (after.findings, after.no_source_data, after.medium_or_low) == (
        2,
        0,
        0,
    )
    assert con.execute(
        "SELECT count(*) FROM finding_source_facts"
    ).fetchone() == (2,)
    # Undoing the merge (delete the row, as `unmerge` does) separates them.
    con.execute("DELETE FROM finding_merges")
    again = source_facts.comparison(con, run.run_id)[enums.PriorityTier.ACT_NOW]
    assert again.medium_or_low == 1


def test_ten_thousand_rows_for_one_finding_are_stored_and_judged(env):
    # The adapter holds every row of a finding in memory.
    # Measured on 2026-12-07 (MacBook Pro, tracemalloc): the whole test,
    # with the fixture's feed sync, takes about 5 s and peaks at 36 MB of
    # Python allocations.
    rows = [_row("Medium", 90 + n % 7, "FALSE") for n in range(9_999)]
    rows.append(_row("Low", 60, "FALSE"))
    counts = _tier_counts(env, rows, name="many.csv")
    con, _, _ = env
    assert con.execute(
        "SELECT count(*), min(row_number), max(row_number)"
        " FROM finding_source_facts"
    ).fetchone() == (10_000, 0, 9_999)
    assert counts == source_facts.TierCounts(
        findings=1,
        cves=1,
        assets=1,
        no_source_data=0,
        medium_or_low=1,
        not_breached=1,
        long_sla=1,
    )


def test_an_info_row_has_source_data_but_is_not_medium_or_low(env):
    # Before the alias this row had no facts at all.
    counts = _tier_counts(env, [_row("Info", "", "")], name="info.csv")
    assert (counts.findings, counts.no_source_data, counts.medium_or_low) == (
        1,
        0,
        0,
    )


# --- the long-SLA line is an option (V2-D4) -------------------


def test_the_long_sla_line_is_an_argument_and_defaults_to_60(env):
    con, directory, tmp_path = env
    _ingest(con, _csv(tmp_path, "l.csv", [_row("High", 45, "no")]))
    run = evaluate_service.evaluate(con, directory, now=_NOW, run_id="run-l")
    tier = enums.PriorityTier.ACT_NOW
    assert source_facts.comparison(con, run.run.run_id)[tier].long_sla == 0
    assert (
        source_facts.comparison(con, run.run.run_id, long_sla_days=45)[
            tier
        ].long_sla
        == 1
    )
    assert (
        source_facts.comparison(con, run.run.run_id, long_sla_days=46)[
            tier
        ].long_sla
        == 0
    )


def test_the_command_takes_the_long_sla_line_and_says_so(env):
    con, _, tmp_path = env
    _evaluated(env)
    con.close()
    table = _run_cli(tmp_path, "--long-sla-days", "30")
    assert table.exit_code == 0
    assert "Source SLA of 30 days or more" in table.stdout
    assert "Source SLA of 60 days" not in table.stdout
    document = json.loads(
        _run_cli(tmp_path, "--long-sla-days", "30", "--format", "json").stdout
    )
    assert document["long_sla_days"] == 30


def test_a_long_sla_line_of_one_day_is_written_in_the_singular(env):
    con, _, tmp_path = env
    _evaluated(env)
    con.close()
    table = _run_cli(tmp_path, "--long-sla-days", "1")
    assert table.exit_code == 0
    assert "Source SLA of 1 day or more" in table.stdout
    assert "1 days" not in table.stdout


@pytest.mark.parametrize("value", ["0", "-5", "3651", "x"])
def test_a_long_sla_line_outside_1_to_3650_is_refused(env, value):
    con, _, tmp_path = env
    _evaluated(env)
    con.close()
    result = _run_cli(tmp_path, "--long-sla-days", value)
    assert result.exit_code == 2
    # Colour is off in every run (tests/conftest.py), so the name is whole.
    assert "'--long-sla-days'" in result.stderr


def test_the_longest_and_shortest_lines_are_accepted(env):
    con, _, tmp_path = env
    _evaluated(env)
    con.close()
    for value in ("1", "3650"):
        assert _run_cli(tmp_path, "--long-sla-days", value).exit_code == 0


@pytest.mark.parametrize("value", [0, -1, 3651])
def test_the_service_refuses_a_long_sla_line_outside_1_to_3650(env, value):
    con, _, _ = env
    with pytest.raises(errors.UserError, match="between 1 and 3650"):
        report_service.source_comparison(con, long_sla_days=value)


# --- V2B-D26: less urgent and as urgent ------------------------------------

_INTERNAL_RULES = """
environment_rules:
  - hostname_regex: "^dev-"
    environment: non-production
exposure_rules:
  - hostname_regex: "^dev-"
    exposure: internal
"""


def test_a_source_critical_that_patchtrain_defers_is_less_urgent(env):
    con, directory, tmp_path = env
    rules = tmp_path / "fleet_rules.yaml"
    rules.write_text(_INTERNAL_RULES, encoding="utf-8")
    _ingest(
        con,
        _csv(
            tmp_path,
            "d.csv",
            [
                # TRACK (internet-like, unknown environment): source Critical.
                f"web-001.example.test,{_TRACK},Widget,Critical,30,FALSE",
                # DEFER (internal, non-production): source Critical.
                f"dev-001.example.test,{_TRACK},Widget,Critical,30,FALSE",
                # DEFER: source Low, but its SLA is already past.
                f"dev-002.example.test,{_TRACK},Widget,Low,90,TRUE",
                # DEFER: source Low and within its SLA, so as urgent.
                f"dev-003.example.test,{_TRACK},Widget,Low,90,FALSE",
            ],
        ),
    )
    run = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r", fleet_rules_path=rules
    ).run
    counts = source_facts.comparison(con, run.run_id)
    track = counts[enums.PriorityTier.TRACK]
    defer = counts[enums.PriorityTier.DEFER]
    assert (track.findings, track.less_urgent, track.as_urgent) == (1, 1, 0)
    assert (
        defer.findings,
        defer.urgent_at_source,
        defer.sla_breached,
        defer.less_urgent,
        defer.as_urgent,
    ) == (3, 1, 1, 2, 1)
    # The breached Low counts as less urgent only, so the bands add up to
    # the findings (owner decision 2026-12-11).
    assert defer.less_urgent + defer.as_urgent == defer.findings
    # ACT_NOW and ACT_SOON never count less urgent.
    assert counts[enums.PriorityTier.ACT_NOW].less_urgent == 0
