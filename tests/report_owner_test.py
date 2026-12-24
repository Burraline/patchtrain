"""The report lists each finding's owner (V2-D14 answer 2).

The owner is the one frozen on the decision of the same run. It is a team
name, `unassigned` or `unknown`, never a host name or an address. Every host
is synthetic (`example.test`).
"""

import dataclasses
import json

import pytest
from team_assignment_test import TEAMS

import team_assignment_test as fixture
from patchtrain.services import report as report_service

# pylint: disable=redefined-outer-name


@pytest.fixture(name="env")
def _env(tmp_path):
    con, directory = fixture.build(tmp_path)
    yield con, directory, tmp_path
    con.close()


def _stored_owners(con):
    """The owner stored on each decision of the latest run, by finding."""
    return dict(
        con.execute(
            "SELECT finding_id::VARCHAR, evaluated_owner FROM decisions"
            " WHERE run_id = (SELECT run_id FROM evaluation_runs"
            " ORDER BY started_at DESC LIMIT 1)"
        ).fetchall()
    )


def test_the_report_owner_is_the_one_stored_on_the_decision(env):
    con = env[0]
    fixture._evaluate(env, "r1", TEAMS)  # pylint: disable=protected-access
    stored = _stored_owners(con)
    data = report_service.stored_report(con)
    shown = {str(row.finding_id): row.owner for row in data.rows}
    assert shown == stored
    # Teams, the `unassigned` bucket and the unplaced finding's `unknown`.
    assert sorted(shown.values()) == sorted(
        ["billing-team"] * 3
        + ["unassigned"] * 2
        + ["appliance-ops"] * 2
        + ["linux-platform"] * 2
        + ["override-team", "app-platform", "unknown"]
    )


def test_the_json_and_the_table_show_the_same_owner(env):
    con = env[0]
    fixture._evaluate(env, "r1", TEAMS)  # pylint: disable=protected-access
    data = report_service.stored_report(con)
    stored = _stored_owners(con)
    document = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )
    assert {f["finding_id"]: f["owner"] for f in document["findings"]} == stored
    table = report_service.render(data, report_service.ReportFormat.TABLE)
    lines = table.splitlines()
    start, stop = lines[0].index("OWNER"), lines[0].index("SLA DUE")
    assert lines[0].split()[lines[0].split().index("OWNER") - 1] == "QUEUE"
    cells = [line[start:stop].strip() for line in lines[1 : len(data.rows) + 1]]
    assert sorted(cells) == sorted(stored.values())


def test_a_row_with_no_owner_reads_as_unknown(env):
    con = env[0]
    fixture._evaluate(env, "r1", TEAMS)  # pylint: disable=protected-access
    data = report_service.stored_report(con)
    blank = [dataclasses.replace(row, owner="") for row in data.rows]
    shown = report_service.ReportData(data.run, blank, data.stored)
    document = json.loads(
        report_service.render(shown, report_service.ReportFormat.JSON)
    )
    assert {f["owner"] for f in document["findings"]} == {"unknown"}


def test_a_hostile_owner_is_cleaned_in_the_table(env):
    con = env[0]
    fixture._evaluate(env, "r1", TEAMS)  # pylint: disable=protected-access
    data = report_service.stored_report(con)
    hostile = [
        dataclasses.replace(row, owner="\x1b[31m" + "x" * 60)
        for row in data.rows[:1]
    ]
    shown = report_service.ReportData(data.run, hostile, data.stored)
    table = report_service.render(shown, report_service.ReportFormat.TABLE)
    assert "\x1b" not in table
    assert "?[31m" + "x" * 18 + "…" in table  # Cut to 24 characters.


def test_the_owner_is_never_an_asset(env):
    con = env[0]
    fixture._evaluate(env, "r1", TEAMS)  # pylint: disable=protected-access
    data = report_service.stored_report(con)
    assert all(row.owner != row.asset_id for row in data.rows)
    assert all("." not in row.owner for row in data.rows)


_LONG_IMAGE = "image:registry.example.test/team/payments/ledger-api"


def test_a_long_asset_is_cut_in_the_middle_and_keeps_its_end():
    # The end of `image:NAME:TAG` tells two tags apart.
    shown = report_service.clean_middle(f"{_LONG_IMAGE}:1.4.2", 36)
    assert len(shown) == 36
    assert shown == "image:regis…ayments/ledger-api:1.4.2"
    assert shown != report_service.clean_middle(f"{_LONG_IMAGE}:1.4.3", 36)


def test_a_short_value_is_not_cut_in_the_middle():
    assert report_service.clean_middle("image:app:1", 36) == "image:app:1"
    exact = "x" * 36
    assert report_service.clean_middle(exact, 36) == exact


def test_the_middle_cut_cleans_control_characters_first():
    shown = report_service.clean_middle("\x1b[31m" + "x" * 60 + ":1.4.2", 36)
    assert "\x1b" not in shown
    assert len(shown) == 36
    assert shown.endswith(":1.4.2")


def test_two_tags_of_one_long_image_show_both_tags_in_the_table(env):
    con = env[0]
    fixture._evaluate(env, "r1", TEAMS)  # pylint: disable=protected-access
    data = report_service.stored_report(con)
    rows = [
        dataclasses.replace(
            data.rows[0], asset_id=f"{_LONG_IMAGE}:{tag}", asset_name=""
        )
        for tag in ("1.4.2", "1.4.3")
    ]
    shown = report_service.ReportData(data.run, rows, data.stored)
    table = report_service.render(shown, report_service.ReportFormat.TABLE)
    assert "ledger-api:1.4.2" in table
    assert "ledger-api:1.4.3" in table
    assert "image:regis…" in table
