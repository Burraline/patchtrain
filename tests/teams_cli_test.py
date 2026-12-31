"""`evaluate --teams`, `teams` and `export --owner` (V2-D10).

The real CLI on the acceptance fixtures. Host names appear in an export (it
is the queue file) but never in `teams` or in a warning.
"""

import csv
import io
import os
import pathlib
import re
import stat

import pytest
from typer import testing

import team_assignment_test as base
from patchtrain import cli

_RUNNER = testing.CliRunner()
_RULES = str(base.GENERIC / "fleet_rules.yaml")
_LEAKS = ("example.test", "fqdn:", "web-0", "fw-01", "srv-0", "alpha", "beta")


@pytest.fixture(name="paths")
def _paths(tmp_path):
    con, _ = base.build(tmp_path)
    con.close()  # The CLI opens the file itself.
    teams = tmp_path / "teams.yaml"
    teams.write_text(base.TEAMS, encoding="utf-8")
    return tmp_path / "vr.duckdb", teams, tmp_path


def _run(path, *args):
    return _RUNNER.invoke(
        cli.app, ["--db", str(path), *args], prog_name="patchtrain"
    )


def _evaluate(paths, *extra):
    path, _, _ = paths
    return _run(path, "evaluate", "--fleet-rules", _RULES, *extra)


def _rows(text):
    return list(csv.DictReader(io.StringIO(text)))


# --- evaluate --teams ------------------------------------------------------


def test_evaluate_without_teams_prints_no_warning(paths):
    result = _evaluate(paths)
    assert result.exit_code == 0, result.output
    assert "Warning" not in result.output


def test_evaluate_warns_with_counts_and_names_only(paths):
    result = _evaluate(paths, "--teams", str(paths[1]))
    assert result.exit_code == 0, result.output
    assert result.stderr.splitlines() == [
        "Warning: 1 finding kept with team override-team, which does not"
        " accept INSTALLED_SOFTWARE (an owner chosen in asset_overrides is not"
        " reassigned)."
    ]
    for leak in _LEAKS:
        assert leak not in result.output


def test_a_bad_teams_file_stops_the_run_before_anything_is_stored(paths):
    path, _, tmp_path = paths
    bad = tmp_path / "bad.yaml"
    bad.write_text("teams:\n  - name: .x\n    accepts: [os_package]\n")
    result = _evaluate(paths, "--teams", str(bad))
    assert result.exit_code == 1
    assert result.stderr.startswith("error: teams file is invalid")
    assert "Traceback" not in result.output
    assert _run(path, "actions").exit_code == 1  # No run was stored.


def test_an_unregistered_owner_stops_the_run_with_its_location(paths):
    path, _, tmp_path = paths
    small = tmp_path / "small.yaml"
    small.write_text(
        "teams:\n  - name: linux-platform\n    accepts: [os_package]\n"
    )
    result = _evaluate(paths, "--teams", str(small))
    assert result.exit_code == 1
    assert "asset_overrides.0.owner: owner 'override-team' is not a" in (
        result.stderr
    )
    assert "example.test" not in result.stderr
    assert _run(path, "actions").exit_code == 1


@pytest.mark.parametrize("dry_run", [[], ["--dry-run"]])
def test_an_unregistered_owner_is_found_before_findings_or_feeds(
    tmp_path, dry_run
):
    """An empty database, with no findings and no feeds, still reports it."""
    small = tmp_path / "small.yaml"
    small.write_text(
        "teams:\n  - name: linux-platform\n    accepts: [os_package]\n"
    )
    assert _run(tmp_path / "empty.duckdb", "init-db").exit_code == 0
    result = _run(
        tmp_path / "empty.duckdb",
        "evaluate",
        *dry_run,
        "--fleet-rules",
        _RULES,
        "--teams",
        str(small),
        "--format",
        "json",
    )
    assert result.exit_code == 1
    assert "asset_overrides.0.owner: owner 'override-team' is not a" in (
        result.stderr
    )
    assert '"code": "SETTINGS_INVALID"' in result.stdout


# --- teams -----------------------------------------------------------------

_NOTE = (
    "Counts only. An action is one remediation key; a finding with no known"
    " fix in an installed-software or unknown domain counts as its own action."
)
_TABLE = """\
Teams (run {run})

TEAM            DOMAIN                  ACTIONS  FINDINGS  ACT_NOW
linux-platform  OS_PACKAGE                    1         2        2
endpoint-ops    -                             0         0        0
billing-team    INSTALLED_SOFTWARE            3         3        3
override-team   INSTALLED_SOFTWARE            1         1        1
appliance-ops   APPLIANCE                     1         2        1
app-platform    APPLICATION_DEPENDENCY        1         1        0
unassigned      INSTALLED_SOFTWARE            2         2        2
unknown         UNKNOWN                       1         1        0

{note}"""


def _run_id(result):
    return re.search(r"Run (run-[0-9a-f]+)", result.stdout).group(1)


def test_the_teams_table_counts_actions_per_team_and_domain(paths):
    path, teams, _ = paths
    run = _run_id(_evaluate(paths, "--teams", str(teams)))
    result = _run(path, "teams", "--teams", str(teams))
    assert result.exit_code == 0, result.output
    assert result.stdout == _TABLE.format(run=run, note=_NOTE) + "\n"


def test_the_teams_json_has_the_same_rows_and_no_host_or_address(paths):
    path, teams, _ = paths
    _evaluate(paths, "--teams", str(teams))
    result = _run(path, "teams", "--teams", str(teams), "--format", "json")
    assert result.exit_code == 0, result.output
    import json  # pylint: disable=import-outside-toplevel

    data = json.loads(result.stdout)
    assert data["schema"] == "teams/1"
    assert data["warnings"] == []
    assert "current" not in data and "note" not in data
    assert {r["team"] for r in data["groups"]} >= {"unassigned", "unknown"}
    assert set(data["groups"][0]) == {
        "team",
        "domain",
        "actions",
        "findings",
        "act_now",
    }
    for text in (
        result.stdout,
        _run(path, "teams", "--teams", str(teams)).stdout,
    ):
        for leak in _LEAKS:
            assert leak not in text
        assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)


def test_the_teams_report_says_when_the_run_did_not_use_the_file(paths):
    path, teams, _ = paths
    _evaluate(paths)  # No teams: the run's hash is 'none'.
    result = _run(path, "teams", "--teams", str(teams))
    assert result.exit_code == 0, result.output
    assert result.stdout.rstrip().endswith(
        "The latest run did not use this teams file: run evaluate with"
        " --teams to apply it."
    )
    as_json = _run(path, "teams", "--teams", str(teams), "--format", "json")
    import json  # pylint: disable=import-outside-toplevel

    assert [w["code"] for w in json.loads(as_json.stdout)["warnings"]] == [
        "TEAMS_FILE_NOT_USED"
    ]


def test_an_owner_the_registry_does_not_know_is_counted_never_named(paths):
    path, teams, tmp_path = paths
    _evaluate(paths, "--teams", str(teams))
    small = tmp_path / "small.yaml"
    small.write_text(
        "teams:\n  - name: linux-platform\n    accepts: [os_package]\n"
    )
    result = _run(path, "teams", "--teams", str(small))
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert "(other owners)  INSTALLED_SOFTWARE" in "\n".join(lines)
    for name in (
        "billing-team",
        "override-team",
        "appliance-ops",
        "app-platform",
    ):
        assert name not in result.stdout
    # The run used a different file, and the report says so.
    assert "did not use this teams file" in result.stdout


def test_the_teams_command_is_read_only_and_needs_a_file_and_a_run(paths):
    path, teams, _ = paths
    before = path.read_bytes()
    assert _run(path, "teams", "--teams", str(teams)).exit_code == 1  # No run.
    assert _run(path, "teams").exit_code == 2  # --teams is required.
    _evaluate(paths, "--teams", str(teams))
    after_evaluate = path.read_bytes()
    _run(path, "teams", "--teams", str(teams))
    assert path.read_bytes() == after_evaluate
    assert before != after_evaluate


# --- export --owner --------------------------------------------------------


def _export(paths, *args):
    path, _, _ = paths
    return _run(path, "export", *args)


def test_export_owner_writes_only_that_teams_findings(paths):
    _, teams, tmp_path = paths
    _evaluate(paths, "--teams", str(teams))
    out = tmp_path / "linux.csv"
    result = _export(
        paths,
        "--owner",
        "linux-platform",
        "--teams",
        str(teams),
        "--output",
        str(out),
    )
    assert result.exit_code == 0, result.output
    assert result.stdout == f"Wrote 2 findings to {out}.\n"
    rows = _rows(out.read_text(encoding="utf-8"))
    assert {r["asset"] for r in rows} == {
        "fqdn:srv-01.example.test",
        "fqdn:srv-02.example.test",
    }
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600


@pytest.mark.parametrize(
    "owner, count",
    [
        ("unassigned", 2),
        ("unknown", 1),
        ("billing-team", 3),
        ("endpoint-ops", 0),
    ],
)
def test_export_owner_counts_for_the_reserved_owners_too(paths, owner, count):
    _, teams, tmp_path = paths
    _evaluate(paths, "--teams", str(teams))
    out = tmp_path / "x.csv"
    result = _export(
        paths, "--owner", owner, "--teams", str(teams), "--output", str(out)
    )
    assert result.exit_code == 0, result.output
    assert len(_rows(out.read_text(encoding="utf-8"))) == count


def test_export_owner_with_a_queue_filters_both(paths):
    _, teams, tmp_path = paths
    _evaluate(paths, "--teams", str(teams))
    out = tmp_path / "q.csv"
    result = _export(
        paths,
        "--owner",
        "billing-team",
        "--queue",
        "TRIAGE_REVIEW",
        "--teams",
        str(teams),
        "--output",
        str(out),
    )
    assert result.exit_code == 0, result.output
    assert len(_rows(out.read_text(encoding="utf-8"))) == 3
    other = tmp_path / "o.csv"
    result = _export(
        paths,
        "--owner",
        "billing-team",
        "--queue",
        "SUPPRESSED",
        "--teams",
        str(teams),
        "--output",
        str(other),
    )
    assert result.stdout == f"Wrote 0 findings to {other}.\n"


def test_export_owner_without_a_teams_file_is_only_a_filter(paths):
    _, teams, tmp_path = paths
    _evaluate(paths, "--teams", str(teams))
    out = tmp_path / "f.csv"
    result = _export(paths, "--owner", "anything", "--output", str(out))
    assert result.exit_code == 0, result.output
    assert not _rows(out.read_text(encoding="utf-8"))


def test_an_unregistered_name_is_refused_and_not_repeated(paths):
    _, teams, tmp_path = paths
    _evaluate(paths, "--teams", str(teams))
    result = _export(
        paths,
        "--owner",
        "ghost-team",
        "--teams",
        str(teams),
        "--output",
        str(tmp_path / "g.csv"),
    )
    assert result.exit_code == 1
    assert result.stderr == "error: no registered team has that name\n"
    assert not (tmp_path / "g.csv").exists()


@pytest.mark.parametrize("owner", ["", "   ", "x" * 129, "a\nb", "a\x1b[31mb"])
def test_an_unsafe_owner_is_refused(paths, owner):
    _, _, tmp_path = paths
    result = _export(
        paths, "--owner", owner, "--output", str(tmp_path / "u.csv")
    )
    assert result.exit_code == 2
    assert result.stderr == (
        "error: --owner must be plain text of at most 128 characters\n"
        "hint: see patchtrain export --help\n"
    )


def test_without_owner_the_queue_and_output_are_still_required(paths):
    result = _export(paths, "--queue", "TRIAGE_REVIEW")
    assert result.exit_code == 2
    result = _export(paths)
    assert result.exit_code == 2


def test_the_old_export_still_works(paths):
    _, teams, tmp_path = paths
    _evaluate(paths, "--teams", str(teams))
    out = tmp_path / "queue.csv"
    result = _export(paths, "--queue", "TRIAGE_REVIEW", "--output", str(out))
    assert result.exit_code == 0, result.output
    assert len(_rows(out.read_text(encoding="utf-8"))) == 12


# --- the configured folder follows the export's file rules -----------------


def _teams_with_folder(tmp_path, folder):
    teams = tmp_path / "teams2.yaml"
    teams.write_text(
        base.TEAMS.replace(
            "  - name: linux-platform\n    accepts: [os_package]\n",
            "  - name: linux-platform\n    accepts: [os_package]\n"
            f"    output_dir: {folder}\n",
        ),
        encoding="utf-8",
    )
    return teams


def test_the_team_folder_is_used_when_there_is_no_output(paths):
    _, _, tmp_path = paths
    folder = tmp_path / "exports"
    folder.mkdir()
    teams = _teams_with_folder(tmp_path, folder)
    _evaluate(paths, "--teams", str(teams))
    result = _export(paths, "--owner", "linux-platform", "--teams", str(teams))
    assert result.exit_code == 0, result.output
    written = folder / "linux-platform-all.csv"
    assert result.stdout == f"Wrote 2 findings to {written}.\n"
    assert stat.S_IMODE(os.stat(written).st_mode) == 0o600
    result = _export(
        paths,
        "--owner",
        "linux-platform",
        "--queue",
        "TRIAGE_REVIEW",
        "--teams",
        str(teams),
    )
    assert (folder / "linux-platform-triage_review.csv").exists()


def test_the_team_file_is_never_replaced_without_force(paths):
    _, _, tmp_path = paths
    folder = tmp_path / "exports"
    folder.mkdir()
    teams = _teams_with_folder(tmp_path, folder)
    _evaluate(paths, "--teams", str(teams))
    args = ("--owner", "linux-platform", "--teams", str(teams))
    assert _export(paths, *args).exit_code == 0
    again = _export(paths, *args)
    assert again.exit_code == 1
    assert again.stderr == (
        "error: the output file already exists; use --force to replace it\n"
    )
    assert _export(paths, *args, "--force").exit_code == 0


@pytest.mark.parametrize(
    "setup, message",
    [
        ("missing", "the team's output folder does not exist"),
        ("file", "the team's output folder is not a folder"),
        ("link", "the team's output folder is a symbolic link"),
        (
            "parent_link",
            "a folder above the team's output folder is a symbolic link",
        ),
    ],
)
def test_a_bad_team_folder_is_refused(paths, setup, message):
    _, _, tmp_path = paths
    folder = tmp_path / "exports"
    if setup == "file":
        folder.write_text("x")
    elif setup == "link":
        real = tmp_path / "real"
        real.mkdir()
        folder.symlink_to(real, target_is_directory=True)
    elif setup == "parent_link":
        (tmp_path / "real" / "exports").mkdir(parents=True)
        (tmp_path / "above").symlink_to(
            tmp_path / "real", target_is_directory=True
        )
        folder = tmp_path / "above" / "exports"
    teams = _teams_with_folder(tmp_path, folder)
    _evaluate(paths, "--teams", str(teams))
    result = _export(paths, "--owner", "linux-platform", "--teams", str(teams))
    assert result.exit_code == 1
    assert result.stderr == f"error: {message}\n"
    assert not list(tmp_path.glob("real/**/*.csv"))


def test_a_team_with_no_folder_and_no_output_is_refused(paths):
    _, teams, _ = paths
    _evaluate(paths, "--teams", str(teams))
    result = _export(paths, "--owner", "linux-platform", "--teams", str(teams))
    assert result.exit_code == 1
    assert result.stderr == (
        "error: the team has no output_dir in teams.yaml; give --output\n"
    )
    result = _export(paths, "--owner", "unassigned", "--teams", str(teams))
    assert result.stderr == (
        "error: give --output (no team folder is configured)\n"
        "hint: see patchtrain export --help\n"
    )


def test_a_team_path_never_escapes_its_folder(paths):
    """Names are limited by the schema, so a path part cannot be built."""
    _, _, tmp_path = paths
    folder = tmp_path / "exports"
    folder.mkdir()
    teams = _teams_with_folder(tmp_path, folder)
    _evaluate(paths, "--teams", str(teams))
    _export(paths, "--owner", "linux-platform", "--teams", str(teams))
    written = sorted(p.name for p in pathlib.Path(folder).iterdir())
    assert written == ["linux-platform-all.csv"]
