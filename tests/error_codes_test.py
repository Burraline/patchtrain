"""Tests for error codes, exit codes and the error document (OS-D5, OS-D6)."""

import ast
import json
import pathlib
import re

import jsonschema
import pytest
import referencing
import typer.main
from typer.testing import CliRunner

from patchtrain import cli
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules
from patchtrain.services import teams as teams_service

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_SCHEMA = json.loads(
    (
        _ROOT / "src/patchtrain/schemas/patchtrain-output-1.schema.json"
    ).read_text(encoding="utf-8")
)
_COMMAND = typer.main.get_command(cli.app)
_ERROR_1 = jsonschema.Draft202012Validator(
    json.loads(
        (_ROOT / "src/patchtrain/schemas/error-1.schema.json").read_text(
            encoding="utf-8"
        )
    ),
    registry=referencing.Registry().with_resource(
        _SCHEMA["$id"], referencing.Resource.from_contents(_SCHEMA)
    ),
)


def test_every_code_is_upper_case_words_joined_by_underscores():
    pattern = re.compile(_SCHEMA["$defs"]["code"]["pattern"])
    assert all(pattern.fullmatch(code) for code in errors.CODES)
    assert all(meaning.endswith(".") for meaning in errors.CODES.values())


def test_the_shared_schema_lists_every_code():
    assert _SCHEMA["$defs"]["known_codes"]["enum"] == list(errors.CODES)


def test_the_guide_lists_every_code_with_its_meaning():
    guide = (_ROOT / "docs/guide/output.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| `([A-Z_0-9]+)` \| (.+) \|$", guide, re.MULTILINE)
    assert rows == list(errors.CODES.items())


def _user_error_calls():
    for path in sorted((_ROOT / "src/patchtrain").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "UserError"
            ):
                yield path.name, node


def test_every_user_error_in_the_code_names_a_known_code():
    calls = list(_user_error_calls())
    assert len(calls) > 50
    for name, node in calls:
        codes = [k.value for k in node.keywords if k.arg == "code"]
        assert len(codes) == 1, f"{name}:{node.lineno}"
        assert isinstance(codes[0], ast.Constant), f"{name}:{node.lineno}"
        assert codes[0].value in errors.CODES, f"{name}:{node.lineno}"


@pytest.mark.parametrize(
    ("error_type", "code"),
    [
        (errors.UsageError, "USAGE_ERROR"),
        (fleet_rules.FleetRulesError, "SETTINGS_INVALID"),
        (teams_service.TeamsError, "SETTINGS_INVALID"),
        (feed_service.MissingSnapshotError, "FEED_MISSING"),
        (evaluate_service.NothingToEvaluateError, "NO_FINDINGS"),
    ],
)
def test_each_error_type_has_its_code(error_type, code):
    assert error_type("m").code == code


def test_a_partial_sync_is_sync_incomplete():
    assert feed_service.PartialSyncError("m", []).code == "SYNC_INCOMPLETE"


def test_a_user_error_needs_a_known_code():
    with pytest.raises(ValueError, match="unknown error code None"):
        errors.UserError("m")  # pylint: disable=pointless-exception-statement
    with pytest.raises(ValueError, match="unknown error code 'NOPE'"):
        errors.UserError("m", code="NOPE")  # pylint: disable=pointless-exception-statement
    error = errors.UserError("m", code="NO_RUN", hint="run evaluate")
    assert (str(error), error.code, error.hint) == (
        "m",
        "NO_RUN",
        "run evaluate",
    )


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["report", "--format", "json"], True),
        (["report", "--format=json"], True),
        (["report", "--format", "table"], False),
        (["report"], False),
        (["report", "--format", "json", "--format", "table"], False),
        (["report", "--format", "table", "--format", "json"], True),
        (["report", "--format", "json", "--fromat", "x"], True),
        (["report", "--", "--format", "json"], False),
        (["report", "--format", "json", "--", "--format", "table"], True),
        (["sync-feeds", "--format", "json"], True),
        (["--db", "--format", "report"], False),
        (["exception", "add", "--reason", "--format", "json"], False),
        (["exception", "add", "--reason", "x", "--format", "json"], True),
        (["exception", "list", "--format=json"], True),
        (["report", "--format"], False),
        (["report", "--format", "yaml"], False),
        (["report", "--dry-run", "--format", "json"], True),
    ],
)
def test_asks_json_reads_the_raw_command_line(args, expected):
    assert cli.asks_json(_COMMAND, args) is expected


def _run(capsys, args):
    with pytest.raises(SystemExit) as stopped:
        cli.run(args)
    out, err = capsys.readouterr()
    return stopped.value.code, out, err


def test_a_wrong_command_line_asking_for_json_gets_error_1(capsys):
    code, out, err = _run(capsys, ["report", "--format", "json", "--fromat"])
    assert code == 2
    document = json.loads(out)
    _ERROR_1.validate(document)
    assert document["schema"] == "error/1"
    assert document["status"] == "error"
    assert document["run"] is None
    assert document["error"] == {
        "code": "USAGE_ERROR",
        "message": "No such option: --fromat (Possible options: --format)",
        "hint": "see patchtrain report --help",
    }
    assert "No such option: --fromat" in err


def test_a_command_with_no_format_option_still_gets_json(capsys):
    code, out, err = _run(capsys, ["init-db", "--format", "json"])
    assert code == 2
    assert json.loads(out)["error"]["message"] == "No such option: --format"
    assert "Usage:" in err


def test_a_wrong_command_line_without_json_gets_text_only(capsys):
    code, out, err = _run(capsys, ["report", "--fromat", "json"])
    assert (code, out) == (2, "")
    assert "No such option: --fromat" in err


def test_a_bad_format_value_gets_text_only(capsys):
    code, out, err = _run(capsys, ["report", "--format", "yaml"])
    assert (code, out) == (2, "")
    assert "'yaml' is not one of 'table', 'json'" in err


def test_help_and_version_exit_0(capsys):
    assert _run(capsys, ["--help"])[0] == 0
    code, out, _ = _run(capsys, ["version"])
    assert code == 0
    assert out.strip()


def test_an_unexpected_failure_is_internal_error(capsys, monkeypatch):
    def broken(*_args):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli.report_service, "actions_report", broken)
    monkeypatch.setattr(cli.database, "connection", _FakeConnection)
    code, out, err = _run(capsys, ["actions", "--format", "json"])
    assert code == 1
    document = json.loads(out)
    _ERROR_1.validate(document)
    assert document["schema"] == "error/1"
    assert document["error"] == {
        "code": "INTERNAL_ERROR",
        "message": "an unexpected error stopped the command",
        "hint": "the traceback is on standard error",
    }
    assert "RuntimeError: boom" in err
    assert "boom" not in out


def test_an_unexpected_failure_without_json_gives_the_traceback_only(
    capsys, monkeypatch
):
    def broken(*_args):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli.report_service, "actions_report", broken)
    monkeypatch.setattr(cli.database, "connection", _FakeConnection)
    code, out, err = _run(capsys, ["actions"])
    assert (code, out) == (1, "")
    assert "RuntimeError: boom" in err


class _FakeConnection:
    """Stands in for `database.connection` so no file is opened."""

    def __init__(self, *_args, **_kwargs):
        pass

    def __enter__(self):
        return None

    def __exit__(self, *_exc):
        return False


def _db(tmp_path):
    path = tmp_path / "patchtrain.duckdb"
    assert (
        CliRunner().invoke(cli.app, ["--db", str(path), "init-db"]).exit_code
        == 0
    )
    return path


def test_a_failure_with_json_prints_the_command_document(tmp_path):
    path = _db(tmp_path)
    ran = CliRunner().invoke(
        cli.app, ["--db", str(path), "actions", "--format", "json"]
    )
    assert ran.exit_code == 1
    document = json.loads(ran.stdout)
    assert document["schema"] == "actions/1"
    assert document["error"] == {
        "code": "NO_RUN",
        "message": "no evaluation run yet; run evaluate first",
        "hint": None,
    }
    assert ran.stderr == "error: no evaluation run yet; run evaluate first\n"


@pytest.mark.parametrize(
    ("args", "schema"),
    [
        (["report", "--format", "json"], "report/1"),
        (["priority-vs-source", "--format", "json"], "priority-vs-source/1"),
    ],
)
def test_each_command_names_its_document(tmp_path, args, schema):
    ran = CliRunner().invoke(cli.app, ["--db", str(_db(tmp_path)), *args])
    assert ran.exit_code == 1
    assert json.loads(ran.stdout)["schema"] == schema


def test_a_failure_without_json_prints_text_only(tmp_path):
    ran = CliRunner().invoke(cli.app, ["--db", str(_db(tmp_path)), "actions"])
    assert (ran.exit_code, ran.stdout) == (1, "")
    assert ran.stderr == "error: no evaluation run yet; run evaluate first\n"


def test_a_value_a_command_checks_itself_exits_2(tmp_path):
    ran = CliRunner().invoke(
        cli.app,
        ["--db", str(_db(tmp_path)), "snapshots", "prune", "--keep", "0"],
        prog_name="patchtrain",
    )
    assert (ran.exit_code, ran.stdout) == (2, "")
    assert ran.stderr == (
        "error: --keep must be between 1 and 1000\n"
        "hint: see patchtrain snapshots prune --help\n"
    )


def test_a_checked_value_with_json_gives_error_1(tmp_path):
    ran = CliRunner().invoke(
        cli.app,
        [
            "--db",
            str(_db(tmp_path)),
            "coverage-review",
            "--stale-days",
            "0",
            "--format",
            "json",
        ],
    )
    assert ran.exit_code == 2
    document = json.loads(ran.stdout)
    assert document["schema"] == "error/1"
    assert document["error"]["code"] == "USAGE_ERROR"


def test_a_checked_value_with_json_gives_the_help_hint(tmp_path):
    ran = CliRunner().invoke(
        cli.app,
        [
            "--db",
            str(_db(tmp_path)),
            "coverage-review",
            "--stale-days",
            "0",
            "--format",
            "json",
        ],
        prog_name="patchtrain",
    )
    document = json.loads(ran.stdout)
    assert ran.exit_code == 2
    assert document["error"]["hint"] == "see patchtrain coverage-review --help"
    assert ran.stderr.splitlines()[-1] == (
        "hint: see patchtrain coverage-review --help"
    )


def test_error_1_allows_only_the_usage_and_internal_codes():
    document = json.loads(
        (_ROOT / "src/patchtrain/schemas/samples/error-1.json").read_text(
            encoding="utf-8"
        )
    )
    document["error"]["code"] = "NO_RUN"
    with pytest.raises(jsonschema.ValidationError):
        _ERROR_1.validate(document)
