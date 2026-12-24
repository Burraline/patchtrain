"""Tests for SARIF logs from code scanners (spec v0.4 V4-D46 to V4-D48)."""

# pylint: disable=missing-function-docstring

import datetime
import io
import json

import pytest
from typer.testing import CliRunner

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.ingest import common
from patchtrain.ingest import sarif
from patchtrain.ingest import scanners
from patchtrain.policy import priority
from patchtrain.services import errors
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db
from patchtrain.store import repository

_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=datetime.UTC)
_LATER = _NOW + datetime.timedelta(hours=1)
_REPO = "https://git.example.test/demo/app"
_ASSET = "repo:https://git.example.test/demo/app"
_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _rule(rule_id, score=None, tags=("security",), level=None):
    properties = {"tags": list(tags)}
    if score is not None:
        properties["security-severity"] = score
    rule = {
        "id": rule_id,
        "shortDescription": {"text": f"Rule {rule_id}"},
        "properties": properties,
    }
    if level:
        rule["defaultConfiguration"] = {"level": level}
    return rule


def _result(rule_id, line=1, level=None, prints=None, **extra):
    result = {
        "ruleId": rule_id,
        "message": {"text": f"problem from {rule_id}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "src/app.py"},
                    "region": {"startLine": line},
                }
            }
        ],
    }
    if level:
        result["level"] = level
    if prints:
        result["partialFingerprints"] = prints
    result.update(extra)
    return result


def _log(results, rules=None, tool="ExampleScan", repo=_REPO, runs=None):
    run = {
        "tool": {"driver": {"name": tool, "rules": rules or []}},
        "results": results,
    }
    if repo:
        run["versionControlProvenance"] = [{"repositoryUri": repo}]
    return {"$schema": _SCHEMA, "version": "2.1.0", "runs": runs or [run]}


def _parse(log, **kwargs):
    data = json.dumps(log).encode()
    return sarif.parse(io.BytesIO(data), observed_at=_NOW, **kwargs)


# --- reading -----------------------------------------------------------------


def test_security_results_become_code_findings_on_the_repository():
    rules = [_rule("py/sql", "8.8"), _rule("py/style", tags=("style",))]
    parsed = _parse(
        _log(
            [
                _result("py/sql", line=12, level="error", prints={"h": "1"}),
                _result("py/style"),
            ],
            rules,
        )
    )
    assert [a.asset_id for a in parsed.assets] == [_ASSET]
    assert parsed.assets[0].asset_type == enums.AssetType.REPO
    assert parsed.scan_policy_name == "ExampleScan"
    assert (parsed.refused_rows, parsed.skipped_results) == (0, 1)
    (finding,) = parsed.findings
    assert finding.advisory_id == "examplescan/py/sql"
    assert finding.raw_plugin_id == "py/sql"
    assert finding.cvss_score == 8.8
    assert finding.package_name is None and finding.cve_id is None
    assert finding.package_key.startswith("fingerprint:")
    assert finding.title == "problem from py/sql (src/app.py:12)"
    assert finding.source_facts.severity == enums.SourceSeverity.HIGH


def test_a_fingerprint_keeps_the_finding_when_the_code_moves():
    rules = [_rule("py/sql", "8.8")]
    first = _parse(_log([_result("py/sql", 12, prints={"h": "1"})], rules))
    moved = _parse(_log([_result("py/sql", 40, prints={"h": "1"})], rules))
    assert first.findings[0].natural_key == moved.findings[0].natural_key
    plain = _parse(_log([_result("py/sql", 12)], rules))
    other_line = _parse(_log([_result("py/sql", 13)], rules))
    assert plain.findings[0].package_key.startswith("location:")
    assert plain.findings[0].natural_key != other_line.findings[0].natural_key


@pytest.mark.parametrize(
    ("result", "rule", "level"),
    [
        ({"level": "note"}, {}, enums.SourceSeverity.LOW),
        ({}, {"level": "error"}, enums.SourceSeverity.HIGH),
        ({}, {}, enums.SourceSeverity.MEDIUM),
    ],
)
def test_the_level_comes_from_the_result_then_the_rule(result, rule, level):
    parsed = _parse(_log([_result("r1", **result)], [_rule("r1", **rule)]))
    assert parsed.findings[0].source_facts.severity == level


def test_suppressed_absent_none_and_non_security_results_are_skipped():
    rules = [_rule("r1", "5.0"), _rule("lint", tags=())]
    parsed = _parse(
        _log(
            [
                _result("r1", suppressions=[{"kind": "inSource"}]),
                _result("r1", 2, baselineState="absent"),
                _result("r1", 3, level="none"),
                _result("lint", 4),
                _result("r1", 5, suppressions=[{"status": "rejected"}]),
            ],
            rules,
        )
    )
    assert parsed.skipped_results == 4
    assert [f.title for f in parsed.findings] == [
        "problem from r1 (src/app.py:5)"
    ]


def test_a_tag_or_score_on_the_result_makes_it_security():
    parsed = _parse(
        _log(
            [
                _result("x", properties={"security-severity": "9.1"}),
                _result("y", 2, properties={"tags": ["Security"]}),
            ]
        )
    )
    assert [f.cvss_score for f in parsed.findings] == [9.1, None]


def test_the_rule_is_found_by_index_and_by_reference():
    rules = [_rule("a", "4.0"), _rule("b", "7.0")]
    by_index = {"ruleIndex": 1, "message": {"text": "m"}}
    by_ref = {"rule": {"id": "a"}, "message": {"text": "m"}}
    parsed = _parse(_log([by_index, by_ref], rules))
    assert [f.raw_plugin_id for f in parsed.findings] == ["b", "a"]


@pytest.mark.parametrize(
    "bad",
    [
        _result("bad id"),
        _result("r1", level="loud"),
        _result("r1", properties={"security-severity": "11"}),
        _result("r1", properties={"security-severity": "NaN"}),
        _result("r1", prints={"h": 5}),
        "not an object",
    ],
)
def test_an_unreadable_result_is_refused_and_counted(bad):
    parsed = _parse(_log([bad, _result("r1", 9)], [_rule("r1", "5.0")]))
    assert parsed.refused_rows == 1
    assert len(parsed.findings) == 1


def test_a_rule_that_cannot_be_read_refuses_its_results():
    parsed = _parse(_log([_result("r1")], [_rule("r1", "high")]))
    assert (parsed.refused_rows, parsed.findings) == (1, ())


def test_text_is_cut_to_printable_characters():
    result = _result("r1")
    result["message"]["text"] = "line\x1b[31m one\n\ttwo" + "x" * 900
    parsed = _parse(_log([result], [_rule("r1", "5.0")]))
    title = parsed.findings[0].title
    assert title.startswith("line [31m one two")
    assert len(title) <= 500 and "\x1b" not in title


@pytest.mark.parametrize(
    ("log", "message"),
    [
        ({"version": "2.0.0", "runs": []}, "not a SARIF 2.1.0 log"),
        ({"version": "2.1.0", "runs": {}}, "not a list of objects"),
        ({"version": "2.1.0", "runs": []}, "has no runs"),
        (_log([], repo=None), "names no repository"),
        (_log([], repo="relative/path"), "the repository:"),
        (
            _log(
                [],
                runs=[_log([])["runs"][0], _log([], tool="Other")["runs"][0]],
            ),
            "more than one tool",
        ),
        (
            _log(
                [],
                runs=[
                    _log([])["runs"][0],
                    _log([], repo="https://git.example.test/other")["runs"][0],
                ],
            ),
            "more than one repository",
        ),
    ],
)
def test_logs_that_cannot_be_one_repository_are_refused(log, message):
    with pytest.raises(common.ScanParseError, match=message) as caught:
        _parse(log)
    assert "example.test" not in str(caught.value)


def test_the_asset_option_names_a_repository_the_log_does_not():
    parsed = _parse(_log([], repo=None), asset="/srv/example/app")
    assert parsed.assets[0].asset_id == "repo:/srv/example/app"
    named = _parse(_log([]), asset="/srv/example/app")
    assert named.assets[0].asset_id == _ASSET


def test_the_log_is_held_to_its_size(monkeypatch):
    monkeypatch.setattr(sarif, "MAX_JSON_BYTES", 10)
    with pytest.raises(common.ScanParseError, match="larger than the 10"):
        _parse(_log([]))


# --- detection ---------------------------------------------------------------


@pytest.mark.parametrize(
    "start",
    [
        b'{"$schema": "https://json.schemastore.org/sarif-2.1.0.json"}',
        b'{"runs": [], "version": "2.1.0"}',
    ],
)
def test_auto_detection_reads_a_sarif_log(tmp_path, start):
    path = tmp_path / "log.json"
    path.write_bytes(start)
    seen = scanners.sniff(path)
    choice = scanners.choose(seen, scanners.AUTO, False)
    assert (choice.adapter.name, choice.how) == ("sarif", "detected")


def test_a_trivy_report_is_not_sarif(tmp_path):
    path = tmp_path / "t.json"
    path.write_bytes(
        b'{"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "y"}'
    )
    assert not scanners.sniff(path).sarif


# --- priority ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "level", "tier", "rule"),
    [
        (9.0, None, enums.PriorityTier.ACT_NOW, 17),
        (8.9, enums.SourceSeverity.LOW, enums.PriorityTier.ACT_SOON, 18),
        (7.0, None, enums.PriorityTier.ACT_SOON, 18),
        (4.0, None, enums.PriorityTier.TRACK, 19),
        (3.9, enums.SourceSeverity.HIGH, enums.PriorityTier.DEFER, 20),
        (0.0, None, enums.PriorityTier.DEFER, 20),
        (None, enums.SourceSeverity.HIGH, enums.PriorityTier.ACT_SOON, 21),
        (None, enums.SourceSeverity.MEDIUM, enums.PriorityTier.TRACK, 22),
        (None, None, enums.PriorityTier.TRACK, 22),
        (None, enums.SourceSeverity.LOW, enums.PriorityTier.DEFER, 23),
    ],
)
def test_the_code_table(score, level, tier, rule):
    outcome = priority.classify_code(score, level)
    assert (outcome.tier, outcome.rule, outcome.held) == (tier, rule, False)
    assert priority.describe_rule(rule).startswith("Code: ")


# --- end to end --------------------------------------------------------------


def _write(tmp_path, name, log):
    path = tmp_path / name
    path.write_text(json.dumps(log))
    return path


def _open(con):
    return {
        f.finding.raw_plugin_id
        for f in repository.latest_findings(con)
        if f.finding.asset_id == _ASSET
    }


def test_a_later_log_from_the_same_tool_closes_what_it_no_longer_has(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    rules = [_rule("r1", "5.0"), _rule("r2", "9.5")]
    first = _write(
        tmp_path, "a.sarif", _log([_result("r1"), _result("r2", 2)], rules)
    )
    ingest_service.ingest_file(con, first, now=_NOW)
    assert _open(con) == {"r1", "r2"}
    other = _write(
        tmp_path,
        "b.sarif",
        _log([_result("r9", 3)], [_rule("r9", "5")], tool="Other"),
    )
    ingest_service.ingest_file(con, other, now=_NOW)
    assert _open(con) == {"r1", "r2", "r9"}
    later = _write(tmp_path, "c.sarif", _log([_result("r1")], rules))
    done = ingest_service.ingest_file(con, later, now=_LATER)
    assert done.history.fixed == 1
    assert _open(con) == {"r1", "r9"}


def test_the_asset_option_is_refused_for_other_formats(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    path = tmp_path / "x.csv"
    path.write_text("plugin_id,host\n1,h\n")
    with pytest.raises(errors.UserError, match="--asset applies to SARIF"):
        ingest_service.ingest_file(con, path, now=_NOW, asset="/srv/a")


def test_the_cli_says_what_it_read_and_skipped(tmp_path):
    path = _write(
        tmp_path,
        "log.sarif",
        _log(
            [_result("r1"), _result("lint", 2), _result("bad id")],
            [_rule("r1", "5"), _rule("lint", tags=())],
        ),
    )
    run = CliRunner().invoke(
        cli.app, ["--db", str(tmp_path / "t.duckdb"), "ingest", str(path)]
    )
    assert run.exit_code == 0, run.output
    lines = run.stdout.splitlines()
    assert lines[0].endswith("(log.sarif): 1 artifact, 1 findings.")
    assert lines[1] == "Read with the SARIF adapter (detected)."
    assert (
        "1 result skipped: only security results are read (a rule with a"
        " security-severity or a security tag), and not suppressed ones."
    ) in lines
    assert (
        "1 result refused: each needs a readable rule ID, level,"
        " security-severity and fingerprints."
    ) in lines


# --- with the other scanners, and evaluated --------------------------------

# pylint: disable=wrong-import-position,wrong-import-order
from java_runtime_test import _env  # noqa: E402 pylint: disable=unused-import
from java_runtime_test import _evaluate  # noqa: E402
from java_runtime_test import _ingest  # noqa: E402
from java_runtime_test import _REPO as _TRIVY_REPO  # noqa: E402


def test_code_and_package_scans_of_one_repo_leave_each_other_open(
    env, tmp_path
):
    con, directory, folder, report = env
    _ingest(con, report)
    rules = [_rule("r1", "9.5"), _rule("r2", tags=("security",))]
    log = _log(
        [_result("r1"), _result("r2", 2, level="note")], rules, repo=None
    )
    path = _write(tmp_path, "a.sarif", log)
    ingest_service.ingest_file(con, path, now=_NOW, asset=_TRIVY_REPO)
    # A new Trivy report with no findings does not close the code findings,
    # and the code log did not close the package finding.
    data = json.loads(report.read_text())
    data["Results"][0]["Vulnerabilities"] = []
    empty = folder / "empty.json"
    empty.write_text(json.dumps(data))
    stored = {f.finding.advisory_id for f in repository.latest_findings(con)}
    assert stored == {"CVE-2099-71001", "examplescan/r1", "examplescan/r2"}
    ingest_service.ingest_file(
        con, empty, now=_LATER, scanner="trivy", complete=True
    )
    stored = {f.finding.advisory_id for f in repository.latest_findings(con)}
    assert stored == {"examplescan/r1", "examplescan/r2"}
    result = _evaluate(con, directory)
    decided = {
        d.priority_rule: (
            d.priority_tier,
            d.lifecycle_state,
            d.primary_queue,
            d.remediation_domain,
        )
        for d in result.decisions
    }
    assert decided == {
        17: (
            enums.PriorityTier.ACT_NOW,
            enums.LifecycleState.PATCH_AVAILABLE,
            enums.PrimaryQueue.PATCH,
            enums.RemediationDomain.APPLICATION_CODE,
        ),
        23: (
            enums.PriorityTier.DEFER,
            enums.LifecycleState.PATCH_AVAILABLE,
            enums.PrimaryQueue.DEFERRED,
            enums.RemediationDomain.APPLICATION_CODE,
        ),
    }
    rationale = next(
        d.rationale for d in result.decisions if d.priority_rule == 17
    )
    assert rationale == (
        "rule 17: Code: security-severity >= 9.0; action ACT_NOW x"
        " PATCH_AVAILABLE -> PATCH; lifecycle PATCH_AVAILABLE: code finding:"
        " fixed by a change to the code"
    )


# --- what a later log may close --------------------------------------------


def _codeql(found, category=None, **run_fields):
    log = _log(found, [_rule("js1", "5"), _rule("js2", "5"), _rule("py1", "5")])
    run = log["runs"][0]
    run["tool"]["driver"]["name"] = "CodeQL"
    if category is not None:
        run["automationDetails"] = {"id": category}
    run.update(run_fields)
    return log


def _first_codeql(tmp_path, category="/language:javascript/"):
    con = db.connect(tmp_path / "t.duckdb")
    first = _codeql([_result("js1"), _result("js2", 2)], category)
    ingest_service.ingest_file(
        con, _write(tmp_path, "a.sarif", first), now=_NOW
    )
    assert _open(con) == {"js1", "js2"}
    return con


def _again(con, tmp_path, log):
    path = _write(tmp_path, "b.sarif", log)
    return ingest_service.ingest_file(con, path, now=_LATER)


@pytest.mark.parametrize("first", ["/language:javascript/", None])
def test_a_log_of_another_category_closes_nothing(tmp_path, first):
    con = _first_codeql(tmp_path, first)
    done = _again(con, tmp_path, _codeql([_result("py1")], "/language:python/"))
    assert (done.history.fixed, done.history.needs_review) == (0, 0)
    assert _open(con) == {"js1", "js2", "py1"}


def test_the_same_category_with_a_new_run_id_still_closes(tmp_path):
    con = _first_codeql(tmp_path, "nightly/2099-02-01")
    done = _again(
        con, tmp_path, _codeql([_result("js1")], "nightly/2099-02-02")
    )
    assert done.history.fixed == 1
    assert _open(con) == {"js1"}


@pytest.mark.parametrize(
    "fields",
    [
        {"invocations": [{"executionSuccessful": False}], "results": []},
        {"results": None},
        {},
    ],
    ids=["failed-run", "null-results", "absent-results"],
)
def test_a_log_that_proves_nothing_closes_nothing(tmp_path, fields):
    con = _first_codeql(tmp_path)
    log = _codeql([], "/language:javascript/", **fields)
    if not fields:
        del log["runs"][0]["results"]
    done = _again(con, tmp_path, log)
    assert (done.history.fixed, done.history.needs_review) == (0, 2)
    assert _open(con) == {"js1", "js2"}
    reasons = con.execute(
        "SELECT DISTINCT reason FROM finding_history WHERE status = ?",
        [enums.FindingStatus.NEEDS_REVIEW.value],
    ).fetchall()
    assert reasons == [(enums.ClosureBlock.INCOMPLETE_RUN.value,)]


def test_a_successful_run_with_an_empty_list_closes(tmp_path):
    con = _first_codeql(tmp_path)
    log = _codeql(
        [],
        "/language:javascript/",
        invocations=[{"executionSuccessful": True}],
    )
    assert _again(con, tmp_path, log).history.fixed == 2
    assert _open(con) == set()


def test_the_category_is_part_of_the_policy_name():
    parsed = _parse(_codeql([], "/language:python/"))
    assert parsed.scan_policy_name == "CodeQL /language:python/"
    assert _parse(_codeql([], "run-42")).scan_policy_name == "CodeQL"
    assert _parse(_codeql([])).scan_policy_name == "CodeQL"


@pytest.mark.parametrize(
    ("runs", "message"),
    [
        (["/language:python/", "/language:go/"], "more than one category"),
        ([7], "automationDetails.id cannot be read"),
        (["bad\x1bid/"], "automationDetails.id cannot be read"),
    ],
)
def test_categories_that_cannot_be_one_are_refused(runs, message):
    log = _codeql([])
    log["runs"] = [
        {**log["runs"][0], "automationDetails": {"id": category}}
        for category in runs
    ]
    with pytest.raises(common.ScanParseError, match=message):
        _parse(log)
