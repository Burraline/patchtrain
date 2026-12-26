"""The `ingest/1` and `evaluation/1` documents (OS-D4, OS-D11, OS-D12).

Every file is a synthetic fixture (`example.test`) and no network is used.
"""

import datetime
import json
import pathlib
import types

import feed_fakes
import duckdb
import jsonschema
import pytest
import referencing
from typer import testing

from patchtrain import cli
from patchtrain.domain import records
from patchtrain.feeds import errors as feed_errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import output
from patchtrain.services import run_documents

_FIXTURES = pathlib.Path(__file__).parent / "fixtures"
_SCHEMAS = (
    pathlib.Path(__file__).resolve().parents[1] / "src/patchtrain/schemas"
)
_RHEL = str(_FIXTURES / "trivy" / "image_rhel9.json")
_ALPINE = str(_FIXTURES / "trivy" / "image_alpine.json")
_IMAGE = "image:registry.example.test/team/app:1.4.2"
_NOW = datetime.datetime(2099, 1, 2, 3, 4, 5, 678, tzinfo=datetime.UTC)
_runner = testing.CliRunner()

# Two rules for one image: its npm packages go to app-team, the rest to
# platform-team. The domain and ecosystem owners are not reached.
_RULES = """\
defaults:
  exposure: internal
  environment: production
asset_ownership_rules:
  - name: App dependencies
    match_application: registry.example.test/team/app
    domains: [application_dependency]
    owner: app-team
  - name: App image
    match_application: registry.example.test/team/app
    owner: platform-team
domain_owners:
  application_dependency: python-team
ecosystem_owners:
  rpm: linux-team
"""


def _schema(name):
    return json.loads((_SCHEMAS / name).read_text(encoding="utf-8"))


_REGISTRY = referencing.Registry().with_resources(
    (schema["$id"], referencing.Resource.from_contents(schema))
    for schema in map(
        _schema,
        (
            "patchtrain-output-1.schema.json",
            "ingest-1.schema.json",
            "evaluation-1.schema.json",
            "error-1.schema.json",
            "report-1.schema.json",
            "actions-1.schema.json",
            "teams-1.schema.json",
            "priority-vs-source-1.schema.json",
            "exceptions-1.schema.json",
            "coverage-review-1.schema.json",
            "context-coverage-1.schema.json",
            "assets-1.schema.json",
            "upgrade-plan-3.schema.json",
            "change-1.schema.json",
            "feeds-1.schema.json",
        ),
    )
)


_SAMPLES = [
    "ingest-1",
    "evaluation-1",
    "error-1",
    "report-1",
    "actions-1",
    "teams-1",
    "priority-vs-source-1",
    "exceptions-1",
    "coverage-review-1",
    "context-coverage-1",
    "assets-1",
    "upgrade-plan-3",
    "change-1",
    "feeds-1",
]


def _check(document, name):
    jsonschema.Draft202012Validator(_schema(name), registry=_REGISTRY).validate(
        document
    )


@pytest.fixture(name="db")
def _db(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: _NOW)
    ids = iter(f"run-{n}" for n in range(1, 10))
    monkeypatch.setattr(evaluate_service, "new_run_id", lambda: next(ids))
    fetcher = feed_fakes.Fetcher()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)
    path = tmp_path / "sg.duckdb"
    (tmp_path / "rules.yaml").write_text(_RULES, encoding="utf-8")
    assert _go(path, "sync-feeds").exit_code == 0
    return path


def _go(path, *args):
    return _runner.invoke(cli.app, ["--db", str(path), *args])


def _json(path, *args, exit_code=0):
    result = _go(path, *args, "--format", "json")
    assert result.exit_code == exit_code, result.stderr
    return json.loads(result.stdout), result.stderr


def _rules(path):
    return ["--fleet-rules", str(path.parent / "rules.yaml")]


def _asset(exposure="unknown", environment="unknown", owner="unknown"):
    return {
        "asset_id": _IMAGE,
        "name": _IMAGE,
        "type": "container",
        "exposure": exposure,
        "environment": environment,
        "owner": owner,
    }


def test_ingest_json_prints_the_document_and_the_text_on_stderr(db):
    document, stderr = _json(db, "ingest", _RHEL)
    _check(document, "ingest-1.schema.json")
    scan_id = document.pop("scan_id")
    assert scan_id.startswith("scan-")
    assert document == {
        "schema": "ingest/1",
        "standard": "patchtrain-output/1",
        "core_version": document["core_version"],
        "generated_at": "2099-01-02T03:04:05Z",
        "status": "ok",
        "warnings": [],
        "error": None,
        "run": None,
        "source_format": "trivy_json",
        "adapter": "trivy",
        "already_ingested": False,
        "vex": None,
        "assets": [_asset()],
        "counts": {
            "assets": 1,
            "findings": 5,
            "new": 5,
            "open": 5,
            "reopened": 0,
            "closed": 0,
            "held_for_review": 0,
            "held_as_filtered": 0,
            "closed_by_complete": 0,
            "refused": 0,
            "skipped_informational": 0,
            "skipped_results": 0,
            "unmapped_findings": 0,
            "graphless_results": 1,
            "unreadable_graphs": 0,
            "suffix_hosts": 0,
            "unscoped_instances": 0,
            "os_conflicts": 0,
            "application_conflicts": 0,
            "digest_only_images": 0,
            "linked_images": 0,
            "image_links": 0,
            "merged_assets": 0,
        },
    }
    assert f"Ingested {scan_id} (image_rhel9.json)" in stderr


def test_ingest_without_json_prints_text_on_stdout(db):
    result = _go(db, "ingest", _RHEL)
    assert result.exit_code == 0
    assert result.stdout.startswith("Ingested scan-")
    assert "{" not in result.stdout


def test_a_file_ingested_again_has_no_new_findings(db):
    first, _ = _json(db, "ingest", _RHEL)
    again, _ = _json(db, "ingest", _RHEL)
    _check(again, "ingest-1.schema.json")
    assert again["scan_id"] == first["scan_id"]
    assert again["already_ingested"] is True
    assert again["counts"]["new"] == 0


def test_an_ingested_asset_carries_the_latest_run_context(db):
    _go(db, "ingest", _RHEL)
    _json(db, "evaluate", *_rules(db))
    again, _ = _json(db, "ingest", _RHEL)
    assert again["assets"] == [
        _asset("internal", "production", "platform-team")
    ]


def test_a_failed_ingest_prints_the_ingest_error_document(db, tmp_path):
    missing = tmp_path / "nothing.json"
    document, stderr = _json(db, "ingest", str(missing), exit_code=1)
    _check(document, "ingest-1.schema.json")
    assert document["schema"] == "ingest/1"
    assert document["status"] == "error"
    assert document["error"]["code"] == "FILE_UNREADABLE"
    assert "scan_id" not in document
    assert stderr.startswith("error: ")


def test_the_first_evaluation_lists_no_changes(db):
    _go(db, "ingest", _RHEL)
    document, stderr = _json(db, "evaluate", *_rules(db))
    _check(document, "evaluation-1.schema.json")
    assert document["run"] == {
        "run_id": "run-1",
        "rule_version": document["run"]["rule_version"],
        "started_at": "2099-01-02T03:04:05Z",
    }
    assert document["previous_run_id"] is None
    assert document["dry_run"] is False
    assert document["changes"] == []
    counts = document["counts"]
    assert (counts["findings"], counts["assets"]) == (5, 1)
    assert sum(counts["by_tier"].values()) == 5
    assert sum(counts["by_queue"].values()) == 5
    assert list(counts["by_tier"]) == [
        "ACT_NOW",
        "ACT_SOON",
        "UNSCORED",
        "TRACK",
        "DEFER",
    ]
    assert "Run run-1" in stderr


def test_one_asset_has_findings_with_different_owners(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate")
    document, _ = _json(db, "evaluate", *_rules(db))
    owners = {
        (change["package"], change["after"]["owner"])
        for change in document["changes"]
    }
    # The npm packages match the domain-limited rule; the OS packages take
    # the rule with no domains, which is also the asset's own owner.
    assert {owner for _, owner in owners} == {"app-team", "platform-team"}
    assert all(
        change["asset"] == _asset("internal", "production", "platform-team")
        for change in document["changes"]
    )


def test_an_asset_with_only_domain_owners_has_an_unknown_owner(db):
    rules = db.parent / "domains-only.yaml"
    rules.write_text(
        "domain_owners:\n"
        "  application_dependency: python-team\n"
        "ecosystem_owners:\n"
        "  rpm: linux-team\n",
        encoding="utf-8",
    )
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate")
    document, _ = _json(db, "evaluate", "--fleet-rules", str(rules))
    assert {c["after"]["owner"] for c in document["changes"]} == {
        "linux-team",
        "python-team",
    }
    assert {c["asset"]["owner"] for c in document["changes"]} == {"unknown"}


def test_a_new_exposure_is_a_change_with_before_and_after(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate")
    document, _ = _json(db, "evaluate", *_rules(db))
    _check(document, "evaluation-1.schema.json")
    assert document["previous_run_id"] == "run-1"
    change = document["changes"][0]
    assert change["kind"] == "changed"
    assert change["before"]["exposure"] == "unknown"
    assert change["before"]["owner"] == "unknown"
    assert change["after"]["exposure"] == "internal"
    ids = [c["finding_id"] for c in document["changes"]]
    assert ids == sorted(ids)
    assert len(ids) == 5


def test_the_same_evaluation_again_lists_no_changes(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    document, _ = _json(db, "evaluate", *_rules(db))
    assert document["previous_run_id"] == "run-1"
    assert document["changes"] == []


def test_new_findings_are_new_and_have_no_before(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    _go(db, "ingest", _ALPINE)
    document, _ = _json(db, "evaluate", *_rules(db))
    kinds = {c["kind"] for c in document["changes"]}
    assert kinds == {"new"}
    assert all(c["before"] is None for c in document["changes"])
    assert {c["asset"]["asset_id"] for c in document["changes"]} == {
        "image:registry.example.test/tools/runner:3.20"
    }


def test_a_dry_run_compares_with_the_latest_run_and_has_no_run_id(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate")
    document, stderr = _json(db, "evaluate", "--dry-run", *_rules(db))
    _check(document, "evaluation-1.schema.json")
    assert document["run"]["run_id"] is None
    assert document["dry_run"] is True
    assert document["previous_run_id"] == "run-1"
    assert len(document["changes"]) == 5
    # The dry run's own context, though nothing was stored.
    assert document["changes"][0]["asset"] == _asset(
        "internal", "production", "platform-team"
    )
    assert "Dry run: nothing was written." in stderr
    again, _ = _json(db, "evaluate", "--dry-run")
    assert again["previous_run_id"] == "run-1"
    assert again["changes"] == []


def test_run_json_gives_the_evaluation_with_the_ingest_inside(db):
    document, stderr = _json(db, "run", _RHEL, *_rules(db))
    _check(document, "evaluation-1.schema.json")
    assert document["schema"] == "evaluation/1"
    assert document["run"]["run_id"] == "run-1"
    ingested = document["ingest"]
    assert ingested["counts"]["findings"] == 5
    assert ingested["assets"] == [_asset()]
    assert "schema" not in ingested
    assert stderr.index("Ingested scan-") < stderr.index("Run run-1")


def test_evaluate_with_no_findings_prints_the_error_document(db):
    document, _ = _json(db, "evaluate", exit_code=1)
    _check(document, "evaluation-1.schema.json")
    assert document["error"]["code"] == "NO_FINDINGS"
    assert document["run"] is None


@pytest.mark.parametrize("name", [n for n in _SAMPLES if n != "error-1"])
def test_the_schemas_are_valid_2020_12_schemas(name):
    jsonschema.Draft202012Validator.check_schema(_schema(f"{name}.schema.json"))


def _vex_file(directory, statements):
    path = directory / "vex.json"
    path.write_text(
        json.dumps(
            {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "@id": "https://example.test/vex/1",
                "author": "Example Security",
                "timestamp": "2099-01-15T00:00:00Z",
                "version": 1,
                "statements": statements,
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def _statement(**fields):
    return {
        "vulnerability": {"name": "CVE-2099-71001"},
        "products": [{"@id": "pkg:maven/org.example.test/lib@1.0.0"}],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
    } | fields


def test_a_vex_file_gives_ingest_1_with_a_vex_object(db):
    good = _statement()
    bare = _statement(
        vulnerability={"name": "CVE-2099-71002"}, justification=None
    )
    other = _statement(
        vulnerability={"name": "CVE-2099-71003"},
        products=[{"@id": "pkg:generic/example@1"}],
    )
    path = _vex_file(db.parent, [good, bare, other])
    document, stderr = _json(db, "ingest", path)
    _check(document, "ingest-1.schema.json")
    assert {
        key: document[key]
        for key in (
            "scan_id",
            "source_format",
            "already_ingested",
            "vex",
            "assets",
            "counts",
        )
    } == {
        "scan_id": None,
        "source_format": "openvex",
        "already_ingested": False,
        "vex": {
            "document_id": "https://example.test/vex/1",
            "author": "Example Security",
            "outcome": "added",
            "statements": 1,
            "refused": 1,
            "unmatched": 1,
        },
        "assets": [],
        "counts": None,
    }
    assert [w["code"] for w in document["warnings"]] == [
        "VEX_STATEMENTS_REFUSED",
        "VEX_PRODUCTS_UNMATCHED",
    ]
    assert "https://example.test/vex/1" in stderr
    again, _ = _json(db, "ingest", path)
    assert again["vex"]["outcome"] == "unchanged"
    assert again["already_ingested"] is True


def test_ingest_warnings_give_codes_and_counts_only():
    result = types.SimpleNamespace(
        refused_rows=2,
        history=types.SimpleNamespace(
            case_spellings=(("repo:a", "Team/App", "team/app"),),
            held_filtered=3,
        ),
    )
    assert run_documents.ingest_warnings(result) == [
        output.Notice(
            "ROWS_REFUSED", "2 rows or results of the file were refused"
        ),
        output.Notice(
            "ASSET_SPELLINGS_MERGED",
            "1 repositories were scanned under a spelling that differs only"
            " in case, and are one asset",
        ),
        output.Notice(
            "SCAN_LOOKS_FILTERED",
            "3 findings are held for review because the report looks"
            " filtered; re-ingest with --complete if it is not",
        ),
    ]


def test_a_kept_owner_its_team_does_not_accept_is_a_warning():
    result = types.SimpleNamespace(
        owner_mismatches=(("web-team", "os_package", 4),)
    )
    assert run_documents.evaluation_warnings(result) == [
        output.Notice(
            "OWNER_NOT_ACCEPTED",
            "4 findings kept with team web-team, which does not accept"
            " os_package",
        )
    ]


@pytest.mark.parametrize("name", _SAMPLES)
def test_each_shipped_sample_meets_its_schema(name):
    sample = json.loads(
        (_SCHEMAS / "samples" / f"{name}.json").read_text(encoding="utf-8")
    )
    _check(sample, f"{name}.schema.json")
    base, _, number = name.rpartition("-")
    assert sample["schema"] == f"{base}/{number}"


def test_report_json_meets_report_1(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    document, _ = _json(db, "report")
    _check(document, "report-1.schema.json")
    assert document["schema"] == "report/1"
    assert document["dry_run"] is False
    assert document["warnings"] == []
    assert {f["asset"]["asset_id"] for f in document["findings"]} == {_IMAGE}
    assert all(
        f["asset"] == _asset("internal", "production", "platform-team")
        for f in document["findings"]
    )
    # The finding's owner stays its own.
    assert {f["owner"] for f in document["findings"]} == {
        "app-team",
        "platform-team",
    }


def test_a_dry_run_report_has_no_run_id_and_its_own_context(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate")
    document, _ = _json(db, "report", "--dry-run")
    _check(document, "report-1.schema.json")
    assert document["dry_run"] is True
    assert document["run"]["run_id"] is None
    assert [w["code"] for w in document["warnings"]] == ["NO_FLEET_RULES"]


def test_report_with_no_run_prints_the_report_error_document(db):
    document, _ = _json(db, "report", exit_code=1)
    _check(document, "report-1.schema.json")
    assert document["error"]["code"] == "NO_RUN"


_TEAMS = """\
teams:
  - name: app-team
    accepts: [application_dependency]
  - name: platform-team
    accepts: [container_image, application_dependency]
  - name: python-team
    accepts: [application_dependency]
  - name: linux-team
    accepts: [container_image]
"""


@pytest.mark.parametrize(
    ("command", "name"),
    [
        (("actions",), "actions-1"),
        (("priority-vs-source",), "priority-vs-source-1"),
        (("teams", "--teams", "{teams}"), "teams-1"),
    ],
)
def test_each_run_document_meets_its_schema(db, command, name):
    teams = db.parent / "teams.yaml"
    teams.write_text(_TEAMS, encoding="utf-8")
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db), "--teams", str(teams))
    args = [a.format(teams=teams) for a in command]
    document, _ = _json(db, *args)
    _check(document, f"{name}.schema.json")
    assert document["schema"] == name.removesuffix("-1") + "/1"
    assert document["run"]["run_id"] == "run-1"
    assert document["warnings"] == []
    assert "note" not in document and "run_id" not in document


@pytest.mark.parametrize("command", ["actions", "priority-vs-source"])
def test_a_run_document_with_no_run_is_its_error_document(db, command):
    document, _ = _json(db, command, exit_code=1)
    _check(document, f"{command}-1.schema.json")
    assert document["error"]["code"] == "NO_RUN"


def test_the_exception_list_meets_exceptions_1(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    finding_id = _json(db, "report")[0]["findings"][0]["finding_id"]
    added = _go(
        db,
        "exception",
        "add",
        "finding",
        finding_id,
        "risk_accepted",
        "--reason",
        "Isolated test host.",
        "--approved-by",
        "sec-lead",
        "--expires",
        "2099-06-01",
    )
    assert added.exit_code == 0, added.output
    document, _ = _json(db, "exception", "list")
    _check(document, "exceptions-1.schema.json")
    assert document["run"] is None
    (exception,) = document["exceptions"]
    assert exception["finding_id"] == finding_id
    assert exception["exception_id"].startswith("exc-")
    assert exception["expires_at"] == "2099-06-01T00:00:00Z"
    assert exception["created_at"].endswith("Z")
    assert "id" not in exception and "finding" not in exception


def test_coverage_review_meets_coverage_review_1(db, monkeypatch):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    later = _NOW + datetime.timedelta(days=40)
    monkeypatch.setattr(cli, "_now", lambda: later)
    document, _ = _json(db, "coverage-review")
    _check(document, "coverage-review-1.schema.json")
    assert document["run"] is None
    assert document["generated_at"] == "2099-02-11T03:04:05Z"
    assert document["needs_review"] and all(
        i["asset"] == _asset("internal", "production", "platform-team")
        and i["last_observed_at"].endswith("Z")
        for i in document["needs_review"]
    )


def test_context_coverage_meets_context_coverage_1(db):
    _go(db, "ingest", _RHEL)
    document, _ = _json(db, "context-coverage", *_rules(db))
    _check(document, "context-coverage-1.schema.json")
    assert document["run"] is None
    assert document["rules_loaded"] is True
    assert document["total_assets"] == 1


def _owner_steps(document):
    return {
        (f["owner"], step["source"])
        for f in document["findings"]
        for step in f["steps"]
        if step["step"] == "owner"
    }


def test_report_1_gives_first_seen_the_control_flag_and_the_steps(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    document, _ = _json(db, "report")
    assert {f["first_seen_at"] for f in document["findings"]} == {
        "2099-01-02T03:04:05Z"
    }
    assert {
        (f["queue"], f["compensating_control_required"])
        for f in document["findings"]
    } == {
        # The matrix asks for a control while a major upgrade is planned.
        ("MODERNIZATION", True),
        ("PATCH", False),
        ("TRIAGE_REVIEW", False),
    }
    assert {
        tuple(step["step"] for step in f["steps"]) for f in document["findings"]
    } == {("lifecycle", "domain", "owner", "priority", "queue")}
    assert _owner_steps(document) == {
        ("app-team", "ownership_rule"),
        ("platform-team", "ownership_rule"),
    }


def test_a_dry_run_report_carries_the_owner_source_and_first_seen(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate")
    document, _ = _json(db, "report", "--dry-run")
    # A dry run reads no fleet rules, so no layer names an owner.
    assert _owner_steps(document) == {("unknown", "none")}
    assert {f["first_seen_at"] for f in document["findings"]} == {
        "2099-01-02T03:04:05Z"
    }


def test_a_run_stored_before_the_owner_source_reads_null(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    con = duckdb.connect(str(db))
    con.execute("UPDATE decisions SET owner_source = NULL")
    con.close()
    document, _ = _json(db, "report")
    _check(document, "report-1.schema.json")
    assert {source for _, source in _owner_steps(document)} == {None}
    assert {
        step["reason"]
        for f in document["findings"]
        for step in f["steps"]
        if step["step"] == "owner"
    } == {None}


@pytest.mark.parametrize("still", ["yes", "no", "unassessed"])
def test_report_1_takes_the_path_words_the_report_writes(still):
    sample = json.loads(
        (_SCHEMAS / "samples" / "report-1.json").read_text(encoding="utf-8")
    )
    step = records.PathStep("5", "5.3.1", still)
    sample["findings"][0]["upgrade_path"] = [
        {
            "line": step.line,
            "newest": step.newest,
            "still_vulnerable": step.still_vulnerable,
        }
    ]
    _check(sample, "report-1.schema.json")
    sample["findings"][0]["upgrade_path"][0]["still_vulnerable"] = True
    with pytest.raises(jsonschema.ValidationError):
        _check(sample, "report-1.schema.json")


# --- assets/1 (OS-D19 to OS-D22) ----------------------------------------------

_DEFAULT = {"source": "default", "rule": None, "position": None, "name": None}


def test_the_asset_list_gives_each_asset_its_context_and_counts(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    report_doc, _ = _json(db, "report")
    document, _ = _json(db, "context-coverage", "--assets", *_rules(db))
    _check(document, "assets-1.schema.json")
    assert document["schema"] == "assets/1"
    assert document["run"]["run_id"] == "run-1"
    assert document["warnings"] == []
    [entry] = document["assets"]
    assert entry["asset"] == _asset("internal", "production", "platform-team")
    assert entry["context"] == {
        "exposure": _DEFAULT,
        "environment": _DEFAULT,
        # The first rule is limited to some domains, so the asset's own
        # owner is the second (OS-D4).
        "owner": {
            "source": "rule",
            "rule": "asset_ownership_rules",
            "position": 2,
            "name": "App image",
        },
    }
    tiers = {}
    for finding in report_doc["findings"]:
        tiers[finding["tier"]] = tiers.get(finding["tier"], 0) + 1
    assert entry["open_findings"] == {
        tier: tiers.get(tier, 0)
        for tier in ("ACT_NOW", "ACT_SOON", "UNSCORED", "TRACK", "DEFER")
    }
    assert entry["last_scan"]["scan_id"] == report_doc["run"]["scan_ids"][0]


def test_rules_unlike_the_runs_give_a_warning(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    other = db.parent / "other.yaml"
    other.write_text(
        "exposure_rules:\n"
        "  - hostname_regex: '^nothing$'\n"
        "    exposure: internal\n"
        "  - application: registry.example.test/team/app\n"
        "    exposure: internet\n",
        encoding="utf-8",
    )
    document, _ = _json(
        db, "context-coverage", "--assets", "--fleet-rules", str(other)
    )
    _check(document, "assets-1.schema.json")
    assert [w["code"] for w in document["warnings"]] == [
        "RULES_DIFFER_FROM_RUN"
    ]
    [entry] = document["assets"]
    assert entry["asset"] == _asset("internet", "unknown", "unknown")
    assert entry["context"]["exposure"] == {
        "source": "rule",
        "rule": "exposure_rules",
        "position": 2,
        "name": None,
    }
    assert entry["context"]["environment"]["source"] == "none"
    assert entry["context"]["owner"]["source"] == "none"


def test_with_no_run_and_no_rules_every_count_is_zero(db):
    _go(db, "ingest", _RHEL)
    document, _ = _json(db, "context-coverage", "--assets")
    _check(document, "assets-1.schema.json")
    assert document["run"] is None
    assert [w["code"] for w in document["warnings"]] == ["NO_FLEET_RULES"]
    [entry] = document["assets"]
    assert set(entry["open_findings"].values()) == {0}
    assert entry["asset"] == _asset()


def test_the_asset_table_shows_where_each_value_came_from(db):
    _go(db, "ingest", _RHEL)
    _go(db, "evaluate", *_rules(db))
    result = _go(db, "context-coverage", "--assets", *_rules(db))
    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    assert lines[0] == "Assets: 1."
    assert lines[2].split() == [
        "ASSET",
        "TYPE",
        "EXPOSURE",
        "ENVIRONMENT",
        "OWNER",
        "ACT_NOW",
        "ACT_SOON",
        "UNSCORED",
        "TRACK",
        "DEFER",
        "LAST",
        "SCAN",
    ]
    assert "internal (default)" in lines[3]
    assert "production (default)" in lines[3]
    assert "platform-team (rule 2)" in lines[3]


def test_a_bad_rules_file_gives_the_assets_error_document(db):
    bad = db.parent / "bad.yaml"
    bad.write_text("exposure_rules: 7\n", encoding="utf-8")
    document, _ = _json(
        db,
        "context-coverage",
        "--assets",
        "--fleet-rules",
        str(bad),
        exit_code=1,
    )
    _check(document, "assets-1.schema.json")
    assert document["schema"] == "assets/1"
    assert document["status"] == "error"
    assert document["error"]["code"] == "SETTINGS_INVALID"


def test_a_long_environment_keeps_the_asset_table_aligned(db):
    rules = db.parent / "long.yaml"
    rules.write_text(
        "defaults:\n"
        "  exposure: internal\n"
        "environment_rules:\n"
        "  - hostname_regex: '^nothing$'\n"
        "    environment: production\n"
        "  - application: registry.example.test/team/app\n"
        "    environment: non-production\n",
        encoding="utf-8",
    )
    _go(db, "ingest", _RHEL)
    result = _go(
        db, "context-coverage", "--assets", "--fleet-rules", str(rules)
    )
    header, row = result.stdout.splitlines()[2:4]
    assert "non-production (rule 2)" in row
    # Each column starts where its heading does.
    assert row.index("non-production (rule 2)") == header.index("ENVIRONMENT")
    assert row.index("unknown") == header.index("OWNER")
    assert row.index("2099-01-02T03:04:05Z") == header.index("LAST SCAN")


# --- change/1 (OS-D24) ---------------------------------------------------


def check_change(document):
    """Checks a `change/1` document against its schema."""
    _check(document, "change-1.schema.json")


def _finding_id(path):
    con = duckdb.connect(str(path), read_only=True)
    try:
        return str(
            con.execute(
                "SELECT finding_id FROM findings ORDER BY finding_id LIMIT 1"
            ).fetchone()[0]
        )
    finally:
        con.close()


def _start(schema):
    return {
        "schema": schema,
        "standard": "patchtrain-output/1",
        "generated_at": "2099-01-02T03:04:05Z",
        "status": "ok",
        "warnings": [],
        "error": None,
        "run": None,
    }


def test_close_json_prints_change_1(db):
    _go(db, "ingest", _RHEL)
    finding = _finding_id(db)
    document, _ = _json(
        db, "close", finding, "--reason", "  decommissioned  ", "--actor", "kim"
    )
    check_change(document)
    document.pop("core_version")
    assert document == _start("change/1") | {
        "action": "close",
        "dry_run": False,
        "changed": [{"kind": "finding", "id": finding}],
        "actor": "kim",
        "reason": "decommissioned",
        "changed_at": "2099-01-02T03:04:05Z",
    }


def test_a_failed_close_prints_the_change_1_error_document(db):
    document, _ = _json(
        db,
        "close",
        "00000000-0000-0000-0000-000000000000",
        "--reason",
        "x",
        "--actor",
        "kim",
        exit_code=1,
    )
    check_change(document)
    assert (document["schema"], document["status"]) == ("change/1", "error")
    assert document["error"]["code"] == "FINDING_NOT_FOUND"


def test_close_without_format_still_prints_text(db):
    _go(db, "ingest", _RHEL)
    finding = _finding_id(db)
    result = _go(db, "close", finding, "--reason", "x", "--actor", "kim")
    assert result.stdout == f"Closed {finding}.\n"


def test_exception_add_and_revoke_print_change_1_with_the_exception(db):
    _go(db, "ingest", _RHEL)
    finding = _finding_id(db)
    added, _ = _json(
        db,
        "exception",
        "add",
        "finding",
        finding,
        "false_positive",
        "--reason",
        "not shipped",
        "--approved-by",
        "lee",
    )
    check_change(added)
    exception_id = added["exception"]["exception_id"]
    assert added["changed"] == [{"kind": "exception", "id": exception_id}]
    assert (added["action"], added["actor"], added["reason"]) == (
        "exception_add",
        "lee",
        "not shipped",
    )
    assert added["exception"] | {"exception_id": "x"} == {
        "exception_id": "x",
        "status": "active",
        "type": "false_positive",
        "scope": "finding",
        "finding_id": finding,
        "advisory": None,
        "package": None,
        "target": None,
        "approved_by": "lee",
        "reason": "not shipped",
        "created_at": "2099-01-02T03:04:05Z",
        "expires_at": None,
        "revoked_at": None,
    }
    revoked, _ = _json(
        db,
        "exception",
        "revoke",
        exception_id,
        "--reason",
        "shipped after all",
        "--revoked-by",
        "kim",
    )
    check_change(revoked)
    assert (revoked["action"], revoked["actor"], revoked["reason"]) == (
        "exception_revoke",
        "kim",
        "shipped after all",
    )
    # The exception keeps its own approver and reason; the revoke's are
    # the document's actor and reason.
    assert revoked["exception"] == added["exception"] | {
        "status": "revoked",
        "revoked_at": "2099-01-02T03:04:05Z",
    }
    listed, _ = _json(db, "exception", "list")
    assert listed["exceptions"] == [revoked["exception"]]


def test_a_second_revoke_prints_the_change_1_error_document(db):
    _go(db, "ingest", _RHEL)
    added, _ = _json(
        db,
        "exception",
        "add",
        "finding",
        _finding_id(db),
        "false_positive",
        "--reason",
        "x",
    )
    exception_id = added["exception"]["exception_id"]
    _go(db, "exception", "revoke", exception_id, "--reason", "y")
    document, _ = _json(
        db, "exception", "revoke", exception_id, "--reason", "y", exit_code=1
    )
    check_change(document)
    assert document["error"]["code"] == "EXCEPTION_ALREADY_REVOKED"


def test_change_1_needs_the_action_s_own_fields():
    sample = json.loads(
        (_SCHEMAS / "samples" / "change-1.json").read_text(encoding="utf-8")
    )
    check_change(sample)
    for action in ("exception_add", "unmerge", "snapshots_prune"):
        with pytest.raises(jsonschema.ValidationError):
            check_change(sample | {"action": action})
    with pytest.raises(jsonschema.ValidationError):
        check_change(sample | {"actor": None})
    with pytest.raises(jsonschema.ValidationError):
        check_change(sample | {"dry_run": True})


# --- feeds/1 (OS-D26, OS-D27) --------------------------------------------


def _feeds(document):
    return {entry["feed"]: entry for entry in document["feeds"]}


def test_sync_feeds_json_prints_feeds_1_after_the_sync(db):
    document, stderr = _json(db, "sync-feeds")
    _check(document, "feeds-1.schema.json")
    assert "cisa_kev:" in stderr
    feeds = _feeds(document)
    assert document["last_sync_at"] == "2099-01-02T03:04:05Z"
    assert feeds["cisa_kev"]["last_attempt"] == {
        "outcome": "ok",
        "error_code": None,
        "attempted_at": "2099-01-02T03:04:05Z",
    }
    assert feeds["cisa_kev"]["in_last_sync"] is True
    assert feeds["cisa_kev"]["latest_snapshot"]["age_hours"] == 0.0
    # Off by default: never asked for, so never tried.
    assert feeds["ubuntu_vex"] == {
        "feed": "ubuntu_vex",
        "in_last_sync": False,
        "latest_snapshot": None,
        "last_attempt": {
            "outcome": "not_tried",
            "error_code": None,
            "attempted_at": None,
        },
    }


def test_sync_feeds_list_reads_without_downloading(db, monkeypatch):
    def refuse():
        raise AssertionError("--list must not download")

    monkeypatch.setattr(feed_service, "default_fetcher", refuse)
    later = _NOW + datetime.timedelta(hours=30)
    monkeypatch.setattr(cli, "_now", lambda: later)
    document, _ = _json(db, "sync-feeds", "--list")
    _check(document, "feeds-1.schema.json")
    kev = _feeds(document)["cisa_kev"]
    assert kev["latest_snapshot"]["age_hours"] == 30.0
    assert kev["last_attempt"]["outcome"] == "ok"
    table = _go(db, "sync-feeds", "--list")
    assert table.exit_code == 0, table.output
    assert table.stdout.splitlines()[0].startswith("FEED ")
    assert any(
        line.startswith("cisa_kev ") and line.rstrip().endswith("ok")
        for line in table.stdout.splitlines()
    )


def test_a_failed_download_is_remembered_with_its_code(db, monkeypatch):
    fetcher = feed_fakes.Fetcher()
    fetcher.overrides["secdb.alpinelinux.org"] = feed_errors.FetchError(
        "connection reset"
    )
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)
    later = _NOW + datetime.timedelta(hours=1)
    monkeypatch.setattr(cli, "_now", lambda: later)
    document, _ = _json(db, "sync-feeds", exit_code=1)
    _check(document, "feeds-1.schema.json")
    assert document["status"] == "error"
    listed, _ = _json(db, "sync-feeds", "--list")
    feeds = _feeds(listed)
    assert feeds["alpine_secdb"]["last_attempt"] == {
        "outcome": "failed",
        "error_code": "FEED_SYNC_FAILED",
        "attempted_at": "2099-01-02T04:04:05Z",
    }
    assert feeds["alpine_secdb"]["in_last_sync"] is True
    assert feeds["cisa_kev"]["last_attempt"]["attempted_at"] == (
        "2099-01-02T04:04:05Z"
    )
    # Ubuntu comes after Alpine: this sync never reached it, so its row
    # is the first sync's.
    assert feeds["ubuntu_noble"]["in_last_sync"] is False
    assert feeds["ubuntu_noble"]["last_attempt"]["attempted_at"] == (
        "2099-01-02T03:04:05Z"
    )


def test_an_offline_sync_tries_nothing(db, monkeypatch):
    later = _NOW + datetime.timedelta(hours=2)
    monkeypatch.setattr(cli, "_now", lambda: later)
    document, _ = _json(db, "sync-feeds", "--offline")
    assert document["last_sync_at"] == "2099-01-02T03:04:05Z"
    assert _feeds(document)["cisa_kev"]["latest_snapshot"]["age_hours"] == 2.0


def test_a_missing_snapshot_file_offline_is_an_error_not_a_traceback(db):
    folder = db.parent / (db.name + ".snapshots") / "cisa_kev"
    (kev,) = list(folder.glob("cisa_kev-*.json"))
    kev.rename(kev.with_suffix(".moved"))
    result = _go(db, "sync-feeds", "--offline")
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert result.stderr.splitlines()[-1] == (
        f"error: snapshot file for {kev.stem} is missing"
    )
    document, _ = _json(db, "sync-feeds", "--offline", exit_code=1)
    _check(document, "feeds-1.schema.json")
    assert (document["status"], document["error"]["code"]) == (
        "error",
        "FEED_INVALID",
    )


def test_a_second_identical_exception_prints_the_change_1_error(db):
    _go(db, "ingest", _RHEL)
    args = ("exception", "add", "finding", _finding_id(db), "false_positive")
    added, _ = _json(db, *args, "--reason", "not shipped")
    document, _ = _json(db, *args, "--reason", "other", exit_code=1)
    check_change(document)
    assert (document["status"], document["error"]["code"]) == (
        "error",
        "EXCEPTION_ALREADY_ACTIVE",
    )
    first = added["exception"]["exception_id"]
    assert first in document["error"]["message"]
    text = _go(db, *args, "--reason", "other")
    assert text.exit_code == 1
    assert text.stderr.startswith(f"error: {first} is already in force")


def _run_outputs(path, tag):
    """What `report`, `actions`, `plan` and `export` print or write."""
    outputs = {}
    for command in (("report",), ("actions",)):
        result = _go(path, *command, "--format", "json")
        assert result.exit_code == 0, (command, result.stderr)
        outputs[command] = result.stdout
    for command in (("plan",), ("export", "--queue", "PATCH")):
        target = path.parent / f"{command[0]}-{tag}.out"
        result = _go(path, *command, "--output", str(target))
        assert result.exit_code == 0, (command, result.stderr)
        outputs[command] = target.read_bytes()
    return outputs


def test_keep_runs_prune_leaves_every_run_command_working(
    tmp_path, monkeypatch
):
    """Six syncs, each with new KEV data and an evaluate, then a prune."""
    clock = [_NOW]
    monkeypatch.setattr(cli, "_now", lambda: clock[0])
    fetcher = feed_fakes.Fetcher()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)
    path = tmp_path / "sg.duckdb"
    # pylint: disable-next=protected-access
    kev = json.loads(feed_fakes._read("kev_sample.json"))
    assert _go(path, "ingest", _RHEL).exit_code == 0
    for day in range(6):
        clock[0] = _NOW + datetime.timedelta(days=day)
        kev["catalogVersion"] = f"2099.01.0{day + 1}"
        fetcher.overrides["known_exploited"] = json.dumps(kev).encode()
        assert _go(path, "sync-feeds").exit_code == 0
        assert _go(path, "evaluate").exit_code == 0
    before = _run_outputs(path, "before")
    pruned, _ = _json(
        path, "snapshots", "prune", "--keep", "1", "--keep-runs", "2"
    )
    kev_feed = next(
        f for f in pruned["prune"]["feeds"] if f["feed"] == "cisa_kev"
    )
    assert (kev_feed["kept"], kev_feed["kept_for_runs"]) == (2, 1)
    assert kev_feed["removed"] == 4
    assert _run_outputs(path, "after") == before
    assert _go(path, "evaluate").exit_code == 0
    assert _go(path, "sync-feeds", "--offline").exit_code == 0
