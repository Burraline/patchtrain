"""Codes beside the report's command-line advice (spec row OS-D38)."""

import ast
import json
import pathlib
import types

import pytest
from java_runtime_test import _env  # pylint: disable=unused-import
from java_runtime_test import _evaluate
from java_runtime_test import _ingest
from java_runtime_test import _NOW
from run_documents_test import _check

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.policy import parent_bump
from patchtrain.policy import upgrade_plan
from patchtrain.services import errors
from patchtrain.services import report as report_service

_SRC = pathlib.Path(__file__).parents[1] / "src" / "patchtrain"
_SCHEMAS = _SRC / "schemas"

# The advice texts, as their producers write them. Codes for stored runs
# are read from this text, so a reworded text keeps its old wording here
# (and in the code that reads it) beside the new one.
_LIFECYCLE_ADVICE = {
    "Red Hat lookup not enabled": "REDHAT_LOOKUP_NOT_ENABLED",
    "OSV data for pypi not downloaded (sync-feeds --osv pypi)": (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    ),
    "OSV data for npm not downloaded (sync-feeds --osv npm)": (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    ),
    "OSV data for maven not downloaded (sync-feeds --osv maven)": (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    ),
    "OSV data for go not downloaded (sync-feeds --osv go)": (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    ),
    "OSV data for cargo not downloaded (sync-feeds --osv cargo)": (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    ),
    "OSV data for rubygems not downloaded (sync-feeds --osv rubygems)": (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    ),
}
_BUMP_ADVICE = (
    "the parent's dependencies are not in the registry snapshot; run"
    " sync-feeds",
    "the parent's releases are not in the registry snapshot; run"
    " sync-feeds --registry",
    "the parent is not in the registry snapshot; run sync-feeds",
    "the parent is not in the registry snapshot; run sync-feeds --registry",
)
# The modules that write a report's lifecycle, target and bump reasons.
_PRODUCERS = (
    "domain/enums.py",
    "policy/lifecycle.py",
    "policy/osv.py",
    "policy/parent_bump.py",
    "services/evaluate.py",
)


def _schema(name):
    return json.loads((_SCHEMAS / name).read_text(encoding="utf-8"))


def _advice_literals(path):
    """Every string in a module that names sync-feeds, docstrings aside."""
    tree = ast.parse((_SRC / path).read_text(encoding="utf-8"))
    bare = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
    }
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in bare
        and "sync-feeds" in node.value
    }


def test_every_advice_text_in_the_producers_is_listed():
    found = set().union(*(_advice_literals(p) for p in _PRODUCERS))

    assert found == {*_LIFECYCLE_ADVICE, *_BUMP_ADVICE} - {
        "Red Hat lookup not enabled"
    }


def test_the_listed_lifecycle_texts_are_the_reasons_written_today():
    written = {r.value for r in enums.LifecycleReason}

    assert set(_LIFECYCLE_ADVICE) <= written
    assert {
        r for r in written if upgrade_plan.lifecycle_hint(r) is not None
    } == set(_LIFECYCLE_ADVICE)


@pytest.mark.parametrize("reason", sorted(_LIFECYCLE_ADVICE))
def test_each_lifecycle_advice_text_has_its_code(reason):
    assert upgrade_plan.lifecycle_hint(reason) == _LIFECYCLE_ADVICE[reason]


@pytest.mark.parametrize(
    "reason", sorted(r for r, c in _LIFECYCLE_ADVICE.items() if "OSV" in c)
)
def test_each_osv_target_text_has_the_osv_code(reason):
    assert upgrade_plan.target_hint(reason) == "OSV_ECOSYSTEM_NOT_SYNCED"
    assert upgrade_plan.target_hint(f"{reason}; warning: x") == (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    )


@pytest.mark.parametrize(
    "notes",
    [
        {"approximate": True},
        {"assumed_epoch": "0"},
        {"assumed_epoch": "1", "approximate": True},
        {"fixed_version": "1.2-3"},
        {"via_source": "openssl"},
        {"vex_note": "VEX statement read and not applied"},
    ],
    ids="-".join,
)
def test_the_red_hat_code_survives_the_notes_after_the_reason(notes):
    result = lifecycle.Result(
        enums.LifecycleState.UNKNOWN,
        enums.LifecycleReason.LOOKUP_OFF,
        **notes,
    )
    row = types.SimpleNamespace(rationale=f"rule 9 -> x; {result.describe()}")

    reason = report_service.lifecycle_reason(row)

    assert reason.startswith("Red Hat lookup not enabled")
    assert reason != "Red Hat lookup not enabled"
    assert upgrade_plan.lifecycle_hint(reason) == "REDHAT_LOOKUP_NOT_ENABLED"


def test_the_listed_bump_texts_are_the_reasons_written_today():
    assert parent_bump.NOT_SYNCED_REASONS == _BUMP_ADVICE


@pytest.mark.parametrize("reason", _BUMP_ADVICE)
def test_each_registry_bump_reason_has_its_code(reason):
    bump = records.ParentBump("express", "4.17.1", None, reason)

    assert upgrade_plan.bump_json(bump) == {
        "parent": "express",
        "installed": "4.17.1",
        "version": None,
        "reason": reason,
        "hint_code": "REGISTRY_NOT_SYNCED",
    }


@pytest.mark.parametrize(
    "reason",
    [
        None,
        "",
        "Red Hat has no record",
        "not an RPM package finding",
        "a version could not be read",
        # A longer reason that only starts with the Red Hat words.
        "Red Hat lookup not enabled yet",
    ],
)
def test_a_reason_with_no_advice_has_no_code(reason):
    assert upgrade_plan.lifecycle_hint(reason) is None
    assert upgrade_plan.bump_hint(reason) is None


def test_the_report_codes_are_known_codes():
    known = _schema("patchtrain-output-1.schema.json")["$defs"]["known_codes"][
        "enum"
    ]

    assert upgrade_plan.REPORT_HINT_CODES == (
        "OSV_ECOSYSTEM_NOT_SYNCED",
        "REDHAT_LOOKUP_NOT_ENABLED",
        "REGISTRY_NOT_SYNCED",
    )
    for code in upgrade_plan.REPORT_HINT_CODES:
        assert code in errors.CODES
        assert code in known


def test_the_report_schema_lists_the_same_codes():
    body = _schema("report-1.schema.json")["$defs"]["body"]
    finding = body["properties"]["findings"]["items"]["properties"]
    expected = [*upgrade_plan.REPORT_HINT_CODES, None]

    assert finding["lifecycle_hint_code"]["enum"] == expected
    assert finding["package_target_hint_code"]["enum"] == expected
    assert finding["parent_bumps"]["items"]["properties"]["hint_code"][
        "enum"
    ] == ["REGISTRY_NOT_SYNCED", None]
    assert finding["ecosystem"]["enum"] == [
        *(e.value for e in enums.PackageEcosystem),
        None,
    ]


def test_a_stored_report_gives_the_osv_code_and_the_ecosystem(env):
    con, directory, _, report = env
    _ingest(con, report)
    _evaluate(con, directory)

    document = json.loads(
        report_service.render(
            report_service.stored_report(con),
            report_service.ReportFormat.JSON,
            now=_NOW,
        )
    )
    findings = document["findings"]
    coded = [
        f
        for f in findings
        if f["package_target_hint_code"] == "OSV_ECOSYSTEM_NOT_SYNCED"
    ]

    assert coded
    assert {f["ecosystem"] for f in coded} == {"maven"}
    assert all(
        "OSV data for maven not downloaded" in f["package_target_reason"]
        for f in coded
    )
    assert {f["lifecycle_hint_code"] for f in findings} <= {
        None,
        "OSV_ECOSYSTEM_NOT_SYNCED",
    }
    _check(document, "report-1.schema.json")


def test_a_dry_run_report_gives_the_same_codes_and_ecosystem(env):
    con, directory, _, report = env
    _ingest(con, report)
    _evaluate(con, directory)
    stored = json.loads(
        report_service.render(
            report_service.stored_report(con),
            report_service.ReportFormat.JSON,
            now=_NOW,
        )
    )

    dry = json.loads(
        report_service.render(
            report_service.dry_run_report(con, directory, now=_NOW),
            report_service.ReportFormat.JSON,
            now=_NOW,
        )
    )

    fields = ("ecosystem", "lifecycle_hint_code", "package_target_hint_code")
    assert sorted(
        (f["finding_id"], *(f[k] for k in fields)) for f in dry["findings"]
    ) == sorted(
        (f["finding_id"], *(f[k] for k in fields)) for f in stored["findings"]
    )
