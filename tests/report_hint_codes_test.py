"""Codes beside the report's command-line advice (spec row OS-D38)."""

import json
import pathlib

import pytest
from java_runtime_test import _env  # pylint: disable=unused-import
from java_runtime_test import _evaluate
from java_runtime_test import _ingest
from java_runtime_test import _NOW
from run_documents_test import _check

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import parent_bump
from patchtrain.policy import upgrade_plan
from patchtrain.services import errors
from patchtrain.services import report as report_service

_SCHEMAS = pathlib.Path(__file__).parents[1] / "src" / "patchtrain" / "schemas"
_OSV = [
    r for r in enums.LifecycleReason if r.name.startswith("OSV_NOT_DOWNLOADED_")
]


def _schema(name):
    return json.loads((_SCHEMAS / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("reason", _OSV, ids=lambda r: r.name)
def test_each_osv_reason_has_the_osv_code(reason):
    assert upgrade_plan.lifecycle_hint(reason.value) == (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    )
    assert upgrade_plan.target_hint(reason.value) == (
        "OSV_ECOSYSTEM_NOT_SYNCED"
    )


def test_the_red_hat_lookup_reason_has_its_code():
    assert upgrade_plan.lifecycle_hint("Red Hat lookup not enabled") == (
        "REDHAT_LOOKUP_NOT_ENABLED"
    )


@pytest.mark.parametrize(
    "reason",
    [
        "the parent's dependencies are not in the registry snapshot; run"
        " sync-feeds",
        "the parent's releases are not in the registry snapshot; run"
        " sync-feeds --registry",
    ],
)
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
        # Only the exact Red Hat reason, not a longer text that starts so.
        "Red Hat lookup not enabled yet",
    ],
)
def test_a_reason_with_no_advice_has_no_code(reason):
    assert upgrade_plan.lifecycle_hint(reason) is None
    assert upgrade_plan.bump_hint(reason) is None


def test_every_lifecycle_reason_naming_a_command_has_a_code():
    advice = [
        r.value
        for r in enums.LifecycleReason
        if "sync-feeds" in r.value or "--" in r.value
    ]

    assert advice and all(upgrade_plan.lifecycle_hint(a) for a in advice)


def test_every_registry_bump_reason_is_listed():
    assert parent_bump.NOT_SYNCED_REASONS == (
        parent_bump.NO_DEPENDENCIES,
        parent_bump.NO_RELEASES,
    )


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
