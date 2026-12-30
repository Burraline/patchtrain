"""`report --limit` and `--after`: report/1 in parts (OS-D37).

Synthetic rows and the synthetic golden scans only.
"""

import dataclasses
import datetime
import json
import uuid

import pytest
from cli_test import _env  # pylint: disable=unused-import
from cli_test import _prepare
from cli_test import _run
from run_documents_test import _check

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import ranking
from patchtrain.domain import records
from patchtrain.services import errors
from patchtrain.services import report as report_service

_NOW = datetime.datetime(2099, 1, 2, tzinfo=datetime.timezone.utc)
_TIERS = (
    enums.PriorityTier.ACT_NOW,
    enums.PriorityTier.ACT_SOON,
    enums.PriorityTier.TRACK,
)
_JSON = report_service.ReportFormat.JSON


def _row(n, tier=enums.PriorityTier.ACT_SOON):
    return records.ReportRow(
        finding_id=uuid.UUID(int=n + 1),
        priority_tier=tier,
        priority_rule=6,
        advisory_id=f"CVE-2099-{n:05d}",
        title=None,
        asset_id=f"fqdn:host-{n % 97:03d}.example.test",
        package_key="openssl",
        kev=False,
        epss=0.2,
        cvss=7.5,
        lifecycle_state=enums.LifecycleState.PATCH_AVAILABLE,
        rationale="rule 6: x; action ACT_SOON x PATCH_AVAILABLE -> PATCH",
        primary_queue=enums.PrimaryQueue.PATCH,
        remediation_domain=enums.RemediationDomain.OS_PACKAGE,
        domain_evidence="rpm package",
        owner_source=enums.OwnerSource.DOMAIN_OWNER,
    )


def _data(count, tiers=_TIERS):
    run = records.EvaluationRun("run-pages", _NOW, "0.1b", "ab" * 32, (), ())
    rows = [_row(n, tiers[n % len(tiers)]) for n in range(count)]
    return report_service.ReportData(run, rows, stored=True)


def _parts(data, limit, tier=None):
    """Every part, reading next_after until it is null."""
    found, after = [], None
    while True:
        text = report_service.render(
            data, _JSON, tier, _NOW, report_service.Page(limit, after)
        )
        document = json.loads(text)
        found.append((len(text.encode("utf-8")), document))
        after = document["page"]["next_after"]
        if after is None:
            return found


def _ids(document):
    return [f["finding_id"] for f in document["findings"]]


@pytest.mark.parametrize(
    ("count", "limit", "sizes"),
    [
        (10, 3, [3, 3, 3, 1]),
        (9, 3, [3, 3, 3]),
        (2, 5, [2]),
        (1, 1, [1]),
        (0, 4, [0]),
    ],
)
def test_the_parts_are_exactly_the_whole_report_in_its_order(
    count, limit, sizes
):
    data = _data(count)
    whole = json.loads(report_service.render(data, _JSON, None, _NOW))
    parts = [document for _, document in _parts(data, limit)]

    assert [len(p["findings"]) for p in parts] == sizes
    joined = [f for p in parts for f in p["findings"]]
    assert joined == whole["findings"]
    assert len(set(_ids(whole))) == count
    for part in parts:
        _check(part, "report-1.schema.json")
        assert part["run"] == whole["run"]
        assert part["credits"] == whole["credits"]
        assert part["runtimes"] == whole["runtimes"]
        assert part["warnings"] == whole["warnings"]
        assert part["page"]["total_findings"] == count
        assert part["page"]["limit"] == limit


def test_each_part_says_where_the_next_starts():
    parts = [document for _, document in _parts(_data(5), 2)]

    assert [p["page"] for p in parts] == [
        {
            "limit": 2,
            "after": None,
            "next_after": parts[0]["findings"][-1]["finding_id"],
            "total_findings": 5,
        },
        {
            "limit": 2,
            "after": parts[0]["findings"][-1]["finding_id"],
            "next_after": parts[1]["findings"][-1]["finding_id"],
            "total_findings": 5,
        },
        {
            "limit": 2,
            "after": parts[1]["findings"][-1]["finding_id"],
            "next_after": None,
            "total_findings": 5,
        },
    ]


def test_a_tier_is_read_in_parts_within_that_tier():
    data = _data(30)
    tier = enums.PriorityTier.TRACK
    whole = json.loads(report_service.render(data, _JSON, tier, _NOW))
    parts = [document for _, document in _parts(data, 4, tier)]

    assert [f for p in parts for f in p["findings"]] == whole["findings"]
    assert {f["tier"] for p in parts for f in p["findings"]} == {"TRACK"}
    assert parts[0]["page"]["total_findings"] == 10


def test_the_whole_report_has_a_null_page():
    document = json.loads(report_service.render(_data(3), _JSON, None, _NOW))

    assert document["page"] is None
    assert len(document["findings"]) == 3
    _check(document, "report-1.schema.json")


def test_after_the_last_finding_is_an_empty_last_part():
    data = _data(3)
    last = str(data.rows[-1].finding_id)
    document = json.loads(
        report_service.render(
            data, _JSON, None, _NOW, report_service.Page(5, last)
        )
    )

    assert document["findings"] == []
    assert document["page"]["next_after"] is None


@pytest.mark.parametrize(
    "after",
    [str(uuid.UUID(int=999)), "not-a-finding", "x\x1b[31m"],
)
def test_a_start_that_is_not_in_the_report_stops(after):
    with pytest.raises(errors.UserError) as stopped:
        report_service.render(
            _data(3), _JSON, None, _NOW, report_service.Page(2, after)
        )

    assert stopped.value.code == "PAGE_START_NOT_FOUND"
    assert "\x1b" not in str(stopped.value)


def test_a_start_from_another_tier_is_not_in_that_tier():
    data = _data(6)
    act_now = next(
        str(r.finding_id)
        for r in data.rows
        if r.priority_tier == enums.PriorityTier.ACT_NOW
    )
    with pytest.raises(errors.UserError, match="names no finding"):
        report_service.render(
            data,
            _JSON,
            enums.PriorityTier.TRACK,
            _NOW,
            report_service.Page(2, act_now),
        )


def test_over_40000_findings_in_one_tier_read_in_parts_under_64_mb():
    data = _data(41_000, (enums.PriorityTier.ACT_SOON,))
    parts = _parts(data, report_service.MAX_PAGE_LIMIT)

    assert [len(d["findings"]) for _, d in parts] == [20_000, 20_000, 1_000]
    # About 2.2 KB a finding as printed, so a full part is about 44 MB.
    assert max(size for size, _ in parts) < 48 * 1024 * 1024
    joined = [i for _, d in parts for i in _ids(d)]
    assert joined == [str(r.finding_id) for r in data.rows]
    assert len(set(joined)) == 41_000


@pytest.mark.parametrize("reverse", [False, True])
def test_findings_that_tie_but_for_arch_have_one_order(reverse):
    # Same tier, SLA, EPSS, advisory, asset and package: two arches of one
    # package. Only the finding ID tells them apart.
    rows = [
        dataclasses.replace(_row(0), finding_id=uuid.UUID(int=n))
        for n in (7, 3, 5)
    ]
    rows = rows[::-1] if reverse else rows
    ordered = sorted(rows, key=ranking.report_sort_key)

    assert [r.finding_id.int for r in ordered] == [3, 5, 7]
    run = records.EvaluationRun("run-ties", _NOW, "0.1b", "ab" * 32, (), ())
    data = report_service.ReportData(run, ordered, stored=True)
    parts = [document for _, document in _parts(data, 1)]
    assert [f["finding_id"] for p in parts for f in p["findings"]] == [
        str(uuid.UUID(int=n)) for n in (3, 5, 7)
    ]


# --- the command line ---------------------------------------------------------


def test_report_reads_the_golden_run_in_parts(env):
    _prepare(env)
    assert _run(env, "evaluate").exit_code == 0
    whole = json.loads(_run(env, "report", "--format", "json").stdout)
    found, after = [], []
    while True:
        result = _run(env, "report", "--format", "json", "--limit", "3", *after)
        assert result.exit_code == 0, result.output
        part = json.loads(result.stdout)
        _check(part, "report-1.schema.json")
        found.append(part)
        if part["page"]["next_after"] is None:
            break
        after = ["--after", part["page"]["next_after"]]

    assert [len(p["findings"]) for p in found] == [3, 3, 1]
    assert [f for p in found for f in p["findings"]] == whole["findings"]
    assert {p["run"]["run_id"] for p in found} == {"run-golden"}


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--after", "x"], "--after needs --limit"),
        (["--limit", "2"], "apply to --format json only"),
        (["--format", "json", "--limit", "2", "--dry-run"], "would not add up"),
    ],
)
def test_report_refuses_parts_where_they_do_not_apply(env, args, message):
    _prepare(env)
    _run(env, "evaluate")
    result = _run(env, "report", *args)

    assert result.exit_code == 1
    assert message in result.stderr


def test_report_says_in_json_when_the_start_is_gone(env):
    _prepare(env)
    _run(env, "evaluate")
    result = _run(
        env, "report", "--format", "json", "--limit", "2", "--after", "gone"
    )

    assert result.exit_code == 1
    document = json.loads(result.stdout)
    _check(document, "report-1.schema.json")
    assert document["error"]["code"] == "PAGE_START_NOT_FOUND"
    assert document["error"]["hint"] == (
        "read the parts again from the first, without --after"
    )


@pytest.mark.parametrize(
    ("limit", "message"),
    [
        ("0", "Input should be greater than or equal to 1"),
        ("20001", "Input should be less than or equal to 20000"),
    ],
)
def test_report_limits_a_part_to_20000_findings(capsys, limit, message):
    with pytest.raises(SystemExit) as stopped:
        cli.run(["report", "--format", "json", "--limit", limit])
    out, _ = capsys.readouterr()

    assert stopped.value.code == 2
    error = json.loads(out)["error"]
    assert error["code"] == "USAGE_ERROR"
    assert error["message"] == f"Invalid value for '--limit': {message}"
