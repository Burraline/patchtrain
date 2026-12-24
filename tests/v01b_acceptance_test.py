"""The v0.1b acceptance suite (part 2).

Two kinds of test, both through the real ingest and evaluate and the real
feeds:

* One golden run over `tests/fixtures/acceptance/v01b_scenarios.nessus`, a
  hand-built scan with a host for each scenario of the v0.1b acceptance
  list (backports,
  scanner false positives, not-affected, end-of-life with and without a
  patch, several kernels and architectures, a derivative, a plugin with no
  CVE, appliances). Each decision is checked against what the design says.
* Multi-scan stories: failed credentialed scans, policy changes, and an
  IP-only host that later reports its FQDN.

Every host is `example.test`, every address a documentation address and every
advisory in `CVE-2099`. The matrix cells, SLA transitions and exception rules
have their own parameterized tests (`matrix_test`, `sla_test`,
`exceptions_test`); here they are checked against real decisions.
"""

import datetime
import pathlib

import feed_fakes
import pytest
from acceptance_support import (
    B8,
    B9,
    FETCHED,
    NOW,
    host,
    item,
    mirror,
    package,
    scan,
    scan_info,
    vex,
)

from patchtrain.domain import enums
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import repository

_FIXTURE = (
    pathlib.Path(__file__).parent
    / "fixtures"
    / "acceptance"
    / "v01b_scenarios.nessus"
)
_S = enums.LifecycleState
_Q = enums.PrimaryQueue
_T = enums.PriorityTier

_VEX = {
    # A backport: Red Hat fixed it in 1:1.1.1k-9.el8_8, whatever upstream says.
    "CVE-2099-10001": vex(
        "CVE-2099-10001",
        fixed=[f"{B8}:libfoo-1:1.1.1k-9.el8_8.x86_64"],
        # An urgent (KEV) advisory with no fix for one package.
        known_affected=["red_hat_enterprise_linux_8:libnofix"],
    ),
    "CVE-2099-20001": vex(
        "CVE-2099-20001", fixed=[f"{B9}:libfoo-1:3.0.7-24.el9_2.x86_64"]
    ),
    # EPSS 0.10 in the sample feed: priority rule 6, the ACT_SOON tier.
    "CVE-2099-10003": vex(
        "CVE-2099-10003", fixed=[f"{B8}:libfoo-1:1.1.1k-9.el8_8.x86_64"]
    ),
    "CVE-2099-3003": vex("CVE-2099-3003", known_not_affected=[f"{B8}:libbar"]),
    "CVE-2099-3004": vex(
        "CVE-2099-3004",
        known_affected=["red_hat_enterprise_linux_8:libqux"],
        fixed=[f"{B9}:libqux-0:2.0-1.el9_2.x86_64"],
        fix={"no_fix_planned": ["red_hat_enterprise_linux_8:libqux"]},
    ),
    "CVE-2099-3005": vex(
        "CVE-2099-3005", known_affected=["red_hat_enterprise_linux_8:libzed"]
    ),
    "CVE-2099-3006": vex(
        "CVE-2099-3006",
        fixed=["red_hat_enterprise_linux_7:libold-0:1.0-9.el7.x86_64"],
    ),
    "CVE-2099-3007": vex(
        "CVE-2099-3007",
        known_affected=["red_hat_enterprise_linux_7:libold2"],
        fix={"no_fix_planned": ["red_hat_enterprise_linux_7:libold2"]},
    ),
    "CVE-2099-3008": vex(
        "CVE-2099-3008",
        fixed=[f"{B8}:kernel-0:4.18.0-477.50.1.el8_8.x86_64"],
    ),
    "CVE-2099-3009": vex(
        "CVE-2099-3009",
        fixed=[
            f"{B8}:glibc-0:2.28-225.el8_8.x86_64",
            f"{B8}:glibc-0:2.28-225.el8_8.i686",
        ],
    ),
    "CVE-2099-3011": vex(
        "CVE-2099-3011",
        known_affected=["red_hat_enterprise_linux_8:libzap"],
        fix={"no_fix_planned": ["red_hat_enterprise_linux_8:libzap"]},
    ),
}


def _case(state, tier, queue, reason, **flags):
    """One expected decision. `reason` is the text the report shows."""
    return {
        "state": state,
        "tier": tier,
        "queue": queue,
        "reason": reason,
        "eol": flags.get("eol", False),
        "target": flags.get("target"),
        "unsupported": flags.get("unsupported", False),
    }


_NOT_RPM = "not an RPM package finding"
_NO_NEXT = "no Red Hat record for the next supported release"
_ASSUMED = "; installed epoch not reported, assumed 0"
# (host, package key, architecture, kernel slot) -> what the design says.
_EXPECTED = {
    # Backports: installed is at or above Red Hat's fix, so the scanner's
    # "Should be" is wrong. Suppressed, whatever the tier.
    ("backport8", "libfoo", "x86_64", ""): _case(
        _S.SCANNER_FALSE_POSITIVE,
        _T.ACT_NOW,
        _Q.SUPPRESSED,
        "installed version is at or above the Red Hat fix"
        " (fix 1:1.1.1k-9.el8_8)",
    ),
    ("backport9", "libfoo", "x86_64", ""): _case(
        _S.SCANNER_FALSE_POSITIVE,
        _T.ACT_NOW,
        _Q.SUPPRESSED,
        "installed version is at or above the Red Hat fix"
        " (fix 1:3.0.7-24.el9_2)",
    ),
    # The same advisory one build older: a patch exists.
    ("patch8", "libfoo", "x86_64", ""): _case(
        _S.PATCH_AVAILABLE,
        _T.ACT_NOW,
        _Q.PATCH,
        "Red Hat fix is newer than the installed version"
        " (fix 1:1.1.1k-9.el8_8)",
    ),
    ("patch9", "libfoo", "x86_64", ""): _case(
        _S.PATCH_AVAILABLE,
        _T.ACT_NOW,
        _Q.PATCH,
        "Red Hat fix is newer than the installed version"
        " (fix 1:3.0.7-24.el9_2)",
    ),
    ("scheduled8", "libfoo", "x86_64", ""): _case(
        _S.PATCH_AVAILABLE,
        _T.ACT_SOON,
        _Q.PATCH,
        "Red Hat fix is newer than the installed version"
        " (fix 1:1.1.1k-9.el8_8)",
    ),
    ("rocky8", "libfoo", "x86_64", ""): _case(
        _S.PATCH_AVAILABLE,
        _T.ACT_NOW,
        _Q.PATCH,
        "Red Hat fix is newer than the installed version"
        " (fix 1:1.1.1k-9.el8_8); Rocky/Alma use Red Hat data as an"
        " approximation",
    ),
    # Red Hat says not affected, in a stream at or above the installed minor;
    # below it, nothing is claimed.
    ("notaffected8", "libbar", "noarch", ""): _case(
        _S.VENDOR_NOT_AFFECTED,
        _T.TRACK,
        _Q.SUPPRESSED,
        "Red Hat: not affected",
    ),
    ("newminor8", "libbar", "noarch", ""): _case(
        _S.UNKNOWN,
        _T.TRACK,
        _Q.TRIAGE_REVIEW,
        "not-affected only in a release below the installed minor",
    ),
    # No fix on this release.
    ("majorup8", "libqux", "x86_64", ""): _case(
        _S.MAJOR_UPGRADE_REQUIRED,
        _T.TRACK,
        _Q.MODERNIZATION,
        "no fix on this release; the next supported release is fixed"
        " (upgrade to RHEL 9)",
        target="RHEL 9",
    ),
    ("nofix8", "libzed", "x86_64", ""): _case(
        _S.UPSTREAM_UNPATCHED,
        _T.TRACK,
        _Q.COMPENSATING_CONTROL,
        "Red Hat lists the package as affected with no fix",
    ),
    ("urgentnofix8", "libnofix", "x86_64", ""): _case(
        _S.UPSTREAM_UNPATCHED,
        _T.ACT_NOW,
        _Q.COMPENSATING_CONTROL,
        "Red Hat lists the package as affected with no fix",
    ),
    ("nofixplanned8", "libzap", "x86_64", ""): _case(
        _S.UNKNOWN, _T.TRACK, _Q.TRIAGE_REVIEW, _NO_NEXT, unsupported=True
    ),
    # End of life, with and without a patch: the warning is on both.
    ("eol7patch", "libold", "x86_64", ""): _case(
        _S.PATCH_AVAILABLE,
        _T.TRACK,
        _Q.PATCH,
        "Red Hat fix is newer than the installed version (fix 0:1.0-9.el7)"
        + _ASSUMED,
        eol=True,
    ),
    ("eol7nopatch", "libold2", "x86_64", ""): _case(
        _S.UNKNOWN,
        _T.TRACK,
        _Q.TRIAGE_REVIEW,
        _NO_NEXT,
        eol=True,
        unsupported=True,
    ),
    # Two installed kernels: one finding per slot, judged on its own.
    ("kernels8", "kernel", "x86_64", "4.18.0-477.27.1.el8_8"): _case(
        _S.PATCH_AVAILABLE,
        _T.TRACK,
        _Q.PATCH,
        "Red Hat fix is newer than the installed version"
        " (fix 0:4.18.0-477.50.1.el8_8)" + _ASSUMED,
    ),
    ("kernels8", "kernel", "x86_64", "4.18.0-477.55.1.el8_8"): _case(
        _S.SCANNER_FALSE_POSITIVE,
        _T.TRACK,
        _Q.SUPPRESSED,
        "installed version is at or above the Red Hat fix"
        " (fix 0:4.18.0-477.50.1.el8_8)" + _ASSUMED,
    ),
    # Two architectures of one package: one finding each.
    ("multiarch8", "glibc", "x86_64", ""): _case(
        _S.PATCH_AVAILABLE,
        _T.TRACK,
        _Q.PATCH,
        "Red Hat fix is newer than the installed version"
        " (fix 0:2.28-225.el8_8)" + _ASSUMED,
    ),
    ("multiarch8", "glibc", "i686", ""): _case(
        _S.SCANNER_FALSE_POSITIVE,
        _T.TRACK,
        _Q.SUPPRESSED,
        "installed version is at or above the Red Hat fix"
        " (fix 0:2.28-225.el8_8)" + _ASSUMED,
    ),
    # A plugin with no CVE: advisory NESSUS-<plugin>, never lost, never
    # guessed at.
    ("noncve8", "900110", "", ""): _case(
        _S.UNKNOWN, _T.UNSCORED, _Q.TRIAGE_REVIEW, _NOT_RPM
    ),
    # An appliance, and a host known only by its address: no RPM, no OS.
    ("appliance", "900111", "", ""): _case(
        _S.UNKNOWN, _T.TRACK, _Q.TRIAGE_REVIEW, _NOT_RPM
    ),
    ("192", "900111", "", ""): _case(
        _S.UNKNOWN, _T.TRACK, _Q.TRIAGE_REVIEW, _NOT_RPM
    ),
}


def _open(tmp_path, name="vr.duckdb"):
    con = db.connect(tmp_path / name)
    directory = feed_service.snapshot_directory(tmp_path / name)
    feed_service.sync_feeds(
        con, directory, now=FETCHED, fetcher=feed_fakes.Fetcher()
    )
    return con, directory


@pytest.fixture(name="run", scope="module")
def _run(tmp_path_factory):
    """Ingests the scenario scan and evaluates it once."""
    tmp_path = tmp_path_factory.mktemp("acceptance")
    con, directory = _open(tmp_path)
    mirror(con, directory, _VEX)
    ingest_service.ingest_file(con, _FIXTURE, now=FETCHED)
    result = evaluate_service.evaluate(con, directory, now=NOW)
    names = {
        str(s.finding_id): (
            s.finding.asset_id.split(":", 1)[1].split(".")[0],
            s.finding.package_key,
            s.finding.arch,
            s.finding.package_slot,
        )
        for s in repository.latest_findings(con)
    }
    rows = {str(r.finding_id): r for r in result.rows}
    decisions = {
        names[str(d.finding_id)]: (d, rows[str(d.finding_id)])
        for d in result.decisions
    }
    yield decisions, result, con, directory
    con.close()


# --- the golden scenarios --------------------------------------------------


def test_there_is_a_decision_for_each_scenario_and_no_other(run):
    decisions, result = run[0], run[1]
    assert set(decisions) == set(_EXPECTED)
    assert len(result.decisions) == len(_EXPECTED) == 21


@pytest.mark.parametrize("key", sorted(_EXPECTED), ids="/".join)
def test_each_scenario_is_decided_as_the_design_says(run, key):
    decision, row = run[0][key]
    want = _EXPECTED[key]
    assert decision.lifecycle_state == want["state"]
    assert decision.priority_tier == want["tier"]
    assert decision.primary_queue == want["queue"]
    assert report_service.lifecycle_reason(row) == want["reason"]
    assert decision.asset_eol_warning is want["eol"]
    assert decision.upgrade_target == want["target"]
    assert decision.unsupported_component_flag is want["unsupported"]


# The design's SLA in hours, restated here so the test does not check the
# matrix against itself (design 5.5): 48 hours for an urgent fix, 14 days for
# a scheduled one, 30 days to triage, 90 days for everything else that is
# open, 7 days to look at an unscored item. A suppressed finding has no clock.
_HOURS = {
    (_T.ACT_NOW, _Q.PATCH): 48,
    (_T.ACT_SOON, _Q.PATCH): 336,
    (_T.ACT_NOW, _Q.COMPENSATING_CONTROL): 48,
    (_T.TRACK, _Q.PATCH): 2160,
    (_T.TRACK, _Q.MODERNIZATION): 2160,
    (_T.TRACK, _Q.COMPENSATING_CONTROL): 2160,
    (_T.TRACK, _Q.TRIAGE_REVIEW): 720,
    (_T.UNSCORED, _Q.TRIAGE_REVIEW): 168,
}


def test_every_sla_is_the_design_hours_and_unset_when_suppressed(run):
    for key, (decision, _) in run[0].items():
        hours = _HOURS.get((decision.priority_tier, decision.primary_queue))
        assert decision.sla_hours == hours, key
        if hours is None:
            assert decision.primary_queue == _Q.SUPPRESSED, key
            assert decision.sla_due_at is None, key
        else:
            assert decision.sla_due_at == NOW + datetime.timedelta(
                hours=hours
            ), key


def test_every_sla_row_is_reached_by_a_fixture_finding(run):
    """Each row of the SLA table, the ACT_SOON (once SCHEDULED)
    336-hour row included, is checked against a real finding."""
    reached = {(d.priority_tier, d.primary_queue) for d, _ in run[0].values()}
    assert set(_HOURS) - reached == set()


def test_a_compensating_control_is_required_only_for_an_urgent_unpatched_one(
    run,
):
    needing = {
        key[0]
        for key, (d, _) in run[0].items()
        if d.requires_compensating_control
    }
    # Urgent and no patch: the compensating-control cell. The unpatched
    # findings that are only TRACK do not require one.
    assert needing == {"urgentnofix8"}
    assert not run[0][("nofix8", "libzed", "x86_64", "")][
        0
    ].requires_compensating_control


def test_the_end_of_life_warning_is_only_on_the_end_of_life_release(run):
    flagged = {key[0] for key, (d, _) in run[0].items() if d.asset_eol_warning}
    assert flagged == {"eol7patch", "eol7nopatch"}


def test_a_scanner_false_positive_is_suppressed_whatever_the_tier(run):
    # backport8 and backport9 are ACT_NOW on the feeds, and still suppressed.
    for key in (("backport8", "libfoo", "x86_64", ""),):
        decision, _ = run[0][key]
        assert decision.priority_tier == _T.ACT_NOW
        assert decision.primary_queue == _Q.SUPPRESSED
        assert decision.sla_due_at is None


def test_the_non_cve_plugin_has_a_nessus_advisory(run):
    row = run[0][("noncve8", "900110", "", "")][1]
    assert row.advisory_id == "NESSUS-900110"


def test_a_rerun_with_the_same_time_decides_the_same_thing(run):
    _, result, con, directory = run

    def view(decisions):
        return {
            (
                d.finding_id,
                d.lifecycle_state,
                d.priority_tier,
                d.primary_queue,
                d.sla_due_at,
            )
            for d in decisions
        }

    # A dry run writes nothing, and decides exactly what the stored run did.
    again = evaluate_service.evaluate(con, directory, now=NOW, dry_run=True)
    assert view(again.decisions) == view(result.decisions)
    assert len(view(result.decisions)) == 21


# --- stories across several scans ------------------------------------------

_DAY = datetime.timedelta(days=1)
_LIBFOO = "CVE-2099-10001"
_TLS = "CVE-2099-3101"


def _libfoo(installed="1:1.1.1k-5.el8_8"):
    return item(
        "900101",
        "libfoo update",
        [_LIBFOO],
        output=package("libfoo", installed, "1:1.1.1k-9.el8_8"),
        cvss="7.5",
    )


def _tls():
    return item("900120", "Example weak TLS", [_TLS], severity=2, cvss="5.0",
                port=443)  # fmt: skip


_R8 = "Red Hat Enterprise Linux release 8.8"


def _status(con):
    """Maps (host, package key) to the last history status of each finding."""
    return {
        (a.split(".")[0], p): s
        for a, p, s in con.execute(
            "SELECT split_part(f.asset_id, ':', 2), f.package_key,"
            " max_by(h.status, (h.observed_at, h.scan_id))"
            " FROM finding_history h JOIN findings f USING (finding_id)"
            " GROUP BY ALL"
        ).fetchall()
    }


def _listed(con, directory, now):
    """The findings evaluate lists now, as (host, package key).

    When every finding has been fixed the run is empty (V1B-D39).
    """
    result = evaluate_service.evaluate(con, directory, now=now, dry_run=True)
    names = {
        str(s.finding_id): (
            s.finding.asset_id.split(":", 1)[1].split(".")[0],
            s.finding.package_key,
        )
        for s in repository.latest_findings(con)
    }
    return {names[str(d.finding_id)] for d in result.decisions}


@pytest.fixture(name="story")
def _story(tmp_path):
    con, directory = _open(tmp_path)
    mirror(con, directory, _VEX)
    yield con, directory, tmp_path
    con.close()


def test_a_failed_credentialed_scan_proves_nothing_a_good_one_does(story):
    con, directory, tmp = story

    def dirty():
        return [scan_info(True), _libfoo(), _tls()]

    first = scan(
        tmp / "day1.nessus",
        [
            host("a1.example.test", "192.0.2.31", dirty(), _R8),
            host("a2.example.test", "192.0.2.32", dirty(), _R8),
        ],
    )
    ingest_service.ingest_file(con, first, now=FETCHED)
    assert _listed(con, directory, FETCHED) == {
        ("a1", "libfoo"), ("a1", "900120"), ("a2", "libfoo"), ("a2", "900120"),
    }  # fmt: skip
    # Day 2: a1 is clean with credentials. a2's credentialed checks failed.
    second = scan(
        tmp / "day2.nessus",
        [
            host("a1.example.test", "192.0.2.31", [scan_info(True)], _R8),
            host("a2.example.test", "192.0.2.32", [scan_info(False)], _R8),
        ],
    )
    ingest_service.ingest_file(con, second, now=FETCHED + _DAY)
    status = _status(con)
    assert status[("a1", "libfoo")] == "fixed"
    assert status[("a1", "900120")] == "fixed"
    # A package finding is not closed without credentials: nothing proved it
    # gone, so it stays on the list for review. The non-package one has a
    # matching policy, so it closes.
    assert status[("a2", "libfoo")] == "needs_review"
    assert status[("a2", "900120")] == "fixed"
    assert _listed(con, directory, FETCHED + _DAY) == {("a2", "libfoo")}
    # Day 3: a2 scans clean with credentials, which proves it.
    third = scan(
        tmp / "day3.nessus",
        [host("a2.example.test", "192.0.2.32", [scan_info(True)], _R8)],
    )
    ingest_service.ingest_file(con, third, now=FETCHED + 2 * _DAY)
    assert _status(con)[("a2", "libfoo")] == "fixed"
    assert _listed(con, directory, FETCHED + 2 * _DAY) == set()


def test_a_different_scan_policy_cannot_close_a_non_package_finding(story):
    con, directory, tmp = story
    first = scan(
        tmp / "p1.nessus",
        [host("p1.example.test", "192.0.2.41", [scan_info(True), _tls()], _R8)],
        policy="Credentialed Linux Audit",
    )  # fmt: skip
    ingest_service.ingest_file(con, first, now=FETCHED)
    # The next scan used another policy, so its silence says nothing about
    # a web finding: it stays for review.
    other = scan(
        tmp / "p2.nessus",
        [host("p1.example.test", "192.0.2.41", [scan_info(True)], _R8)],
        policy="Patch Audit Only",
    )
    ingest_service.ingest_file(con, other, now=FETCHED + _DAY)
    assert _status(con)[("p1", "900120")] == "needs_review"
    assert _listed(con, directory, FETCHED + _DAY) == {("p1", "900120")}
    # A scan under the original policy that no longer sees it proves it.
    back = scan(
        tmp / "p3.nessus",
        [host("p1.example.test", "192.0.2.41", [scan_info(True)], _R8)],
        policy="Credentialed Linux Audit",
    )
    ingest_service.ingest_file(con, back, now=FETCHED + 2 * _DAY)
    assert _status(con)[("p1", "900120")] == "fixed"


def test_a_fixed_finding_that_returns_is_listed_again(story):
    con, directory, tmp = story
    present = host(
        "r1.example.test", "192.0.2.51", [scan_info(True), _libfoo()], _R8
    )
    absent = host("r1.example.test", "192.0.2.51", [scan_info(True)], _R8)
    for day, hosts in enumerate([present, absent, present]):
        path = scan(tmp / f"r{day}.nessus", [hosts])
        ingest_service.ingest_file(con, path, now=FETCHED + day * _DAY)
    assert _status(con)[("r1", "libfoo")] == "reopened"
    assert _listed(con, directory, FETCHED + 2 * _DAY) == {("r1", "libfoo")}


def test_an_ip_only_host_that_reports_its_fqdn_keeps_its_clock(story):
    con, directory, tmp = story
    item_ = item(
        "900130",
        "Example console flaw",
        ["CVE-2099-3201"],
        cvss="7.5",
        port=8443,
    )
    first = scan(
        tmp / "ip.nessus",
        [host("192.0.2.60", "192.0.2.60", [item_], fqdn=False)],
    )
    ingest_service.ingest_file(con, first, now=FETCHED)
    day1 = evaluate_service.evaluate(con, directory, now=FETCHED)
    (before,) = day1.decisions
    assert before.sla_due_at is not None
    # The same machine later reports its name with the same address.
    second = scan(
        tmp / "fqdn.nessus",
        [host("upgraded.example.test", "192.0.2.60", [item_])],
    )
    result = ingest_service.ingest_file(con, second, now=FETCHED + 3 * _DAY)
    assert len(result.history.merges) == 1
    day4 = evaluate_service.evaluate(con, directory, now=FETCHED + 3 * _DAY)
    (after,) = day4.decisions
    assert [s.finding.asset_id for s in repository.latest_findings(con)] == [
        "fqdn:upgraded.example.test"
    ]
    # One finding, on the named host, and its SLA clock did not restart.
    assert after.sla_due_at == before.sla_due_at
    assert after.finding_id != before.finding_id
