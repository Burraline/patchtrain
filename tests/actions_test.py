"""The remediation key with the domain, and the actions report.

Spec v0.2 V2-D7. Every host name and package is synthetic (`example.test`).
"""

import datetime
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report
from patchtrain.store import db

_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)


def _row(plugin, cve, host, package, fixed):
    return (
        f"{plugin},{cve},High,{host},Example update,"
        f'"Remote package installed : {package}-1.0-1.el8.x86_64\n'
        f'Should be                : {package}-{fixed}.el8.x86_64\n"\n'
    )


_NESSUS = "Plugin ID,CVE,Risk,Host,Name,Plugin Output\n" + "".join(
    [
        # Two hosts, one package, one fix: one action.
        _row(
            900001,
            "CVE-2099-10001",
            "host-001.example.test",
            "openssl",
            "2.0-3",
        ),
        _row(
            900001,
            "CVE-2099-10001",
            "host-002.example.test",
            "openssl",
            "2.0-3",
        ),
        # An appliance with two embedded packages: one vendor release.
        _row(
            900001,
            "CVE-2099-10001",
            "host-004.example.test",
            "openssl",
            "2.0-3",
        ),
        _row(
            900002, "CVE-2099-10002", "host-004.example.test", "curl", "7.0-5"
        ),
    ]
)
_GENERIC = (
    "HostName,CveId,ProductVendor,ProductName,ProductVersion,FindingId\n"
    # Two hosts with the same product and no known fix: two actions.
    "host-005.example.test,CVE-2099-10001,Example Corp,Widget,1.0,\n"
    "host-006.example.test,CVE-2099-10001,Example Corp,Widget,1.0,\n"
)
_UNKNOWN = (
    "HostName,CveId,ProductName,ProductVersion,FindingId\n"
    # No product at all: unknown domain, its own action.
    "host-007.example.test,CVE-2099-10001,,,F-1\n"
)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    nessus = tmp_path / "n.csv"
    nessus.write_text(_NESSUS, encoding="utf-8")
    ingest_service.ingest_file(con, nessus, now=_T0)
    generic = tmp_path / "g.csv"
    generic.write_text(_GENERIC, encoding="utf-8")
    ingest_service.ingest_file(con, generic, now=_T0, scanner="generic")
    unknown = tmp_path / "u.csv"
    unknown.write_text(_UNKNOWN, encoding="utf-8")
    ingest_service.ingest_file(con, unknown, now=_T0, scanner="generic")
    con.execute(
        "UPDATE assets SET asset_type = 'appliance'"
        " WHERE asset_id = 'fqdn:host-004.example.test'"
    )
    con.execute(
        "INSERT INTO asset_cpes (asset_id, cpe) VALUES"
        " ('fqdn:host-004.example.test', 'cpe:/o:acme:fwos:9.1')"
    )
    yield con, directory
    con.close()


def _keys(con, run_id):
    return {
        (host, package): key
        for host, package, key in con.execute(
            "SELECT split_part(f.asset_id, ':', 2), f.package_key,"
            " d.remediation_key FROM decisions d JOIN findings f"
            " USING (finding_id) WHERE d.run_id = ?",
            [run_id],
        ).fetchall()
    }


def test_the_key_carries_the_domain_and_the_component(env):
    con, directory = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    keys = _keys(con, "r1")
    assert keys[("host-001.example.test", "openssl")] == (
        "unknown:os_package:openssl:none"
    )
    assert (
        keys[("host-001.example.test", "openssl")]
        == keys[("host-002.example.test", "openssl")]
    )
    # An appliance: the product names it, not the embedded package, so both
    # embedded findings share one key.
    assert keys[("host-004.example.test", "openssl")] == (
        "unknown:appliance:acme-fwos:none"
    )
    assert (
        keys[("host-004.example.test", "openssl")]
        == keys[("host-004.example.test", "curl")]
    )
    assert keys[("host-005.example.test", "example corp/widget")] == (
        "unknown:installed_software:example-corp-widget:none"
    )
    assert keys[("host-007.example.test", "F-1")] == (
        "unknown:unknown:cve-2099-10001:none"
    )


def test_an_appliance_without_a_known_product_keeps_the_embedded_component(env):
    con, directory = env
    con.execute("DELETE FROM asset_cpes")
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    keys = _keys(con, "r1")
    assert (
        keys[("host-004.example.test", "openssl")]
        != keys[("host-004.example.test", "curl")]
    )
    assert keys[("host-004.example.test", "curl")].startswith(
        "unknown:appliance:curl:"
    )


def _actions(con):
    return {
        (r.queue, r.domain): (r.actions, r.findings, r.act_now)
        for r in report.actions_report(con).rows
    }


def test_actions_count_distinct_keys_and_each_finding_with_no_fix(env):
    con, directory = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    totals = _actions(con)
    # Two hosts, one openssl key: 1 action for 2 findings. The appliance's
    # two embedded findings share one key: 1 action. Installed software with
    # no fix: 2 findings, 2 actions. Unknown with no fix: 1 finding, 1.
    assert sum(f for _, f, _ in totals.values()) == 7
    by_domain = {}
    for (_, domain), (acts, found, now) in totals.items():
        a, f, n = by_domain.get(domain, (0, 0, 0))
        by_domain[domain] = (a + acts, f + found, n + now)
    assert by_domain == {
        "OS_PACKAGE": (1, 2, 2),
        "APPLIANCE": (1, 2, 1),
        "INSTALLED_SOFTWARE": (2, 2, 2),
        "UNKNOWN": (1, 1, 1),
    }


def test_old_and_new_keys_coexist_and_both_report(env):
    con, directory = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    # A decision stored before v0.2a: three parts, domain UNKNOWN.
    con.execute(
        "UPDATE decisions SET remediation_key = 'sysadmin-ops:openssl:2.0-3',"
        " remediation_domain = 'UNKNOWN'"
        " WHERE finding_id IN (SELECT finding_id FROM findings"
        " WHERE asset_id = 'fqdn:host-001.example.test')"
    )
    keys = set(_keys(con, "r1").values())
    assert "sysadmin-ops:openssl:2.0-3" in keys
    assert "unknown:os_package:openssl:none" in keys  # host-002, new form
    totals = _actions(con)
    # Old row (domain UNKNOWN, a fix) 1; new os_package key 1; appliance 1;
    # two products 2; the unknown finding with no fix 1.
    assert sum(a for a, _, _ in totals.values()) == 6


def test_an_old_key_with_no_fix_counts_one_by_one(env):
    con, directory = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    con.execute(
        "UPDATE decisions SET remediation_key = 'ops:openssl:none',"
        " remediation_domain = 'UNKNOWN'"
        " WHERE finding_id IN (SELECT finding_id FROM findings"
        " WHERE asset_id IN ('fqdn:host-001.example.test',"
        " 'fqdn:host-002.example.test'))"
    )
    totals = _actions(con)
    unknown = sum(a for (_, d), (a, _, _) in totals.items() if d == "UNKNOWN")
    assert unknown == 3  # the two old rows, one by one, plus the unknown one


def test_the_report_names_no_host_address_or_key(env):
    con, directory = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    data = report.actions_report(con)
    shown = [
        report.render_actions(data, report.ReportFormat.TABLE),
        report.render_actions(data, report.ReportFormat.JSON),
    ]
    for text in shown:
        for leak in ("host-0", "example.test", "fqdn:", "unknown:os_package"):
            assert leak not in text
    parsed = json.loads(shown[1])
    assert parsed["schema"] == "actions/1"
    assert parsed["run"]["run_id"] == "r1"
    assert "note" not in parsed
    assert set(parsed["groups"][0]) == {
        "queue",
        "domain",
        "actions",
        "findings",
        "act_now",
        # Counts of ceilings, never a version.
        "with_ceiling",
        "still_vulnerable",
        # Changes per V2-D24 (b), counted at report time.
        "changes",
    }
    assert {r["with_ceiling"] for r in parsed["groups"]} == {0}


def test_the_table_has_a_header_and_one_line_per_queue_and_domain(env):
    con, directory = env
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    data = report.actions_report(con)
    lines = report.render_actions(data, report.ReportFormat.TABLE).splitlines()
    assert lines[0] == "Actions (run r1)"
    assert lines[2].split() == [
        "QUEUE",
        "DOMAIN",
        "ACTIONS",
        "CHANGES",
        "FINDINGS",
        "ACT_NOW",
    ]
    assert len(lines[3 : 3 + len(data.rows)]) == len(data.rows)


def test_no_run_is_a_user_error(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        with pytest.raises(errors.UserError, match="no evaluation run yet"):
            report.actions_report(con)
    finally:
        con.close()


def test_every_own_action_domain_is_a_real_domain():
    from patchtrain.store import actions  # pylint: disable=import-outside-toplevel

    assert set(actions.OWN_ACTION_DOMAINS) <= set(enums.RemediationDomain)


def test_two_appliances_sharing_an_application_cpe_keep_separate_keys(env):
    """A sorted `a` CPE must not name the product."""
    con, directory = env
    con.execute(
        "UPDATE assets SET asset_type = 'appliance'"
        " WHERE asset_id IN ('fqdn:host-001.example.test',"
        " 'fqdn:host-002.example.test')"
    )
    con.execute("DELETE FROM asset_cpes")
    con.executemany(
        "INSERT INTO asset_cpes (asset_id, cpe) VALUES (?, ?)",
        [
            ("fqdn:host-001.example.test", "cpe:/a:openssl:openssl:1.0.2"),
            ("fqdn:host-001.example.test", "cpe:/o:acme:fwos:9.1"),
            ("fqdn:host-002.example.test", "cpe:/a:openssl:openssl:1.0.2"),
            ("fqdn:host-002.example.test", "cpe:/o:acme2:fwos:9.1"),
        ],
    )
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    keys = _keys(con, "r1")
    assert keys[("host-001.example.test", "openssl")] == (
        "unknown:appliance:acme-fwos:none"
    )
    assert keys[("host-002.example.test", "openssl")] == (
        "unknown:appliance:acme2-fwos:none"
    )
