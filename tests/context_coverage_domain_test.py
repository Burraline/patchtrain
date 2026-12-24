"""The coverage report counts owners per finding (V2-D6).

`evaluate` gives a finding an owner from its domain and ecosystem as well as
its asset. The report uses the same function, so it cannot say "unknown" for
a finding `evaluate` owns. Every host name and product is synthetic.
"""

import datetime
import json

import feed_fakes
import pytest

from patchtrain.services import context_coverage
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report
from patchtrain.store import db

_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_NESSUS = (
    "Plugin ID,CVE,Risk,Host,Name,Plugin Output\n"
    "900001,CVE-2099-10001,High,host-001.example.test,Example update,"
    '"Remote package installed : openssl-1.1.1k-9.el8.x86_64\n'
    'Should be                : openssl-1.1.1k-12.el8.x86_64\n"\n'
)
_PRODUCTS = (
    "HostName,CveId,ProductVendor,ProductName,ProductVersion\n"
    "host-001.example.test,CVE-2099-10001,Example Corp,Widget,1.0\n"
    "host-002.example.test,CVE-2099-10001,Example Corp,Widget,1.0\n"
)
_UNKNOWN = (
    "HostName,CveId,ProductName,ProductVersion,FindingId\n"
    "host-003.example.test,CVE-2099-10001,,,F-1\n"
)
_RULES = "domain_owners:\n  os_package: linux-platform\n"
_BOTH = (
    "domain_owners:\n  os_package: linux-platform\n"
    "  installed_software: endpoint-ops\n"
)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    # Each scan is ingested a minute after the one before: two scans of one
    # host at the same instant would leave "the latest" to a hash tie-break.
    for minute, (name, text, fmt) in enumerate(
        (
            ("n.csv", _NESSUS, None),
            ("p.csv", _PRODUCTS, "generic"),
            ("u.csv", _UNKNOWN, "generic"),
        )
    ):
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        ingest_service.ingest_file(
            con,
            path,
            now=_T0 + datetime.timedelta(minutes=minute),
            **({"scanner": fmt} if fmt else {}),
        )
    yield con, directory, tmp_path
    con.close()


def _rules_file(tmp_path, text):
    path = tmp_path / "fleet.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _owner_row(data):
    return {c.field: c for c in data.coverage}["owner"]


def _stored_owner_counts(con, run_id):
    rows = con.execute(
        "SELECT evaluated_owner, count(*) FROM decisions WHERE run_id = ?"
        " GROUP BY evaluated_owner",
        [run_id],
    ).fetchall()
    return dict(rows)


@pytest.mark.parametrize(
    "rules, owned, unowned_assets",
    [
        (None, 0, 3),
        (_RULES, 1, 2),
        (_BOTH, 3, 1),
    ],
)
def test_the_owner_row_matches_the_owners_stored_by_evaluate(
    env, rules, owned, unowned_assets
):
    con, directory, tmp_path = env
    path = _rules_file(tmp_path, rules) if rules else None
    evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r1", fleet_rules_path=path
    )
    stored = _stored_owner_counts(con, "r1")
    row = _owner_row(
        context_coverage.build(con, context_coverage.load_rules(path))
    )
    # The same four findings, counted the same way.
    assert row.unknown_findings == stored.get("unknown", 0)
    assert row.known_findings == owned
    assert row.unknown_assets == unowned_assets
    assert row.known_assets + row.unknown_assets == 3


def test_an_asset_with_one_owned_finding_is_not_owner_unknown(env):
    """host-001 has an owned rpm finding and an unowned product finding."""
    con, _, tmp_path = env
    rules = context_coverage.load_rules(_rules_file(tmp_path, _RULES))
    row = _owner_row(context_coverage.build(con, rules))
    assert (row.known_assets, row.unknown_assets) == (1, 2)
    assert (row.known_findings, row.unknown_findings) == (1, 3)


_NESSUS_ONLY_OS = (
    "Plugin ID,CVE,Risk,Host,Name,Plugin Output\n"
    "900001,CVE-2099-10001,High,host-004.example.test,Example update,"
    '"Remote package installed : openssl-1.1.1k-9.el8.x86_64\n'
    'Should be                : openssl-1.1.1k-12.el8.x86_64\n"\n'
)


def test_an_asset_with_only_some_findings_owned_is_partly_unknown(env):
    """V2-D13: all owned, all unowned, and mixed assets, side by side."""
    con, _, tmp_path = env
    extra = tmp_path / "os_only.csv"
    extra.write_text(_NESSUS_ONLY_OS, encoding="utf-8")
    ingest_service.ingest_file(con, extra, now=_T0)
    rules = context_coverage.load_rules(_rules_file(tmp_path, _RULES))
    row = _owner_row(context_coverage.build(con, rules))
    # host-004: one os_package finding, owned. host-001: one owned, one not
    # (mixed). host-002 and host-003: nothing owned.
    assert row.partly_unknown_assets == 1
    assert (row.known_assets, row.unknown_assets) == (2, 2)
    assert (row.known_findings, row.unknown_findings) == (2, 3)
    text = context_coverage.render(
        context_coverage.build(con, rules), report.ReportFormat.TABLE
    )
    partly_line = (
        "Partly owner-unknown: 1 asset (some findings owned, some not)."
    )
    assert partly_line in text.splitlines()
    for other in ("exposure", "environment"):
        coverage = {
            c.field: c for c in context_coverage.build(con, rules).coverage
        }
        assert coverage[other].partly_unknown_assets == 0


def test_no_rules_or_every_domain_owned_leaves_no_partly_unknown_asset(env):
    con, _, tmp_path = env
    none = _owner_row(context_coverage.build(con))
    both = _owner_row(
        context_coverage.build(
            con, context_coverage.load_rules(_rules_file(tmp_path, _BOTH))
        )
    )
    assert none.partly_unknown_assets == 0
    assert both.partly_unknown_assets == 0


def test_suggestions_never_name_the_owned_assets(env):
    con, _, tmp_path = env
    rules = context_coverage.load_rules(_rules_file(tmp_path, _BOTH))
    data = context_coverage.build(con, rules)
    owner_suggestions = [s for s in data.suggestions if s.field == "owner"]
    assert all(
        s.assets >= context_coverage.MIN_ASSETS for s in owner_suggestions
    )
    # Only one asset has no owner at all, so nothing meets the two-asset bar.
    assert owner_suggestions == []


def test_output_names_no_host_or_address(env):
    con, _, tmp_path = env
    rules = context_coverage.load_rules(_rules_file(tmp_path, _RULES))
    data = context_coverage.build(con, rules)
    for fmt in (report.ReportFormat.TABLE, report.ReportFormat.JSON):
        text = context_coverage.render(data, fmt)
        for leak in ("host-0", "example.test", "fqdn:"):
            assert leak not in text
    assert (
        json.loads(context_coverage.render(data, report.ReportFormat.JSON))[
            "total_findings"
        ]
        == 4
    )


def test_a_database_with_no_findings_still_reports(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        data = context_coverage.build(con)
        assert (data.total_assets, data.total_findings) == (0, 0)
        assert _owner_row(data).unknown_findings == 0
    finally:
        con.close()


_QUIET = (
    "Plugin ID,CVE,Risk,Host,Name\n"
    "900001,CVE-2099-10001,High,host-001.example.test,Example update\n"
    "900002,,None,web-099.example.test,Informational only\n"
)
_OWN_RULE = (
    "asset_ownership_rules:\n"
    "  - name: Web\n"
    '    match_hostname: "^web-"\n'
    "    owner: web-team\n"
)


def test_an_asset_with_no_findings_is_judged_by_its_own_context(tmp_path):
    """Spec V2-D13: with no findings there is no domain, so the asset's own
    context decides whether its owner is known."""
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        path = tmp_path / "quiet.csv"
        path.write_text(_QUIET, encoding="utf-8")
        ingest_service.ingest_file(con, path, now=_T0)
        assert con.execute(
            "SELECT count(*) FROM assets WHERE asset_id LIKE '%web-099%'"
        ).fetchone() == (1,)
        assert con.execute(
            "SELECT count(*) FROM findings WHERE asset_id LIKE '%web-099%'"
        ).fetchone() == (0,)
        bare = _owner_row(context_coverage.build(con))
        # Two assets; the quiet one has no owner anywhere, so both unknown.
        assert (bare.known_assets, bare.unknown_assets) == (0, 2)
        rules = context_coverage.load_rules(_rules_file(tmp_path, _OWN_RULE))
        owned = _owner_row(context_coverage.build(con, rules))
        # Its own context now names an owner; the other asset still has none.
        assert (owned.known_assets, owned.unknown_assets) == (1, 1)
        assert owned.unknown_findings == 1
    finally:
        con.close()


def test_the_rules_loader_is_the_one_the_report_uses(env):
    _, _, tmp_path = env
    path = _rules_file(tmp_path, _BOTH)
    assert context_coverage.load_rules(path) == fleet_rules.load(path).rules
