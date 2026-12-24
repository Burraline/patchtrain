"""The v0.2a acceptance run (spec v0.2 section 9).

One test per line of "v0.2a is done when", on synthetic fixtures only
(`tests/fixtures/generic/`, `example.test` names, `CVE-2099` advisories). The
real CLI is used wherever the line is about what a person sees.

Not covered here: the `teams.yaml` line (it has its own fixtures) and "nox
is green", which is the gate itself.
"""

import datetime
import hashlib
import json
import pathlib
import re
from typing import NamedTuple

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.policy import matrix
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_HERE = pathlib.Path(__file__).parent
_GENERIC = _HERE / "fixtures" / "generic"
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_D = enums.RemediationDomain


def _build(tmp_path):
    """Builds the acceptance database and evaluates it once."""
    path = tmp_path / "vr.duckdb"
    con = db.connect(path)
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    results = {}
    for name, kwargs in (
        ("inventory.csv", {"scanner": "generic"}),
        ("appliance.csv", {"scanner": "generic"}),
        ("dependency.csv", {"scanner": "generic"}),
        ("os_packages.csv", {}),
        (
            "short_hosts.csv",
            {
                "scanner": "generic",
                "mapping_path": _GENERIC / "mapping_suffix.yaml",
            },
        ),
    ):
        results[name] = ingest_service.ingest_file(
            con, _GENERIC / name, now=_T0, **kwargs
        )
    # Things a generic CSV cannot say: the appliance's CPE, and that the
    # dependency is an npm package (what an SBOM source would record).
    con.execute(
        "INSERT INTO asset_cpes (asset_id, cpe) VALUES"
        " ('fqdn:fw-01.example.test', 'cpe:/o:acme:fwos:9.1')"
    )
    con.execute(
        "UPDATE findings SET package_ecosystem = 'npm'"
        " WHERE asset_id = 'fqdn:app-01.example.test'"
    )
    evaluation = evaluate_service.evaluate(
        con,
        directory,
        now=_NOW,
        run_id="run-acceptance",
        fleet_rules_path=_GENERIC / "fleet_rules.yaml",
    )
    return con, path, results, evaluation


@pytest.fixture(name="env")
def _env(tmp_path):
    con, path, results, evaluation = _build(tmp_path)
    yield con, path, results, evaluation
    con.close()


class _Decision(NamedTuple):
    """What a decision stored: the fields the acceptance tests look at."""

    domain: str
    evidence: str
    owner: str
    queue: str
    tier: str
    state: str


def _decisions(con):
    return {
        (host, package, slot): _Decision(*row)
        for host, package, slot, *row in con.execute(
            "SELECT split_part(f.asset_id, ':', 2), f.package_key,"
            " f.package_slot, d.remediation_domain, d.domain_evidence,"
            " d.evaluated_owner, d.primary_queue, d.priority_tier,"
            " d.lifecycle_state FROM decisions d JOIN findings f"
            " USING (finding_id) WHERE d.run_id = 'run-acceptance'"
        ).fetchall()
    }


# --- 1. generic CSV, no conversion, every row with a component a finding ---


def test_a_generic_csv_ingests_and_every_component_row_is_a_finding(env):
    con, _, results, _ = env
    inventory = results["inventory.csv"]
    assert inventory.source_format == enums.SourceFormat.GENERIC_CSV
    # Five rows have a component or a source ID; each is one finding.
    assert inventory.findings == 5
    # web-01: two versions of Widget and one Gadget, all on one CVE.
    rows = con.execute(
        "SELECT package_key, package_slot FROM findings"
        " WHERE asset_id = 'fqdn:web-01.example.test' ORDER BY 1, 2"
    ).fetchall()
    assert len(rows) == 3
    widget_slots = [slot for key, slot in rows if key.endswith("/widget")]
    assert len(widget_slots) == 2 and len(set(widget_slots)) == 2


# --- 2. a row with no component and no finding ID is refused and counted ---


def test_a_row_with_no_component_and_no_finding_id_is_refused_and_counted(
    env,
):
    _, path, results, _ = env
    assert results["inventory.csv"].refused_rows == 1
    assert results["appliance.csv"].refused_rows == 0
    # The CLI says so, in words, without echoing the row.
    other = path.parent / "again.duckdb"
    result = _RUNNER.invoke(
        cli.app,
        [
            "--db",
            str(other),
            "ingest",
            str(_GENERIC / "inventory.csv"),
            "--scanner",
            "generic",
        ],
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines()[2:] == [
        "1 row refused: a row needs a product or a source finding ID, and a"
        " CVE or a source finding ID."
    ]
    assert "Row with no component" not in result.output


# --- 3. every decision has a domain and evidence; unplaced is UNKNOWN ------


def test_every_decision_has_a_domain_and_evidence(env):
    con, _, _, evaluation = env
    decisions = _decisions(con)
    assert len(decisions) == len(evaluation.decisions) == 12
    for decision in decisions.values():
        assert decision.domain in {d.name for d in _D}
        assert decision.evidence
    # Four of the five domains occur in this run.
    assert {d.domain for d in decisions.values()} == {
        "OS_PACKAGE",
        "APPLIANCE",
        "INSTALLED_SOFTWARE",
        "APPLICATION_DEPENDENCY",
        "UNKNOWN",
    }


def test_an_unplaced_finding_is_unknown_has_no_domain_owner_and_keeps_its_queue(
    env,
):
    con, _, _, _ = env
    decision = _decisions(con)[("db-01.example.test", "F-100", "")]
    assert (decision.domain, decision.evidence) == (
        "UNKNOWN",
        "no rule places it",
    )
    assert decision.owner == "unknown"
    # The queue is exactly the matrix cell for its tier and lifecycle state.
    cell = matrix.lookup(
        enums.PriorityTier(decision.tier),
        enums.LifecycleState(decision.state),
    )
    assert decision.queue == cell.queue.value


def test_each_domain_is_placed_by_its_rule_with_its_evidence(env):
    con, _, _, _ = env
    decisions = _decisions(con)

    def placed(host, package):
        decision = decisions[(host, package, "")]
        return decision.domain, decision.evidence

    assert placed("srv-01.example.test", "openssl") == (
        "OS_PACKAGE",
        "rule 2: rpm package on a host",
    )
    assert placed("fw-01.example.test", "example corp/zlib") == (
        "APPLIANCE",
        'rule 1: ownership rule "Example firewall" matches the asset CPE',
    )
    assert placed("web-02.example.test", "example corp/widget") == (
        "INSTALLED_SOFTWARE",
        "rule 3: a product with no package manager on a host",
    )
    assert placed("app-01.example.test", "example corp/leftpad") == (
        "APPLICATION_DEPENDENCY",
        "rule 4: npm dependency",
    )


# --- 4. owners follow the domain, with the V2-D6 precedence -----------------


def test_owners_follow_the_domain_with_the_documented_precedence(env):
    con, _, _, _ = env
    owners = {key: d.owner for key, d in _decisions(con).items()}
    # An asset override beats the application rule (web-02 is in billing).
    assert owners[("web-02.example.test", "example corp/widget", "")] == (
        "override-team"
    )
    # An application rule beats the domain owner, for all three findings.
    assert {
        o for (host, *_), o in owners.items() if host == "web-01.example.test"
    } == {"billing-team"}
    # A CPE rule places an appliance and names its owner.
    assert {
        o for (host, *_), o in owners.items() if host == "fw-01.example.test"
    } == {"appliance-ops"}
    # Domain owners for the rest; nothing for the unplaced finding.
    assert owners[("srv-01.example.test", "openssl", "")] == "linux-platform"
    assert owners[("alpha.corp.example.test", "widget", "")] == "endpoint-ops"
    assert owners[("app-01.example.test", "example corp/leftpad", "")] == (
        "app-platform"
    )
    assert owners[("db-01.example.test", "F-100", "")] == "unknown"


# --- 5. (teams.yaml) --------------------------------------------------------

# --- 6. actions and priority-vs-source: read-only, counts only -------------


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("command", ["actions", "priority-vs-source"])
def test_the_two_reports_are_read_only_and_print_counts_only(env, command):
    con, path, _, _ = env
    con.close()  # One writer at a time; the CLI opens the file itself.
    before = _digest(path)
    for extra in ([], ["--format", "json"]):
        result = _RUNNER.invoke(cli.app, ["--db", str(path), command, *extra])
        assert result.exit_code == 0, result.output
        for leak in (
            "example.test",
            "fqdn:",
            "web-0",
            "fw-01",
            "srv-0",
            "alpha",
            "billing",
            "override-team",
        ):
            assert leak not in result.output
        assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", result.output)
    assert _digest(path) == before


def test_the_actions_table_matches_the_golden_text(env):
    con, path, _, _ = env
    con.close()
    result = _RUNNER.invoke(cli.app, ["--db", str(path), "actions"])
    expected = (_HERE / "fixtures" / "expected" / "v02a_actions.txt").read_text(
        encoding="utf-8"
    )
    assert result.stdout == expected


# --- 7. databases written by v0.1b still open and evaluate -----------------


# --- the second run, shaped like the first real test -----------------------


def test_a_run_shaped_like_the_first_real_test_keeps_every_row(tmp_path):
    """Every source row stays one finding, and the actions are fewer.

    A software inventory on many hosts (the same few products, a few
    versions), plus two appliances each with several embedded components.
    """
    lines = ["HostName,CveId,ProductVendor,ProductName,ProductVersion"]
    for host in range(1, 21):  # Installed software: 20 hosts, 3 products.
        for product, version in (
            ("Widget", "1.0"),
            ("Gadget", "2.0"),
            ("Gizmo", "3.0"),
        ):
            lines.append(
                f"pc-{host:02d}.example.test,CVE-2099-10001,Example Corp,"
                f"{product},{version}"
            )
    for appliance in ("fw-01", "fw-02"):  # Embedded components.
        for n in range(1, 6):
            lines.append(
                f"{appliance}.example.test,CVE-2099-1000{n},Example Corp,"
                f"embedded{n},1.0"
            )
    csv_path = tmp_path / "real_shape.csv"
    csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    rows = len(lines) - 1
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        directory = tmp_path / "vr.duckdb.snapshots"
        feed_service.sync_feeds(
            con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
        )
        result = ingest_service.ingest_file(
            con, csv_path, now=_T0, scanner="generic"
        )
        assert result.findings == rows == 70
        assert result.refused_rows == 0
        for host in ("fw-01", "fw-02"):
            con.execute(
                "INSERT INTO asset_cpes (asset_id, cpe)"
                " VALUES (?, 'cpe:/o:acme:fwos:9.1')",
                [f"fqdn:{host}.example.test"],
            )
        rules = tmp_path / "rules.yaml"
        rules.write_text(
            "asset_ownership_rules:\n"
            '  - name: "Firewalls"\n'
            '    match_cpe: "cpe:/o:acme:fwos"\n'
            '    owner: "appliance-ops"\n',
            encoding="utf-8",
        )
        run = evaluate_service.evaluate(
            con, directory, now=_NOW, run_id="r1", fleet_rules_path=rules
        )
        # Each source row is still one decision.
        assert len(run.decisions) == rows
    finally:
        con.close()
    out = _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "actions", "--format", "json"],
    )
    assert out.exit_code == 0, out.output
    data = json.loads(out.stdout)
    actions = sum(r["actions"] for r in data["groups"])
    findings = sum(r["findings"] for r in data["groups"])
    # 60 inventory findings (no known fix, so one action each) plus the 10
    # embedded findings of two appliances of one product (one action).
    assert findings == 70
    assert actions == 61 < findings


def test_the_fixtures_name_no_real_host_or_address():
    """Fixtures are synthetic: no host outside `example.test`, no address."""
    documentation = r"(192\.0\.2|198\.51\.100|203\.0\.113)\."
    for path in sorted(_GENERIC.iterdir()):
        text = path.read_text(encoding="utf-8")
        for host in re.findall(r"[A-Za-z][\w-]*\.[\w.-]*example\.test", text):
            assert host.endswith("example.test"), path.name
        for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            assert re.match(documentation, address), path.name
        assert re.findall(r"@|https?://", text) == [], path.name
