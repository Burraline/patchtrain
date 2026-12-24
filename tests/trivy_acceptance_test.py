"""End-to-end acceptance for a Trivy scan (spec v0.2b T6).

The demo in `examples/trivy` is two tags of one image, a second image and a
repository, read with fixed fake feeds: one KEV entry and four EPSS values.
It checks, through the real services and the real command line:

* the artifacts, clusters and findings that ingest stores;
* priority with no rules, and with rules (images have no host name or
  address, so only the defaults set exposure and environment);
* routing: the domain, the owner by image name, the queue, the lifecycle
  reason (no lifecycle source yet for these ecosystems: T7, T12 and T13);
* one exception by cluster covering every tag and nothing else;
* a new tag takes the owner without a rule change and does not inherit or
  close anything of the old tag;
* `priority-vs-source` works unchanged, and counts-only reports print no
  image or repository name, path or digest;
* golden files for the decisions and for `actions`.

Everything is synthetic (`example.test`). The CVE IDs are the four public
ones the Nessus demo uses.
"""

import datetime
import gzip
import ipaddress
import json
import pathlib
import re

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import exceptions as exception_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import teams as team_service
from patchtrain.store import db
from patchtrain.store import source_facts

_HERE = pathlib.Path(__file__).parent
_DEMO = _HERE.parent / "examples" / "trivy"
_EXPECTED = _HERE / "fixtures" / "expected"
_FILES = ("app-1.4.2", "app-1.4.3", "worker-2.0", "api-repo")
_NOW = datetime.datetime(2026, 11, 25, 8, 0, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_APP = "registry.example.test/team/app"
_T = enums.PriorityTier

# What the live feeds said on 2026-11-25 for the four public CVE IDs.
_EPSS = {
    "CVE-2021-44228": 0.99999,
    "CVE-2023-38545": 0.78317,
    "CVE-2022-4450": 0.2859,
    "CVE-2023-3817": 0.03047,
}


def _kev():
    entry = {"cveID": "CVE-2021-44228"}
    return json.dumps(
        {
            "catalogVersion": "v",
            "dateReleased": "d",
            "count": 1,
            "vulnerabilities": [entry],
        }
    ).encode()


def _epss():
    text = "#model_version:v1,score_date:2026-11-25T00:00:00Z\n"
    text += "cve,epss,percentile\n"
    text += "".join(f"{c},{e},0.5\n" for c, e in _EPSS.items())
    return gzip.compress(text.encode(), mtime=0)


def _fetcher():
    fetcher = feed_fakes.Fetcher()
    fetcher.overrides = {"known_exploited": _kev(), "epss": _epss()}
    return fetcher


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    for name in _FILES:
        ingest_service.ingest_file(con, _DEMO / f"{name}.json", now=_NOW)
    feed_service.sync_feeds(
        con, directory, now=_NOW, fetcher=_fetcher(), amazon_enabled=False
    )
    yield con, directory, tmp_path
    con.close()


def _evaluate(env, rules=True, dry_run=True, run_id=None):
    con, directory, _ = env
    kwargs = {}
    if rules:
        kwargs = {
            "fleet_rules_path": _DEMO / "fleet_rules.yaml",
            "loaded_teams": team_service.load(_DEMO / "teams.yaml"),
        }
    return evaluate_service.evaluate(
        con, directory, now=_NOW, dry_run=dry_run, run_id=run_id, **kwargs
    )


def _table(result):
    """One line per decision: asset, advisory, package, tier, rule, domain,
    owner, queue, lifecycle. Sorted, so a golden file is stable."""
    domains = {d.finding_id: d for d in result.decisions}
    lines = []
    for row in result.rows:
        decision = domains[row.finding_id]
        asset = row.asset_id.split(":", 1)[1].removeprefix(
            "registry.example.test/"
        )
        lines.append(
            " | ".join(
                [
                    asset,
                    row.advisory_id,
                    row.package_key.split(":")[-1],
                    row.priority_tier.value,
                    str(row.priority_rule),
                    decision.remediation_domain.value,
                    str(row.owner),
                    row.primary_queue.value,
                    row.lifecycle_state.value,
                ]
            )
        )
    return "\n".join(sorted(lines)) + "\n"


# --- the demo is synthetic ---------------------------------------------------


def test_the_demo_is_synthetic_apart_from_public_cve_ids():
    documentation = [
        ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ]
    ids = set()
    for name in _FILES:
        text = (_DEMO / f"{name}.json").read_text()
        for found in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            assert any(ipaddress.ip_address(found) in n for n in documentation)
        for host in re.findall(r"https?://([\w.-]+)", text):
            assert host.endswith(".example.test"), host
        for host in re.findall(r"\b([\w-]+(?:\.[\w-]+)+)/team/", text):
            assert host.endswith(".example.test"), host
        ids |= set(re.findall(r"CVE-\d{4}-\d+", text))
    assert ids == set(_EPSS)
    for name in ("fleet_rules.yaml", "teams.yaml"):
        for host in re.findall(
            r"\b([\w-]+(?:\.[\w-]+)+)/team/", (_DEMO / name).read_text()
        ):
            assert host.endswith(".example.test"), host


# --- ingest ----------------------------------------------------------------


def test_ingest_stores_each_artifact_with_its_cluster_and_findings(env):
    con, _, _ = env
    assets = con.execute(
        "SELECT asset_id, asset_type, cluster, operating_system FROM assets"
        " ORDER BY 1"
    ).fetchall()
    assert assets == [
        (
            "image:registry.example.test/team/app:1.4.2",
            "container",
            _APP,
            "redhat 9.4",
        ),
        (
            "image:registry.example.test/team/app:1.4.3",
            "container",
            _APP,
            "redhat 9.4",
        ),
        (
            "image:registry.example.test/team/worker:2.0",
            "container",
            "registry.example.test/team/worker",
            "alpine 3.19.1",
        ),
        (
            "repo:https://git.example.test/team/api.git",
            "repo",
            "https://git.example.test/team/api.git",
            None,
        ),
    ]
    per_asset = con.execute(
        "SELECT asset_id, count(*) FROM findings GROUP BY 1 ORDER BY 1"
    ).fetchall()
    assert [n for _, n in per_asset] == [5, 2, 1, 1]
    assert con.execute(
        "SELECT image_digest IS NOT NULL, count(*) FROM scans GROUP BY 1"
        " ORDER BY 1"
    ).fetchall() == [(False, 1), (True, 3)]


# --- priority --------------------------------------------------------------


def _short(asset_id):
    """`team/app:1.4.2` from `image:registry.example.test/team/app:1.4.2`."""
    return asset_id.split(":", 1)[1].removeprefix("registry.example.test/")


def _tiers(result):
    return {
        (_short(r.asset_id), r.advisory_id): (r.priority_tier, r.priority_rule)
        for r in result.rows
    }


def test_without_rules_every_image_is_treated_as_internet_facing(env):
    tiers = _tiers(_evaluate(env, rules=False))
    assert tiers[("team/app:1.4.2", "CVE-2021-44228")] == (_T.ACT_NOW, 1)
    assert tiers[("team/app:1.4.2", "CVE-2023-38545")] == (_T.ACT_NOW, 5)
    assert tiers[("team/app:1.4.2", "CVE-2022-4450")] == (_T.ACT_SOON, 6)
    assert tiers[("team/app:1.4.2", "CVE-2023-3817")] == (_T.TRACK, 11)
    assert tiers[("team/app:1.4.2", "GHSA-2099-demo-0001")] == (
        _T.UNSCORED,
        15,
    )
    assert {t for t, _ in tiers.values()} == {
        _T.ACT_NOW,
        _T.ACT_SOON,
        _T.TRACK,
        _T.UNSCORED,
    }


def test_the_defaults_set_exposure_for_an_image_that_no_host_rule_can_name(env):
    plain = _tiers(_evaluate(env, rules=False))
    ruled = _tiers(_evaluate(env))
    key = ("team/app:1.4.2", "CVE-2021-44228")
    assert plain[key] == (_T.ACT_NOW, 1)
    # Internal production by the defaults: the same KEV CVE is still ACT_NOW
    # (rule 2) but the EPSS ones move down a tier.
    assert ruled[key] == (_T.ACT_NOW, 2)
    assert plain[("team/app:1.4.2", "CVE-2023-38545")] == (_T.ACT_NOW, 5)
    assert ruled[("team/app:1.4.2", "CVE-2023-38545")] == (_T.ACT_SOON, 7)


# --- routing: domain, owner by image name, queue, lifecycle -----------------


def test_the_decisions_match_the_golden_file(env):
    expected = (_EXPECTED / "trivy_decisions.txt").read_text()
    assert _table(_evaluate(env)) == expected


def test_every_finding_has_a_domain_an_owner_and_a_named_lifecycle_reason(env):
    result = _evaluate(env)
    assert {d.remediation_domain for d in result.decisions} == {
        enums.RemediationDomain.CONTAINER_IMAGE,
        enums.RemediationDomain.APPLICATION_DEPENDENCY,
    }
    assert {r.owner for r in result.rows} == {
        "app-team",
        "image-platform",
        "tools-team",
    }
    # No vendor or OSV data is synced here, so the OS packages are UNKNOWN
    # with a reason that names why, and the language packages take Trivy's
    # own fixed version (V2B-D29).
    by_domain = {
        domain: {
            d.lifecycle_state
            for d in result.decisions
            if d.remediation_domain == domain
        }
        for domain in {d.remediation_domain for d in result.decisions}
    }
    assert by_domain == {
        enums.RemediationDomain.CONTAINER_IMAGE: {enums.LifecycleState.UNKNOWN},
        enums.RemediationDomain.APPLICATION_DEPENDENCY: {
            enums.LifecycleState.PATCH_AVAILABLE
        },
    }


def test_the_owner_follows_the_image_name_not_the_tag(env, tmp_path):
    result = _evaluate(env)
    owners = {
        (r.asset_id.rsplit(":", 1)[1], r.advisory_id): r.owner
        for r in result.rows
        if r.asset_id.startswith(f"image:{_APP}:")
    }
    assert owners[("1.4.2", "CVE-2022-4450")] == "image-platform"
    assert owners[("1.4.3", "CVE-2022-4450")] == "image-platform"
    assert owners[("1.4.2", "GHSA-2099-demo-0001")] == "app-team"
    assert owners[("1.4.3", "GHSA-2099-demo-0001")] == "app-team"
    # A tag nobody has seen takes the owner with no change to any file.
    con, directory, _ = env
    text = (_DEMO / "app-1.4.3.json").read_text().replace("1.4.3", "1.4.4")
    newest = tmp_path / "app-1.4.4.json"
    newest.write_text(text)
    ingest_service.ingest_file(con, newest, now=_NOW)
    again = {
        (r.asset_id.rsplit(":", 1)[1], r.advisory_id): r.owner
        for r in evaluate_service.evaluate(
            con,
            directory,
            now=_NOW,
            dry_run=True,
            fleet_rules_path=_DEMO / "fleet_rules.yaml",
            loaded_teams=team_service.load(_DEMO / "teams.yaml"),
        ).rows
        if r.asset_id.startswith(f"image:{_APP}:")
    }
    assert again[("1.4.4", "CVE-2022-4450")] == "image-platform"
    assert again[("1.4.4", "GHSA-2099-demo-0001")] == "app-team"


def test_a_team_that_does_not_accept_the_domain_gets_the_finding_unassigned(
    env,
):
    teams = env[2] / "teams.yaml"
    teams.write_text(
        "teams:\n  - name: app-team\n    accepts: [application_dependency]\n"
        "  - name: image-platform\n    accepts: [application_dependency]\n"
        "  - name: tools-team\n    accepts: [container_image,"
        " application_dependency]\n",
        encoding="utf-8",
    )
    con, directory, _ = env
    result = evaluate_service.evaluate(
        con,
        directory,
        now=_NOW,
        dry_run=True,
        fleet_rules_path=_DEMO / "fleet_rules.yaml",
        loaded_teams=team_service.load(teams),
    )
    owners = {r.owner for r in result.rows if "/app:" in r.asset_id}
    assert "unassigned" in owners
    assert "image-platform" not in owners


# --- an exception by cluster covers every tag ------------------------------


def test_one_cluster_exception_covers_every_tag_and_nothing_else(env):
    con, _, _ = env
    exception_service.add_exception(
        con,
        scope=enums.ScopeType.ADVISORY_CLUSTER,
        target=_APP,
        exception_type=enums.ExceptionType.RISK_ACCEPTED,
        reason="synthetic acceptance",
        approved_by="test",
        expires="2026-12-20",
        advisory="CVE-2022-4450",
        now=_NOW,
    )
    result = _evaluate(env)
    suppressed = {
        (_short(r.asset_id), r.advisory_id)
        for r in result.rows
        if r.primary_queue == enums.PrimaryQueue.SUPPRESSED
    }
    assert suppressed == {
        ("team/app:1.4.2", "CVE-2022-4450"),
        ("team/app:1.4.3", "CVE-2022-4450"),
    }
    # The same CVE in another image, and other CVEs in this one, are not.
    worker = [r for r in result.rows if "/worker:" in r.asset_id]
    assert [r.primary_queue for r in worker] == [
        enums.PrimaryQueue.TRIAGE_REVIEW
    ]


# --- a new tag does not inherit anything ----------------------------------


def test_a_new_tag_is_its_own_asset_and_closes_nothing_of_the_old_tag(env):
    con, _, _ = env
    # app:1.4.3 was ingested after app:1.4.2 and no longer has log4j or curl;
    # that does not close them on 1.4.2, which is a different asset.
    statuses = con.execute(
        "SELECT f.asset_id, f.advisory_id, h.status FROM finding_history h"
        " JOIN findings f USING (finding_id) WHERE f.asset_id LIKE ?"
        " ORDER BY 1, 2",
        [f"image:{_APP}:%"],
    ).fetchall()
    assert {s for _, _, s in statuses} == {"open"}
    old = {a for asset, a, _ in statuses if asset.endswith(":1.4.2")}
    new = {a for asset, a, _ in statuses if asset.endswith(":1.4.3")}
    assert "CVE-2021-44228" in old and "CVE-2021-44228" not in new
    assert "CVE-2023-38545" in old and "CVE-2023-38545" not in new


# --- priority-vs-source works unchanged ------------------------------------


def test_priority_against_the_source_counts_the_trivy_severity(env):
    result = _evaluate(env, dry_run=False, run_id="run-acceptance")
    counts = source_facts.comparison(env[0], result.run.run_id)
    now, soon = counts[_T.ACT_NOW], counts[_T.ACT_SOON]
    # ACT_NOW is log4j (CRITICAL); ACT_SOON is curl (CRITICAL) and three
    # OpenSSL findings (HIGH). None is medium or low, none lacks a severity.
    assert (now.findings, now.cves, now.medium_or_low) == (1, 1, 0)
    assert (soon.findings, soon.cves, soon.medium_or_low) == (4, 2, 0)
    assert (now.no_source_data, soon.no_source_data) == (0, 0)
    # Trivy gives no SLA, and the demo reports are all status `fixed`.
    assert (now.not_breached, now.long_sla, soon.long_sla) == (0, 0, 0)
    assert (now.status_not_affected, soon.status_no_fix) == (0, 0)


# --- the command line ------------------------------------------------------


@pytest.fixture(name="cli_db")
def _cli_db(tmp_path, monkeypatch):
    monkeypatch.setattr(feed_service, "default_fetcher", _fetcher)
    database = str(tmp_path / "t.duckdb")

    def run(*args):
        return _RUNNER.invoke(cli.app, ["--db", database, *args])

    assert run("sync-feeds", "--no-amazon-linux").exit_code == 0
    for name in _FILES:
        done = run("ingest", str(_DEMO / f"{name}.json"))
        assert done.exit_code == 0, done.output
    done = run(
        "evaluate",
        "--fleet-rules",
        str(_DEMO / "fleet_rules.yaml"),
        "--teams",
        str(_DEMO / "teams.yaml"),
    )
    assert done.exit_code == 0, done.output
    return run


def test_actions_match_the_golden_file(cli_db):
    result = cli_db("actions")
    assert result.exit_code == 0
    # The run ID is random; everything else is exact.
    text = re.sub(r"\(run run-[0-9a-f]+\)", "(run RUN)", result.stdout)
    assert text == (_EXPECTED / "trivy_actions.txt").read_text()


@pytest.mark.parametrize(
    "command", ["actions", "priority-vs-source", "context-coverage"]
)
def test_counts_only_reports_print_no_image_or_repository_name(cli_db, command):
    for extra in ([], ["--format", "json"]):
        result = cli_db(command, *extra)
        if result.exit_code != 0 and "--format" in extra:
            continue  # a command without a JSON form
        assert result.exit_code == 0, result.output
        for leak in (
            "registry.example.test",
            "git.example.test",
            "team/app",
            "team/worker",
            "team/api",
            "image:",
            "repo:",
            "sha256:",
            "app-team",
            "image-platform",
            "tools-team",
            "1.4.2",
        ):
            assert leak not in result.output
        assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", result.output)


def test_the_json_report_names_each_tag_in_full_with_its_owner(cli_db):
    result = cli_db("report", "--format", "json")
    assert result.exit_code == 0
    document = json.loads(result.stdout)
    owners = {
        (r["asset"]["asset_id"], r["advisory"]): r["owner"]
        for r in document["findings"]
    }
    assert (
        owners[("image:registry.example.test/team/app:1.4.2", "CVE-2023-38545")]
        == "image-platform"
    )
    assert (
        owners[
            (
                "image:registry.example.test/team/app:1.4.3",
                "GHSA-2099-demo-0001",
            )
        ]
        == "app-team"
    )
