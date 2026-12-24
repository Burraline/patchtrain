"""Syncing and using Ubuntu's VEX archive (V4-D22).

Off by default: the archive is 88.6 MB and takes minutes to read. With it on,
an Ubuntu finding that OVAL lists with no fix, and that Canonical's VEX lists
as under investigation, is `UNKNOWN`, not `UPSTREAM_UNPATCHED`. Synthetic data
only (`CVE-2099-*`).
"""

import datetime
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.feeds import ubuntu_vex
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import snapshots

_UTC = datetime.timezone.utc
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_FETCHED = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_S = enums.LifecycleState
_R = enums.LifecycleReason
_F = enums.FeedName
_CVE = "CVE-2099-0001"
_OVAL = [{"cve": _CVE, "binaries": ["curl", "libcurl4"], "fix": None}]
_PENDING = {_CVE: [("under_investigation", "jammy", "curl")]}


@pytest.fixture(autouse=True)
def _small_archives(monkeypatch):
    monkeypatch.setattr(ubuntu_vex, "MIN_DOCUMENTS", 1)


def _network(statuses=None):
    network = feed_fakes.Fetcher()
    network.ubuntu["jammy"] = feed_fakes.ubuntu_oval(_OVAL)
    network.ubuntu_vex = feed_fakes.ubuntu_vex_archive(statuses)
    return network


def _sync(con, directory, network, **kwargs):
    return feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=network,
        sleep=lambda _: None,
        **kwargs,
    )


def _report(package="curl", installed="7.81.0-1"):
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "registry.example.test/team/app:1",
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": "ubuntu", "Name": "22.04"}},
            "Results": [
                {
                    "Class": "os-pkgs",
                    "Type": "ubuntu",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": _CVE,
                            "PkgName": package,
                            "InstalledVersion": installed,
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
    ).encode()


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "app.json"
    path.write_bytes(_report())
    ingest_service.ingest_file(con, path, now=_FETCHED)
    yield con, directory
    con.close()


def _decision(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    (row,) = result.rows
    # One reason's words can begin another's, so the longest match is it.
    reason = max(
        (
            r
            for r in _R
            if f"lifecycle {row.lifecycle_state.value}: {r.value}"
            in row.rationale
        ),
        key=lambda r: len(r.value),
    )
    return result, row.lifecycle_state, reason


def _vex(results):
    return [r for r in results if r.feed == _F.UBUNTU_VEX]


# --- the sync ---------------------------------------------------------------


def test_it_is_off_by_default_and_asks_canonical_for_nothing_more(env):
    con, directory = env
    network = _network(_PENDING)
    results = _sync(con, directory, network)
    assert _vex(results) == []
    assert ubuntu_vex.URL not in network.urls


def test_on_it_stores_the_archive_and_its_extract(env):
    con, directory = env
    network = _network(_PENDING)
    results = _sync(con, directory, network, ubuntu_vex_enabled=True)
    (result,) = _vex(results)
    assert (result.changed, result.record_count) == (True, 1)
    assert network.urls.count(ubuntu_vex.URL) == 1
    held = snapshots.latest_snapshot(con, _F.UBUNTU_VEX)
    assert held == result.snapshot
    stored = snapshots.read_extract(
        con, directory, held, format_version=ubuntu_vex.EXTRACT_FORMAT
    )
    assert ubuntu_vex.from_extract(stored).under_investigation(
        _CVE, "jammy", "curl"
    )


def test_the_request_names_nothing_of_the_fleet(env):
    con, directory = env
    network = _network(_PENDING)
    _sync(con, directory, network, ubuntu_vex_enabled=True)
    canonical = [u for u in network.urls if "canonical" in u]
    assert ubuntu_vex.URL in canonical
    assert not any(_CVE in u or "curl" in u for u in network.urls)


def test_the_same_archive_again_is_not_read_again(env, monkeypatch):
    con, directory = env
    network = _network(_PENDING)
    _sync(con, directory, network, ubuntu_vex_enabled=True)
    monkeypatch.setattr(
        ubuntu_vex,
        "extract",
        lambda *_: pytest.fail("the unchanged archive was read again"),
    )
    (result,) = _vex(_sync(con, directory, network, ubuntu_vex_enabled=True))
    assert (result.changed, result.record_count) == (False, 1)


def test_a_run_with_it_off_reports_the_stored_snapshot_and_asks_for_nothing(
    env,
):
    con, directory = env
    _sync(con, directory, _network(_PENDING), ubuntu_vex_enabled=True)
    silent = _network(_PENDING)
    (result,) = _vex(_sync(con, directory, silent))
    assert (result.changed, result.record_count) == (False, 1)
    assert ubuntu_vex.URL not in silent.urls


def test_an_unreadable_archive_is_refused_and_not_stored(env):
    con, directory = env
    network = _network(_PENDING)
    network.ubuntu_vex = b"not an archive"
    with pytest.raises(feed_service.PartialSyncError):
        _sync(con, directory, network, ubuntu_vex_enabled=True)
    assert snapshots.latest_snapshot(con, _F.UBUNTU_VEX) is None


def test_offline_with_no_snapshot_is_not_an_error(env):
    con, directory = env
    _sync(con, directory, _network())
    silent = feed_fakes.Fetcher()
    results = _sync(con, directory, silent, offline=True)
    assert _vex(results) == []
    assert not silent.calls


def test_offline_builds_an_extract_that_is_missing(env):
    con, directory = env
    _sync(con, directory, _network(_PENDING), ubuntu_vex_enabled=True)
    con.execute(
        "DELETE FROM feed_extracts WHERE snapshot_id LIKE 'ubuntu_vex%'"
    )
    silent = feed_fakes.Fetcher()
    (result,) = _vex(_sync(con, directory, silent, offline=True))
    assert (result.changed, result.record_count) == (False, 1)
    assert not silent.calls
    assert snapshots.read_extract(
        con,
        directory,
        result.snapshot,
        format_version=ubuntu_vex.EXTRACT_FORMAT,
    )


# --- the decision -----------------------------------------------------------


def test_no_fix_and_under_investigation_is_unknown(env):
    con, directory = env
    _sync(con, directory, _network(_PENDING), ubuntu_vex_enabled=True)
    result, state, reason = _decision(con, directory)
    assert (state, reason) == (_S.UNKNOWN, _R.UBUNTU_NOT_TRIAGED)
    assert any(i.startswith("ubuntu_vex") for i in result.run.feed_snapshot_ids)


def test_no_fix_and_not_under_investigation_is_still_unpatched(env):
    con, directory = env
    network = _network({_CVE: [("affected", "jammy", "curl")]})
    _sync(con, directory, network, ubuntu_vex_enabled=True)
    _, state, reason = _decision(con, directory)
    assert (state, reason) == (_S.UPSTREAM_UNPATCHED, _R.UBUNTU_NO_FIX)


def test_a_deferred_cve_is_still_unpatched(env):
    con, directory = env
    network = _network({_CVE: [("deferred", "jammy", "curl")]})
    _sync(con, directory, network, ubuntu_vex_enabled=True)
    _, state, reason = _decision(con, directory)
    assert (state, reason) == (_S.UPSTREAM_UNPATCHED, _R.UBUNTU_NO_FIX)


def test_another_package_or_release_does_not_count(env):
    con, directory = env
    network = _network(
        {
            _CVE: [
                ("under_investigation", "jammy", "wget"),
                ("under_investigation", "noble", "curl"),
            ]
        }
    )
    _sync(con, directory, network, ubuntu_vex_enabled=True)
    _, state, reason = _decision(con, directory)
    assert (state, reason) == (_S.UPSTREAM_UNPATCHED, _R.UBUNTU_NO_FIX)


def test_without_the_archive_the_answer_is_as_before(env):
    con, directory = env
    _sync(con, directory, _network(_PENDING))
    result, state, reason = _decision(con, directory)
    assert (state, reason) == (_S.UPSTREAM_UNPATCHED, _R.UBUNTU_NO_FIX)
    assert not any(
        i.startswith("ubuntu_vex") for i in result.run.feed_snapshot_ids
    )


def test_a_fix_wins_over_under_investigation(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "app.json"
    path.write_bytes(_report("libexpat1", "2.4.7-1"))
    ingest_service.ingest_file(con, path, now=_FETCHED)
    network = _network({_CVE: [("under_investigation", "jammy", "libexpat1")]})
    network.ubuntu["jammy"] = feed_fakes.ubuntu_oval(
        [
            {
                "cve": _CVE,
                "binaries": ["libexpat1"],
                "fix": "2.4.7-1ubuntu0.3",
            }
        ]
    )
    _sync(con, directory, network, ubuntu_vex_enabled=True)
    _, state, reason = _decision(con, directory)
    assert (state, reason) == (_S.PATCH_AVAILABLE, _R.UBUNTU_FIX_AVAILABLE)
    con.close()


def test_a_snapshot_with_no_extract_is_a_user_error(env):
    con, directory = env
    _sync(con, directory, _network(_PENDING), ubuntu_vex_enabled=True)
    con.execute(
        "DELETE FROM feed_extracts WHERE snapshot_id LIKE 'ubuntu_vex%'"
    )
    with pytest.raises(errors.UserError, match="sync-feeds --offline"):
        evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)


def test_the_archive_is_not_read_without_a_finding_on_ubuntu(env):
    con, directory = env
    _sync(con, directory, _network(_PENDING), ubuntu_vex_enabled=True)
    assert feed_service.load_feeds(con, directory).ubuntu_vex is None


def test_the_report_credits_canonical_for_it(env):
    con, directory = env
    _sync(con, directory, _network(_PENDING), ubuntu_vex_enabled=True)
    evaluate_service.evaluate(con, directory, now=_NOW)
    run = report_service.stored_report(con).run
    lines = report_service.feed_credits(run.feed_snapshot_ids)
    assert (
        "Ubuntu triage status: Ubuntu VEX data, Canonical Ltd."
        " (https://security-metadata.canonical.com/vex), CC BY-SA 4.0."
    ) in lines
