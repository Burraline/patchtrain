"""Stage 1 keeps only the VEX entries for packages the fleet has."""

import datetime
import uuid

import feed_fakes

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import redhat_csaf
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import snapshots

_UTC = datetime.timezone.utc
_FETCHED = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_CVE = feed_fakes.VEX_CVE


def _store_vex(con, directory):
    """Stores a Red Hat snapshot whose one file is the sample VEX."""
    raw = feed_fakes.vex_for(_CVE)
    digest = snapshots.sha256_hex(raw)
    snapshots.write_blob(
        directory, enums.FeedName.REDHAT_CSAF, digest, redhat_csaf.compress(raw)
    )
    snapshots.write_snapshot(
        con,
        directory,
        enums.FeedName.REDHAT_CSAF,
        redhat_csaf.encode_manifest(redhat_csaf.Manifest({_CVE: digest}, {})),
        fetched_at=_FETCHED + datetime.timedelta(days=1),
        extension="json",
    )


def test_stage1_caches_the_fleets_packages_and_the_source_rows(tmp_path):
    """The sample VEX names libfoo, libbar, and libqux; a libfoo-only fleet
    keeps libfoo, source rows, and bare component rows, but not libbar."""
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_FETCHED, fetcher=feed_fakes.Fetcher()
    )
    _store_vex(con, directory)
    feeds = feed_service.load_feeds(con, directory)
    document = feeds.redhat.document(_CVE)
    assert {e.name for e in document.statuses} >= {"libfoo", "libbar"}

    item = records.StoredFinding(
        finding_id=uuid.uuid4(),
        scan_id="scan-1",
        finding=records.FindingRecord(
            asset_id="fqdn:a.example.test",
            advisory_id=_CVE,
            cve_id=_CVE,
            package_key="libfoo",
            raw_plugin_id="900001",
            title="T",
            cvss_score=5.0,
            arch="x86_64",
            package_name="libfoo",
            installed_version="1.1.1k-5.el8_7",
            package_ecosystem=enums.PackageEcosystem.RPM,
        ),
        reopened_at=None,
    )
    cache = {}
    # `_stage1` owns the cache and the filter; `evaluate` exposes neither.
    evaluate_service._stage1(  # pylint: disable=protected-access
        item,
        records.AssetOs(),
        feeds,
        cache,
        _FETCHED.date(),
        frozenset({"libfoo"}),
        {_CVE: _FETCHED},
    )
    kept = {(e.name, e.arch) for e in cache[_CVE].statuses}
    # The fleet's own package, source rows, and bare component rows stay:
    # the source match (V1B-D30) needs them.
    assert ("libfoo", "x86_64") in kept and ("libfoo", "src") in kept
    assert any(e.version_release is None for e in cache[_CVE].statuses)
    # Versioned rows of packages the fleet does not have are dropped.
    assert {"libbar", "libqux"}.isdisjoint({name for name, _ in kept})
    con.close()
