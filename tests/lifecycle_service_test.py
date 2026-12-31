"""Stage 1 through the services: stored findings, snapshots, decisions."""

import datetime
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import redhat_csaf
from patchtrain.ingest import drafts
from patchtrain.ingest import rpm_output
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import repository
from patchtrain.store import snapshots

_UTC = datetime.timezone.utc
# The sample endoflife file uses invented dates in 2099: release 9 is out on
# 2099-01-01, release 8 ends on 2099-05-31.
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_FETCHED = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_S = enums.LifecycleState
_R = enums.LifecycleReason
_CVE = (
    feed_fakes.VEX_CVE
)  # The sample VEX file: libfoo fixed, libbar not affected.
_RHEL8 = "fqdn:rhel8.example.test"
_NO_BRANCH = "fqdn:unknown.example.test"
_ROCKY8 = "fqdn:rocky8.example.test"
_RHEL8B = "fqdn:rhel8b.example.test"


def _asset(asset_id, branch, approx=False):
    return records.AssetRecord(
        asset_id=asset_id,
        asset_type=enums.AssetType.HOST,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn=asset_id.split(":", 1)[1],
        ip_address=None,
        operating_system=None,
        first_seen=_FETCHED,
        last_seen=_FETCHED,
        os_major_branch=branch,
        is_derivative_approx=approx,
    )


def _finding(asset_id, package, installed, arch="x86_64", cve=_CVE, rpm=True):
    return records.FindingRecord(
        asset_id=asset_id,
        advisory_id=cve,
        cve_id=cve,
        package_key=package or "900001",
        raw_plugin_id="900001",
        title="T",
        cvss_score=5.0,
        arch=arch,
        package_name=package,
        installed_version=installed,
        package_ecosystem=enums.PackageEcosystem.RPM if rpm else None,
    )


_FINDINGS = {
    "patch": _finding(_RHEL8, "libfoo", "1.1.1k-5.el8_7"),
    "not_affected": _finding(_RHEL8, "libbar", "2.0-1.el8_7", arch="noarch"),
    "no_minor": _finding(_RHEL8B, "libbar", "2.0-1.el8", arch="noarch"),
    "no_branch": _finding(_NO_BRANCH, "libfoo", "1.1.1k-5.el8_7"),
    "rocky": _finding(_ROCKY8, "libfoo", "1.1.1k-9.el8_7.rocky.0.1"),
    "not_rpm": _finding(_RHEL8, None, None, arch="", rpm=False),
    "other_cve": _finding(
        _RHEL8, "libfoo", "1.1.1k-5.el8_7", cve="CVE-2099-0007"
    ),
}


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    scan = records.ScanRecord(
        "scan-1",
        enums.SourceFormat.NESSUS_XML,
        "x.nessus",
        None,
        _FETCHED,
        4,
        7,
    )
    parsed = records.ParsedScan(
        None,
        (
            _asset(_RHEL8, "rhel-8"),
            _asset(_NO_BRANCH, None),
            _asset(_ROCKY8, "rocky-8", approx=True),
            _asset(_RHEL8B, "rhel-8"),
        ),
        tuple(_FINDINGS.values()),
    )
    repository.save_scan(con, scan, parsed)
    feed_service.sync_feeds(
        con, directory, now=_FETCHED, fetcher=feed_fakes.Fetcher()
    )
    yield con, directory
    con.close()


def _states(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW)
    by_key = {
        (f.asset_id, f.package_name, f.cve_id): d
        for d in result.decisions
        for f in [
            next(
                s.finding
                for s in repository.latest_findings(con)
                if s.finding_id == d.finding_id
            )
        ]
    }
    return result, {
        name: by_key[(f.asset_id, f.package_name, f.cve_id)]
        for name, f in _FINDINGS.items()
    }


def _mirror_with(con, directory, files, as_of=None):
    """Replaces the empty Red Hat snapshot with one holding `files`."""
    hashes = {}
    for cve, raw in files.items():
        digest = snapshots.sha256_hex(raw)
        snapshots.write_blob(
            directory,
            enums.FeedName.REDHAT_CSAF,
            digest,
            redhat_csaf.compress(raw),
        )
        hashes[cve] = digest
    manifest = redhat_csaf.Manifest(hashes, {}, as_of)
    snapshots.write_snapshot(
        con,
        directory,
        enums.FeedName.REDHAT_CSAF,
        redhat_csaf.encode_manifest(manifest),
        fetched_at=_FETCHED + datetime.timedelta(days=1),
        extension="json",
    )


def test_ingest_marks_extracted_packages_as_rpm(env):
    con, _ = env
    package = rpm_output.RpmPackage(
        "libfoo", "x86_64", "1-1.el8", None, "", False
    )
    plain = drafts.Draft("CVE-2099-5", "CVE-2099-5", "900001", "T", 5.0)
    with_package = plain._replace(package=package)
    assert drafts.bind("a", with_package).package_ecosystem == (
        enums.PackageEcosystem.RPM
    )
    assert drafts.bind("a", plain).package_ecosystem is None
    stored = {
        s.finding.package_name: s.finding.package_ecosystem
        for s in repository.latest_findings(con)
    }
    assert stored["libfoo"] == enums.PackageEcosystem.RPM
    assert stored[None] is None


def test_default_empty_snapshot_gives_unknown_with_the_reason_not_a_crash(env):
    con, directory = env
    result, decisions = _states(con, directory)
    for name in ("patch", "not_affected", "no_minor", "rocky", "other_cve"):
        decision = decisions[name]
        assert decision.lifecycle_state == _S.UNKNOWN
        assert "Red Hat lookup not enabled" in decision.rationale
    assert "no OS branch: the scans have no OS information" in (
        decisions["no_branch"].rationale
    )
    assert "not an RPM package finding" in decisions["not_rpm"].rationale
    report = report_service.render(
        report_service.ReportData(result.run, result.rows, stored=True),
        report_service.ReportFormat.JSON,
    )
    reasons = {f["lifecycle_reason"] for f in json.loads(report)["findings"]}
    assert "Red Hat lookup not enabled" in reasons


def test_every_red_hat_lookup_finding_has_its_code_rocky_too(env):
    # Rocky and Alma add a note after the reason (OS-D38).
    con, directory = env
    result, _ = _states(con, directory)

    report = report_service.render(
        report_service.ReportData(result.run, result.rows, stored=True),
        report_service.ReportFormat.JSON,
    )

    off = [
        (f["lifecycle_reason"], f["lifecycle_hint_code"])
        for f in json.loads(report)["findings"]
        if f["lifecycle_reason"].startswith("Red Hat lookup not enabled")
    ]
    assert (
        "Red Hat lookup not enabled; Rocky/Alma use Red Hat data as an"
        " approximation",
        "REDHAT_LOOKUP_NOT_ENABLED",
    ) in off
    assert len(off) == 5
    assert {code for _, code in off} == {"REDHAT_LOOKUP_NOT_ENABLED"}


def test_stored_snapshot_decides_each_state_offline(env):
    con, directory = env
    _mirror_with(con, directory, {_CVE: feed_fakes.vex_for(_CVE)})
    _, decisions = _states(con, directory)
    assert {name: d.lifecycle_state for name, d in decisions.items()} == {
        "patch": _S.PATCH_AVAILABLE,
        "not_affected": _S.VENDOR_NOT_AFFECTED,
        "no_minor": _S.UNKNOWN,
        "no_branch": _S.UNKNOWN,
        "rocky": _S.SCANNER_FALSE_POSITIVE,
        "not_rpm": _S.UNKNOWN,
        "other_cve": _S.UNKNOWN,
    }
    assert "installed minor release unknown" in decisions["no_minor"].rationale
    assert "Rocky/Alma" in decisions["rocky"].rationale
    assert "fix 1:1.1.1k-9.el8_7" in decisions["patch"].rationale
    # CVE-2099-0007 is absent from a snapshot that has files but no mirror time.
    assert "not fetched yet" in decisions["other_cve"].rationale
    assert decisions["patch"].evaluated_installed_version == "1.1.1k-5.el8_7"
    assert not any(d.asset_eol_warning for d in decisions.values())


def test_a_mirrored_snapshot_says_red_hat_has_no_record(env):
    con, directory = env
    _mirror_with(
        con, directory, {_CVE: feed_fakes.vex_for(_CVE)}, as_of=_FETCHED
    )
    _, decisions = _states(con, directory)
    assert "Red Hat has no record" in decisions["other_cve"].rationale


def test_decisions_store_the_stage_1_columns(env):
    con, directory = env
    _mirror_with(con, directory, {_CVE: feed_fakes.vex_for(_CVE)})
    result, _ = _states(con, directory)
    rows = con.execute(
        "SELECT lifecycle_state, evaluated_installed_version,"
        " unsupported_component_flag, upgrade_target, asset_eol_warning"
        " FROM decisions WHERE run_id = ?"
        " AND lifecycle_state = 'PATCH_AVAILABLE'",
        [result.run.run_id],
    ).fetchall()
    assert rows == [("PATCH_AVAILABLE", "1.1.1k-5.el8_7", False, None, False)]


def test_dry_run_matches_the_stored_run(env):
    con, directory = env
    _mirror_with(con, directory, {_CVE: feed_fakes.vex_for(_CVE)})
    real = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    dry = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="r1", dry_run=True
    )
    assert [(d.lifecycle_state, d.rationale) for d in real.decisions] == [
        (d.lifecycle_state, d.rationale) for d in dry.decisions
    ]


def test_missing_reason_tells_the_three_cases_apart(env):
    con, directory = env
    empty = feed_service.load_redhat(con, directory)
    assert empty.missing_reason("CVE-2099-1") == _R.LOOKUP_OFF
    _mirror_with(con, directory, {_CVE: feed_fakes.vex_for(_CVE)})
    legacy = feed_service.load_redhat(con, directory)
    assert legacy.missing_reason("cve-2099-1") == _R.NOT_FETCHED
    _mirror_with(
        con, directory, {_CVE: feed_fakes.vex_for(_CVE)}, as_of=_FETCHED
    )
    mirrored = feed_service.load_redhat(con, directory)
    assert mirrored.missing_reason("CVE-2099-1") == _R.NO_RECORD


_VEX_REMEDIATIONS = {
    "document": {"category": "csaf_vex", "tracking": {"id": "CVE-2099-0003"}},
    "vulnerabilities": [
        {
            "cve": "CVE-2099-0003",
            "product_status": {
                "known_affected": ["red_hat_enterprise_linux_8:x"]
            },
            "remediations": [
                {
                    "category": "mitigation",
                    "product_ids": ["red_hat_enterprise_linux_8:x"],
                },
                {
                    "category": "no_fix_planned",
                    "product_ids": ["red_hat_enterprise_linux_8:x"],
                },
                {
                    "category": "workaround",
                    "product_ids": ["red_hat_enterprise_linux_8:x"],
                },
            ],
        }
    ],
}


def test_the_strongest_remediation_wins_whatever_the_file_order():
    document = redhat_csaf.parse(json.dumps(_VEX_REMEDIATIONS).encode())
    assert (
        document.statuses[0].remediation == enums.VexRemediation.NO_FIX_PLANNED
    )
    reversed_groups = dict(_VEX_REMEDIATIONS)
    reversed_groups["vulnerabilities"] = [
        dict(
            _VEX_REMEDIATIONS["vulnerabilities"][0],
            remediations=list(
                reversed(
                    _VEX_REMEDIATIONS["vulnerabilities"][0]["remediations"]
                )
            ),
        )
    ]
    again = redhat_csaf.parse(json.dumps(reversed_groups).encode())
    assert again.statuses[0].remediation == enums.VexRemediation.NO_FIX_PLANNED


def test_after_a_mirror_run_a_cve_newer_than_the_sync_is_not_fetched(env):
    con, directory = env
    _mirror_with(
        con, directory, {_CVE: feed_fakes.vex_for(_CVE)}, as_of=_FETCHED
    )
    mirrored = feed_service.load_redhat(con, directory)
    before = _FETCHED - datetime.timedelta(days=1)
    after = _FETCHED + datetime.timedelta(seconds=1)
    assert mirrored.missing_reason("CVE-2099-1", before) == _R.NO_RECORD
    assert mirrored.missing_reason("CVE-2099-1", _FETCHED) == _R.NO_RECORD
    assert mirrored.missing_reason("CVE-2099-1", after) == _R.NOT_FETCHED
    assert mirrored.missing_reason("CVE-2099-1", None) == _R.NO_RECORD


def test_cve_first_seen_is_the_earliest_history_time(env):
    con, _ = env
    first = repository.cve_first_seen(con)
    assert first[_CVE] == _FETCHED
    assert set(first.values()) == {_FETCHED}


def test_evaluate_keeps_the_source_rows_a_binary_needs(env):
    con, directory = env
    later = _FETCHED + datetime.timedelta(days=1)
    repository.save_scan(
        con,
        records.ScanRecord(
            "scan-2",
            enums.SourceFormat.NESSUS_XML,
            "y.nessus",
            None,
            later,
            1,
            1,
        ),
        records.ParsedScan(
            None,
            (_asset(_RHEL8, "rhel-8"),),
            (_finding(_RHEL8, "foo-libs", "1.0-1.el8_7"),),
        ),
    )
    vex = {
        "document": {"category": "csaf_vex", "tracking": {"id": _CVE}},
        "vulnerabilities": [
            {
                "cve": _CVE,
                "product_status": {
                    "known_affected": [
                        "BaseOS-8.6.0.Z.EUS:foo-libs-1:1.0-1.el8_6.x86_64",
                        "BaseOS-8.6.0.Z.EUS:foo-1:1.0-1.el8_6.src",
                        "red_hat_enterprise_linux_8:foo",
                    ]
                },
                "remediations": [
                    {
                        "category": "no_fix_planned",
                        "product_ids": ["red_hat_enterprise_linux_8:foo"],
                    }
                ],
            }
        ],
    }
    _mirror_with(con, directory, {_CVE: json.dumps(vex).encode()})
    result = evaluate_service.evaluate(con, directory, now=_NOW)
    assert any(
        "matched through source component foo" in d.rationale
        for d in result.decisions
    )
