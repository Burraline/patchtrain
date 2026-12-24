"""One installed version stored in two slots is one finding (V2-D25).

A language package's slot is its version only when the report lists more than
one version, so two scanners can store one installed version as slot `''` and
as slot `<version>`. A pointer joins the pair; no key changes. Synthetic data
only (`CVE-2099-*`).
"""

import datetime

import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.store import db
from patchtrain.store import merges
from patchtrain.store import repository
from patchtrain.store import slot_links

_ASSET = "repo:https://git.example.test/team/goat.git"
_CVE = "CVE-2099-50001"
_DAY = datetime.timedelta(days=1)
_T0 = datetime.datetime(2026, 12, 1, 8, 0, tzinfo=datetime.timezone.utc)
_TRIVY = enums.SourceFormat.TRIVY_JSON
_GRYPE = enums.SourceFormat.GRYPE_JSON
_NPM = enums.PackageEcosystem.NPM


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


def _asset(asset_id=_ASSET):
    return records.AssetRecord(
        asset_id=asset_id,
        asset_type=enums.AssetType.REPO,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn=None,
        ip_address=None,
        operating_system=None,
        first_seen=_T0,
        last_seen=_T0,
    )


def _finding(
    version, slot="", ecosystem=_NPM, name="qs", asset_id=_ASSET, fixed=None
):
    return records.FindingRecord(
        asset_id=asset_id,
        advisory_id=_CVE,
        cve_id=_CVE,
        package_key=name,
        package_name=name,
        package_slot=slot,
        installed_version=version,
        scanner_fixed_ver=fixed,
        package_ecosystem=ecosystem,
        raw_plugin_id=None,
        title="Example",
        cvss_score=7.0,
    )


def _fid(finding):
    return str(identity.finding_id(*finding.natural_key))


def _scan(con, number, fmt, *findings, asset_id=_ASSET):
    parsed = records.ParsedScan(
        scan_policy_name=None,
        assets=(_asset(asset_id),),
        findings=tuple(findings),
        coverage=(records.AssetCoverage(asset_id, True),),
    )
    scan = records.ScanRecord(
        scan_id=f"scan-{number}-{fmt.value}",
        source_format=fmt,
        source_filename="x.json",
        scan_policy_name=None,
        ingested_at=_T0 + _DAY * number,
        asset_count=1,
        finding_count=len(findings),
    )
    repository.save_scan(con, scan, parsed)


def _pointers(con):
    return {
        (str(a), str(b))
        for a, b in con.execute(
            "SELECT finding_id, merged_into_finding_id FROM finding_merges"
        ).fetchall()
    }


def _seen(con):
    """The installed versions the evaluation sees, one entry per finding."""
    return sorted(
        stored.finding.installed_version
        for stored in repository.latest_findings(con)
    )


def _two_scanners(con):
    """Trivy lists two versions of `qs`; Grype lists only one of them."""
    _scan(
        con, 1, _TRIVY, _finding("6.5.2", "6.5.2"), _finding("6.7.0", "6.7.0")
    )
    _scan(con, 2, _GRYPE, _finding("6.5.2"))


def test_one_version_in_two_slots_counts_once_in_evaluation(con):
    _two_scanners(con)
    assert _seen(con) == ["6.5.2", "6.7.0"]


def test_the_pair_is_joined_by_a_pointer_and_no_key_changes(con):
    _two_scanners(con)
    slotted, empty = _fid(_finding("6.5.2", "6.5.2")), _fid(_finding("6.5.2"))
    assert len(_pointers(con)) == 1
    assert _pointers(con) <= {(slotted, empty), (empty, slotted)}
    rows = con.execute(
        "SELECT count(*) FROM findings WHERE package_key = 'qs'"
    ).fetchone()
    assert rows == (3,)
    histories = con.execute(
        "SELECT count(DISTINCT finding_id) FROM finding_history"
    ).fetchone()
    assert histories == (3,)


def test_the_copy_observed_last_survives_when_both_are_open(con):
    _two_scanners(con)
    slotted, empty = _fid(_finding("6.5.2", "6.5.2")), _fid(_finding("6.5.2"))
    # Grype scanned last, so its empty-slot finding is the survivor.
    assert _pointers(con) == {(slotted, empty)}


def test_the_slotted_copy_survives_when_both_were_seen_at_once(con):
    # One scan cannot hold both; two scans at the same instant tie.
    _scan(con, 1, _TRIVY, _finding("6.5.2", "6.5.2"))
    _scan(con, 1, _GRYPE, _finding("6.5.2"))
    slotted, empty = _fid(_finding("6.5.2", "6.5.2")), _fid(_finding("6.5.2"))
    assert _pointers(con) == {(empty, slotted)}


def _status(con, finding):
    """The status of a finding's latest history row."""
    return con.execute(
        "SELECT status FROM finding_history WHERE finding_id = ?"
        " ORDER BY observed_at DESC, scan_id DESC LIMIT 1",
        [_fid(finding)],
    ).fetchone()[0]


def test_a_finding_behind_a_pointer_is_still_closed_by_its_own_scanner(con):
    _two_scanners(con)
    slotted, empty = _finding("6.5.2", "6.5.2"), _finding("6.5.2")
    assert _pointers(con) == {(_fid(slotted), _fid(empty))}
    # Trivy rescans without 6.5.2: it closes its own finding even though a
    # pointer hid it, and Grype's finding is still open, so the package is
    # still seen once and the closed copy is the one that is merged away.
    _scan(con, 3, _TRIVY, _finding("6.7.0", "6.7.0"))
    assert _status(con, slotted) == "fixed"
    assert _status(con, empty) == "open"
    assert _seen(con) == ["6.5.2", "6.7.0"]
    assert _pointers(con) == {(_fid(slotted), _fid(empty))}


def test_the_slotted_copy_takes_over_when_the_empty_one_is_closed(con):
    _two_scanners(con)
    slotted, empty = _finding("6.5.2", "6.5.2"), _finding("6.5.2")
    # Grype rescans and lists nothing: it closes its own empty-slot finding.
    _scan(con, 3, _GRYPE)
    assert _status(con, empty) == "fixed"
    assert _status(con, slotted) == "open"
    assert _seen(con) == ["6.5.2", "6.7.0"]
    assert _pointers(con) == {(_fid(empty), _fid(slotted))}


def test_a_pair_that_is_closed_on_both_sides_has_no_pointer(con):
    _two_scanners(con)
    _scan(con, 3, _TRIVY, _finding("6.7.0", "6.7.0"))
    _scan(con, 4, _GRYPE)
    assert _seen(con) == ["6.7.0"]
    assert _pointers(con) == set()


def test_a_changed_installed_version_unlinks_the_pair_and_links_the_new(con):
    _two_scanners(con)
    old_slotted = _fid(_finding("6.5.2", "6.5.2"))
    new_slotted = _fid(_finding("6.7.0", "6.7.0"))
    empty = _fid(_finding("6.5.2"))
    # Grype now sees 6.7.0 under the same empty-slot finding.
    _scan(con, 3, _GRYPE, _finding("6.7.0"))
    pointers = _pointers(con)
    assert all(old_slotted not in pair for pair in pointers)
    assert pointers <= {(new_slotted, empty), (empty, new_slotted)}
    assert len(pointers) == 1


def test_two_versions_under_two_slots_stay_two_findings(con):
    _scan(
        con, 1, _TRIVY, _finding("6.5.2", "6.5.2"), _finding("6.7.0", "6.7.0")
    )
    assert not _pointers(con)
    assert _seen(con) == ["6.5.2", "6.7.0"]


@pytest.mark.parametrize(
    "ecosystem",
    [
        enums.PackageEcosystem.PRODUCT,
        enums.PackageEcosystem.RPM,
        enums.PackageEcosystem.DEB,
        enums.PackageEcosystem.APK,
        enums.PackageEcosystem.APPLIANCE,
    ],
)
def test_only_language_packages_are_joined(con, ecosystem):
    _scan(con, 1, _TRIVY, _finding("1.0", "1.0", ecosystem=ecosystem))
    _scan(con, 2, _GRYPE, _finding("1.0", ecosystem=ecosystem))
    assert not _pointers(con)


def test_a_different_package_or_architecture_is_never_joined(con):
    _scan(con, 1, _TRIVY, _finding("6.5.2", "6.5.2"))
    _scan(con, 2, _GRYPE, _finding("6.5.2", name="tar"))
    assert not _pointers(con)


def test_relinking_one_asset_leaves_the_pointers_of_another_alone(con):
    other = "repo:https://git.example.test/team/other.git"
    _scan(
        con,
        1,
        _TRIVY,
        _finding("6.5.2", "6.5.2", asset_id=other),
        asset_id=other,
    )
    _scan(con, 2, _GRYPE, _finding("6.5.2", asset_id=other), asset_id=other)
    before = _pointers(con)
    assert len(before) == 1
    _scan(con, 3, _TRIVY, _finding("6.5.2", "6.5.2"))
    assert before <= _pointers(con)


def test_a_repeat_scan_keeps_the_same_pointer(con):
    _two_scanners(con)
    before = _pointers(con)
    _scan(con, 3, _GRYPE, _finding("6.5.2"))
    assert _pointers(con) == before


# --- asset merges are not touched (design 4.1) ------------------------------


def test_the_merged_finding_count_of_an_asset_ignores_the_pointers(con):
    _two_scanners(con)
    assert merges.count_merged_findings(con, _ASSET) == 0


def test_undoing_an_asset_merge_keeps_the_pointers_between_one_assets_findings(
    con,
):
    _two_scanners(con)
    canonical = "repo:https://git.example.test/team/canonical.git"
    _scan(
        con,
        3,
        _TRIVY,
        _finding("1.0", "1.0", name="x", asset_id=canonical),
        asset_id=canonical,
    )
    con.execute(
        "UPDATE assets SET merged_into_asset_id = ?, merged_at = ?"
        " WHERE asset_id = ?",
        [canonical, _T0.replace(tzinfo=None), _ASSET],
    )
    before = _pointers(con)
    assert len(before) == 1
    assert merges.undo_asset_merge(
        con,
        _ASSET,
        actor="tester",
        reason="test",
        at=_T0.replace(tzinfo=None),
    )
    assert _pointers(con) == before


def test_no_assets_means_nothing_to_join(con):
    assert slot_links.relink(con, []) == 0


# --- the survivor reads the fixed version of either copy (V2-D25 d) ---------


def _fixes(con):
    """The fixed version the evaluation reads for each installed version."""
    return {
        stored.finding.installed_version: stored.finding.scanner_fixed_ver
        for stored in repository.latest_findings(con)
    }


def test_the_survivor_reads_the_fixed_version_only_the_other_copy_has(con):
    # Grype (the survivor, observed last) gives no fix; Trivy's copy does.
    _scan(con, 1, _TRIVY, _finding("6.5.2", "6.5.2", fixed="6.5.3"))
    _scan(con, 2, _GRYPE, _finding("6.5.2"))
    assert _fixes(con) == {"6.5.2": "6.5.3"}
    # The stored rows are not changed: only the read is.
    stored = con.execute(
        "SELECT package_slot, scanner_fixed_ver FROM findings"
        " ORDER BY package_slot"
    ).fetchall()
    assert stored == [("", None), ("6.5.2", "6.5.3")]


def test_the_survivors_own_fixed_version_wins(con):
    _scan(con, 1, _TRIVY, _finding("6.5.2", "6.5.2", fixed="6.5.3"))
    _scan(con, 2, _GRYPE, _finding("6.5.2", fixed="6.6.0"))
    assert _fixes(con) == {"6.5.2": "6.6.0"}


@pytest.mark.parametrize("blank", [None, "", "  "])
def test_a_blank_fixed_version_is_not_a_fix(con, blank):
    _scan(con, 1, _TRIVY, _finding("6.5.2", "6.5.2", fixed="6.5.3"))
    _scan(con, 2, _GRYPE, _finding("6.5.2", fixed=blank))
    assert _fixes(con) == {"6.5.2": "6.5.3"}


def test_no_fix_on_either_copy_stays_unknown(con):
    _scan(con, 1, _TRIVY, _finding("6.5.2", "6.5.2"))
    _scan(con, 2, _GRYPE, _finding("6.5.2"))
    assert _fixes(con) == {"6.5.2": None}


def test_the_fix_follows_the_survivor_when_the_other_copy_takes_over(con):
    # Trivy's slotted copy has the fix. Grype closes its own empty copy, so
    # the slotted copy survives and keeps its own fix.
    _scan(con, 1, _TRIVY, _finding("6.5.2", "6.5.2", fixed="6.5.3"))
    _scan(con, 2, _GRYPE, _finding("6.5.2"))
    _scan(con, 3, _GRYPE)
    assert _fixes(con) == {"6.5.2": "6.5.3"}


def test_a_fix_is_not_borrowed_once_the_pair_no_longer_qualifies(con):
    _scan(con, 1, _TRIVY, _finding("6.5.2", "6.5.2", fixed="6.5.3"))
    _scan(con, 2, _GRYPE, _finding("6.5.2"))
    # Grype now sees 6.7.0: its empty-slot finding is a different version.
    _scan(con, 3, _GRYPE, _finding("6.7.0"))
    assert _fixes(con)["6.7.0"] is None


def test_a_fix_is_not_borrowed_across_an_asset_merge(con):
    other = "repo:https://git.example.test/team/other.git"
    _scan(
        con,
        1,
        _TRIVY,
        _finding("6.5.2", fixed="6.5.3", asset_id=other),
        asset_id=other,
    )
    _scan(con, 2, _GRYPE, _finding("6.5.2"))
    con.execute(
        "INSERT INTO finding_merges (finding_id, merged_into_finding_id)"
        " VALUES (CAST(? AS UUID), CAST(? AS UUID))",
        [_fid(_finding("6.5.2", asset_id=other)), _fid(_finding("6.5.2"))],
    )
    assert _fixes(con)["6.5.2"] is None
