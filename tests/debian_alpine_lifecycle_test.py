"""Stage 1 for Debian and Alpine findings (spec v0.2b T12, V2B-D17).

A `deb` finding on a Debian image is read against the Debian Security Tracker
entry for its package, CVE and release; an `apk` finding on an Alpine image
against Alpine SecDB's fixes for its package, CVE and branch. Both sources are
keyed by source package, so a binary whose name differs has no entry and is
`UNKNOWN` with a reason that says so. Synthetic data only (`CVE-2099-*`).
"""

import datetime
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import os_branch
from patchtrain.policy import lifecycle
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_UTC = datetime.timezone.utc
_TODAY = datetime.date(2099, 2, 1)
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_FETCHED = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_S = enums.LifecycleState
_R = enums.LifecycleReason
_DEB = enums.PackageEcosystem.DEB
_APK = enums.PackageEcosystem.APK
_CVE = "CVE-2099-0001"


def _facts(
    ecosystem=_DEB,
    installed="2.5.0-1",
    branch="debian-12",
    operating_system="debian 12.7",
    cve=_CVE,
    package="expat",
):
    return lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id=cve,
        package=package,
        arch="",
        installed=installed,
        os=records.AssetOs(branch=branch, operating_system=operating_system),
    )


def _debian(facts, statement=None, missing=None):
    return lifecycle.classify(
        facts,
        lifecycle.RedHat(),
        {},
        _TODAY,
        debian=lifecycle.Debian(statement, missing),
    )


def _alpine(facts, fixed=(), missing=None):
    return lifecycle.classify(
        facts,
        lifecycle.RedHat(),
        {},
        _TODAY,
        alpine=lifecycle.Alpine(tuple(fixed), missing),
    )


def _apk(installed="1.36.1-r0", **changes):
    changes.setdefault("branch", "alpine-3.20")
    changes.setdefault("operating_system", "alpine 3.20.3")
    changes.setdefault("package", "busybox")
    return _facts(ecosystem=_APK, installed=installed, **changes)


def _resolved(fixed):
    return lifecycle.DebianStatement("resolved", fixed)


# --- Debian ------------------------------------------------------------------


def test_a_newer_debian_fix_is_a_patch_and_names_the_fix():
    result = _debian(_facts(), _resolved("2.5.0-1+deb12u1"))
    assert (result.state, result.reason) == (
        _S.PATCH_AVAILABLE,
        _R.DEBIAN_FIX_AVAILABLE,
    )
    assert result.describe() == (
        "lifecycle PATCH_AVAILABLE: Debian fix is newer than the installed"
        " version (fix 2.5.0-1+deb12u1)"
    )
    assert result.upgrade_target is None and not result.asset_eol_warning


@pytest.mark.parametrize(
    "installed",
    ["2.5.0-1+deb12u1", "2.5.0-1+deb12u1+b1", "2.5.0-2", "1:2.4.0-1"],
)
def test_installed_at_or_above_the_debian_fix_is_a_false_positive(installed):
    result = _debian(_facts(installed=installed), _resolved("2.5.0-1+deb12u1"))
    assert (result.state, result.reason, result.fixed_version) == (
        _S.SCANNER_FALSE_POSITIVE,
        _R.DEBIAN_FIXED_INSTALLED,
        "2.5.0-1+deb12u1",
    )


def test_a_missing_installed_epoch_is_not_assumed():
    # dpkg writes no epoch when it is 0, so none is assumed: an epoch on the
    # fix makes it newer, which can only over-report a patch.
    result = _debian(_facts(installed="2.5.0-1"), _resolved("1:2.5.0-1"))
    assert result.state == _S.PATCH_AVAILABLE
    assert result.assumed_epoch is None


def test_an_epoch_on_the_installed_version_alone_reads_as_fixed():
    # The other direction: dpkg orders by the epoch
    # first, so `1:2.0-1` is newer than `3.0-1` and the finding reads as
    # fixed. That is right for one package's own versions; it is wrong only
    # when the name matched an unrelated source package, which reading
    # the source name avoids when the scanner names the source.
    result = _debian(_facts(installed="1:2.0-1"), _resolved("3.0-1"))
    assert (result.state, result.reason) == (
        _S.SCANNER_FALSE_POSITIVE,
        _R.DEBIAN_FIXED_INSTALLED,
    )


def test_a_release_never_affected_is_vendor_not_affected():
    result = _debian(_facts(), _resolved("0"))
    assert (result.state, result.reason) == (
        _S.VENDOR_NOT_AFFECTED,
        _R.DEBIAN_NOT_AFFECTED,
    )
    assert result.describe() == (
        "lifecycle VENDOR_NOT_AFFECTED: Debian: this release is not affected"
    )


@pytest.mark.parametrize(
    ("urgency", "reason"),
    [
        (None, _R.DEBIAN_NO_FIX),
        ("unimportant", _R.DEBIAN_NO_FIX),
        ("not yet assigned", _R.DEBIAN_NO_FIX),
        ("end-of-life", _R.DEBIAN_PACKAGE_EOL),
    ],
)
def test_an_open_entry_is_upstream_unpatched(urgency, reason):
    result = _debian(_facts(), lifecycle.DebianStatement("open", None, urgency))
    assert (result.state, result.reason) == (_S.UPSTREAM_UNPATCHED, reason)


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        (lifecycle.DebianStatement("undetermined"), _R.DEBIAN_UNDETERMINED),
        (lifecycle.DebianStatement("resolved"), _R.DEBIAN_UNUSABLE),
        (_resolved("not a version"), _R.DEBIAN_UNUSABLE),
        (lifecycle.DebianStatement("RESOLVED", "2.6-1"), _R.DEBIAN_UNUSABLE),
        (lifecycle.DebianStatement("withdrawn", "2.6-1"), _R.DEBIAN_UNUSABLE),
        (None, _R.DEBIAN_NOT_LISTED),
    ],
)
def test_anything_else_from_debian_is_unknown_with_its_reason(
    statement, reason
):
    result = _debian(_facts(), statement)
    assert (result.state, result.reason) == (_S.UNKNOWN, reason)


def test_a_binary_named_unlike_its_source_says_both_causes():
    result = _debian(_facts(package="libexpat1"), None)
    assert result.reason == _R.DEBIAN_NOT_LISTED
    assert result.reason.value == (
        "Debian tracker has no entry for this CVE under the package's name"
        " (none yet, or its source package has another name)"
    )


@pytest.mark.parametrize(
    "missing", [_R.DEBIAN_NOT_DOWNLOADED, _R.DEBIAN_RELEASE_NOT_COVERED]
)
def test_the_caller_says_why_there_is_nothing_to_read(missing):
    result = _debian(_facts(), _resolved("9.9-1"), missing=missing)
    assert (result.state, result.reason) == (_S.UNKNOWN, missing)


def test_with_no_debian_data_given_it_was_not_downloaded():
    result = lifecycle.classify(_facts(), lifecycle.RedHat(), {}, _TODAY)
    assert result.reason == _R.DEBIAN_NOT_DOWNLOADED


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"cve": None}, _R.NO_CVE),
        ({"branch": None, "operating_system": None}, _R.NO_OS_BRANCH),
        (
            {"branch": None, "operating_system": "ubuntu 22.04"},
            _R.DEBIAN_OS_NOT_RECOGNISED,
        ),
        ({"branch": "alpine-3.20"}, _R.DEBIAN_OS_NOT_RECOGNISED),
        ({"branch": "rhel-9"}, _R.DEBIAN_OS_NOT_RECOGNISED),
        ({"installed": None}, _R.UNREADABLE_VERSION),
        ({"installed": ""}, _R.UNREADABLE_VERSION),
        ({"installed": "2.5 0-1"}, _R.UNREADABLE_VERSION),
        ({"installed": "2.5.0-1é"}, _R.UNREADABLE_VERSION),
    ],
)
def test_the_gates_come_before_the_data(changes, reason):
    # Even "not downloaded" waits behind them: the OS is the first thing
    # wrong with a deb package on Ubuntu.
    result = _debian(
        _facts(**changes),
        _resolved("9.9-1"),
        missing=_R.DEBIAN_NOT_DOWNLOADED,
    )
    assert (result.state, result.reason) == (_S.UNKNOWN, reason)


# --- Alpine ------------------------------------------------------------------


def test_a_newer_alpine_fix_is_a_patch():
    result = _alpine(_apk(), ["1.36.1-r1"])
    assert (result.state, result.reason, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        _R.ALPINE_FIX_AVAILABLE,
        "1.36.1-r1",
    )


@pytest.mark.parametrize("installed", ["1.36.1-r1", "1.36.1-r2", "1.37.0-r0"])
def test_installed_at_or_above_the_alpine_fix_is_a_false_positive(installed):
    result = _alpine(_apk(installed), ["1.36.1-r1"])
    assert (result.state, result.reason) == (
        _S.SCANNER_FALSE_POSITIVE,
        _R.ALPINE_FIXED_INSTALLED,
    )


def test_the_newest_of_several_alpine_fixes_is_compared():
    result = _alpine(_apk("1.36.1-r1"), ["1.36.1-r1", "1.36.1-r3", "1.35.0-r9"])
    assert (result.state, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "1.36.1-r3",
    )


def test_zero_alone_is_vendor_not_affected():
    result = _alpine(_apk(), ["0"])
    assert (result.state, result.reason) == (
        _S.VENDOR_NOT_AFFECTED,
        _R.ALPINE_NOT_AFFECTED,
    )


def test_a_fix_wins_over_zero_when_both_are_listed():
    result = _alpine(_apk(), ["0", "1.36.1-r1"])
    assert (result.state, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "1.36.1-r1",
    )


def test_an_unreadable_fix_makes_it_unknown_as_it_could_be_the_newest():
    result = _alpine(_apk("1.36.1-r1"), ["1.36.1-r0", "1.36.1-rX"])
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.ALPINE_UNUSABLE)


@pytest.mark.parametrize(
    ("fixed", "missing", "reason"),
    [
        ((), None, _R.ALPINE_NOT_LISTED),
        (("1.36.1-r1",), _R.ALPINE_NOT_DOWNLOADED, _R.ALPINE_NOT_DOWNLOADED),
        (
            ("1.36.1-r1",),
            _R.ALPINE_BRANCH_NOT_PUBLISHED,
            _R.ALPINE_BRANCH_NOT_PUBLISHED,
        ),
    ],
)
def test_nothing_to_compare_is_unknown_with_its_reason(fixed, missing, reason):
    result = _alpine(_apk(), fixed, missing)
    assert (result.state, result.reason) == (_S.UNKNOWN, reason)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"cve": None}, _R.NO_CVE),
        ({"branch": None, "operating_system": None}, _R.NO_OS_BRANCH),
        (
            {"branch": None, "operating_system": "wolfi 2024"},
            _R.ALPINE_OS_NOT_RECOGNISED,
        ),
        ({"branch": "debian-12"}, _R.ALPINE_OS_NOT_RECOGNISED),
        ({"installed": "1.36.1-r"}, _R.UNREADABLE_VERSION),
        ({"installed": None}, _R.UNREADABLE_VERSION),
    ],
)
def test_alpine_gates_come_before_the_data(changes, reason):
    result = _alpine(_apk(**changes), ["1.36.1-r1"])
    assert (result.state, result.reason) == (_S.UNKNOWN, reason)


def test_with_no_alpine_data_given_it_was_not_downloaded():
    result = lifecycle.classify(_apk(), lifecycle.RedHat(), {}, _TODAY)
    assert result.reason == _R.ALPINE_NOT_DOWNLOADED


def test_the_stream_reason_is_kept_and_the_new_reasons_are_distinct():
    assert _R.STREAM_BELOW_MINOR.value == (
        "not-affected only in a release below the installed minor"
    )
    names = [r for r in _R if r.name.startswith(("DEBIAN_", "ALPINE_"))]
    assert len(names) == 30  # 20 Debian (V4-D76 added two), 10 Alpine
    assert len({r.value for r in _R}) == len(list(_R))


@pytest.mark.parametrize(
    ("branch", "debian", "alpine"),
    [
        ("debian-12", 12, None),
        ("debian-1", 1, None),
        ("alpine-3.20", None, "v3.20"),
        ("alpine-3.0", None, "v3.0"),
        ("debian-012", None, None),
        ("alpine-3.020", None, None),
        ("alpine-4.1", None, None),
        ("rhel-9", None, None),
        (None, None, None),
    ],
)
def test_the_branch_helpers(branch, debian, alpine):
    assert lifecycle.debian_major(branch) == debian
    assert lifecycle.alpine_branch(branch) == alpine


@pytest.mark.parametrize(
    ("family", "release", "branch"),
    [
        ("debian", "12.7", "debian-12"),
        ("debian", "13", "debian-13"),
        ("Debian", " 11.11 ", "debian-11"),
        ("alpine", "3.20.3", "alpine-3.20"),
        ("alpine", "3.21", "alpine-3.21"),
        ("debian", "trixie/sid", None),
        ("debian", "012", None),
        ("debian", "12.7.1.2", None),
        ("debian", "١٢", None),
        ("alpine", "3.21.0_alpha20240807", None),
        ("alpine", "3.020", None),
        ("alpine", "4.0", None),
        ("alpine", "edge", None),
        ("ubuntu", "22.04", "ubuntu-22.04"),
    ],
)
def test_trivy_os_families_give_debian_and_alpine_branches(
    family, release, branch
):
    found = os_branch.from_family(family, release)
    assert (found.branch if found else None) == branch
    if found:
        assert not found.is_derivative_approx


# --- end to end, through the Trivy adapter and the services -------------------


def _report(name, family, release, kind, package, installed):
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": name,
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": family, "Name": release}},
            "Results": [
                {
                    "Class": "os-pkgs",
                    "Type": kind,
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


_IMAGES = (
    # (name, family, release, Trivy type, package, installed)
    (
        "registry.example.test/team/deb:1",
        "debian",
        "12.7",
        "debian",
        "expat",
        "2.5.0-1",
    ),
    (
        "registry.example.test/team/debfixed:1",
        "debian",
        "12.7",
        "debian",
        "expat",
        "2.5.0-1+deb12u1",
    ),
    (
        "registry.example.test/team/trixie:1",
        "debian",
        "13.1",
        "debian",
        "expat",
        "2.5.0-1",
    ),
    (
        "registry.example.test/team/libexpat:1",
        "debian",
        "12.7",
        "debian",
        "libexpat1",
        "2.5.0-1",
    ),
    (
        "registry.example.test/team/bullseye:1",
        "debian",
        "11.11",
        "debian",
        "expat",
        "2.5.0-1",
    ),
    (
        "registry.example.test/team/ubuntu:1",
        "ubuntu",
        "22.04",
        "ubuntu",
        "expat",
        "2.5.0-1",
    ),
    (
        "registry.example.test/team/apk:1",
        "alpine",
        "3.20.3",
        "alpine",
        "busybox",
        "1.36.1-r0",
    ),
    (
        "registry.example.test/team/apkold:1",
        "alpine",
        "3.19.1",
        "alpine",
        "busybox",
        "1.36.1-r0",
    ),
)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    for name, *rest in _IMAGES:
        path = tmp_path / (name.rsplit("/", 1)[-1].replace(":", "-") + ".json")
        path.write_bytes(_report(name, *rest))
        ingest_service.ingest_file(con, path, now=_FETCHED)
    yield con, directory
    con.close()


def _states(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    return result, {
        row.asset_id.split("/")[-1]: (row.lifecycle_state, row.rationale)
        for row in result.rows
    }


_EXPECTED = {
    "deb:1": (_S.PATCH_AVAILABLE, _R.DEBIAN_FIX_AVAILABLE),
    "debfixed:1": (_S.SCANNER_FALSE_POSITIVE, _R.DEBIAN_FIXED_INSTALLED),
    "trixie:1": (_S.VENDOR_NOT_AFFECTED, _R.DEBIAN_NOT_AFFECTED),
    "libexpat:1": (_S.UNKNOWN, _R.DEBIAN_NOT_LISTED),
    "bullseye:1": (_S.UNKNOWN, _R.DEBIAN_OLD_NOT_DOWNLOADED),
    # Ubuntu's own data (V2B-D24): the fake fixes CVE-2099-0001 in expat
    # at 2.4.7-1ubuntu0.3, older than the installed 2.5.0-1.
    "ubuntu:1": (_S.SCANNER_FALSE_POSITIVE, _R.UBUNTU_FIXED_INSTALLED),
    "apk:1": (_S.PATCH_AVAILABLE, _R.ALPINE_FIX_AVAILABLE),
    "apkold:1": (_S.UNKNOWN, _R.ALPINE_BRANCH_NOT_PUBLISHED),
}


def _reasons(states):
    return {
        key: (
            state,
            next(r for r in _R if f"lifecycle {state.value}: {r.value}" in why),
        )
        for key, (state, why) in states.items()
    }


def test_every_image_gets_its_state_from_its_own_source(env):
    con, directory = env
    feed_service.sync_feeds(
        con, directory, now=_FETCHED, fetcher=feed_fakes.Fetcher()
    )
    result, states = _states(con, directory)
    assert _reasons(states) == _EXPECTED
    assert "(fix 2.5.0-1+deb12u1)" in states["deb:1"][1]
    assert "(fix 1.36.1-r1)" in states["apk:1"][1]
    # Ubuntu 24.04 is read too, as the target of a 22.04 past its support.
    assert [i.rsplit("-", 1)[0] for i in result.run.feed_snapshot_ids[-7:]] == [
        "debian_tracker",
        "alpine_secdb",
        "ubuntu_jammy",
        "ubuntu_noble",
        "endoflife_debian",
        "endoflife_ubuntu",
        "endoflife_alpine",
    ]


def test_offline_gives_the_same_states_with_no_request(env):
    con, directory = env
    feed_service.sync_feeds(
        con, directory, now=_FETCHED, fetcher=feed_fakes.Fetcher()
    )
    _, online = _states(con, directory)
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con, directory, now=_NOW, offline=True, fetcher=silent
    )
    assert not silent.calls
    assert _states(con, directory)[1] == online


def test_a_database_that_never_downloaded_them_says_so(env):
    con, directory = env
    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=feed_fakes.Fetcher(),
        debian_enabled=False,
        alpine_enabled=False,
        ubuntu_enabled=False,
    )
    result, states = _states(con, directory)
    assert _reasons(states)["deb:1"] == (_S.UNKNOWN, _R.DEBIAN_NOT_DOWNLOADED)
    assert _reasons(states)["apk:1"] == (_S.UNKNOWN, _R.ALPINE_NOT_DOWNLOADED)
    assert _reasons(states)["ubuntu:1"] == (
        _S.UNKNOWN,
        _R.UBUNTU_NOT_DOWNLOADED,
    )
    assert len(result.run.feed_snapshot_ids) == 6  # nothing new is recorded


def test_debian_11_is_read_from_osv_when_it_is_synced(env):
    con, directory = env
    network = feed_fakes.Fetcher()
    network.debian_osv = feed_fakes.debian_osv_zip(
        {
            "DLA-9002-1": {
                "upstream": ["CVE-2099-0001"],
                "affected": [("Debian:11", "expat", "2.5.0-1+deb11u1")],
            }
        }
    )
    synced = feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=network,
        osv_feeds=[enums.FeedName.OSV_DEBIAN],
    )
    (osv_debian,) = [r for r in synced if r.feed == enums.FeedName.OSV_DEBIAN]
    assert (osv_debian.changed, osv_debian.record_count) == (
        True,
        1 + feed_fakes.DEBIAN_OSV_FILLER,
    )
    result, states = _states(con, directory)
    assert _reasons(states)["bullseye:1"] == (
        _S.PATCH_AVAILABLE,
        _R.DEBIAN_FIX_AVAILABLE,
    )
    assert "(fix 2.5.0-1+deb11u1)" in states["bullseye:1"][1]
    assert [i.rsplit("-", 1)[0] for i in result.run.feed_snapshot_ids[-2:]] == [
        "osv_debian",
        "debian_cve_list",
    ]
    # Offline, the stored extract gives the same answer with no request.
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=silent,
        offline=True,
        osv_feeds=[enums.FeedName.OSV_DEBIAN],
    )
    assert not silent.calls
    assert _states(con, directory)[1]["bullseye:1"] == states["bullseye:1"]


def test_debian_11_is_read_from_the_cve_list_when_osv_has_no_fix(tmp_path):
    # V4-D76: a fix only the tracker's CVE list names decides, offline too.
    # The package and versions are invented, as the row asks.
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "synth11-1.json"
    path.write_bytes(
        _report(
            "registry.example.test/team/synth11:1",
            "debian",
            "11.7",
            "debian",
            "synthlib",
            "1.0-1+deb11u1",
        )
    )
    ingest_service.ingest_file(con, path, now=_FETCHED)
    network = feed_fakes.Fetcher()
    network.debian_osv = feed_fakes.debian_osv_zip({})
    network.debian_list = feed_fakes.debian_cve_list_file(
        {_CVE: ["[bullseye] - synthlib 1.0-1+deb11u3"]}
    )
    synced = feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=network,
        osv_feeds=[enums.FeedName.OSV_DEBIAN],
    )
    (listed,) = [r for r in synced if r.feed == enums.FeedName.DEBIAN_CVE_LIST]
    assert (listed.changed, listed.record_count) == (
        True,
        1 + feed_fakes.DEBIAN_LIST_FILLER,
    )
    assert listed.snapshot.local_path.endswith(".txt.gz")
    result, states = _states(con, directory)
    assert _reasons(states)["synth11:1"] == (
        _S.PATCH_AVAILABLE,
        _R.DEBIAN_FIX_AVAILABLE,
    )
    assert "(fix 1.0-1+deb11u3)" in states["synth11:1"][1]
    assert result.run.feed_snapshot_ids[-1].startswith("debian_cve_list-")
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=silent,
        offline=True,
        osv_feeds=[enums.FeedName.OSV_DEBIAN],
    )
    assert not silent.calls
    assert _states(con, directory)[1]["synth11:1"] == states["synth11:1"]
    con.close()


def test_without_a_debian_9_to_11_asset_the_osv_file_is_not_read(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    name, *rest = _IMAGES[0]
    path = tmp_path / "deb-1.json"
    path.write_bytes(_report(name, *rest))
    ingest_service.ingest_file(con, path, now=_FETCHED)
    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=feed_fakes.Fetcher(),
        osv_feeds=[enums.FeedName.OSV_DEBIAN],
    )
    result, _ = _states(con, directory)
    con.close()
    assert not any(
        i.startswith(("osv_debian-", "debian_cve_list-"))
        for i in result.run.feed_snapshot_ids
    )
