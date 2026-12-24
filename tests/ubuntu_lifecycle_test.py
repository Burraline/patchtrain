"""Stage 1 for `deb` findings on Ubuntu (spec v0.2b T16a, V2B-D24).

A `deb` finding on an Ubuntu 22.04 image is read against Canonical's OVAL
statements for its binary and CVE. The data names binaries and never says
"not affected", so a package it does not list is `UNKNOWN` with a reason that
names every cause. Synthetic data only (`CVE-2099-*`).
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
from patchtrain.services import report as report_service
from patchtrain.store import db

_UTC = datetime.timezone.utc
_TODAY = datetime.date(2099, 2, 1)
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_FETCHED = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_S = enums.LifecycleState
_R = enums.LifecycleReason
_CVE = "CVE-2099-0001"
_FIX = "2.4.7-1ubuntu0.3"
_OWN = lifecycle.UbuntuStatement(_FIX)
_PRO = lifecycle.UbuntuStatement("2.4.7-1ubuntu0.3+esm1", needs_pro=True)
_NONE = lifecycle.UbuntuStatement(None)


def _facts(installed="2.4.7-1ubuntu0.2", branch="ubuntu-22.04", **changes):
    values = {
        "ecosystem": enums.PackageEcosystem.DEB,
        "cve_id": _CVE,
        "package": "libexpat1",
        "arch": "",
        "installed": installed,
        "os": records.AssetOs(branch=branch, operating_system="ubuntu 22.04"),
    }
    values.update(changes)
    return lifecycle.Facts(**values)


def _classify(facts, statements=(), missing=None, given=True):
    return lifecycle.classify(
        facts,
        lifecycle.RedHat(),
        {},
        _TODAY,
        ubuntu=lifecycle.Ubuntu(tuple(statements), missing) if given else None,
    )


# --- the rules ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("installed", "statements", "state", "reason", "fix"),
    [
        (
            "2.4.7-1ubuntu0.2",
            [_OWN],
            _S.PATCH_AVAILABLE,
            _R.UBUNTU_FIX_AVAILABLE,
            _FIX,
        ),
        (
            "2.4.7-1ubuntu0.3",
            [_OWN],
            _S.SCANNER_FALSE_POSITIVE,
            _R.UBUNTU_FIXED_INSTALLED,
            _FIX,
        ),
        (
            "2.4.7-1ubuntu0.4",
            [_OWN],
            _S.SCANNER_FALSE_POSITIVE,
            _R.UBUNTU_FIXED_INSTALLED,
            _FIX,
        ),
        # Only Ubuntu Pro has a fix: a patch, with its own reason.
        (
            "2.4.7-1ubuntu0.2",
            [_PRO],
            _S.PATCH_AVAILABLE,
            _R.UBUNTU_FIX_IN_PRO,
            _PRO.fixed_version,
        ),
        (
            "2.4.7-1ubuntu0.3+esm1",
            [_PRO],
            _S.SCANNER_FALSE_POSITIVE,
            _R.UBUNTU_FIXED_INSTALLED,
            _PRO.fixed_version,
        ),
        # The release's own fix wins over a Pro one, and any fix over none.
        (
            "2.4.7-1ubuntu0.2",
            [_PRO, _OWN],
            _S.PATCH_AVAILABLE,
            _R.UBUNTU_FIX_AVAILABLE,
            _FIX,
        ),
        # The own fix is installed but Pro has a newer one: still a patch.
        (
            "2.4.7-1ubuntu0.3",
            [_OWN, _PRO],
            _S.PATCH_AVAILABLE,
            _R.UBUNTU_FIX_IN_PRO,
            _PRO.fixed_version,
        ),
        # Both installed: the own fix is the one reported.
        (
            "2.4.7-1ubuntu0.3+esm1",
            [_PRO, _OWN],
            _S.SCANNER_FALSE_POSITIVE,
            _R.UBUNTU_FIXED_INSTALLED,
            _FIX,
        ),
        # A Pro fix older than the installed own fix changes nothing.
        (
            "2.4.7-1ubuntu0.3",
            [
                _OWN,
                lifecycle.UbuntuStatement(
                    "2.4.7-1ubuntu0.1+esm1", needs_pro=True
                ),
            ],
            _S.SCANNER_FALSE_POSITIVE,
            _R.UBUNTU_FIXED_INSTALLED,
            _FIX,
        ),
        (
            "2.4.7-1ubuntu0.2",
            [_NONE, _OWN],
            _S.PATCH_AVAILABLE,
            _R.UBUNTU_FIX_AVAILABLE,
            _FIX,
        ),
        (
            "2.4.7-1ubuntu0.2",
            [_NONE],
            _S.UPSTREAM_UNPATCHED,
            _R.UBUNTU_NO_FIX,
            None,
        ),
        # With several fixes of one kind, the newest is compared.
        (
            "2.4.7-1ubuntu0.3",
            [_OWN, lifecycle.UbuntuStatement("2.4.7-1ubuntu0.5")],
            _S.PATCH_AVAILABLE,
            _R.UBUNTU_FIX_AVAILABLE,
            "2.4.7-1ubuntu0.5",
        ),
        # An epoch counts.
        (
            "1:1.0-1",
            [_OWN],
            _S.SCANNER_FALSE_POSITIVE,
            _R.UBUNTU_FIXED_INSTALLED,
            _FIX,
        ),
    ],
)
def test_the_installed_version_against_the_fixes(
    installed, statements, state, reason, fix
):
    found = _classify(_facts(installed), statements)
    assert (found.state, found.reason, found.fixed_version) == (
        state,
        reason,
        fix,
    )


def test_a_kernel_is_compared_by_the_abi_in_its_name():
    fix = lifecycle.UbuntuStatement("5.15.0-53")
    package = "linux-image-5.15.0-52-generic"
    for installed, state, reason in (
        ("5.15.0-52", _S.PATCH_AVAILABLE, _R.UBUNTU_FIX_AVAILABLE),
        ("5.15.0-53", _S.SCANNER_FALSE_POSITIVE, _R.UBUNTU_FIXED_INSTALLED),
        ("5.15.0-1001", _S.SCANNER_FALSE_POSITIVE, _R.UBUNTU_FIXED_INSTALLED),
    ):
        result = lifecycle.classify(
            _facts(installed="5.15.0-52.58", package=package),
            lifecycle.RedHat(),
            {},
            _TODAY,
            ubuntu=lifecycle.Ubuntu((fix,), installed=installed),
        )
        assert (result.state, result.reason) == (state, reason)
        assert result.fixed_version == "5.15.0-53"


@pytest.mark.parametrize(
    ("facts", "statements", "missing", "reason"),
    [
        (_facts(), (), None, _R.UBUNTU_NOT_LISTED),
        (_facts(), (), _R.UBUNTU_NOT_DOWNLOADED, _R.UBUNTU_NOT_DOWNLOADED),
        (
            _facts(branch="ubuntu-20.04"),
            (),
            _R.UBUNTU_RELEASE_NOT_COVERED,
            _R.UBUNTU_RELEASE_NOT_COVERED,
        ),
        (_facts(cve_id=None), [_OWN], None, _R.NO_CVE),
        (_facts(installed=""), [_OWN], None, _R.UNREADABLE_VERSION),
        (_facts(installed=None), [_OWN], None, _R.UNREADABLE_VERSION),
        (
            _facts(),
            [lifecycle.UbuntuStatement("not a version!")],
            None,
            _R.UBUNTU_UNUSABLE,
        ),
        (
            _facts(),
            [_OWN, lifecycle.UbuntuStatement("not a version!")],
            None,
            _R.UBUNTU_UNUSABLE,
        ),
        (
            _facts(installed=_FIX),
            [_OWN, lifecycle.UbuntuStatement("not a version!", needs_pro=True)],
            None,
            _R.UBUNTU_UNUSABLE,
        ),
    ],
    ids=[
        "not-listed",
        "not-downloaded",
        "release",
        "no-cve",
        "empty",
        "none",
        "bad-fix",
        "one-bad-fix-of-two",
        "own-installed-bad-pro-fix",
    ],
)
def test_unknown_names_its_reason(facts, statements, missing, reason):
    found = _classify(facts, statements, missing)
    assert (found.state, found.reason) == (_S.UNKNOWN, reason)


def test_with_nothing_given_it_is_not_downloaded():
    found = _classify(_facts(), given=False)
    assert (found.state, found.reason) == (_S.UNKNOWN, _R.UBUNTU_NOT_DOWNLOADED)


def test_vendor_not_affected_is_never_given():
    reasons = {
        _classify(_facts(i), s).state
        for i in ("0", "1.0", "9:9.9")
        for s in ([], [_OWN], [_PRO], [_NONE])
    }
    assert _S.VENDOR_NOT_AFFECTED not in reasons


def test_a_deb_finding_on_debian_still_goes_to_debian():
    found = _classify(_facts(branch="debian-12"), [_OWN])
    assert found.reason == _R.DEBIAN_NOT_DOWNLOADED


@pytest.mark.parametrize(
    ("release", "branch"),
    [
        ("22.04", "ubuntu-22.04"),
        ("22.04.4", "ubuntu-22.04"),
        ("24.10", "ubuntu-24.10"),
        ("20.04", "ubuntu-20.04"),
        ("22.05", None),
        ("jammy", None),
        ("22", None),
        ("2.04", None),
        ("22.04.123", None),
        ("２２.04", None),
    ],
)
def test_trivy_ubuntu_releases_give_a_branch(release, branch):
    found = os_branch.from_family("ubuntu", release)
    assert (found.branch if found else None) == branch
    if found:
        assert (found.family, found.is_derivative_approx) == (
            enums.OsFamily.UBUNTU,
            False,
        )
    assert lifecycle.is_ubuntu(branch) is (branch is not None)
    assert lifecycle.ubuntu_release(branch) == (
        branch.removeprefix("ubuntu-") if branch else None
    )


# --- end to end ------------------------------------------------------------


def _report(name, release, package, installed):
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": name,
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": "ubuntu", "Name": release}},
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


_IMAGES = (
    # (name, release, package, installed)
    ("registry.example.test/team/patch:1", "22.04", "libexpat1", "2.4.7-1"),
    ("registry.example.test/team/fixed:1", "22.04", "expat", _FIX),
    (
        "registry.example.test/team/pro:1",
        "22.04",
        "nodejs",
        "12.22.9~dfsg-1ubuntu3",
    ),
    ("registry.example.test/team/none:1", "22.04", "curl", "7.81.0-1"),
    ("registry.example.test/team/unlisted:1", "22.04", "zlib1g", "1.2.11"),
    ("registry.example.test/team/bionic:1", "18.04", "libexpat1", "2.2.5-3"),
    ("registry.example.test/team/noble:1", "24.04", "libexpat1", "2.4.7-1"),
    (
        "registry.example.test/team/kold:1",
        "22.04",
        "linux-image-5.15.0-52-generic",
        "5.15.0-52.58",
    ),
    (
        "registry.example.test/team/knew:1",
        "22.04",
        "linux-modules-5.15.0-53-generic",
        "5.15.0-53.59",
    ),
    (
        "registry.example.test/team/kbare:1",
        "22.04",
        "linux-image-5.15.0-52-lowlatency",
        "5.15.0-52.58",
    ),
    (
        "registry.example.test/team/kother:1",
        "22.04",
        "linux-image-5.15.0-52-oem",
        "5.15.0-52.58",
    ),
    (
        "registry.example.test/team/libc:1",
        "22.04",
        "linux-libc-dev",
        "5.15.0-52.58",
    ),
)
_NOBLE_FIX = "2.5.0-1ubuntu1"
_NOBLE_ENTRIES = [
    {"cve": _CVE, "binaries": ["libexpat1"], "fix": _NOBLE_FIX},
]
_ENTRIES = [
    {"cve": _CVE, "binaries": ["libexpat1", "expat"], "fix": _FIX},
    {
        "cve": _CVE,
        "binaries": ["nodejs"],
        "fix": "12.22.9~dfsg-1ubuntu3.6+esm1",
        "pocket": "esm-apps/jammy",
    },
    {"cve": _CVE, "binaries": ["curl", "libcurl4"], "fix": None},
]
_KERNELS = [
    {
        "cve": _CVE,
        "branches": [
            {
                "source": "linux",
                "series": "5.15.0",
                "flavours": ["generic", "generic-64k"],
                "fix": "5.15.0-53",
            },
            {
                "source": "linux-lowlatency",
                "series": "5.15.0",
                "flavours": ["lowlatency"],
                "fix": None,
            },
            {
                "source": "linux-riscv",
                "series": "5.15.0",
                "flavours": ["generic"],
                "fix": None,
            },
        ],
    }
]
_EXPECTED = {
    "patch:1": (_S.PATCH_AVAILABLE, _R.UBUNTU_FIX_AVAILABLE),
    "fixed:1": (_S.SCANNER_FALSE_POSITIVE, _R.UBUNTU_FIXED_INSTALLED),
    "pro:1": (_S.PATCH_AVAILABLE, _R.UBUNTU_FIX_IN_PRO),
    "none:1": (_S.UPSTREAM_UNPATCHED, _R.UBUNTU_NO_FIX),
    "unlisted:1": (_S.UNKNOWN, _R.UBUNTU_NOT_LISTED),
    "bionic:1": (_S.UNKNOWN, _R.UBUNTU_RELEASE_NOT_COVERED),
    "noble:1": (_S.PATCH_AVAILABLE, _R.UBUNTU_FIX_AVAILABLE),
    "kold:1": (_S.PATCH_AVAILABLE, _R.UBUNTU_FIX_AVAILABLE),
    "knew:1": (_S.SCANNER_FALSE_POSITIVE, _R.UBUNTU_FIXED_INSTALLED),
    "kbare:1": (_S.UPSTREAM_UNPATCHED, _R.UBUNTU_NO_FIX),
    "kother:1": (_S.UNKNOWN, _R.UBUNTU_NOT_LISTED),
    "libc:1": (_S.UNKNOWN, _R.UBUNTU_NOT_LISTED),
}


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


def _network():
    network = feed_fakes.Fetcher()
    network.ubuntu["jammy"] = feed_fakes.ubuntu_oval(_ENTRIES, kernels=_KERNELS)
    network.ubuntu["noble"] = feed_fakes.ubuntu_oval(
        _NOBLE_ENTRIES, codename="noble"
    )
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


def _states(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    return result, {
        row.asset_id.split("/")[-1]: (row.lifecycle_state, row.rationale)
        for row in result.rows
    }


def _reasons(states):
    return {
        key: (
            state,
            next(r for r in _R if f"lifecycle {state.value}: {r.value}" in why),
        )
        for key, (state, why) in states.items()
    }


def test_every_image_gets_its_state_from_ubuntus_data(env):
    con, directory = env
    network = _network()
    _sync(con, directory, network)
    result, states = _states(con, directory)
    assert _reasons(states) == _EXPECTED
    assert f"(fix {_FIX})" in states["patch:1"][1]
    # A kernel is compared by the series and ABI in its name, so the fix is
    # the ABI, and the riscv kernel's "no fix" does not touch an amd64 one.
    assert "(fix 5.15.0-53)" in states["kold:1"][1]
    assert "(fix 5.15.0-53)" in states["knew:1"][1]
    assert "(fix 12.22.9~dfsg-1ubuntu3.6+esm1)" in states["pro:1"][1]
    # Each release's image is read against its own release's file.
    assert f"(fix {_NOBLE_FIX})" in states["noble:1"][1]
    assert [i.split("-")[0] for i in result.run.feed_snapshot_ids[-3:]] == [
        "ubuntu_jammy",
        "ubuntu_noble",
        "endoflife_ubuntu",
    ]
    # The one request names nothing of the fleet's.
    canonical = [u for u in network.urls if "canonical" in u]
    assert canonical == [
        feed_fakes.ubuntu_url("focal"),
        feed_fakes.ubuntu_url("jammy"),
        feed_fakes.ubuntu_url("noble"),
    ]


def test_offline_gives_the_same_states_with_no_request(env):
    con, directory = env
    _sync(con, directory, _network())
    _, online = _states(con, directory)
    silent = feed_fakes.Fetcher()
    _sync(con, directory, silent, offline=True)
    assert not silent.calls
    assert _states(con, directory)[1] == online


def test_a_database_that_never_downloaded_it_says_so(env):
    con, directory = env
    _sync(con, directory, _network(), ubuntu_enabled=False)
    result, states = _states(con, directory)
    reasons = _reasons(states)
    assert reasons["patch:1"] == (_S.UNKNOWN, _R.UBUNTU_NOT_DOWNLOADED)
    assert reasons["bionic:1"] == (_S.UNKNOWN, _R.UBUNTU_RELEASE_NOT_COVERED)
    assert not any(
        i.startswith("ubuntu_") for i in result.run.feed_snapshot_ids
    )


def test_the_file_is_not_read_without_a_finding_on_ubuntu(
    tmp_path, monkeypatch
):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    _sync(con, directory, _network())
    read = []
    monkeypatch.setattr(
        feed_service.ubuntu,
        "index",
        lambda *args: read.append(args) or None,
    )
    feeds = feed_service.load_feeds(con, directory, ubuntu_binaries={})
    assert (feeds.ubuntu, read) == ({}, [])
    con.close()


def test_the_report_credits_canonical(env):
    con, directory = env
    _sync(con, directory, _network())
    evaluate_service.evaluate(con, directory, now=_NOW)
    run = report_service.stored_report(con).run
    assert report_service.feed_credits(run.feed_snapshot_ids)[-1] == (
        "Ubuntu fixes: Ubuntu OVAL data, Canonical Ltd."
        " (https://security-metadata.canonical.com/oval), CC BY-SA 4.0."
    )


def test_only_the_releases_with_a_finding_are_read(tmp_path, monkeypatch):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "only-noble.json"
    path.write_bytes(
        _report("registry.example.test/team/noble:1", "24.04", "libexpat1", "1")
    )
    ingest_service.ingest_file(con, path, now=_FETCHED)
    _sync(con, directory, _network())
    read = []
    # Evaluate reads the stored extract, not the whole file.
    real = feed_service.ubuntu.from_extract

    def _spy(data, feed, binaries):
        read.append((feed, set(binaries)))
        return real(data, feed, binaries)

    monkeypatch.setattr(feed_service.ubuntu, "from_extract", _spy)
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    assert read == [(enums.FeedName.UBUNTU_NOBLE, {"libexpat1"})]
    assert [
        i.split("-")[0]
        for i in result.run.feed_snapshot_ids
        if i.startswith(("ubuntu_", "endoflife_"))
    ][-2:] == ["ubuntu_noble", "endoflife_ubuntu"]
    assert not any(
        i.startswith("ubuntu_jammy") for i in result.run.feed_snapshot_ids
    )
    con.close()


# --- Ubuntu has not yet triaged the CVE (V4-D22) ------------------------


def _triaged(statements, triage):
    return lifecycle.classify(
        _facts(),
        lifecycle.RedHat(),
        {},
        _TODAY,
        ubuntu=lifecycle.Ubuntu(tuple(statements), triage=triage),
    )


def test_no_fix_and_under_investigation_is_unknown_not_unpatched():
    found = _triaged([_NONE], "under_investigation")
    assert (found.state, found.reason) == (_S.UNKNOWN, _R.UBUNTU_NOT_TRIAGED)
    assert found.fixed_version is None


@pytest.mark.parametrize("triage", ["affected", None, "not_affected", "fixed"])
def test_no_fix_with_any_other_triage_status_is_as_before(triage):
    found = _triaged([_NONE], triage)
    assert (found.state, found.reason) == (
        _S.UPSTREAM_UNPATCHED,
        _R.UBUNTU_NO_FIX,
    )


def test_a_fix_still_wins_over_under_investigation():
    found = _triaged([_NONE, _OWN], "under_investigation")
    assert (found.state, found.reason) == (
        _S.PATCH_AVAILABLE,
        _R.UBUNTU_FIX_AVAILABLE,
    )


def test_an_unlisted_package_stays_not_listed_whatever_vex_says():
    found = _triaged([], "under_investigation")
    assert (found.state, found.reason) == (_S.UNKNOWN, _R.UBUNTU_NOT_LISTED)
