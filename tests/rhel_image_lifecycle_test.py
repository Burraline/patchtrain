"""RHEL images reach the Red Hat stream (spec v0.2b T7, V2B-D5 a).

A Trivy report gives an image's OS as a family and a release. The adapter
turns `redhat`, `rocky` and `alma` into the OS branch the lifecycle engine
reads, so an RPM finding in an image uses the existing Red Hat VEX stream and
`rpmvercmp` with no new source. Any other family stays unrecognised, never
guessed. Synthetic reports and the sample VEX file only.
"""

import datetime
import io
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.feeds import redhat_csaf
from patchtrain.ingest import os_branch
from patchtrain.ingest import trivy
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db
from patchtrain.store import snapshots

_UTC = datetime.timezone.utc
# The sample endoflife file uses invented dates in 2099 (see
# lifecycle_service_test): release 9 is out on 2099-01-01.
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_FETCHED = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_CVE = feed_fakes.VEX_CVE  # The sample VEX: libfoo fixed, libbar not affected.
_S = enums.LifecycleState
_R = enums.LifecycleReason


# --- the mapper ------------------------------------------------------------


@pytest.mark.parametrize(
    ("family", "release", "branch", "approximate"),
    [
        ("redhat", "9.4", "rhel-9", False),
        ("redhat", "9", "rhel-9", False),
        ("amazon", "2", "amazon-2", False),
        ("amazon", "2023", "amazon-2023", False),
        (" Amazon ", " 2023 ", "amazon-2023", False),
        ("redhat", "8.10", "rhel-8", False),
        ("redhat", "10.0", "rhel-10", False),
        ("redhat", " 8.6 ", "rhel-8", False),
        ("Redhat", "7.9", "rhel-7", False),
        ("rocky", "9.3", "rocky-9", True),
        ("alma", "8.10", "alma-8", True),
    ],
)
def test_the_three_recognised_families(family, release, branch, approximate):
    found = os_branch.from_family(family, release)
    assert (found.branch, found.is_derivative_approx) == (branch, approximate)


@pytest.mark.parametrize(
    ("family", "release"),
    [
        ("centos", "7"),
        ("centos-stream", "9"),
        ("oracle", "8.9"),
        ("amazon", "2023.1"),
        ("amazon", "2.0"),
        ("amazon", "AMI release 2018.03"),
        ("amazon", "02"),
        ("amazon", "20230"),
        ("amazon", "1"),
        ("amazon", None),
        ("fedora", "39"),
        ("sles", "15.5"),
        # Debian, Alpine and Ubuntu have their own branches (V2B-D17,
        # V2B-D24); a codename or a Debian testing name has none.
        ("ubuntu", "jammy"),
        ("debian", "trixie/sid"),
        ("redhat", None),
        ("redhat", ""),
        ("redhat", "x"),
        ("redhat", "0.1"),
        ("redhat", "09"),
        ("redhat", "-9"),
        ("redhat", "+9"),
        ("redhat", "9_0"),
        ("redhat", "９"),  # full-width 9
        ("redhat", "٩"),  # Arabic-Indic 9
        ("redhat", "1234.5"),
        (None, "9"),
        ("", "9"),
    ],
)
def test_anything_else_is_not_recognised(family, release):
    assert os_branch.from_family(family, release) is None


# --- the adapter -----------------------------------------------------------


def _report(family="redhat", release="8.7", artifact="container_image", **meta):
    vulnerability = {
        "VulnerabilityID": _CVE,
        "PkgName": "libfoo",
        "InstalledVersion": "1.1.1k-5.el8_7",
        "Severity": "HIGH",
    }
    metadata = {"OS": {"Family": family, "Name": release}} if family else {}
    metadata.update(meta)
    name = {
        "container_image": "registry.example.test/team/app:1",
        "repository": "https://git.example.test/team/app.git",
    }[artifact]
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": name,
            "ArtifactType": artifact,
            "Metadata": metadata,
            "Results": [
                {
                    "Class": "os-pkgs",
                    "Type": family or "redhat",
                    "Vulnerabilities": [vulnerability],
                }
            ],
        }
    ).encode()


def _asset(data):
    scan = trivy.parse(io.BytesIO(data), observed_at=_FETCHED)
    return scan.assets[0]


def test_an_rhel_image_has_a_branch_and_keeps_its_os_text():
    asset = _asset(_report("redhat", "8.7"))
    assert (asset.os_major_branch, asset.is_derivative_approx) == (
        "rhel-8",
        False,
    )
    assert asset.operating_system == "redhat 8.7"


def test_a_rebuild_is_marked_as_an_approximation():
    asset = _asset(_report("rocky", "9.3"))
    assert (asset.os_major_branch, asset.is_derivative_approx) == (
        "rocky-9",
        True,
    )


@pytest.mark.parametrize(
    ("family", "release"),
    [("centos", "7"), ("amazon", "1"), ("ubuntu", "22.05"), ("redhat", "x")],
)
def test_another_family_or_a_bad_release_has_no_branch(family, release):
    asset = _asset(_report(family, release))
    assert (asset.os_major_branch, asset.is_derivative_approx) == (None, False)
    assert asset.operating_system is not None  # the text is still kept


def test_an_image_with_no_os_has_no_branch():
    asset = _asset(_report(family=None))
    assert (asset.os_major_branch, asset.operating_system) == (None, None)


def test_a_repository_never_gets_a_branch():
    asset = _asset(_report("redhat", "8.7", artifact="repository"))
    assert asset.os_major_branch is None


# --- the lifecycle ---------------------------------------------------------


def _image_report(name, family, release, packages):
    vulnerabilities = [
        {
            "VulnerabilityID": _CVE,
            "PkgName": package,
            "InstalledVersion": installed,
            "FixedVersion": "9:9-9.el8",
            "Severity": "HIGH",
            "PkgIdentifier": {
                "PURL": f"pkg:rpm/{family}/{package}?arch={arch}"
            },
        }
        for package, installed, arch in packages
    ]
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": name,
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": family, "Name": release}},
            "Results": [
                {
                    "Class": "os-pkgs",
                    "Type": family,
                    "Vulnerabilities": vulnerabilities,
                }
            ],
        }
    ).encode()


_PACKAGES = [
    ("libfoo", "1.1.1k-5.el8_7", "x86_64"),  # fixed in the VEX file
    ("libbar", "2.0-1.el8_7", "noarch"),  # not affected in the VEX file
]


def _mirror_with(con, directory, files):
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
    snapshots.write_snapshot(
        con,
        directory,
        enums.FeedName.REDHAT_CSAF,
        redhat_csaf.encode_manifest(redhat_csaf.Manifest(hashes, {}, None)),
        fetched_at=_FETCHED + datetime.timedelta(days=1),
        extension="json",
    )


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    for name, family, release in (
        ("registry.example.test/team/rhel:1", "redhat", "8.7"),
        ("registry.example.test/team/rocky:1", "rocky", "8.7"),
        ("registry.example.test/team/centos:1", "centos", "7"),
    ):
        path = tmp_path / f"{family}.json"
        path.write_bytes(_image_report(name, family, release, _PACKAGES))
        ingest_service.ingest_file(con, path, now=_FETCHED)
    # The same package installed at a minor above the one the VEX file's
    # stream covers: "not affected" there says nothing about this build.
    newer = tmp_path / "newer.json"
    newer.write_bytes(
        _image_report(
            "registry.example.test/team/newer:1",
            "redhat",
            "8.9",
            [("libbar", "2.0-1.el8_9", "noarch")],
        )
    )
    ingest_service.ingest_file(con, newer, now=_FETCHED)
    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
    )
    _mirror_with(con, directory, {_CVE: feed_fakes.vex_for(_CVE)})
    yield con, directory
    con.close()


def _states(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    reasons = {d.finding_id: d.rationale for d in result.decisions}
    return {
        (row.asset_id.split("/")[-1], row.package_key): (
            row.lifecycle_state,
            reasons[row.finding_id],
        )
        for row in result.rows
    }


def test_an_rhel_image_reaches_the_red_hat_stream(env):
    states = _states(*env)
    assert states[("rhel:1", "libfoo")][0] == _S.PATCH_AVAILABLE
    assert states[("rhel:1", "libbar")][0] == _S.VENDOR_NOT_AFFECTED


def test_a_package_above_the_stream_is_unknown_with_the_named_reason(env):
    state, why = _states(*env)[("newer:1", "libbar")]
    assert state == _S.UNKNOWN
    assert _R.STREAM_BELOW_MINOR.value in why


def test_a_rebuild_image_uses_the_same_data(env):
    states = _states(*env)
    assert states[("rocky:1", "libfoo")][0] == _S.PATCH_AVAILABLE
    assert states[("rocky:1", "libbar")][0] == _S.VENDOR_NOT_AFFECTED


def test_an_image_of_another_family_is_unknown_and_says_why(env):
    for package in ("libfoo", "libbar"):
        state, why = _states(*env)[("centos:1", package)]
        assert state == _S.UNKNOWN
        assert _R.OS_NOT_RECOGNISED.value in why


def test_offline_gives_the_same_states_with_no_request(env):
    con, directory = env
    online = _states(con, directory)
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con,
        directory,
        now=_NOW,
        offline=True,
        fetcher=silent,
        amazon_enabled=False,
    )
    assert not silent.calls
    assert _states(con, directory) == online
