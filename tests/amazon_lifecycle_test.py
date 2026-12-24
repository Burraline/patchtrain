"""Stage 1 for Amazon Linux findings (spec v0.2b T9, V2B-D14).

Amazon's advisories list the builds that fix a CVE, and nothing else. So an
Amazon Linux RPM finding is `PATCH_AVAILABLE`, `SCANNER_FALSE_POSITIVE` or
`UNKNOWN` with a named reason; it is never `VENDOR_NOT_AFFECTED` and never has
an upgrade target. Synthetic data only (`CVE-2099-*`).
"""

import datetime
import io
import itertools
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import trivy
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
_RPM = enums.PackageEcosystem.RPM
_CVE = "CVE-2099-0001"


def _facts(
    installed="1.0-1.amzn2",
    branch="amazon-2",
    arch="x86_64",
    cve=_CVE,
    ecosystem=_RPM,
    package="openssl",
):
    return lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id=cve,
        package=package,
        arch=arch,
        installed=installed,
        os=records.AssetOs(branch=branch, operating_system="amazon 2"),
    )


def _fix(evr="0:1.0-2.amzn2", arch="x86_64", advisory="ALAS2-2099-1"):
    return lifecycle.AmazonFix(advisory, evr, arch)


def _classify(facts, *fixes, missing=None, default=False):
    amazon = None if default else lifecycle.Amazon(tuple(fixes), missing)
    return lifecycle.classify(facts, lifecycle.RedHat(), {}, _TODAY, amazon)


# --- the states -------------------------------------------------------------


def test_a_build_below_the_fix_has_a_patch_available():
    result = _classify(_facts("1.0-1.amzn2"), _fix("0:1.0-2.amzn2"))
    assert (result.state, result.reason) == (
        _S.PATCH_AVAILABLE,
        _R.AMAZON_FIX_AVAILABLE,
    )
    assert result.fixed_version == "0:1.0-2.amzn2"
    assert result.describe() == (
        "lifecycle PATCH_AVAILABLE: Amazon Linux fix is newer than the"
        " installed version (fix 0:1.0-2.amzn2); installed epoch not"
        " reported, assumed 0"
    )


@pytest.mark.parametrize("installed", ["1.0-2.amzn2", "1.0-3.amzn2", "1.1-1"])
def test_a_build_at_or_above_the_fix_is_a_scanner_false_positive(installed):
    result = _classify(_facts(installed), _fix("0:1.0-2.amzn2"))
    assert (result.state, result.reason) == (
        _S.SCANNER_FALSE_POSITIVE,
        _R.AMAZON_FIXED_INSTALLED,
    )
    assert result.fixed_version == "0:1.0-2.amzn2"


def test_the_newest_of_several_fixes_is_the_one_compared():
    fixes = [
        _fix("0:1.0-2.amzn2", advisory="ALAS2-2099-1"),
        _fix("0:1.0-5.amzn2", advisory="ALAS2-2099-9"),
        _fix("0:1.0-3.amzn2", advisory="ALAS2-2099-5"),
    ]
    assert _classify(_facts("1.0-4.amzn2"), *fixes).state == _S.PATCH_AVAILABLE
    assert (
        _classify(_facts("1.0-5.amzn2"), *fixes).state
        == _S.SCANNER_FALSE_POSITIVE
    )
    assert _classify(_facts("1.0-4.amzn2"), *fixes).fixed_version == (
        "0:1.0-5.amzn2"
    )


def test_comparison_is_rpmvercmp_not_text():
    # "1.0-10" is newer than "1.0-9" though it sorts before it as text.
    result = _classify(_facts("1.0-9.amzn2"), _fix("0:1.0-10.amzn2"))
    assert result.state == _S.PATCH_AVAILABLE


# --- the epoch ----------------------------------------------------------------


def test_a_missing_epoch_is_assumed_to_be_the_fixes_and_says_so():
    result = _classify(_facts("1.0-2.amzn2"), _fix("1:1.0-2.amzn2"))
    assert result.state == _S.SCANNER_FALSE_POSITIVE
    assert result.assumed_epoch == "1"
    assert "installed epoch not reported, assumed 1" in result.describe()


def test_an_explicit_epoch_is_compared_as_given():
    below = _classify(_facts("0:9.9-1.amzn2"), _fix("1:1.0-1.amzn2"))
    assert (below.state, below.assumed_epoch) == (_S.PATCH_AVAILABLE, None)
    above = _classify(_facts("2:0.1-1.amzn2"), _fix("1:1.0-1.amzn2"))
    assert above.state == _S.SCANNER_FALSE_POSITIVE


# --- the architecture ---------------------------------------------------------


def test_only_a_fix_for_this_architecture_or_noarch_counts():
    aarch64 = _fix("0:1.0-9.amzn2", arch="aarch64")
    result = _classify(_facts("1.0-1.amzn2", arch="x86_64"), aarch64)
    assert (result.state, result.reason) == (
        _S.UNKNOWN,
        _R.AMAZON_OTHER_ARCH,
    )
    noarch = _fix("0:1.0-9.amzn2", arch="noarch")
    assert _classify(_facts(arch="x86_64"), aarch64, noarch).state == (
        _S.PATCH_AVAILABLE
    )
    both = _classify(
        _facts("1.0-5.amzn2", arch="x86_64"),
        _fix("0:1.0-9.amzn2", arch="aarch64"),
        _fix("0:1.0-4.amzn2", arch="x86_64"),
    )
    assert both.state == _S.SCANNER_FALSE_POSITIVE  # the x86_64 fix is 4


def test_a_finding_with_no_architecture_compares_with_every_fix():
    result = _classify(
        _facts("1.0-1.amzn2", arch=""), _fix(arch="aarch64"), _fix(arch="i686")
    )
    assert result.state == _S.PATCH_AVAILABLE


# --- UNKNOWN, with the reason -------------------------------------------------


@pytest.mark.parametrize("branch", ["amazon-2", "amazon-2023"])
def test_no_advisory_is_unknown_never_not_affected(branch):
    result = _classify(_facts(branch=branch))
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.AMAZON_NO_ADVISORY)
    assert result.fixed_version is None


def test_a_snapshot_that_was_never_downloaded_says_so():
    explicit = _classify(_facts(), missing=_R.AMAZON_NOT_DOWNLOADED)
    assert (explicit.state, explicit.reason) == (
        _S.UNKNOWN,
        _R.AMAZON_NOT_DOWNLOADED,
    )
    # With nothing passed at all, the engine says the same.
    default = _classify(_facts(), default=True)
    assert default.reason == _R.AMAZON_NOT_DOWNLOADED


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        # An npm package is read against OSV (V2B-D19), and an
        # RPM version is not an npm one.
        ({"ecosystem": enums.PackageEcosystem.NPM}, _R.UNREADABLE_VERSION),
        # An apk package on Amazon Linux is not read against any source.
        (
            {"ecosystem": enums.PackageEcosystem.APK},
            _R.ALPINE_OS_NOT_RECOGNISED,
        ),
        ({"cve": None}, _R.NO_CVE),
        ({"installed": None}, _R.UNREADABLE_VERSION),
        ({"installed": ""}, _R.UNREADABLE_VERSION),
        ({"installed": "   "}, _R.UNREADABLE_VERSION),
        ({"installed": "-1"}, _R.UNREADABLE_VERSION),
    ],
)
def test_the_usual_gates_still_apply(changes, reason):
    result = _classify(_facts(**changes), _fix())
    assert (result.state, result.reason) == (_S.UNKNOWN, reason)


def test_every_new_reason_has_distinct_text():
    texts = [
        _R.AMAZON_FIXED_INSTALLED.value,
        _R.AMAZON_FIX_AVAILABLE.value,
        _R.AMAZON_NOT_DOWNLOADED.value,
        _R.AMAZON_NO_ADVISORY.value,
        _R.AMAZON_OTHER_ARCH.value,
    ]
    assert len(set(texts)) == 5
    assert all("Amazon Linux" in text for text in texts)


# --- what it must never do ----------------------------------------------------


def test_no_input_gives_vendor_not_affected_or_an_upgrade_target():
    installed = ["0.1-1.amzn2", "1.0-1.amzn2", "1.0-2.amzn2", "9:1.0-1", ""]
    fixes = [(), (_fix(),), (_fix(arch="aarch64"),), (_fix("1:1.0-1"),)]
    branches = ["amazon-2", "amazon-2023"]
    arches = ["x86_64", "", "aarch64"]
    seen = set()
    for inst, fix, branch, arch in itertools.product(
        installed, fixes, branches, arches
    ):
        result = _classify(_facts(inst, branch, arch), *fix)
        seen.add(result.state)
        assert result.upgrade_target is None
        assert not result.unsupported_component_flag
        assert not result.approximate
        assert not result.asset_eol_warning
    assert seen == {
        _S.PATCH_AVAILABLE,
        _S.SCANNER_FALSE_POSITIVE,
        _S.UNKNOWN,
    }


# --- it is separate from the Red Hat path ------------------------------------


@pytest.mark.parametrize(
    ("branch", "expected"),
    [
        ("amazon-2", True),
        ("amazon-2023", True),
        ("amazon-1", False),
        ("amazon-20", False),
        ("amazon-2023.1", False),
        ("amazon-", False),
        ("rhel-8", False),
        ("rocky-9", False),
        (None, False),
        ("", False),
        ("xamazon-2", False),
        ("amazon-2\n", False),
    ],
)
def test_is_amazon(branch, expected):
    assert lifecycle.is_amazon(branch) is expected


def test_an_amazon_branch_is_not_a_red_hat_release():
    # `amazon-2023` must not read as "release 2023" to the Red Hat engine.
    assert lifecycle._major("amazon-2023") is None  # pylint: disable=protected-access
    assert lifecycle._major("amazon-2") is None  # pylint: disable=protected-access
    assert lifecycle._major("rhel-8") == 8  # pylint: disable=protected-access


def test_a_red_hat_finding_ignores_the_amazon_argument():
    facts = lifecycle.Facts(
        _RPM,
        _CVE,
        "openssl",
        "x86_64",
        "1.0-1.el8_7",
        records.AssetOs("rhel-8", False, "rhel 8"),
    )
    without = lifecycle.classify(facts, lifecycle.RedHat(), {}, _TODAY)
    with_fixes = lifecycle.classify(
        facts, lifecycle.RedHat(), {}, _TODAY, lifecycle.Amazon((_fix(),))
    )
    assert with_fixes == without


# --- end to end, through the Trivy adapter and the services -------------------


def _report(name, release, installed, arch="x86_64", package="openssl"):
    vulnerability = {
        "VulnerabilityID": _CVE,
        "PkgName": package,
        "InstalledVersion": installed,
        "Severity": "HIGH",
        "PkgIdentifier": {"PURL": f"pkg:rpm/amazon/{package}?arch={arch}"},
    }
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": name,
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": "amazon", "Name": release}},
            "Results": [
                {
                    "Class": "os-pkgs",
                    "Type": "amazon",
                    "Vulnerabilities": [vulnerability],
                }
            ],
        }
    ).encode()


def _fetcher():
    fetcher = feed_fakes.Fetcher()
    # AL2 fixes openssl at 1.0-5; AL2023 fixes the same package at 1.0-9.
    fetcher.amazon = {
        "amazon-linux-2": feed_fakes.amazon_updateinfo(
            "amazon-linux-2", release="5.amzn2"
        ),
        "amazon-linux-2023": feed_fakes.amazon_updateinfo(
            "amazon-linux-2023", release="9.amzn2023"
        ),
    }
    return fetcher


_IMAGES = (
    # (name, release, installed): installed 1.0-7 is above AL2's fix and below
    # AL2023's, so each release must read its own file.
    ("registry.example.test/team/al2:1", "2", "1.0-7.amzn2"),
    ("registry.example.test/team/al2023:1", "2023", "1.0-7.amzn2023"),
    ("registry.example.test/team/al2old:1", "2", "1.0-1.amzn2"),
)


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    for name, release, installed in _IMAGES:
        path = tmp_path / (
            name.rsplit("/", maxsplit=1)[-1].replace(":", "-") + ".json"
        )
        path.write_bytes(_report(name, release, installed))
        ingest_service.ingest_file(con, path, now=_FETCHED)
    feed_service.sync_feeds(con, directory, now=_FETCHED, fetcher=_fetcher())
    yield con, directory, tmp_path
    con.close()


def _states(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    reasons = {d.finding_id: d.rationale for d in result.decisions}
    return result, {
        row.asset_id.split("/")[-1]: (
            row.lifecycle_state,
            reasons[row.finding_id],
        )
        for row in result.rows
    }


def test_each_release_reads_its_own_advisories(env):
    con, directory, _ = env
    _, states = _states(con, directory)
    assert states["al2:1"][0] == _S.SCANNER_FALSE_POSITIVE
    assert states["al2023:1"][0] == _S.PATCH_AVAILABLE
    assert states["al2old:1"][0] == _S.PATCH_AVAILABLE
    assert "(fix 0:1.0-5.amzn2)" in states["al2old:1"][1]
    assert "(fix 0:1.0-9.amzn2023)" in states["al2023:1"][1]


def test_the_run_records_the_amazon_snapshots_it_used(env):
    con, directory, _ = env
    result, _ = _states(con, directory)
    ids = result.run.feed_snapshot_ids
    # The four always listed, then Amazon's two, then Debian and Alpine,
    # which a default sync also stores (V2B-D17).
    assert [i.rsplit("-", 1)[0] for i in ids[4:]] == [
        "amazon_al2",
        "amazon_al2023",
        "debian_tracker",
        "alpine_secdb",
    ]


def test_offline_gives_the_same_states_with_no_request(env):
    con, directory, _ = env
    _, online = _states(con, directory)
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con, directory, now=_NOW, offline=True, fetcher=silent
    )
    assert not silent.calls
    assert _states(con, directory)[1] == online


def test_a_database_that_never_downloaded_amazon_says_so(tmp_path):
    con = db.connect(tmp_path / "old.duckdb")
    directory = tmp_path / "old.duckdb.snapshots"
    path = tmp_path / "al2.json"
    path.write_bytes(_report("registry.example.test/team/al2:1", "2", "1.0-7"))
    ingest_service.ingest_file(con, path, now=_FETCHED)
    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
    )
    result, states = _states(con, directory)
    state, why = states["al2:1"]
    assert state == _S.UNKNOWN
    assert _R.AMAZON_NOT_DOWNLOADED.value in why
    assert len(result.run.feed_snapshot_ids) == 4  # nothing new is recorded
    con.close()


def test_an_image_of_one_release_never_reads_the_other_releases_file(env):
    # AL2 and AL2023 both list this CVE for `openssl`; give AL2023 a second
    # package and check an AL2 image's package of that name finds nothing.
    con, directory, tmp_path = env
    other = tmp_path / "other.json"
    other.write_bytes(
        _report(
            "registry.example.test/team/al2other:1",
            "2",
            "1.0-1.amzn2",
            package="curl",
        )
    )
    ingest_service.ingest_file(con, other, now=_FETCHED)
    _, states = _states(con, directory)
    state, why = states["al2other:1"]
    assert state == _S.UNKNOWN
    assert _R.AMAZON_NO_ADVISORY.value in why


def test_a_red_hat_image_beside_them_is_unaffected(env):
    con, directory, tmp_path = env
    rhel = tmp_path / "rhel.json"
    rhel.write_bytes(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "registry.example.test/team/rhel:1",
                "ArtifactType": "container_image",
                "Metadata": {"OS": {"Family": "redhat", "Name": "8.7"}},
                "Results": [
                    {
                        "Class": "os-pkgs",
                        "Type": "redhat",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": _CVE,
                                "PkgName": "openssl",
                                "InstalledVersion": "1.0-1.el8_7",
                                "Severity": "HIGH",
                            }
                        ],
                    }
                ],
            }
        ).encode()
    )
    ingest_service.ingest_file(con, rhel, now=_FETCHED)
    _, states = _states(con, directory)
    assert _R.AMAZON_NO_ADVISORY.value not in states["rhel:1"][1]
    assert "Amazon" not in states["rhel:1"][1]


def test_the_adapter_gives_each_amazon_release_its_branch():
    for release, branch in (("2", "amazon-2"), ("2023", "amazon-2023")):
        scan = trivy.parse(
            io.BytesIO(_report("registry.example.test/team/x:1", release, "1")),
            observed_at=_FETCHED,
        )
        asset = scan.assets[0]
        assert (asset.os_major_branch, asset.is_derivative_approx) == (
            branch,
            False,
        )
