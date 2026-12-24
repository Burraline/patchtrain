"""Debian and Alpine findings matched by source package (V2B-D18).

The Debian Security Tracker and Alpine SecDB list fixes by source package and
source version. A Trivy report lists each OS package's source in `Packages`
(`SrcName`, `SrcEpoch`, `SrcVersion`, `SrcRelease`); the adapter joins each
vulnerability to its package by UID, then by ID, and Stage 1 looks the source
up and compares the source version, as Trivy does. Synthetic data only.
"""

import datetime
import io
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import common
from patchtrain.ingest import trivy
from patchtrain.policy import lifecycle
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db
from patchtrain.store import repository

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_S = enums.LifecycleState
_R = enums.LifecycleReason
_CVE = "CVE-2099-0001"
_MARKER = "SECRET-MARKER-5"


def _vulnerability(name, installed, uid=None, pkg_id=None):
    found = {
        "VulnerabilityID": _CVE,
        "PkgName": name,
        "InstalledVersion": installed,
        "Severity": "HIGH",
    }
    if uid is not None:
        found["PkgIdentifier"] = {"UID": uid}
    if pkg_id is not None:
        found["PkgID"] = pkg_id
    return found


def _package(name, uid=None, pkg_id=None, **source):
    found = {"Name": name, **source}
    if uid is not None:
        found["Identifier"] = {"UID": uid}
    if pkg_id is not None:
        found["ID"] = pkg_id
    return found


def _report(
    vulnerabilities,
    packages=None,
    family="debian",
    release="12.7",
    kind="debian",
    name="registry.example.test/team/app:1",
    result_class="os-pkgs",
):
    result = {
        "Class": result_class,
        "Type": kind,
        "Vulnerabilities": vulnerabilities,
    }
    if packages is not None:
        result["Packages"] = packages
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": name,
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": family, "Name": release}},
            "Results": [result],
        }
    ).encode()


def _parse(data):
    return trivy.parse(io.BytesIO(data), observed_at=_T0)


def _sources(data):
    return [
        (f.package_name, f.source_component, f.source_version)
        for f in _parse(data).findings
    ]


# --- the adapter -------------------------------------------------------------


def test_a_vulnerability_is_joined_to_its_package_by_uid():
    data = _report(
        [_vulnerability("libexpat1", "2.5.0-1", uid="u1")],
        [
            _package(
                "libexpat1",
                uid="u1",
                SrcName="expat",
                SrcVersion="2.5.0",
                SrcRelease="1",
            )
        ],
    )
    assert _sources(data) == [("libexpat1", "expat", "2.5.0-1")]


def test_the_source_version_is_formatted_as_trivy_does():
    # Trivy's FormatSrcVersion: [epoch:]version[-release], epoch 0 omitted.
    data = _report(
        [
            _vulnerability("gcc", "4:12.2.0-3", uid="u1"),
            _vulnerability("busybox", "1.36.1-r29", uid="u2"),
        ],
        [
            _package(
                "gcc",
                uid="u1",
                SrcName="gcc-defaults",
                SrcVersion="1.203",
                SrcEpoch=0,
            ),
            _package(
                "busybox",
                uid="u2",
                SrcName="busybox",
                SrcVersion="1.36.1-r29",
                SrcEpoch=2,
            ),
        ],
    )
    assert _sources(data) == [
        ("gcc", "gcc-defaults", "1.203"),
        ("busybox", "busybox", "2:1.36.1-r29"),
    ]


def test_with_no_uid_the_package_id_joins_them():
    data = _report(
        [_vulnerability("libssl3", "3.0.11-1", pkg_id="libssl3@3.0.11-1")],
        [
            _package(
                "libssl3",
                pkg_id="libssl3@3.0.11-1",
                SrcName="openssl",
                SrcVersion="3.0.11",
                SrcRelease="1",
            )
        ],
    )
    assert _sources(data) == [("libssl3", "openssl", "3.0.11-1")]


def test_the_uid_wins_over_the_id():
    data = _report(
        [_vulnerability("libssl3", "3.0.11-1", uid="u1", pkg_id="p")],
        [
            _package("libssl3", uid="u1", SrcName="openssl", SrcVersion="3"),
            _package("other", pkg_id="p", SrcName="other", SrcVersion="9"),
        ],
    )
    assert _sources(data) == [("libssl3", "openssl", "3")]


@pytest.mark.parametrize(
    "packages",
    [
        None,
        [],
        # No match at all.
        [_package("x", uid="other", SrcName="expat", SrcVersion="2.5.0")],
        # A name with no version is not kept: a binary's own version can
        # differ from its source's.
        [_package("libexpat1", uid="u1", SrcName="expat")],
        # Two entries give one key different sources: never guessed.
        [
            _package("a", uid="u1", SrcName="expat", SrcVersion="2.5.0"),
            _package("b", uid="u1", SrcName="other", SrcVersion="2.5.0"),
        ],
    ],
)
def test_no_usable_source_leaves_the_finding_as_before(packages):
    data = _report([_vulnerability("libexpat1", "2.5.0-1", uid="u1")], packages)
    assert _sources(data) == [("libexpat1", None, None)]


@pytest.mark.parametrize("valid_first", [True, False])
def test_a_key_shared_with_an_unusable_entry_is_not_guessed(valid_first):
    # The vulnerability could belong to the unusable
    # entry, whose source is unknown, so neither source is used.
    entries = [
        _package("a", uid="u1", SrcName="expat", SrcVersion="2.5.0"),
        _package("b", uid="u1", SrcName="expat\x1b[31m", SrcVersion="9"),
    ]
    data = _report(
        [_vulnerability("libexpat1", "2.5.0-1", uid="u1")],
        entries if valid_first else entries[::-1],
    )
    assert _sources(data) == [("libexpat1", None, None)]


def test_a_uid_that_is_ambiguous_does_not_fall_back_to_the_id():
    data = _report(
        [_vulnerability("libexpat1", "2.5.0-1", uid="u1", pkg_id="p")],
        [
            _package("a", uid="u1", SrcName="expat", SrcVersion="1"),
            _package("b", uid="u1", SrcName="other", SrcVersion="1"),
            _package("c", pkg_id="p", SrcName="expat", SrcVersion="1"),
        ],
    )
    assert _sources(data) == [("libexpat1", None, None)]


@pytest.mark.parametrize(
    "source",
    [
        {"SrcVersion": "1:2"},
        {"SrcVersion": "2", "SrcRelease": "1:3"},
    ],
)
def test_a_colon_in_the_version_parts_is_refused(source):
    # Trivy gives the epoch on its own; `1:2` would read as epoch 1, newer
    # than any epoch-0 fix.
    data = _report(
        [_vulnerability("libexpat1", "2.5.0-1", uid="u1")],
        [_package("libexpat1", uid="u1", SrcName="expat", **source)],
    )
    assert _sources(data) == [("libexpat1", None, None)]


def test_two_vulnerabilities_of_one_finding_that_disagree_keep_no_source():
    def result(uid, source):
        return {
            "Class": "os-pkgs",
            "Type": "debian",
            "Vulnerabilities": [_vulnerability("libexpat1", "2.5.0-1", uid)],
            "Packages": [
                _package("libexpat1", uid=uid, SrcName=source, SrcVersion="1")
            ],
        }

    data = json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "registry.example.test/team/app:1",
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": "debian", "Name": "12.7"}},
            "Results": [result("u1", "expat"), result("u2", "other")],
        }
    ).encode()
    assert _sources(data) == [("libexpat1", None, None)]


def test_two_entries_with_the_same_source_are_not_ambiguous():
    same = {"SrcName": "expat", "SrcVersion": "2.5.0"}
    data = _report(
        [_vulnerability("libexpat1", "2.5.0-1", uid="u1")],
        [_package("a", uid="u1", **same), _package("b", uid="u1", **same)],
    )
    assert _sources(data) == [("libexpat1", "expat", "2.5.0")]


def test_language_results_are_not_joined():
    data = _report(
        [_vulnerability("requests", "2.0.0", uid="u1")],
        [_package("requests", uid="u1", SrcName="x", SrcVersion="1")],
        kind="pip",
        result_class="lang-pkgs",
    )
    assert _sources(data) == [("requests", None, None)]


@pytest.mark.parametrize(
    "source",
    [
        {"SrcName": _MARKER + " x", "SrcVersion": "1"},
        {"SrcName": "-leading", "SrcVersion": "1"},
        {"SrcName": "a" * 200, "SrcVersion": "1"},
        {"SrcName": 7, "SrcVersion": "1"},
        {"SrcName": "expat\u0007", "SrcVersion": "1"},
        {"SrcName": "expat", "SrcVersion": _MARKER + " 1"},
        {"SrcName": "expat", "SrcVersion": ""},
        {"SrcName": "expat", "SrcVersion": "1", "SrcRelease": "a b"},
        {"SrcName": "expat", "SrcVersion": "1", "SrcRelease": 3},
        {"SrcName": "expat", "SrcVersion": "1", "SrcEpoch": True},
        {"SrcName": "expat", "SrcVersion": "1", "SrcEpoch": -1},
        {"SrcName": "expat", "SrcVersion": "1", "SrcEpoch": 10**12},
        {"SrcName": "expat", "SrcVersion": "1", "SrcEpoch": "1"},
        {"SrcName": "expat", "SrcVersion": "1", "SrcEpoch": 1.5},
    ],
)
def test_an_unusable_source_is_dropped_not_refused(source):
    data = _report(
        [_vulnerability("libexpat1", "2.5.0-1", uid="u1")],
        [_package("libexpat1", uid="u1", **source)],
    )
    parsed = _parse(data)
    assert parsed.refused_rows == 0
    assert _sources(data) == [("libexpat1", None, None)]


@pytest.mark.parametrize(
    "packages", [{"a": 1}, "x", 5, [_MARKER, None, 3, ["nested"]]]
)
def test_packages_of_the_wrong_shape(packages):
    data = _report([_vulnerability("libexpat1", "2.5.0-1", uid="u1")], packages)
    if isinstance(packages, list):
        # Entries that are not objects are skipped.
        assert _sources(data) == [("libexpat1", None, None)]
        return
    with pytest.raises(common.ScanParseError) as caught:
        _parse(data)
    assert str(caught.value) == "a result's Packages is not a list"


def test_too_many_packages_refuse_the_report(monkeypatch):
    monkeypatch.setattr(trivy, "MAX_PACKAGES", 1)
    data = _report(
        [_vulnerability("a", "1", uid="u1")],
        [_package("a", uid="u1"), _package("b", uid="u2")],
    )
    with pytest.raises(common.ScanParseError, match="more than 1 packages"):
        _parse(data)


# --- the store ---------------------------------------------------------------


def _ingest(con, tmp_path, data, name="r.json"):
    path = tmp_path / name
    path.write_bytes(data)
    ingest_service.ingest_file(con, path, now=_T0)


def _with_source(installed="2.5.0-1", source="2.5.0-1"):
    version, _, release = source.partition("-")
    return _report(
        [_vulnerability("libexpat1", installed, uid="u1")],
        [
            _package(
                "libexpat1",
                uid="u1",
                SrcName="expat",
                SrcVersion=version,
                SrcRelease=release,
            )
        ],
    )


def test_the_source_is_stored_and_a_later_scan_without_it_clears_it(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    _ingest(con, tmp_path, _with_source())
    [first] = repository.latest_findings(con)
    assert (first.finding.source_component, first.finding.source_version) == (
        "expat",
        "2.5.0-1",
    )
    # A newer report without Packages: the source and version go together,
    # so they never describe a different build from the installed version.
    _ingest(
        con,
        tmp_path,
        _report([_vulnerability("libexpat1", "2.5.0-2", uid="u1")]) + b" ",
        "r2.json",
    )
    [second] = repository.latest_findings(con)
    assert second.finding.installed_version == "2.5.0-2"
    assert (second.finding.source_component, second.finding.source_version) == (
        None,
        None,
    )
    con.close()


# --- Stage 1 -----------------------------------------------------------------


def _facts(package, installed, source=None, source_version=None, eco="deb"):
    branch = "debian-12" if eco == "deb" else "alpine-3.20"
    return lifecycle.Facts(
        ecosystem=enums.PackageEcosystem(eco),
        cve_id=_CVE,
        package=package,
        arch="",
        installed=installed,
        os=records.AssetOs(branch=branch, operating_system=branch),
        source=source,
        source_version=source_version,
    )


def _debian(facts, fixed):
    return lifecycle.classify(
        facts,
        lifecycle.RedHat(),
        {},
        _NOW.date(),
        debian=lifecycle.Debian(lifecycle.DebianStatement("resolved", fixed)),
    )


def test_the_source_version_is_compared_not_the_binarys():
    # gcc 4:12.2.0-3 is built from gcc-defaults 1.203. Against a fix of
    # 1.204 the binary's version would say "fixed"; the source's says not.
    facts = _facts("gcc", "4:12.2.0-3", "gcc-defaults", "1.203")
    result = _debian(facts, "1.204")
    assert (result.state, result.reason) == (
        _S.PATCH_AVAILABLE,
        _R.DEBIAN_FIX_AVAILABLE,
    )
    assert result.describe() == (
        "lifecycle PATCH_AVAILABLE: Debian fix is newer than the installed"
        " version (fix 1.204); matched through source component gcc-defaults"
    )
    binary_only = _debian(_facts("gcc", "4:12.2.0-3"), "1.204")
    assert binary_only.state == _S.SCANNER_FALSE_POSITIVE


def test_a_source_named_like_the_binary_says_nothing_more():
    result = _debian(_facts("expat", "2.5.0-1", "expat", "2.5.0-1"), "2.6-1")
    assert result.via_source is None
    assert "matched through" not in result.describe()


def test_the_lookup_name_is_the_source_only_with_its_version():
    assert (
        lifecycle.distro_package(_facts("libexpat1", "1", "expat", "1"))
        == "expat"
    )
    assert lifecycle.distro_package(_facts("libexpat1", "1", "expat")) == (
        "libexpat1"
    )
    assert lifecycle.distro_package(_facts("libexpat1", "1")) == "libexpat1"


def test_an_unreadable_source_version_is_an_unreadable_version():
    result = _debian(_facts("libexpat1", "2.5.0-1", "expat", "2.5 0"), "2.6-1")
    assert (result.state, result.reason) == (_S.UNKNOWN, _R.UNREADABLE_VERSION)


def test_alpine_names_the_origin_and_compares_its_version():
    facts = _facts("libcrypto3", "3.3.4-r0", "openssl", "3.3.4-r0", eco="apk")
    result = lifecycle.classify(
        facts,
        lifecycle.RedHat(),
        {},
        _NOW.date(),
        alpine=lifecycle.Alpine(("3.3.5-r0",)),
    )
    assert (result.state, result.via_source, result.fixed_version) == (
        _S.PATCH_AVAILABLE,
        "openssl",
        "3.3.5-r0",
    )


def test_a_gate_failure_names_no_source():
    facts = _facts("libexpat1", "2.5.0-1", "expat", "2.5.0-1")
    facts = lifecycle.Facts(**{**facts.__dict__, "cve_id": None})
    result = _debian(facts, "2.6-1")
    assert (result.reason, result.via_source) == (_R.NO_CVE, None)


# --- end to end --------------------------------------------------------------


def _fetcher():
    network = feed_fakes.Fetcher()
    network.debian = feed_fakes.debian_tracker(
        {
            "expat": {
                _CVE: {
                    "bookworm": {
                        "status": "resolved",
                        "fixed_version": "2.5.0-1+deb12u1",
                    }
                }
            }
        }
    )
    network.alpine = {
        "v3.20": {
            "main": feed_fakes.alpine_file(
                "v3.20", "main", {"openssl": {"3.3.5-r0": [_CVE]}}
            )
        }
    }
    return network


_ALPINE_REPORT = _report(
    [_vulnerability("libcrypto3", "3.3.4-r0", uid="a1")],
    [
        _package(
            "libcrypto3", uid="a1", SrcName="openssl", SrcVersion="3.3.4-r0"
        )
    ],
    family="alpine",
    release="3.20.3",
    kind="alpine",
    name="registry.example.test/team/tool:1",
)


def _rows(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    return {
        row.asset_id.split("/")[-1]: (row.lifecycle_state, row.rationale)
        for row in result.rows
    }


def test_binaries_get_their_source_state_online_and_offline(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    _ingest(con, tmp_path, _with_source(), "deb.json")
    _ingest(con, tmp_path, _ALPINE_REPORT, "apk.json")
    _ingest(
        con,
        tmp_path,
        _report(
            [_vulnerability("libexpat1", "2.5.0-1")],
            name="registry.example.test/team/nopkgs:1",
        ),
        "nopkgs.json",
    )
    feed_service.sync_feeds(con, directory, now=_T0, fetcher=_fetcher())
    online = _rows(con, directory)
    assert online["app:1"][0] == _S.PATCH_AVAILABLE
    assert "matched through source component expat" in online["app:1"][1]
    assert online["tool:1"][0] == _S.PATCH_AVAILABLE
    assert "matched through source component openssl" in online["tool:1"][1]
    # A report without Packages behaves as before: no entry under the name.
    assert online["nopkgs:1"][0] == _S.UNKNOWN
    assert _R.DEBIAN_NOT_LISTED.value in online["nopkgs:1"][1]
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con, directory, now=_NOW, offline=True, fetcher=silent
    )
    assert not silent.calls
    assert _rows(con, directory) == online
    con.close()


def test_no_error_repeats_the_report():
    data = _report(
        [_vulnerability("a", "1", uid="u1")],
        {"SrcName": _MARKER},
    )
    with pytest.raises(common.ScanParseError) as caught:
        _parse(data)
    assert _MARKER not in str(caught.value)
