"""Tests for reading the Boot BOM and following its Framework minimum."""

# pylint: disable=missing-function-docstring,protected-access

import dataclasses
import datetime

import pytest
from boot_pairing_test import _boot_and_framework
from boot_pairing_test import _run
from maven_java_test import _Files
from maven_java_test import _finding
from maven_java_test import _entry
from maven_java_test import _pom
from package_target_test import _own_warnings

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import registry
from patchtrain.services import evaluate
from patchtrain.services import feeds as feed_service
from patchtrain.store import db
from patchtrain.store import repository

_MAVEN = enums.PackageEcosystem.MAVEN
_NOW = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
_BOM = registry.BOOT_BOM


def _bom(version, security=None):
    held = (
        ""
        if security is None
        else f"<spring-security.version>{security}</spring-security.version>"
    )
    return _pom(
        "<properties><spring-framework.version>"
        f"{version}</spring-framework.version>{held}</properties>"
    )


@pytest.mark.parametrize(
    ("data", "found"),
    [
        (_bom("6.2.19"), "6.2.19;"),
        (_bom("7.0.11"), "7.0.11;"),
        (_bom("6.2.19", "6.5.11"), "6.2.19;6.5.11"),
        (_bom("${other}", "7.0.10"), ";7.0.10"),
        (_bom("7.0.12", "${spring-security}"), "7.0.12;"),
        (_bom("${other}"), ""),
        (_bom("six"), ""),
        (_pom("<properties></properties>"), ""),
        (_pom(""), ""),
    ],
)
def test_the_bom_gives_its_framework_and_security_versions(data, found):
    assert registry.parse_boot_bom(data) == found


@pytest.mark.parametrize("data", [b"not xml", b"<!DOCTYPE x><x/>"])
def test_a_bad_bom_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.parse_boot_bom(data)


def test_the_bom_pom_alone_is_read_for_the_bom():
    pom = registry.maven_pom_url(_BOM, "3.5.14")
    files = _Files({pom: _bom("6.2.18")})

    found = feed_service._version_floor(
        registry.REGISTRIES[_MAVEN], _BOM, "3.5.14", files, lambda: None
    )

    assert found == "6.2.18;"
    assert [url.rsplit(".", 1)[1] for url in files.urls] == ["pom"]


def test_the_newest_bom_releases_are_asked_for_and_stored_ones_are_not():
    many = tuple(f"3.{minor}.0" for minor in range(1, 201))
    entry = registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(
            many, frozenset(), runtime={"3.200.0": "6.2.1;6.5.1"}
        ),
    )

    wanted = feed_service._mods_missing(_MAVEN, entry, name=_BOM)

    assert len(wanted) == registry.MAX_BOM_RELEASES - 1
    assert wanted[0] == "3.199.0"
    assert "3.200.0" not in wanted
    assert not feed_service._mods_missing(
        _MAVEN, _entry({}), needed=False, name="g:a"
    )


def test_a_bom_stored_before_security_is_read_again():
    # V4-D75: a BOM stored as the Framework version alone has no Security
    # part, so it is asked for again; an unreadable one is not.
    entry = registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(
            ("3.5.14", "3.5.16", "4.0.0"),
            frozenset(),
            runtime={
                "3.5.14": "6.2.18",
                "3.5.16": "6.2.19;6.5.11",
                "4.0.0": "",
            },
        ),
    )

    assert feed_service._mods_missing(_MAVEN, entry, name=_BOM) == ["3.5.14"]


def _save(con, findings):
    repository.save_scan(
        con,
        records.ScanRecord(
            scan_id="scan-1",
            source_format=enums.SourceFormat.TRIVY_JSON,
            source_filename="report.json",
            scan_policy_name=None,
            ingested_at=_NOW,
            asset_count=1,
            finding_count=len(findings),
        ),
        records.ParsedScan(
            scan_policy_name=None,
            assets=(
                records.AssetRecord(
                    asset_id="repo:example.test/app",
                    asset_type=enums.AssetType.REPO,
                    identity_confidence=enums.IdentityConfidence.HIGH,
                    hostname=None,
                    fqdn=None,
                    ip_address=None,
                    operating_system=None,
                    first_seen=_NOW,
                    last_seen=_NOW,
                ),
            ),
            findings=tuple(findings),
        ),
    )


def test_the_bom_is_asked_for_only_when_a_boot_package_has_a_finding(tmp_path):
    boot = _finding("2.7.0", "2.7.18", "org.springframework.boot:spring-boot")
    plain = _finding("1.0.0", "1.0.1", "g:a")
    withboot = db.connect(tmp_path / "a.duckdb")
    _save(withboot, [boot, plain])
    without = db.connect(tmp_path / "b.duckdb")
    _save(without, [plain])

    names, _, _, _ = feed_service._registry_names(withboot)
    none, _, _, _ = feed_service._registry_names(without)
    held, _, excluded, _ = feed_service._registry_names(
        withboot, ("org.springframework.boot:",)
    )

    assert _BOM in names[_MAVEN]
    assert _BOM not in none[_MAVEN]
    assert _BOM not in held[_MAVEN]
    assert excluded >= 1


def _boot_requires(monkeypatch, table):
    monkeypatch.setattr(
        evaluate,
        "_boot_requires",
        lambda feeds, version, part=0: table.get(version)
        if part == 0
        else None,
    )


def test_the_framework_follows_the_boot_minimum(monkeypatch):
    # Boot 4.0.0 needs Framework 7.0.11; the Framework target was 7.0.9.
    members = _boot_and_framework(monkeypatch)
    fixes = {"spring-boot": "3.5.14", "spring-core": "7.0.9"}
    _boot_requires(monkeypatch, {"4.0.0": "7.0.11"})

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["4.0.0", "7.0.11"]
    assert "Spring Boot 4.0.0 needs Spring Framework 7.0.11" in (
        found[1].package_target_reason
    )
    assert "own target 7.0.9" in found[1].package_target_reason


def test_a_paired_boot_still_raises_the_framework_to_its_minimum(monkeypatch):
    members = _boot_and_framework(monkeypatch, fw=("5.3.39", "6.2.3"))
    fixes = {"spring-boot": "3.5.14", "spring-core": "6.2.3"}
    _boot_requires(monkeypatch, {"3.5.14": "6.2.18"})

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["3.5.14", "6.2.19"]


def test_no_minimum_known_changes_nothing_more(monkeypatch):
    members = _boot_and_framework(monkeypatch)
    fixes = {"spring-boot": "3.5.14", "spring-core": "7.0.9"}
    _boot_requires(monkeypatch, {})

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["4.0.0", "7.0.9"]


def test_a_minimum_the_framework_cannot_reach_leaves_the_pair_alone(
    monkeypatch,
):
    members = _boot_and_framework(monkeypatch)
    fixes = {"spring-boot": "3.5.14", "spring-core": "7.0.9"}
    _boot_requires(monkeypatch, {"4.0.0": "9.0.0"})

    found = _run(monkeypatch, members, fixes)

    assert found[1].package_target == "7.0.9"
    assert found[0].package_target == "3.5.14"
    (warning,) = _own_warnings(found[0])
    assert "needs Spring Framework 9.0.0" in warning


def test_the_decoded_snapshot_keeps_the_bom_requirements():
    entry = registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(
            ("3.5.14", "4.0.0"),
            frozenset(),
            runtime={"3.5.14": "6.2.18", "4.0.0": ""},
        ),
    )
    data = registry.encode_snapshot(_MAVEN, {_BOM: entry})

    back = registry.decode_snapshot(data, _MAVEN)

    assert back[_BOM].published.runtime == {"3.5.14": "6.2.18", "4.0.0": ""}
    assert dataclasses.is_dataclass(back[_BOM])
