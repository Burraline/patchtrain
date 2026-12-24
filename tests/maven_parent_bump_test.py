"""Tests for naming the managing parent of a Maven package (V4-D57)."""

# pylint: disable=missing-function-docstring,protected-access

import dataclasses

from package_target_test import _spring

from patchtrain.policy import osv
from patchtrain.policy import parent_bump
from patchtrain.services import evaluate

_BOOT = "org.springframework.boot:spring-boot"


def test_spring_boot_is_named_as_the_manager_of_a_framework_package():
    found = parent_bump.managed_by(
        _BOOT + "@2.7.10", "org.springframework:spring-core"
    )

    assert found.parent == _BOOT
    assert found.installed == "2.7.10"
    assert found.version is None
    assert "Spring Boot's BOM" in found.reason
    assert "spring-core" in found.reason


def test_another_parent_is_named_and_no_release_is_given():
    found = parent_bump.managed_by("g:starter@1.0", "g:lib")

    assert (found.parent, found.installed, found.version) == (
        "g:starter",
        "1.0",
        None,
    )
    assert "BOM or parent POM" in found.reason
    assert "no release is named" in found.reason


def test_a_parent_id_without_a_version_is_still_named():
    found = parent_bump.managed_by("g:starter", "g:lib")

    assert (found.parent, found.installed) == ("g:starter", "")


def _group(parents):
    stored = _spring(1, "spring-core", "CVE-2099-1")
    finding = dataclasses.replace(stored.finding, direct_parents=parents)
    return [dataclasses.replace(stored, finding=finding)]


def test_a_maven_group_gets_one_bump_per_direct_parent():
    stored = _group((_BOOT + "@2.7.10", "g:starter@1.0"))
    target = osv.PackageTarget("6.2.19", "reason")

    found = evaluate._group_bumps(stored, [0], None, target)

    assert [(b.parent, b.version) for b in found] == [
        ("g:starter", None),
        (_BOOT, None),
    ]


def test_a_maven_group_with_no_parent_or_no_target_has_none():
    target = osv.PackageTarget("6.2.19", "reason")

    assert not evaluate._group_bumps(_group(()), [0], None, target)
    assert not evaluate._group_bumps(
        _group(("g:a@1",)), [0], None, osv.PackageTarget(None, "none")
    )
