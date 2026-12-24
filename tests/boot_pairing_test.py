"""Tests for pairing Spring Boot with Spring Framework (V4-D40)."""

# pylint: disable=missing-function-docstring,protected-access

import dataclasses

from package_target_test import _decision
from package_target_test import _own_warnings
from package_target_test import _spring
from package_target_test import _train_data

from patchtrain.domain import enums
from patchtrain.policy import trains
from patchtrain.policy import upgrade_warnings
from patchtrain.services import evaluate

_ASSET = "repo:example.test/app"
_BOOT = ["2.7.10", "3.5.14", "3.5.16", "4.0.0", "4.0.10", "4.1.0", "4.2.0"]
_FRAMEWORK = ["5.3.39", "6.2.3", "6.2.19", "7.0.0", "7.0.9", "7.0.11"]


def _member(number, group, artifact, installed, fix, published, monkeypatch):
    del monkeypatch
    found = _spring(number, artifact, f"CVE-2099-03{number:02d}")
    finding = dataclasses.replace(
        found.finding,
        package_key=f"{group}:{artifact}",
        package_name=f"{group}:{artifact}",
        installed_version=installed,
    )
    stored = dataclasses.replace(found, finding=finding)
    decision = dataclasses.replace(
        _decision(number, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, fix),
        evaluated_installed_version=installed,
    )
    return stored, decision, artifact, published


def _run(monkeypatch, members, fixes, documents=None):
    published = {artifact: pub for _, _, artifact, pub in members}
    _train_data(monkeypatch, fixes, published)
    stored = [m[0] for m in members]
    decisions = [m[1] for m in members]
    return evaluate.with_package_targets(
        stored, decisions, feeds=None, documents=documents
    )


def _boot_and_framework(monkeypatch, boot_fix="3.5.14", fw=("5.3.39", "7.0.9")):
    return [
        _member(
            1,
            "org.springframework.boot",
            "spring-boot",
            "2.7.10",
            boot_fix,
            _BOOT,
            monkeypatch,
        ),
        _member(
            2,
            "org.springframework",
            "spring-core",
            fw[0],
            fw[1],
            _FRAMEWORK,
            monkeypatch,
        ),
    ]


def test_the_boot_pairs_are_data_with_a_source():
    assert trains.boot_framework_line("3.5.14") == "6.2"
    assert trains.boot_framework_line("4.0.10") == "7.0"
    assert trains.boot_framework_line("4.1.0") == "7.0"
    assert trains.boot_framework_line("9.9.9") is None
    assert trains.boot_framework_line("junk") is None
    assert trains.boot_lines_pairing("7.0") == ["4.0", "4.1"]
    assert trains.framework_line("7.0.9") == "7.0"
    assert "http" in trains.BOOT_PAIRS_SOURCE


def test_a_boot_target_that_pairs_with_no_framework_target_moves(monkeypatch):
    members = _boot_and_framework(monkeypatch)
    fixes = {"spring-boot": "3.5.14", "spring-core": "7.0.9"}

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["4.0.0", "7.0.9"]
    reason = found[0].package_target_reason
    assert "own target 3.5.14" in reason
    assert [d.target_evidence.own_target for d in found] == ["3.5.14", "7.0.9"]
    assert "Spring Framework 7.0.9" in reason
    assert "pairs with Spring Framework 7.0" in reason
    # The target crosses Boot 3 and Boot 4, which the fix (3.5.14) did not.
    assert [w.split(" needs ")[0] for w in found[0].upgrade_warnings] == [
        "Spring Boot 3",
        "Spring Boot 4",
    ]


def test_a_boot_target_that_pairs_is_left_alone(monkeypatch):
    members = _boot_and_framework(monkeypatch, fw=("5.3.39", "6.2.19"))
    fixes = {"spring-boot": "3.5.14", "spring-core": "6.2.19"}

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["3.5.14", "6.2.19"]
    assert not any(_own_warnings(d) for d in found)


def test_a_boot_that_pairs_with_only_some_framework_targets_warns(
    monkeypatch,
):
    members = _boot_and_framework(monkeypatch, fw=("5.3.39", "6.2.19"))
    members.append(
        _member(
            3,
            "org.springframework",
            "spring-web",
            "6.2.3",
            "7.0.9",
            _FRAMEWORK,
            monkeypatch,
        )
    )
    fixes = {
        "spring-boot": "3.5.14",
        "spring-core": "6.2.19",
        "spring-web": "7.0.9",
    }

    found = _run(monkeypatch, members, fixes)

    assert found[0].package_target == "3.5.14"
    (warning,) = _own_warnings(found[0])
    assert "Spring Boot 3.5.14 pairs with Spring Framework 6.2" in warning
    assert "7.0.9" in warning


def test_a_boot_that_cannot_reach_the_paired_line_keeps_its_target(
    monkeypatch,
):
    members = _boot_and_framework(monkeypatch)
    members[0] = (
        members[0][0],
        members[0][1],
        "spring-boot",
        ["2.7.10", "3.5.14", "3.5.16"],
    )
    fixes = {"spring-boot": "3.5.14", "spring-core": "7.0.9"}

    found = _run(monkeypatch, members, fixes)

    assert found[0].package_target == "3.5.14"
    (warning,) = _own_warnings(found[0])
    assert "pairs with Spring Framework 6.2" in warning
    assert "7.0.9" in warning


def test_a_module_decides_which_framework_target_a_boot_pairs_with(
    monkeypatch,
):
    members = _boot_and_framework(monkeypatch)
    members.append(
        _member(
            3,
            "org.springframework",
            "spring-web",
            "6.2.3",
            "6.2.19",
            _FRAMEWORK,
            monkeypatch,
        )
    )
    fixes = {
        "spring-boot": "3.5.14",
        "spring-core": "7.0.9",
        "spring-web": "6.2.19",
    }
    boot = "org.springframework.boot:spring-boot@2.7.10"
    core = "org.springframework:spring-core@5.3.39"
    web = "org.springframework:spring-web@6.2.3"
    documents = {_ASSET: {boot: {"a"}, core: {"a"}, web: {"b"}}}

    found = _run(monkeypatch, members, fixes, documents)

    assert found[0].package_target == "4.0.0"
    assert found[2].package_target == "6.2.19"


def test_a_known_break_the_target_crosses_is_added_once(monkeypatch):
    members = _boot_and_framework(monkeypatch)
    known = upgrade_warnings.KNOWN_BREAKS["org.springframework.boot"][0][1]
    members[0] = (
        members[0][0],
        dataclasses.replace(members[0][1], upgrade_warnings=(known,)),
        "spring-boot",
        _BOOT,
    )
    fixes = {"spring-boot": "3.5.14", "spring-core": "7.0.9"}

    found = _run(monkeypatch, members, fixes)

    warnings = found[0].upgrade_warnings
    assert len(warnings) == 2
    assert warnings[0] == known
    assert warnings[1].startswith("Spring Boot 4 needs")


def test_a_boot_in_several_modules_is_judged_against_each_of_them(
    monkeypatch,
):
    # The Boot is in a and b; core is in a, web in b, so both count.
    members = _boot_and_framework(monkeypatch)
    members.append(
        _member(
            3,
            "org.springframework",
            "spring-web",
            "6.2.3",
            "6.2.19",
            _FRAMEWORK,
            monkeypatch,
        )
    )
    fixes = {
        "spring-boot": "3.5.14",
        "spring-core": "7.0.9",
        "spring-web": "6.2.19",
    }
    boot = "org.springframework.boot:spring-boot@2.7.10"
    core = "org.springframework:spring-core@5.3.39"
    web = "org.springframework:spring-web@6.2.3"
    documents = {_ASSET: {boot: {"a", "b"}, core: {"a"}, web: {"b"}}}

    found = _run(monkeypatch, members, fixes, documents)

    # Boot 3.5.14 pairs with the 6.2 target of web, so it only warns.
    assert found[0].package_target == "3.5.14"
    (warning,) = _own_warnings(found[0])
    assert "7.0.9" in warning


# --- Spring Security with Spring Boot (V4-D75) --------------------------

_SECURITY = ["5.7.11", "6.5.3", "6.5.11", "7.0.0", "7.0.10", "7.1.4"]


def _security(number, installed, fix, monkeypatch):
    return _member(
        number,
        "org.springframework.security",
        "spring-security-core",
        installed,
        fix,
        _SECURITY,
        monkeypatch,
    )


def _boot(fix, monkeypatch):
    return _member(
        1,
        "org.springframework.boot",
        "spring-boot",
        "2.7.10",
        fix,
        _BOOT,
        monkeypatch,
    )


def test_the_security_pairs_are_data_with_a_source():
    pairs = trains.BOOT_SECURITY_PAIRS
    assert trains.boot_framework_line("3.5.16", pairs) == "6.5"
    assert trains.boot_framework_line("4.1.4", pairs) == "7.1"
    assert trains.boot_lines_pairing("7.0", pairs) == ["4.0"]
    assert set(pairs) == set(trains.BOOT_PAIRS)
    assert "https://" in trains.BOOT_SECURITY_PAIRS_SOURCE


def test_a_boot_target_moves_to_pair_with_the_security_target(monkeypatch):
    members = [
        _boot("3.5.14", monkeypatch),
        _security(2, "5.7.11", "7.0.0", monkeypatch),
    ]
    fixes = {"spring-boot": "3.5.14", "spring-security-core": "7.0.0"}

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["4.0.0", "7.0.0"]
    assert "pairs with Spring Security 7.0; own target 3.5.14" in (
        found[0].package_target_reason
    )


def test_a_security_target_below_the_boot_line_warns_on_both(monkeypatch):
    # java-sec-code had Security 6.5.11 beside a Boot 4 target.
    members = [
        _boot("4.0.0", monkeypatch),
        _security(2, "5.7.11", "6.5.11", monkeypatch),
    ]
    fixes = {"spring-boot": "4.0.0", "spring-security-core": "6.5.11"}

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["4.0.0", "6.5.11"]
    text = (
        "Spring Boot 4.0.0 pairs with Spring Security 7.0; the Spring"
        " Security targets here include 6.5.11"
    )
    assert [_own_warnings(d) for d in found] == [(text,), (text,)]


def test_a_boot_and_security_that_pair_are_left_alone(monkeypatch):
    members = [
        _boot("3.5.14", monkeypatch),
        _security(2, "5.7.11", "6.5.11", monkeypatch),
    ]
    fixes = {"spring-boot": "3.5.14", "spring-security-core": "6.5.11"}

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["3.5.14", "6.5.11"]
    assert not any(_own_warnings(d) for d in found)


def test_security_does_not_move_boot_off_the_framework_line(monkeypatch):
    members = [
        *_boot_and_framework(monkeypatch, fw=("5.3.39", "6.2.19")),
        _security(3, "5.7.11", "7.0.0", monkeypatch),
    ]
    fixes = {
        "spring-boot": "3.5.14",
        "spring-core": "6.2.19",
        "spring-security-core": "7.0.0",
    }

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["3.5.14", "6.2.19", "7.0.0"]
    assert any(
        "would pair with the Spring Security targets here but not with the"
        " Spring Framework targets (6.2)" in w
        for w in _own_warnings(found[0])
    )


def test_security_follows_the_boot_minimum(monkeypatch):
    members = [
        _boot("3.5.14", monkeypatch),
        _security(2, "5.7.11", "6.5.3", monkeypatch),
    ]
    fixes = {"spring-boot": "3.5.14", "spring-security-core": "6.5.3"}
    monkeypatch.setattr(
        evaluate,
        "_boot_requires",
        lambda feeds, version, part=0: {("3.5.14", 1): "6.5.11"}.get(
            (version, part)
        ),
    )

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["3.5.14", "6.5.11"]
    assert "Spring Boot 3.5.14 needs Spring Security 6.5.11" in (
        found[1].package_target_reason
    )


def _framework(number, installed, fix, monkeypatch):
    return _member(
        number,
        "org.springframework",
        "spring-core",
        installed,
        fix,
        _FRAMEWORK,
        monkeypatch,
    )


def test_security_and_framework_without_boot_warn_when_unpaired(monkeypatch):
    # java-sec-code's source scan: no Boot, Security 7 beside Framework 6.
    members = [
        _security(2, "4.2.12", "7.0.0", monkeypatch),
        _framework(3, "4.3.16", "6.2.19", monkeypatch),
    ]
    fixes = {"spring-security-core": "7.0.0", "spring-core": "6.2.19"}

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["7.0.0", "6.2.19"]
    text = (
        "Spring Security 7.0.0 needs Spring Framework 7.0; the Spring"
        " Framework target here is 6.2.19"
    )
    assert [_own_warnings(d) for d in found] == [(text,), (text,)]


def test_security_and_framework_without_boot_that_pair_get_nothing(
    monkeypatch,
):
    members = [
        _security(2, "5.7.11", "6.5.11", monkeypatch),
        _framework(3, "5.3.39", "6.2.19", monkeypatch),
    ]
    fixes = {"spring-security-core": "6.5.11", "spring-core": "6.2.19"}

    found = _run(monkeypatch, members, fixes)

    assert [d.package_target for d in found] == ["6.5.11", "6.2.19"]
    assert not any(_own_warnings(d) for d in found)


def test_with_boot_on_the_asset_the_boot_pairing_decides(monkeypatch):
    members = [
        _boot("3.5.14", monkeypatch),
        _security(2, "5.7.11", "6.5.11", monkeypatch),
        _framework(3, "5.3.39", "6.2.19", monkeypatch),
    ]
    fixes = {
        "spring-boot": "3.5.14",
        "spring-security-core": "6.5.11",
        "spring-core": "6.2.19",
    }

    found = _run(monkeypatch, members, fixes)

    assert not any(
        "needs Spring Framework" in w for d in found for w in _own_warnings(d)
    )


def test_a_security_line_no_boot_line_names_gets_nothing():
    target = evaluate.osv_policy.PackageTarget
    targets = {
        (
            "a",
            "maven",
            "org.springframework.security:spring-security-core",
            "1",
        ): target("9.9.0", "r"),
        ("a", "maven", "org.springframework:spring-core", "1"): target(
            "6.2.19", "r"
        ),
    }

    assert not evaluate._security_without_boot(targets)
