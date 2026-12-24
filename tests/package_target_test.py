"""Tests for one target version per package (V4-D2).

Synthetic advisories and registry lists only.
"""

import dataclasses
import types
import uuid

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import ceiling
from patchtrain.policy import lifecycle
from patchtrain.policy import osv
from patchtrain.policy import trains
from patchtrain.policy import upgrade_warnings
from patchtrain.services import evaluate
from patchtrain.services import export

_E = enums.PackageEcosystem


def _advisory(osv_id, *ranges):
    return osv.Advisory(
        osv_id, (), tuple(osv.Range(tuple(events)) for events in ranges)
    )


# spring-web style: three advisories, fixed on different lines.
_A = _advisory("GHSA-a", [("introduced", "0"), ("fixed", "5.3.20")])
_B = _advisory(
    "GHSA-b",
    [("introduced", "0"), ("fixed", "5.3.39")],
    [("introduced", "6.0.0"), ("fixed", "6.1.12")],
)
_C = _advisory(
    "GHSA-c",
    [("introduced", "0"), ("fixed", "5.3.42")],
    [("introduced", "6.0.0"), ("fixed", "6.2.10")],
    [("introduced", "7.0.0"), ("fixed", "7.0.9")],
)
_PUBLISHED = [
    "5.3.10",
    "5.3.20",
    "5.3.39",
    "6.0.0",
    "6.1.12",
    "6.2.10",
    "7.0.0",
    "7.0.9",
]


def test_the_target_clears_every_advisory():
    found = osv.package_target(
        _E.MAVEN,
        "5.3.10",
        [[_A], [_B], [_C]],
        ["5.3.20", "5.3.39", "6.2.10"],
        _PUBLISHED,
    )

    assert found == osv.PackageTarget(
        "6.2.10", "clears all 3 open advisories (published)"
    )


def test_the_highest_fix_alone_is_not_enough():
    # The highest finding fix, 6.1.12, is still affected by GHSA-c.
    found = osv.package_target(
        _E.MAVEN,
        "5.3.10",
        [[_B], [_C]],
        ["6.1.12"],
        ["5.3.10", "6.1.12", "6.2.10"],
    )

    assert found.version == "6.2.10"


def test_the_target_is_never_below_a_finding_fix():
    found = osv.package_target(
        _E.MAVEN, "5.3.10", [[_A]], ["5.3.39"], _PUBLISHED
    )

    assert found.version == "5.3.39"


def test_without_a_registry_the_fixes_are_the_candidates():
    found = osv.package_target(
        _E.MAVEN,
        "5.3.10",
        [[_A], [_B], [_C]],
        ["5.3.20", "5.3.39", "5.3.42"],
        None,
    )

    assert found == osv.PackageTarget(
        "5.3.42",
        "clears all 3 open advisories (advisory fix; registry not checked)",
    )


def test_a_blocked_package_names_the_advisory():
    open_ended = _advisory("GHSA-open", [("introduced", "0")])
    found = osv.package_target(
        _E.MAVEN, "5.3.10", [[_A], [open_ended]], ["5.3.20"], _PUBLISHED
    )

    assert found == osv.PackageTarget(
        None,
        "no release clears every open advisory: GHSA-open affects the"
        " newest one (7.0.9)",
    )


def test_a_line_one_advisory_skips_is_not_the_target():
    # GHSA-boot skips 3.0 to 3.2; GHSA-other names no line at all there.
    boot = _advisory(
        "GHSA-boot",
        [("introduced", "0"), ("fixed", "2.7.18")],
        [("introduced", "3.3.0"), ("fixed", "3.3.5")],
    )
    other = _advisory("GHSA-other", [("introduced", "0"), ("fixed", "2.0.0")])
    found = osv.package_target(
        _E.MAVEN,
        "2.7.1",
        [[boot], [other]],
        ["3.3.5", "2.0.0"],
        ["2.7.17", "3.0.0", "3.3.5"],
    )

    assert found.version == "3.3.5"


def test_withdrawn_releases_are_skipped_unless_a_finding_fix():
    advisory = _advisory(
        "GHSA-x", [("introduced", "1.0.0"), ("fixed", "1.2.11")]
    )
    published = ["1.2.9", "1.2.11", "1.2.12", "2.0.0"]

    assert (
        osv.package_target(
            _E.NPM,
            "1.2.9",
            [[advisory]],
            ["1.2.11"],
            published,
            frozenset({"1.2.11", "1.2.12"}),
        ).version
        == "1.2.11"
    )
    assert (
        osv.package_target(
            _E.NPM,
            "1.2.9",
            [[advisory]],
            [],
            published,
            frozenset({"1.2.11", "1.2.12"}),
        ).version
        == "2.0.0"
    )


def test_pre_releases_are_never_the_target():
    advisory = _advisory("GHSA-y", [("introduced", "0"), ("fixed", "2.0.0")])
    found = osv.package_target(
        _E.NPM, "1.0.0", [[advisory]], [], ["2.0.0-rc.1", "2.0.0"]
    )

    assert found.version == "2.0.0"


def test_nothing_above_the_installed_version():
    advisory = _advisory("GHSA-z", [("introduced", "0"), ("fixed", "9.9.9")])
    found = osv.package_target(
        _E.NPM, "1.0.0", [[advisory]], [], ["0.9.0", "1.0.0"]
    )

    assert found == osv.PackageTarget(
        None, "no release above the installed version is known"
    )


def test_an_unreadable_advisory_version_gives_no_target():
    advisory = _advisory("GHSA-bad", [("introduced", "0"), ("fixed", "x.y")])
    found = osv.package_target(_E.NPM, "1.0.0", [[advisory]], [], ["2.0.0"])

    assert found == osv.PackageTarget(
        None, "an advisory version could not be read"
    )


def test_unreadable_published_versions_are_skipped():
    advisory = _advisory("GHSA-w", [("introduced", "0"), ("fixed", "1.2.0")])
    found = osv.package_target(
        _E.NPM, "1.0.0", [[advisory]], [], ["not a version", "1.2.0"]
    )

    assert found.version == "1.2.0"


def test_the_target_is_not_affected_by_later_advisories():
    # react-router style. The open advisory is fixed in 6.30.6 and
    # 7.5.2; two later advisories hold 7.x until 7.18.5.
    open_one = _advisory(
        "GHSA-open",
        [("introduced", "6.0.0"), ("fixed", "6.30.6")],
        [("introduced", "7.0.0"), ("fixed", "7.5.2")],
    )
    later_a = _advisory(
        "GHSA-later-a", [("introduced", "7.0.0"), ("fixed", "7.18.4")]
    )
    later_b = _advisory(
        "GHSA-later-b", [("introduced", "7.11.0"), ("fixed", "7.18.5")]
    )
    found = osv.package_target(
        _E.NPM,
        "6.30.0",
        [[open_one]],
        ["7.5.2"],
        ["6.30.0", "6.30.6", "7.5.2", "7.18.3", "7.18.4", "7.18.5"],
        others=[open_one, later_a, later_b],
    )

    assert found == osv.PackageTarget(
        "7.18.5",
        "clears its one open advisory and 2 other advisories on lower"
        " releases (published)",
    )


def test_an_advisory_on_a_higher_release_is_not_counted_as_lower():
    # Only an advisory that held a release below the target
    # is "on lower releases". GHSA-high affects 3.0.0 to 3.0.9, above 1.1.0.
    open_one = _advisory("GHSA-open", [("introduced", "0"), ("fixed", "1.1.0")])
    high = _advisory("GHSA-high", [("introduced", "3.0.0"), ("fixed", "3.1.0")])
    found = osv.package_target(
        _E.NPM,
        "1.0.0",
        [[open_one]],
        ["1.1.0"],
        ["1.0.0", "1.1.0", "2.0.0", "3.0.0", "3.1.0"],
        others=[open_one, high],
    )

    assert found == osv.PackageTarget(
        "1.1.0", "clears its one open advisory (published)"
    )


def test_an_advisory_below_the_floor_is_not_counted_either():
    # A release below every floor was never a candidate, so what affects it
    # did not move the target.
    open_one = _advisory("GHSA-open", [("introduced", "0"), ("fixed", "1.1.0")])
    low = _advisory("GHSA-low", [("introduced", "1.0.5"), ("fixed", "1.0.9")])
    found = osv.package_target(
        _E.NPM,
        "1.0.0",
        [[open_one]],
        ["1.1.0"],
        ["1.0.0", "1.0.5", "1.1.0", "2.0.0"],
        others=[open_one, low],
    )

    assert found == osv.PackageTarget(
        "1.1.0", "clears its one open advisory (published)"
    )


def test_only_the_advisories_below_the_target_are_counted():
    # GHSA-mid holds 1.1.0 (the floor), so the target moves to 1.2.0;
    # GHSA-high holds 2.0.0, above it, and is not counted.
    open_one = _advisory("GHSA-open", [("introduced", "0"), ("fixed", "1.1.0")])
    mid = _advisory("GHSA-mid", [("introduced", "1.1.0"), ("fixed", "1.2.0")])
    high = _advisory("GHSA-high", [("introduced", "2.0.0"), ("fixed", "2.1.0")])
    found = osv.package_target(
        _E.NPM,
        "1.0.0",
        [[open_one]],
        ["1.1.0"],
        ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"],
        others=[open_one, mid, high],
    )

    assert found == osv.PackageTarget(
        "1.2.0",
        "clears its one open advisory and 1 other advisory on lower"
        " releases (published)",
    )


def test_a_later_advisory_with_no_fix_blocks_and_is_named():
    open_one = _advisory("GHSA-open", [("introduced", "0"), ("fixed", "2.0.0")])
    later = _advisory("GHSA-later", [("introduced", "2.0.0")])
    found = osv.package_target(
        _E.NPM,
        "1.0.0",
        [[open_one]],
        ["2.0.0"],
        ["1.0.0", "2.0.0", "2.1.0"],
        others=[later],
    )

    assert found == osv.PackageTarget(
        None,
        "no release clears every open advisory: GHSA-later affects the"
        " newest one (2.1.0)",
    )


@pytest.mark.parametrize(
    ("text", "installed", "expected"),
    [
        ("20040902.021138", "1.6.1", True),
        ("20040902", "1.6.1", True),
        ("20040902.021138", "20030101", False),
        ("2.1.4", "1.6.1", False),
        ("20041399", "1.6.1", False),  # not a date
        ("33.0.0-jre", "30.1-jre", False),
        ("33.0.0-android", "30.1-jre", True),
        # A plain number is the JRE build, never offered -android.
        ("33.0.0-android", "23.0", True),
        ("33.0.0-jre", "23.0", False),
        ("2.1.4", "2.0", False),
    ],
)
def test_other_scheme(text, installed, expected):
    assert osv.other_scheme(text, installed) is expected


def test_a_date_stamped_release_is_never_the_target():
    # dom4j 1.6.1 is the last affected release; a 2004 snapshot
    # numbered 20040902.021138 only looks higher.
    advisory = _advisory(
        "GHSA-dom4j", [("introduced", "0"), ("last_affected", "1.6.1")]
    )
    found = osv.package_target(
        _E.MAVEN,
        "1.6.1",
        [[advisory]],
        [],
        ["1.5", "1.6.1", "20040902.021138"],
    )

    assert found == osv.PackageTarget(
        None, "no release above the installed version is known"
    )


def test_a_line_above_every_line_of_its_major_is_assessed():
    # Activemq style: GHSA-lines names 5.16 to 5.18 and 6.0 to 6.1,
    # so 5.19 is above every 5.x line it names (owner, 2026-12-14).
    lines = _advisory(
        "GHSA-lines",
        [("introduced", "0"), ("fixed", "5.16.8")],
        [("introduced", "5.17.0"), ("fixed", "5.17.7")],
        [("introduced", "5.18.0"), ("fixed", "5.18.7")],
        [("introduced", "6.0.0"), ("fixed", "6.1.6")],
    )
    later = _advisory(
        "GHSA-later",
        [("introduced", "0"), ("fixed", "5.19.8")],
        [("introduced", "6.0.0"), ("fixed", "6.2.7")],
    )
    found = osv.package_target(
        _E.MAVEN,
        "5.18.4",
        [[lines], [later]],
        ["5.18.7", "5.19.8"],
        ["5.18.4", "5.18.7", "5.19.8", "6.1.6", "6.2.7"],
    )

    assert found.version == "5.19.8"


# --- grouping in evaluate ---------------------------------------------------


def _own_warnings(decision):
    """A decision's warnings but the shipped known breaks."""
    known = {
        warning
        for entries in upgrade_warnings.KNOWN_BREAKS.values()
        for _, warning, _ in entries
    }
    return tuple(w for w in decision.upgrade_warnings if w not in known)


def _stored(number, cve):
    return records.StoredFinding(
        uuid.UUID(int=number),
        "scan-1",
        records.FindingRecord(
            asset_id="repo:example.test/app",
            advisory_id=cve,
            cve_id=cve,
            package_key="lib",
            raw_plugin_id=None,
            title=None,
            cvss_score=None,
            package_name="lib",
            installed_version="1.0.0",
            package_ecosystem=_E.NPM,
        ),
    )


def _decision(number, state, fix):
    return records.DecisionRecord(
        decision_id=f"d{number}",
        run_id="run-1",
        finding_id=uuid.UUID(int=number),
        evaluated_env=enums.Environment.UNKNOWN,
        evaluated_exposure=enums.Exposure.UNKNOWN,
        evaluated_owner="unknown",
        evaluated_kev=False,
        evaluated_epss=None,
        evaluated_cvss=None,
        decided_on_unknown_context=True,
        asset_eol_warning=False,
        lifecycle_state=state,
        priority_tier=enums.PriorityTier.TRACK,
        priority_rule=11,
        primary_queue=enums.PrimaryQueue.TRIAGE_REVIEW,
        requires_compensating_control=False,
        remediation_key="k",
        rationale="r",
        evaluated_installed_version="1.0.0",
        min_safe_version=fix,
    )


@pytest.fixture(name="one_advisory")
def _one_advisory(monkeypatch):
    data = lifecycle.Osv(
        (
            _advisory(
                "CVE-2099-0001", [("introduced", "0"), ("fixed", "1.2.0")]
            ),
        ),
        published=ceiling.Published(
            ("1.0.0", "1.2.0", "1.3.0", "2.0.0"), frozenset(), "registry-1"
        ),
    )
    monkeypatch.setattr(evaluate, "_osv_advisories", lambda *_: data)


def test_a_group_with_an_advisory_osv_lacks_gets_no_target(one_advisory):
    del one_advisory
    stored = [
        _stored(1, "CVE-2099-0001"),
        _stored(2, "CVE-2099-0002"),
        _stored(3, "CVE-2099-0003"),
    ]
    decisions = [
        _decision(1, enums.LifecycleState.PATCH_AVAILABLE, "1.2.0"),
        _decision(2, enums.LifecycleState.PATCH_AVAILABLE, "1.1.5"),
        _decision(3, enums.LifecycleState.UPSTREAM_UNPATCHED, None),
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    assert [(d.package_target, d.package_target_reason) for d in found] == [
        (
            None,
            "CVE-2099-0002 is not in OSV, so no single version can be"
            " checked against it",
        )
    ] * 3


_not_weighed = evaluate._not_weighed  # pylint: disable=protected-access


@pytest.mark.parametrize(
    ("named", "reason"),
    [
        (
            {"CVE-2099-0002": ("example-core", "lib")},
            "CVE-2099-0002 is in OSV only for other packages (example-core),"
            " so no single version of this one can be checked against it",
        ),
        (
            {"CVE-2099-0002": ("a-lib", "b-lib", "c-lib", "d-lib", "e-lib")},
            "CVE-2099-0002 is in OSV only for other packages (a-lib, b-lib,"
            " c-lib and 2 others), so no single version of this one can be"
            " checked against it",
        ),
        (
            {"CVE-2099-0002": ("lib",)},
            "CVE-2099-0002 is not in OSV, so no single version can be"
            " checked against it",
        ),
    ],
)
def test_an_advisory_in_osv_for_other_packages_says_so(named, reason):
    feeds = types.SimpleNamespace(osv_named={enums.FeedName.OSV_NPM: named})
    finding = _stored(2, "CVE-2099-0002").finding

    assert _not_weighed("CVE-2099-0002", finding, feeds) == reason


def test_without_loaded_feeds_the_advisory_is_not_in_osv():
    finding = _stored(2, "CVE-2099-0002").finding

    assert _not_weighed("", finding, None) == (
        "an advisory is not in OSV, so no single version can be checked"
        " against it"
    )


def test_a_fully_weighed_group_gets_the_target(one_advisory):
    del one_advisory
    found = evaluate.with_package_targets(
        [_stored(1, "CVE-2099-0001")],
        [_decision(1, enums.LifecycleState.PATCH_AVAILABLE, "1.2.0")],
        feeds=None,
    )

    assert (found[0].package_target, found[0].package_target_reason) == (
        "1.2.0",
        "clears its one open advisory (published)",
    )


def _spring(number, artifact, cve):
    return records.StoredFinding(
        uuid.UUID(int=number),
        "scan-1",
        records.FindingRecord(
            asset_id="repo:example.test/app",
            advisory_id=cve,
            cve_id=cve,
            package_key=f"org.springframework:{artifact}",
            raw_plugin_id=None,
            title=None,
            cvss_score=None,
            package_name=f"org.springframework:{artifact}",
            installed_version="5.3.21",
            package_ecosystem=_E.MAVEN,
        ),
    )


def _train_data(monkeypatch, fixes, published, extra=None):
    """Each artifact has one advisory fixed at its own version.

    `extra` maps an artifact to further advisories on it that no finding of
    the asset is for.
    """

    def data(finding, feeds):
        del feeds
        artifact = finding.package_name.split(":")[1]
        return lifecycle.Osv(
            (
                _advisory(
                    finding.advisory_id,
                    [("introduced", "0"), ("fixed", fixes[artifact])],
                ),
                *(extra or {}).get(artifact, ()),
            ),
            published=ceiling.Published(
                tuple(published[artifact]), frozenset(), "registry-1"
            ),
        )

    monkeypatch.setattr(evaluate, "_osv_advisories", data)


def test_a_release_train_moves_to_its_highest_target(monkeypatch):
    # spring-core's own target is 6.2.19, spring-web's 7.0.9.
    every = ["5.3.21", "6.2.19", "7.0.9"]
    _train_data(
        monkeypatch,
        {"spring-core": "6.2.19", "spring-web": "7.0.9"},
        {"spring-core": every, "spring-web": every},
    )
    stored = [
        _spring(1, "spring-core", "CVE-2099-0101"),
        _spring(2, "spring-web", "CVE-2099-0102"),
    ]
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "6.2.19"),
            evaluated_installed_version="5.3.21",
        ),
        dataclasses.replace(
            _decision(2, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "7.0.9"),
            evaluated_installed_version="5.3.21",
        ),
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    assert [(d.package_target, d.package_target_reason) for d in found] == [
        (
            "7.0.9",
            "clears its one open advisory (published); the"
            " org.springframework release train of 2 packages moves"
            " together (own target 6.2.19)",
        ),
        (
            "7.0.9",
            "clears its one open advisory (published); the"
            " org.springframework release train of 2 packages moves"
            " together (own target 7.0.9)",
        ),
    ]


def test_a_train_that_does_not_settle_says_so_and_keeps_each_target(
    monkeypatch,
):
    # Each member's advisories hold the version the other one just reached,
    # so the common version keeps rising past the passes allowed.
    every = ["5.3.21", "6.2.19", "7.0.9", "7.1.0", "7.2.0", "7.3.0", "7.4.0"]
    _train_data(
        monkeypatch,
        {"spring-core": "6.2.19", "spring-web": "7.0.9"},
        {"spring-core": every, "spring-web": every},
        extra={
            "spring-core": [
                _advisory(
                    "GHSA-core-1", [("introduced", "7.0.9"), ("fixed", "7.1.0")]
                ),
                _advisory(
                    "GHSA-core-2", [("introduced", "7.2.0"), ("fixed", "7.3.0")]
                ),
            ],
            "spring-web": [
                _advisory(
                    "GHSA-web-1", [("introduced", "7.1.0"), ("fixed", "7.2.0")]
                ),
                _advisory(
                    "GHSA-web-2", [("introduced", "7.3.0"), ("fixed", "7.4.0")]
                ),
            ],
        },
    )
    stored = [
        _spring(1, "spring-core", "CVE-2099-0101"),
        _spring(2, "spring-web", "CVE-2099-0102"),
    ]
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "6.2.19"),
            evaluated_installed_version="5.3.21",
        ),
        dataclasses.replace(
            _decision(2, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "7.0.9"),
            evaluated_installed_version="5.3.21",
        ),
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    assert [d.package_target for d in found] == ["6.2.19", "7.0.9"]
    for decision in found:
        assert decision.package_target_reason.endswith(
            "; the org.springframework release train of 2 packages did not"
            " settle on one version, so each keeps its own target; warning:"
            " train org.springframework: 6.2.19 and 7.0.9"
        )
        assert _own_warnings(decision) == (
            "train org.springframework: 6.2.19 and 7.0.9",
        )


def test_a_train_on_two_targets_on_one_asset_warns(monkeypatch):
    # spring-core at 5.3.21 and spring-web at 6.1.0 are separate
    # trains, each with its own target; following both leaves two lines.
    every = ["5.3.21", "6.1.0", "6.2.19", "7.0.9"]
    _train_data(
        monkeypatch,
        {
            "spring-core": "6.2.19",
            "spring-web": "7.0.9",
            "spring-jdbc": "6.2.19",
        },
        {"spring-core": every, "spring-web": every, "spring-jdbc": every},
    )
    stored = [
        _spring(1, "spring-core", "CVE-2099-0101"),
        _spring(2, "spring-web", "CVE-2099-0102"),
        _spring(3, "spring-jdbc", "CVE-2099-0103"),
    ]
    stored[1] = dataclasses.replace(
        stored[1],
        finding=dataclasses.replace(
            stored[1].finding, installed_version="6.1.0"
        ),
    )
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "6.2.19"),
            evaluated_installed_version="5.3.21",
            upgrade_warnings=("java 8 -> 17",),
        ),
        dataclasses.replace(
            _decision(2, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "7.0.9"),
            evaluated_installed_version="6.1.0",
        ),
        dataclasses.replace(
            _decision(3, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "6.2.19"),
            evaluated_installed_version="5.3.21",
        ),
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    warning = "train org.springframework: 6.2.19 and 7.0.9"
    assert [d.package_target for d in found] == ["6.2.19", "7.0.9", "6.2.19"]
    assert [_own_warnings(d) for d in found] == [
        ("java 8 -> 17", warning),
        (warning,),
        (warning,),
    ]
    assert found[1].package_target_reason == (
        f"clears its one open advisory (published); warning: {warning}"
    )


def test_a_train_on_one_target_per_asset_does_not_warn(monkeypatch):
    every = ["5.3.21", "6.1.0", "6.2.19"]
    _train_data(
        monkeypatch,
        {"spring-core": "6.2.19", "spring-web": "6.2.19"},
        {"spring-core": every, "spring-web": every},
    )
    stored = [
        _spring(1, "spring-core", "CVE-2099-0101"),
        _spring(2, "spring-web", "CVE-2099-0102"),
    ]
    stored[1] = dataclasses.replace(
        stored[1],
        finding=dataclasses.replace(
            stored[1].finding, asset_id="repo:example.test/other"
        ),
    )
    decisions = [
        dataclasses.replace(
            _decision(n, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "6.2.19"),
            evaluated_installed_version=v,
        )
        for n, v in ((1, "5.3.21"), (2, "6.1.0"))
    ]
    found = evaluate.with_package_targets(stored, decisions, feeds=None)
    assert [_own_warnings(d) for d in found] == [(), ()]
    assert "warning" not in found[0].package_target_reason


def test_a_train_member_without_the_common_version_blocks_the_train(
    monkeypatch,
):
    # spring-core never published 7.0.9, and has nothing above 6.2.19.
    _train_data(
        monkeypatch,
        {"spring-core": "6.2.19", "spring-web": "7.0.9"},
        {
            "spring-core": ["5.3.21", "6.2.19"],
            "spring-web": ["5.3.21", "6.2.19", "7.0.9"],
        },
    )
    stored = [
        _spring(1, "spring-core", "CVE-2099-0101"),
        _spring(2, "spring-web", "CVE-2099-0102"),
    ]
    decisions = [
        dataclasses.replace(
            _decision(1, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "6.2.19"),
            evaluated_installed_version="5.3.21",
        ),
        dataclasses.replace(
            _decision(2, enums.LifecycleState.MAJOR_UPGRADE_REQUIRED, "7.0.9"),
            evaluated_installed_version="5.3.21",
        ),
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    assert [d.package_target for d in found] == [None, None]
    assert found[1].package_target_reason == (
        "org.springframework:spring-core on the org.springframework release"
        " train has no target: no clean release at or above 7.0.9"
    )


def test_train_of():
    assert trains.train_of(_E.MAVEN, "org.springframework:spring-web") == (
        "org.springframework"
    )
    assert trains.train_of(_E.MAVEN, "org.springframework.data:x") is None
    assert trains.train_of(_E.NPM, "org.springframework:spring-web") is None
    assert trains.train_of(_E.MAVEN, "spring-web") is None


def test_netty_and_log4j_are_trains_but_not_their_own_versioned_artifacts():
    # The owner's g-core test left Netty on three versions and Log4j on
    # two. tcnative, log4j-api-scala and log4j-api-kotlin have their own
    # version numbers, so aligning them would be wrong.
    assert trains.train_of(_E.MAVEN, "io.netty:netty-codec-http2") == "io.netty"
    assert trains.train_of(_E.MAVEN, "io.netty:netty-common") == "io.netty"
    assert trains.train_of(_E.MAVEN, "io.netty:netty-tcnative-classes") is None
    assert trains.train_of(_E.MAVEN, "io.netty:netty-tcnative") is None
    assert (
        trains.train_of(_E.MAVEN, "org.apache.logging.log4j:log4j-core")
        == "org.apache.logging.log4j"
    )
    assert (
        trains.train_of(
            _E.MAVEN, "org.apache.logging.log4j:log4j-api-scala_2.13"
        )
        is None
    )
    assert (
        trains.train_of(_E.MAVEN, "org.apache.logging.log4j:log4j-api-kotlin")
        is None
    )
    assert trains.train_of(_E.MAVEN, "io.netty.incubator:x") is None


def test_logback_and_poi_are_trains_but_not_their_own_versioned_artifacts():
    # logback-classic 1.1.5 went to 1.2.13 and logback-core to 1.5.34
    # on one image. logback-access, ooxml-schemas and ooxml-security have
    # their own version lines.
    for name, train in (
        ("ch.qos.logback:logback-core", "ch.qos.logback"),
        ("ch.qos.logback:logback-classic", "ch.qos.logback"),
        ("org.apache.poi:poi", "org.apache.poi"),
        ("org.apache.poi:poi-ooxml", "org.apache.poi"),
        ("org.apache.poi:poi-ooxml-schemas", "org.apache.poi"),
        ("org.apache.poi:poi-scratchpad", "org.apache.poi"),
        ("ch.qos.logback:logback-access", None),
        ("ch.qos.logback.access:logback-access-common", None),
        ("org.apache.poi:ooxml-schemas", None),
        ("org.apache.poi:ooxml-security", None),
    ):
        assert (name, trains.train_of(_E.MAVEN, name)) == (name, train)


def test_logback_core_and_classic_at_one_version_move_together(monkeypatch):
    every = ["1.1.5", "1.2.13", "1.5.34"]
    fixes = {"logback-classic": "1.2.13", "logback-core": "1.5.34"}
    _train_data(monkeypatch, fixes, {name: every for name in fixes})
    stored = [
        dataclasses.replace(
            _spring(number, artifact, f"CVE-2099-03{number}"),
            finding=dataclasses.replace(
                _spring(number, artifact, f"CVE-2099-03{number}").finding,
                package_key=f"ch.qos.logback:{artifact}",
                package_name=f"ch.qos.logback:{artifact}",
                installed_version="1.1.5",
            ),
        )
        for number, artifact in enumerate(fixes, start=1)
    ]
    decisions = [
        dataclasses.replace(
            _decision(
                number,
                enums.LifecycleState.MAJOR_UPGRADE_REQUIRED,
                fixes[artifact],
            ),
            evaluated_installed_version="1.1.5",
        )
        for number, artifact in enumerate(fixes, start=1)
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    assert [d.package_target for d in found] == ["1.5.34"] * 2
    assert "ch.qos.logback release train of 2 packages" in (
        found[0].package_target_reason
    )


def test_jackson_is_not_a_train():
    # jackson-annotations is released as 2.20 with no patch number while
    # databind is 2.20.1 (jackson-annotations release notes), so the family
    # does not share one version.
    for name in (
        "com.fasterxml.jackson.core:jackson-databind",
        "com.fasterxml.jackson.core:jackson-annotations",
    ):
        assert trains.train_of(_E.MAVEN, name) is None


def test_every_shipped_train_has_a_source():
    assert trains.RELEASE_TRAINS
    assert all(
        "http" in text and "version" in text
        for text in trains.RELEASE_TRAINS.values()
    )


def test_two_netty_artifacts_at_one_version_move_together(monkeypatch):
    every = ["4.1.118.Final", "4.1.136.Final", "4.1.137.Final"]
    fixes = {"netty-codec": "4.1.136.Final", "netty-common": "4.1.137.Final"}
    _train_data(monkeypatch, fixes, {name: every for name in fixes})
    stored = [
        dataclasses.replace(
            _spring(number, artifact, f"CVE-2099-02{number}"),
            finding=dataclasses.replace(
                _spring(number, artifact, f"CVE-2099-02{number}").finding,
                package_key=f"io.netty:{artifact}",
                package_name=f"io.netty:{artifact}",
                installed_version="4.1.118.Final",
            ),
        )
        for number, artifact in enumerate(fixes, start=1)
    ]
    decisions = [
        dataclasses.replace(
            _decision(
                number,
                enums.LifecycleState.PATCH_AVAILABLE,
                fixes[artifact],
            ),
            evaluated_installed_version="4.1.118.Final",
        )
        for number, artifact in enumerate(fixes, start=1)
    ]

    found = evaluate.with_package_targets(stored, decisions, feeds=None)

    assert [d.package_target for d in found] == ["4.1.137.Final"] * 2
    assert "io.netty release train of 2 packages" in (
        found[0].package_target_reason
    )


# --- export CSV -------------------------------------------


def test_the_export_carries_the_upgrade_columns_last():
    assert export.COLUMNS[-11:-3] == (
        "installed_version",
        "min_safe_version",
        "upgrade_ceiling",
        "upgrade_class",
        "package_target",
        "package_target_reason",
        "upgrade_warnings",
        "direct_parents",
    )
    row = records.ReportRow(
        finding_id=uuid.UUID(int=1),
        priority_tier=enums.PriorityTier.ACT_SOON,
        priority_rule=9,
        advisory_id="CVE-2099-0278",
        title=None,
        asset_id="repo:example.test/app",
        package_key="lib",
        kev=False,
        epss=None,
        cvss=None,
        installed_version="5.3.10",
        min_safe_version="5.3.39",
        upgrade_ceiling="5.3.39",
        upgrade_class=enums.UpgradeClass.SAME_BRANCH,
        package_target="6.2.10",
        package_target_reason="clears all 3 open advisories (published)",
        upgrade_warnings=(
            "requires-python >=3.6 -> >=3.7",
            "=cmd|' /C calc'!A0",
        ),
        direct_parents=("express@4.17.1", "koa@2.0.0"),
        dependency="indirect",
        dev_only=False,
        dev_parents=("jest@29.0.0",),
    )
    lines = export.render([row], None).splitlines()

    # Warnings are joined with "; "; the cell is neutralized as a whole.
    assert lines[1].endswith(
        ",5.3.10,5.3.39,5.3.39,SAME_BRANCH,6.2.10,"
        "clears all 3 open advisories (published),"
        "requires-python >=3.6 -> >=3.7; =cmd|' /C calc'!A0,"
        "express@4.17.1; koa@2.0.0,indirect,false,jest@29.0.0"
    )


@pytest.mark.parametrize("field", ["installed_version", "package_target"])
def test_a_missing_upgrade_value_is_an_empty_cell(field):
    row = records.ReportRow(
        finding_id=uuid.UUID(int=2),
        priority_tier=enums.PriorityTier.TRACK,
        priority_rule=11,
        advisory_id="CVE-2099-0279",
        title=None,
        asset_id="host:example",
        package_key="openssl",
        kev=False,
        epss=None,
        cvss=None,
    )
    lines = export.render([row], None).splitlines()

    assert lines[1].endswith(",,,,,,,,")
    assert getattr(row, field) is None


def test_a_warning_that_starts_the_cell_is_neutralized():
    row = records.ReportRow(
        finding_id=uuid.UUID(int=3),
        priority_tier=enums.PriorityTier.TRACK,
        priority_rule=11,
        advisory_id="CVE-2099-0280",
        title=None,
        asset_id="repo:example.test/app",
        package_key="lib",
        kev=False,
        epss=None,
        cvss=None,
        upgrade_warnings=("=HYPERLINK(1)",),
    )
    lines = export.render([row], None).splitlines()

    assert lines[1].endswith(",'=HYPERLINK(1),,,,")
