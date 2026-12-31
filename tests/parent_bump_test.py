"""Tests for npm parent bumps (V4-D11, ADR 0028)."""

# pylint: disable=missing-function-docstring,dangerous-default-value

import json

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import registry
from patchtrain.policy import parent_bump
from patchtrain.policy import upgrade_plan
from patchtrain.store import runs

_B = records.ParentBump
_NPM = enums.PackageEcosystem.NPM
_QS = (("6.11.0", "6.13.0", "6.13.1", "6.14.0", "6.14.1-rc.1"), ())
_EXPRESS = (("4.17.1", "4.18.0", "4.19.0", "4.20.0", "4.21.0", "5.0.0"), ())
_RANGES = {
    "4.17.1": {"qs": "6.11.0"},
    "4.18.0": {"qs": "6.11.0"},
    "4.19.0": {"qs": "~6.13.0"},
    "4.20.0": {"qs": "^6.13.0"},
    "4.21.0": {"qs": "^6.14.0"},
    "5.0.0": {"qs": "^6.14.0"},
}


def _clear_from(floor):
    return lambda version: tuple(map(int, version.split("."))) < floor


def _bump(target="6.14.0", ranges=_RANGES, published=_EXPRESS, qs=_QS,
          affected=_clear_from((6, 14, 0)), installed="4.17.1"):  # fmt: skip
    return parent_bump.parent_bump(
        "express", installed, "qs", target, published, ranges, qs, affected
    )


def test_the_lowest_parent_whose_range_installs_the_target():
    assert _bump() == _B(
        "express", "4.17.1", "4.20.0", "its range ^6.13.0 installs qs 6.14.0"
    )


def test_a_range_resolving_below_the_target_is_passed_over():
    # 4.19.0's ~6.13.0 installs 6.13.1, below 6.14.0.
    assert _bump().version == "4.20.0"
    assert _bump(target="6.13.1", affected=_clear_from((6, 13, 1))) == _B(
        "express", "4.17.1", "4.19.0", "its range ~6.13.0 installs qs 6.13.1"
    )


def test_an_advisory_on_the_resolved_version_is_passed_over():
    def affected(version):
        return version in ("6.11.0", "6.13.0", "6.13.1", "6.14.0")

    assert _bump(affected=affected) == _B(
        "express",
        "4.17.1",
        None,
        "no later express release names a qs range that installs 6.14.0 or"
        " higher without a known advisory; an override is needed",
    )


def test_a_parent_that_drops_the_package_is_named_not_recommended():
    ranges = {"4.17.1": {"qs": "6.11.0"}, "4.18.0": {"qs": "6.11.0"}}
    assert _bump(ranges=ranges) == _B(
        "express",
        "4.17.1",
        None,
        "no later express release names a qs range that installs 6.14.0 or"
        " higher without a known advisory; express 4.19.0 no longer depends"
        " on qs directly",
    )


def test_deprecated_parents_are_skipped_and_npm_prefers_kept_children():
    published = (_EXPRESS[0], frozenset({"4.20.0"}))
    assert _bump(published=published).version == "4.21.0"
    qs = (_QS[0], frozenset({"6.14.0"}))
    # ^6.13.0 then resolves to 6.13.1, the newest release not deprecated,
    # below the target; ^6.14.0 still installs the deprecated 6.14.0.
    assert parent_bump.resolves_to("^6.13.0", *qs) == "6.13.1"
    assert _bump(qs=qs).version == "4.21.0"


def test_a_range_already_allowing_the_target_needs_a_lockfile_refresh():
    ranges = {**_RANGES, "4.17.1": {"qs": "^6.11.0"}}
    assert _bump(ranges=ranges) == _B(
        "express",
        "4.17.1",
        None,
        "its range ^6.11.0 already allows qs 6.14.0: refresh the lockfile",
    )


def test_a_deeper_chain_is_named_not_resolved():
    ranges = {"4.17.1": {"body-parser": "1.19.0"}}
    assert _bump(ranges=ranges) == _B(
        "express",
        "4.17.1",
        None,
        "express 4.17.1 brings in qs through other packages; only a chain of"
        " three is followed (V4-D33)",
    )


def test_unrecorded_ranges_and_unreadable_versions():
    assert _bump(ranges=None).reason == (
        "the parent's dependencies are not in the registry snapshot; run"
        " sync-feeds"
    )
    assert (
        _bump(installed="4.17.1-beta").reason == "a version could not be read"
    )
    assert _bump(target="6.14").reason == "a version could not be read"


def test_an_unread_range_installs_nothing():
    ranges = {**_RANGES, "4.20.0": {"qs": "npm:other@1"}}
    assert _bump(ranges=ranges).version == "4.21.0"
    assert parent_bump.resolves_to("workspace:*", _QS[0], ()) is None
    assert parent_bump.resolves_to(">=6.13.0 <6.14.0", *_QS) == "6.13.1"


def test_the_registry_keeps_dependency_ranges_on_children_only():
    document = {
        "versions": {
            "4.20.0": {
                "dependencies": {"qs": "^6.13.0", "debug": "2.6.9"},
                "optionalDependencies": {"qs": "^6.14.0"},
            },
            "4.21.0": {"dependencies": {"debug": "2.6.9"}},
            "4.22.0": {"dependencies": {"bad name": "1"}},
        }
    }
    published = registry.REGISTRIES[_NPM].parse(json.dumps(document).encode())
    assert published.dependencies == {
        "4.20.0": {"debug": "2.6.9", "qs": "^6.14.0"},
        "4.21.0": {"debug": "2.6.9"},
    }
    kept = registry.keep_dependencies(published, {"qs"})
    assert kept.dependencies == {"4.20.0": {"qs": "^6.14.0"}}
    entry = registry.Entry("2026-12-20T00:00:00Z", True, kept)
    snapshot = registry.encode_snapshot(_NPM, {"express": entry})
    assert registry.decode_snapshot(snapshot, _NPM) == {"express": entry}


def test_the_stored_form_round_trips():
    bumps = (
        _B("express", "4.17.1", "4.20.0", "r"),
        _B("x", "1.0.0", None, "s"),
    )
    assert runs.bumps_json(bumps) == (
        '[["express", "4.17.1", "4.20.0", "r"], ["x", "1.0.0", null, "s"]]'
    )
    assert runs.bumps_from_json(runs.bumps_json(bumps)) == bumps
    assert runs.bumps_json(()) is None


_BODY = (("1.19.0", "1.20.0", "1.20.3"), ())
_BODY_RANGES = {
    "1.19.0": {"qs": "6.11.0"},
    "1.20.0": {"qs": "~6.13.0"},
    "1.20.3": {"qs": "^6.14.0"},
}
_EXPRESS_BODY = {
    "4.17.1": {"body-parser": "1.19.0"},
    "4.18.0": {"body-parser": "~1.20.0"},
    "4.19.0": {"body-parser": "1.20.0"},
    "4.20.0": {"body-parser": "1.20.3"},
}


def _chain(express=_EXPRESS_BODY, body=_BODY_RANGES):
    return parent_bump.chain_bump(
        ("express", "4.17.1", _EXPRESS, express),
        ("body-parser", "1.19.0", _BODY, body),
        "qs",
        "6.14.0",
        _QS,
        _clear_from((6, 14, 0)),
    )


def test_a_chain_of_three_bumps_the_middle_then_the_parent():
    # body-parser 1.20.3 brings in qs 6.14.0; express 4.18.0's ~1.20.0
    # already installs 1.20.3, so it is the lowest.
    assert _chain() == _B(
        "express",
        "4.17.1",
        "4.18.0",
        "through body-parser 1.20.3 (its range ^6.14.0 installs qs 6.14.0):"
        " its range ~1.20.0 installs body-parser 1.20.3",
    )


def test_a_middle_release_whose_range_regresses_is_not_trusted():
    # The newest 1.20.x goes back to an affected qs, so ~1.20.0 fails.
    body = {**_BODY_RANGES, "1.20.3": {"qs": "6.13.0"}}
    published = (("1.19.0", "1.20.0", "1.20.2", "1.20.3"), ())
    body["1.20.2"] = {"qs": "^6.14.0"}
    result = parent_bump.chain_bump(
        (
            "express",
            "4.17.1",
            _EXPRESS,
            {**_EXPRESS_BODY, "4.19.0": {"body-parser": "1.20.2"}},
        ),
        ("body-parser", "1.19.0", published, body),
        "qs",
        "6.14.0",
        _QS,
        _clear_from((6, 14, 0)),
    )
    assert result.version == "4.19.0"


def test_a_chain_with_no_middle_bump_says_why():
    body = {v: {"qs": "6.11.0"} for v in _BODY[0]}
    assert _chain(body=body) == _B(
        "express",
        "4.17.1",
        None,
        "through body-parser: no later body-parser release names a qs range"
        " that installs 6.14.0 or higher without a known advisory; an"
        " override is needed",
    )


def test_a_parent_missing_from_the_registry_says_so(monkeypatch):
    # A parent with no registry answer is named with a
    # reason, as one whose ranges are missing is.
    # pylint: disable=import-outside-toplevel,protected-access
    import types
    import uuid

    from patchtrain.policy import osv as osv_policy
    from patchtrain.services import evaluate

    def stored(parents):
        return records.StoredFinding(
            uuid.UUID(int=1),
            "scan-1",
            records.FindingRecord(
                asset_id="repo:example.test/app",
                advisory_id="CVE-2099-0001",
                cve_id="CVE-2099-0001",
                package_key="qs",
                raw_plugin_id=None,
                title=None,
                cvss_score=None,
                package_name="qs",
                installed_version="6.11.0",
                package_ecosystem=enums.PackageEcosystem.NPM,
                direct_parents=parents,
            ),
        )

    qs = registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(("6.11.0", "6.14.0"), frozenset()),
    )
    gone = registry.Entry(
        "2099-01-01T00:00:00Z", False, registry.Published((), frozenset())
    )
    feeds = types.SimpleNamespace(
        registry={_NPM: (None, {"qs": qs, "left-pad": gone})}
    )
    monkeypatch.setattr(
        evaluate,
        "_osv_advisories",
        lambda *_: types.SimpleNamespace(advisories=()),
    )
    target = osv_policy.PackageTarget("6.14.0", "r")
    found = evaluate._group_bumps(
        [stored(("express@4.17.1", "left-pad@1.0.0"))], [0], feeds, target
    )
    reason = "the parent is not in the registry snapshot; run sync-feeds"
    assert found == (
        _B("express", "4.17.1", None, reason),
        _B("left-pad", "1.0.0", None, reason),
    )
    assert [upgrade_plan.bump_json(b)["hint_code"] for b in found] == [
        "REGISTRY_NOT_SYNCED",
        "REGISTRY_NOT_SYNCED",
    ]


def test_a_pypi_parent_missing_from_the_registry_says_so(monkeypatch):
    # pylint: disable=import-outside-toplevel,protected-access
    import types
    import uuid

    from patchtrain.policy import osv as osv_policy
    from patchtrain.services import evaluate

    pypi = enums.PackageEcosystem.PYPI
    child = registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(("2.0.0", "2.1.0"), frozenset()),
    )
    finding = records.StoredFinding(
        uuid.UUID(int=2),
        "scan-1",
        records.FindingRecord(
            asset_id="repo:example.test/app",
            advisory_id="CVE-2099-0002",
            cve_id="CVE-2099-0002",
            package_key="urllib3",
            raw_plugin_id=None,
            title=None,
            cvss_score=None,
            package_name="urllib3",
            installed_version="2.0.0",
            package_ecosystem=pypi,
            direct_parents=("requests@2.31.0",),
        ),
    )
    feeds = types.SimpleNamespace(
        registry={pypi: (None, {registry.pypi_key("urllib3"): child})}
    )
    monkeypatch.setattr(
        evaluate,
        "_osv_advisories",
        lambda *_: types.SimpleNamespace(advisories=()),
    )

    found = evaluate._group_bumps(
        [finding], [0], feeds, osv_policy.PackageTarget("2.1.0", "r")
    )

    reason = (
        "the parent is not in the registry snapshot; run sync-feeds --registry"
    )
    assert found == (_B("requests", "2.31.0", None, reason),)
    assert upgrade_plan.bump_json(found[0])["hint_code"] == (
        "REGISTRY_NOT_SYNCED"
    )
