"""Tests for PyPI parent bumps (V4-D56)."""

# pylint: disable=missing-function-docstring,protected-access
# pylint: disable=dangerous-default-value

import datetime
import json
import types
import uuid

import pytest
from registry_feed_test import _pypi
from registry_feed_test import _wheel

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import registry
from patchtrain.policy import osv as osv_policy
from patchtrain.policy import parent_bump
from patchtrain.services import evaluate
from patchtrain.services import feeds as feed_service

_PYPI = enums.PackageEcosystem.PYPI
_B = records.ParentBump
_DROPPED = registry.PARENT_DROPPED


def _doc(*requires):
    return json.dumps({"info": {"requires_dist": list(requires)}}).encode()


# --- reading a release -------------------------------------------------------


def test_a_release_gives_its_requirement_on_each_child():
    data = _doc(
        "Requests>=2.31,<3; python_version > '3'",
        "urllib3 (>=1.26)",
        "pytest; extra == 'test'",
        "not a requirement!!",
    )

    found = registry.parse_pypi_release(data, {"requests", "urllib3", "pytest"})

    assert found == {"requests": "<3,>=2.31", "urllib3": ">=1.26"}


def test_a_release_with_no_requirement_on_a_child_is_marked_dropped():
    found = registry.parse_pypi_release(_doc("idna"), {"urllib3"})

    assert found == {_DROPPED: "-"}
    assert registry.parse_pypi_release(_doc(), {"urllib3"}) == {_DROPPED: "-"}


@pytest.mark.parametrize("data", [b"not json", b"[]", b'{"info": 3}'])
def test_a_document_that_is_not_a_release_is_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        registry.parse_pypi_release(data, {"urllib3"})


def test_the_release_address_is_pypi_and_refuses_odd_input():
    assert (
        registry.pypi_release_url("Requests_X", "2.31.0")
        == "https://pypi.org/pypi/requests-x/2.31.0/json"
    )
    for name, version in (("a/b", "1.0"), ("requests", "1/../2"), ("x", "")):
        with pytest.raises(feed_errors.FeedFormatError):
            registry.pypi_release_url(name, version)


def test_the_snapshot_keeps_the_releases_read_and_the_dropped_mark():
    published = registry.Published(
        ("1.0", "2.0"),
        frozenset(),
        dependencies={"1.0": {"urllib3": ">=1.26,<2"}, "2.0": {_DROPPED: "-"}},
    )
    entry = registry.Entry("2099-01-01T00:00:00Z", True, published)

    data = registry.encode_snapshot(_PYPI, {"requests": entry})

    assert registry.decode_snapshot(data, _PYPI)["requests"] == entry


# --- the bump ----------------------------------------------------------------

_RANGES = {
    "1.0": {"urllib3": ">=1.0,<2"},
    "2.0": {"urllib3": ">=1.26,<2.2"},
    "3.0": {"urllib3": ">=2.2"},
    "4.0": {_DROPPED: "-"},
}
_PARENT = (("0.9", "1.0", "2.0", "3.0", "4.0"), frozenset())
_CHILD = (("1.26.0", "2.0.0", "2.2.0", "2.3.0", "2.4.0rc1"), frozenset())


def _bump(
    installed="0.9", ranges=_RANGES, affected=lambda v: False, target="2.2.0"
):
    return parent_bump.pypi_bump(
        "requests",
        installed,
        "urllib3",
        target,
        _PARENT,
        ranges,
        _CHILD,
        affected,
    )


def test_the_lowest_release_whose_requirement_installs_the_target():
    found = _bump()

    assert found == _B(
        "requests", "0.9", "3.0", "its requirement >=2.2 installs urllib3 2.3.0"
    )


def test_a_requirement_that_resolves_to_an_affected_version_is_passed_over():
    found = _bump(affected=lambda v: v == "2.3.0")

    assert found.version is None
    assert "no longer requires urllib3" in found.reason
    assert "requests 4.0" in found.reason


def test_a_requirement_resolving_below_the_target_is_passed_over():
    # 2.0 allows up to 2.0.0 (< 2.2), below the 2.2.0 target.
    assert _bump().version == "3.0"
    assert _bump(target="2.0.0").version == "2.0"


def test_a_pre_release_is_never_installed():
    ranges = {"5.0": {"urllib3": ">=2.4.0rc1"}}
    parent = (("0.9", "5.0"), frozenset())

    found = parent_bump.pypi_bump(
        "requests",
        "0.9",
        "urllib3",
        "2.2.0",
        parent,
        ranges,
        _CHILD,
        lambda v: False,
    )

    assert found.version is None


def test_a_withdrawn_release_is_never_recommended():
    parent = (_PARENT[0], frozenset({"3.0"}))

    found = parent_bump.pypi_bump(
        "requests",
        "0.9",
        "urllib3",
        "2.2.0",
        parent,
        _RANGES,
        _CHILD,
        lambda v: False,
    )

    assert found.version is None


def test_without_releases_read_the_bump_says_to_sync():
    found = _bump(ranges=None)

    assert found.version is None
    assert "sync-feeds --registry" in found.reason


def test_no_read_release_later_than_the_installed_one_says_so():
    found = _bump(installed="4.0")

    assert found.version is None
    assert "none of the requests releases read is later" in found.reason


# --- reading releases at sync ------------------------------------------------


def _entry(versions, deps=None):
    return registry.Entry(
        "2099-01-01T00:00:00Z",
        True,
        registry.Published(tuple(versions), frozenset(), dependencies=deps),
    )


def test_the_newest_releases_are_read_once_and_not_again():
    versions = [f"1.{n}" for n in range(30)] + ["2.0rc1"]
    asked = []

    def fetch(url, *_):
        asked.append(url)
        return _doc("urllib3>=1")

    entry, failed = feed_service._read_releases(
        _entry(versions),
        "requests",
        feed_service.ParentRead(frozenset({"urllib3"})),
        fetch,
        lambda: None,
    )

    assert failed is None
    assert len(asked) == registry.MAX_PARENT_RELEASES
    assert all("rc1" not in url for url in asked)
    assert (
        sorted(entry.published.dependencies)
        == sorted(v.removesuffix("/json").rpartition("/")[2] for v in asked)
        or len(entry.published.dependencies) == registry.MAX_PARENT_RELEASES
    )
    again, _ = feed_service._read_releases(
        entry,
        "requests",
        feed_service.ParentRead(frozenset({"urllib3"})),
        fetch,
        lambda: None,
    )
    assert len(asked) == registry.MAX_PARENT_RELEASES
    assert again == entry


def test_a_release_the_registry_does_not_have_is_marked_dropped():
    def fetch(url, *_):
        raise feed_errors.NotFoundError("no")

    entry, failed = feed_service._read_releases(
        _entry(["1.0"]),
        "requests",
        feed_service.ParentRead(frozenset({"urllib3"})),
        fetch,
        lambda: None,
    )

    assert failed is None
    assert entry.published.dependencies == {"1.0": {_DROPPED: "-"}}


def test_a_failed_request_stops_the_reading_and_keeps_what_was_read():
    calls = []

    def fetch(url, *_):
        calls.append(url)
        if len(calls) == 2:
            raise feed_errors.FeedError("boom")
        return _doc("urllib3>=1")

    entry, failed = feed_service._read_releases(
        _entry(["1.0", "1.1", "1.2"]),
        "requests",
        feed_service.ParentRead(frozenset({"urllib3"})),
        fetch,
        lambda: None,
    )

    assert failed is not None
    assert len(calls) == 2
    assert len(entry.published.dependencies) == 1


def test_releases_still_to_read_are_counted_for_the_notice():
    assert len(feed_service._releases_missing(None)) == 40
    assert registry.MAX_LINE_RELEASES == 40
    held = _entry(["1.0", "1.1"], {"1.0": {_DROPPED: "-"}})
    assert feed_service._releases_missing(held) == ["1.1"]
    plan = feed_service.RegistryPlan({}, 0, parent_reads=40)
    notice = plan.notice()
    assert "up to 40 more requests" in notice
    assert "from the first one of the major.minor line you run" in notice
    assert "the first names your line, such as 3.2.0" in notice


# --- the plan ----------------------------------------------------------------


def _stored(parents):
    return records.StoredFinding(
        uuid.UUID(int=1),
        "scan-1",
        records.FindingRecord(
            asset_id="repo:example.test/app",
            advisory_id="CVE-2099-0001",
            cve_id="CVE-2099-0001",
            package_key="urllib3",
            raw_plugin_id=None,
            title=None,
            cvss_score=None,
            package_name="urllib3",
            installed_version="1.26.0",
            package_ecosystem=_PYPI,
            direct_parents=parents,
        ),
    )


def _feeds(parent, child):
    return types.SimpleNamespace(
        registry={_PYPI: (None, {"requests": parent, "urllib3": child})}
    )


def test_the_group_names_each_parent_with_its_bump(monkeypatch):
    monkeypatch.setattr(
        evaluate,
        "_osv_advisories",
        lambda *_: types.SimpleNamespace(advisories=()),
    )
    parent = _entry(
        ["1.0", "2.0"], {"1.0": {"urllib3": "<2"}, "2.0": {"urllib3": ">=2"}}
    )
    child = _entry(["1.26.0", "2.0.0"])
    target = osv_policy.PackageTarget("2.0.0", "r")

    found = evaluate._group_bumps(
        [_stored(("requests@0.9", "left-pad@1.0"))],
        [0],
        _feeds(parent, child),
        target,
    )

    assert [(b.parent, b.version) for b in found] == [
        ("left-pad", None),
        ("requests", "2.0"),
    ]
    assert "not in the registry snapshot" in found[0].reason


def test_a_group_with_no_target_or_no_snapshot_has_no_bumps(monkeypatch):
    monkeypatch.setattr(
        evaluate,
        "_osv_advisories",
        lambda *_: types.SimpleNamespace(advisories=()),
    )
    stored = [_stored(("requests@0.9",))]
    none = osv_policy.PackageTarget(None, "no")

    assert not evaluate._group_bumps(
        stored, [0], _feeds(_entry([]), _entry([])), none
    )
    assert not evaluate._group_bumps(
        stored,
        [0],
        types.SimpleNamespace(registry={}),
        osv_policy.PackageTarget("2", "r"),
    )


def test_asking_a_parent_reads_its_newest_releases_in_one_go():
    now = datetime.datetime(2099, 1, 3, 8, 0, tzinfo=datetime.timezone.utc)
    versions = ["1.0", "2.0"]
    index = _pypi(versions, [_wheel(v, name="requests") for v in versions])
    asked = []

    def fetch(url, *_):
        asked.append(url)
        if url.endswith("/simple/requests/"):
            return index
        return _doc("urllib3>=2" if "/2.0/" in url else "urllib3<2")

    entry, failed = feed_service._ask_registry(
        _PYPI,
        registry.REGISTRIES[_PYPI],
        "requests",
        None,
        now,
        fetch,
        lambda: None,
        parent_of=feed_service.ParentRead(frozenset({"urllib3"})),
    )

    assert failed is None
    assert entry.published.dependencies == {
        "1.0": {"urllib3": "<2"},
        "2.0": {"urllib3": ">=2"},
    }
    assert asked[0] == "https://pypi.org/simple/requests/"
    assert {u.rpartition("/")[0].rpartition("/")[2] for u in asked[1:]} == {
        "1.0",
        "2.0",
    }
    assert all(u.startswith("https://pypi.org/") for u in asked)


def test_releases_from_the_start_of_the_line_are_read_oldest_first():
    # V4-D56 as amended 2026-12-24: the first request names the line
    # (1.2.0), not the installed version (1.2.7).
    versions = (
        [f"1.1.{n}" for n in range(5)]
        + [f"1.2.{n}" for n in range(10)]
        + [f"1.3.{n}" for n in range(5)]
        + ["3.0rc1"]
    )
    asked = []

    def fetch(url, *_):
        asked.append(url.rpartition("/")[0].rpartition("/")[2])
        return _doc("urllib3>=1")

    entry, failed = feed_service._read_releases(
        _entry(versions),
        "requests",
        feed_service.ParentRead(frozenset({"urllib3"}), "1.2.7"),
        fetch,
        lambda: None,
    )

    assert failed is None
    assert asked == [f"1.2.{n}" for n in range(10)] + [
        f"1.3.{n}" for n in range(5)
    ]
    assert sorted(entry.published.dependencies) == sorted(asked)


def test_forty_releases_from_the_start_of_the_line_are_read():
    versions = [f"1.0.{n}" for n in range(10)] + [f"1.1.{n}" for n in range(60)]

    wanted = feed_service._releases_wanted(_entry(versions), "1.1.30")

    assert wanted == [f"1.1.{n}" for n in range(40)]


@pytest.mark.parametrize(
    ("versions", "floor", "first"),
    [
        (
            ["1!1.0", "2.0.0", "2.1.0", "1!2.0.0", "1!2.1.0"],
            "1!2.1.3",
            "1!2.1.0",
        ),
        (["2024.1.1", "2024.1.9", "2024.2.0"], "2024.1.5", "2024.1.1"),
        (["2.9", "3", "3.0.1", "3.1"], "3.0.4", "3"),
    ],
)
def test_the_line_counts_the_epoch_and_a_missing_minor_as_zero(
    versions, floor, first
):
    wanted = feed_service._releases_wanted(_entry(versions), floor)

    assert wanted[0] == first


def test_an_unreadable_installed_version_reads_nothing():
    assert feed_service._releases_wanted(_entry(["1.0", "1.1"]), "1.x") == []


def test_without_a_readable_installed_version_the_newest_are_read():
    versions = [f"1.{n}" for n in range(60)]

    wanted = feed_service._releases_wanted(_entry(versions), None)

    assert wanted == [f"1.{n}" for n in range(40, 60)]


def test_the_lowest_installed_version_of_a_parent_is_the_floor():
    assert feed_service._lower(None, "2.0") == "2.0"
    assert feed_service._lower("2.0", "1.5") == "1.5"
    assert feed_service._lower("1.5", "2.0") == "1.5"
    assert feed_service._lower("1.5", "not a version") == "1.5"
    assert feed_service._lower(None, "not a version") == ""


def test_missing_releases_are_counted_from_the_line():
    held = _entry(["1.0", "1.1", "1.2"], {"1.1": {_DROPPED: "-"}})

    assert feed_service._releases_missing(held, "1.1") == ["1.2"]
    assert feed_service._releases_missing(held, None) == ["1.0", "1.2"]
