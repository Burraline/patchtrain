"""Tests for the OS provider registry."""

from __future__ import annotations

import pytest

from patchtrain.domain import enums
from patchtrain.os_providers import PROVIDERS, PROVIDERS_BY_ID, get_provider


def test_all_expected_providers_are_registered() -> None:
    assert tuple(p.os_id for p in PROVIDERS) == (
        "rhel",
        "amazon",
        "debian",
        "alpine",
        "ubuntu",
    )
    assert len(PROVIDERS_BY_ID) == len(PROVIDERS)


def test_get_provider_returns_matching_provider() -> None:
    for provider in PROVIDERS:
        assert get_provider(provider.os_id) is provider


def test_get_provider_raises_for_unknown_os() -> None:
    with pytest.raises(KeyError):
        get_provider("freebsd")


def test_provider_feed_sync_order_is_preserved() -> None:
    feeds = [
        spec.feed_name
        for provider in PROVIDERS
        for spec in provider.feed_specs
    ]
    assert feeds[0] == enums.FeedName.DEBIAN_TRACKER
    assert feeds[1] == enums.FeedName.ALPINE_SECDB
    assert all(f.value.startswith("ubuntu_") for f in feeds[2:])


@pytest.mark.parametrize(
    ("os_id", "release", "expected_family"),
    [
        ("rhel", "9.4", enums.OsFamily.RHEL),
        ("amazon", "2023", enums.OsFamily.AMAZON),
        ("debian", "12.5", enums.OsFamily.DEBIAN),
        ("alpine", "3.20.1", enums.OsFamily.ALPINE),
        ("ubuntu", "22.04", enums.OsFamily.UBUNTU),
    ],
)
def test_provider_match_branch_smoke(
    os_id: str, release: str, expected_family: enums.OsFamily
) -> None:
    branch = get_provider(os_id).match_branch(release)
    assert branch is not None
    assert branch.family == expected_family


def test_ubuntu_match_text_ignores_derivatives() -> None:
    ubuntu = get_provider("ubuntu")
    assert ubuntu.match_text is not None
    assert ubuntu.match_text("Ubuntu 22.04 LTS") is not None
    assert ubuntu.match_text("Pop!_OS based on Ubuntu 22.04") is None
