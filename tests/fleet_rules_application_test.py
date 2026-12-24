"""Tests for exposure and environment rules by application name.

V2B-D28 (a). Every name is synthetic
(`registry.example.test`, RFC 5737 addresses).
"""

import pytest

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.policy import fleet_context
from patchtrain.services import errors
from patchtrain.services import fleet_rules

_E = enums.Environment
_X = enums.Exposure
_A = enums.AssetType

_IMAGE = "registry.example.test/team/app"

_RULES = f"""
defaults:
  environment: production
  exposure: internet
exposure_rules:
  - application: {_IMAGE}
    exposure: internal
  - cidr: 192.0.2.0/24
    exposure: internet
environment_rules:
  - application: {_IMAGE}
    environment: non-production
  - application: github.example.test/team/tools
    environment: non-production
"""


def _load(text):
    return fleet_rules.parse(text.encode()).rules


def _context(rules, **facts):
    return fleet_context.resolve(rules, fleet.AssetFacts(**facts))


def test_an_application_rule_sets_an_images_exposure_and_environment():
    context = _context(_load(_RULES), asset_type=_A.CONTAINER, cluster=_IMAGE)
    assert (context.environment, context.exposure) == (
        _E.NON_PRODUCTION,
        _X.INTERNAL,
    )


def test_an_application_rule_sets_a_repositorys_environment():
    context = _context(
        _load(_RULES),
        asset_type=_A.REPO,
        cluster="github.example.test/team/tools",
    )
    assert (context.environment, context.exposure) == (
        _E.NON_PRODUCTION,
        _X.INTERNET,
    )


@pytest.mark.parametrize(
    "cluster",
    [
        "Registry.example.test/team/app",  # case-sensitive
        _IMAGE + ":1.2",  # the tag is not part of the name
        "registry.example.test/team/app2",  # not a prefix match
        None,
    ],
)
def test_only_the_exact_application_name_matches(cluster):
    context = _context(_load(_RULES), asset_type=_A.CONTAINER, cluster=cluster)
    assert (context.environment, context.exposure) == (
        _E.PRODUCTION,
        _X.INTERNET,
    )


def test_a_host_with_the_application_name_matches_too():
    # As for match_application, any asset type matches (V2-D6).
    context = _context(
        _load(_RULES),
        asset_type=_A.HOST,
        cluster=_IMAGE,
        ip_address="192.0.2.7",
    )
    assert context.exposure == _X.INTERNAL


def test_the_first_matching_rule_wins_in_file_order():
    rules = _load(
        "exposure_rules:\n"
        "  - cidr: 192.0.2.0/24\n    exposure: internet\n"
        f"  - application: {_IMAGE}\n    exposure: internal\n"
    )
    context = _context(rules, cluster=_IMAGE, ip_address="192.0.2.7")
    assert context.exposure == _X.INTERNET


def test_an_override_still_beats_an_application_rule():
    rules = _load(
        _RULES + "asset_overrides:\n  - ip_address: 192.0.2.9\n"
        "    exposure: internet\n"
    )
    context = _context(rules, cluster=_IMAGE, ip_address="192.0.2.9")
    assert (context.environment, context.exposure) == (
        _E.NON_PRODUCTION,
        _X.INTERNET,
    )


def test_the_loader_builds_an_application_matcher():
    rules = _load(_RULES)
    assert rules.exposure_rules[0].matcher == fleet.Matcher(application=_IMAGE)
    assert rules.environment_rules[1].matcher == fleet.Matcher(
        application="github.example.test/team/tools"
    )


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (
            f"exposure_rules:\n  - application: {_IMAGE}\n"
            "    cidr: 10.0.0.0/8\n    exposure: internal\n",
            "exactly one",
        ),
        (
            "environment_rules:\n  - application: a\n"
            "    hostname_regex: a\n    environment: production\n",
            "exactly one",
        ),
        (
            "exposure_rules:\n  - application: '   '\n    exposure: internal\n",
            "printable characters",
        ),
        (
            "exposure_rules:\n  - application: " + "a" * 300 + "\n"
            "    exposure: internal\n",
            "printable characters",
        ),
        (
            'exposure_rules:\n  - application: "a\\tb"\n'
            "    exposure: internal\n",
            "printable characters",
        ),
        (
            "exposure_rules:\n  - application: 5\n    exposure: internal\n",
            "exposure_rules.0.application",
        ),
        (
            f"environment_rules:\n  - application: {_IMAGE}\n"
            "    environment: production\n"
            f"  - application: {_IMAGE}\n    environment: non-production\n",
            "duplicate rule",
        ),
    ],
)
def test_bad_application_rules_are_refused(text, message):
    with pytest.raises(errors.UserError, match=message):
        _load(text)


def test_application_names_differing_only_in_case_are_two_rules():
    rules = _load(
        "exposure_rules:\n"
        "  - application: app\n    exposure: internal\n"
        "  - application: App\n    exposure: internet\n"
    )
    assert [r.exposure for r in rules.exposure_rules] == [
        _X.INTERNAL,
        _X.INTERNET,
    ]


def test_a_matcher_needs_exactly_one_selector():
    with pytest.raises(ValueError, match="exactly one"):
        fleet.Matcher()
    with pytest.raises(ValueError, match="exactly one"):
        fleet.Matcher(
            hostname_regex=fleet.compile_pattern("a"), application="a"
        )
