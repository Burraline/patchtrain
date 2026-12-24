"""Tests for the Stage 2 priority rules (design section 5.5)."""

import itertools

import pytest

from patchtrain.domain import enums
from patchtrain.policy import priority

_T = enums.PriorityTier
_X = enums.Exposure
_E = enums.Environment


def _ctx(
    kev=False,
    epss=None,
    cvss=None,
    exposure=_X.INTERNET,
    environment=_E.PRODUCTION,
):
    return priority.Context(kev, epss, cvss, exposure, environment)


@pytest.mark.parametrize(
    "ctx, tier, rule",
    [
        # KEV rules 1-4.
        (_ctx(kev=True), _T.ACT_NOW, 1),
        (
            _ctx(kev=True, exposure=_X.UNKNOWN, environment=_E.UNKNOWN),
            _T.ACT_NOW,
            1,
        ),
        (_ctx(kev=True, exposure=_X.INTERNAL), _T.ACT_NOW, 2),
        (_ctx(kev=True, environment=_E.NON_PRODUCTION), _T.ACT_NOW, 3),
        # Unknown exposure is conservative even for KEV in non-production.
        (
            _ctx(kev=True, exposure=_X.UNKNOWN, environment=_E.NON_PRODUCTION),
            _T.ACT_NOW,
            3,
        ),
        (
            _ctx(kev=True, exposure=_X.INTERNAL, environment=_E.NON_PRODUCTION),
            _T.ACT_SOON,
            4,
        ),
        # EPSS >= 0.50.
        (_ctx(epss=0.50), _T.ACT_NOW, 5),
        (
            _ctx(epss=0.50, exposure=_X.UNKNOWN, environment=_E.UNKNOWN),
            _T.ACT_NOW,
            5,
        ),
        (_ctx(epss=0.50, environment=_E.NON_PRODUCTION), _T.ACT_SOON, 6),
        (_ctx(epss=0.50, exposure=_X.INTERNAL), _T.ACT_SOON, 7),
        (
            _ctx(
                epss=0.50, exposure=_X.INTERNAL, environment=_E.NON_PRODUCTION
            ),
            _T.TRACK,
            8,
        ),
        # The 0.10 boundary.
        (_ctx(epss=0.10, environment=_E.NON_PRODUCTION), _T.ACT_SOON, 6),
        (_ctx(epss=0.0999), _T.ACT_SOON, 9),
        # EPSS in [0.05, 0.10).
        (_ctx(epss=0.05), _T.ACT_SOON, 9),
        (_ctx(epss=0.05, exposure=_X.INTERNAL), _T.TRACK, 10),
        (_ctx(epss=0.07, environment=_E.NON_PRODUCTION), _T.TRACK, 10),
        # EPSS < 0.05.
        (_ctx(epss=0.0499), _T.TRACK, 11),
        (_ctx(epss=0.0499, exposure=_X.INTERNAL), _T.DEFER, 12),
        (_ctx(epss=0.0, environment=_E.NON_PRODUCTION), _T.DEFER, 12),
        # No EPSS: CVSS fallback.
        (_ctx(cvss=9.0, exposure=_X.INTERNAL), _T.ACT_SOON, 13),
        (_ctx(cvss=9.8, environment=_E.UNKNOWN), _T.ACT_SOON, 13),
        (_ctx(cvss=9.8, environment=_E.NON_PRODUCTION), _T.TRACK, 14),
        (_ctx(cvss=7.0), _T.TRACK, 14),
        # No EPSS and a CVSS below 7.0 goes to triage.
        (_ctx(cvss=6.9), _T.UNSCORED, 15),
        (_ctx(cvss=0.0, exposure=_X.INTERNAL), _T.UNSCORED, 15),
        (_ctx(cvss=8.9, environment=_E.NON_PRODUCTION), _T.TRACK, 14),
        (_ctx(), _T.UNSCORED, 15),
    ],
)
def test_rule_table(ctx, tier, rule):
    assert priority.classify(ctx) == (tier, rule)


def test_kev_ignores_epss_and_cvss():
    result = priority.classify(_ctx(kev=True, epss=0.0, cvss=1.0))
    assert result == (_T.ACT_NOW, 1)


def test_rule_numbers_are_unique_and_ordered():
    numbers = [rule.number for rule in priority.RULES]
    assert numbers == list(range(1, len(numbers) + 1))


@pytest.mark.parametrize(
    "kev, epss, cvss, exposure, environment",
    list(
        itertools.product(
            [True, False],
            [None, 0.0, 0.0499, 0.05, 0.0999, 0.10, 0.49, 0.50, 1.0],
            [None, 0.0, 6.9, 7.0, 8.9, 9.0, 10.0],
            list(_X),
            list(_E),
        )
    ),
)
def test_every_input_combination_classifies(
    kev, epss, cvss, exposure, environment
):
    """The rule table has no gaps."""
    ctx = priority.Context(kev, epss, cvss, exposure, environment)
    tier, rule = priority.classify(ctx)
    assert tier in set(_T)
    assert 1 <= rule <= len(priority.RULES)
