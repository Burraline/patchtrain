"""Table tests for EPSS hysteresis (policy/priority.py, V1B-D14, V1B-D27)."""

import datetime

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import priority

_T = enums.PriorityTier
_E = enums.Exposure
_V = enums.Environment
_WHEN = datetime.datetime(2026, 11, 24, tzinfo=datetime.timezone.utc)
_MARGIN = 0.02


def _ctx(epss, kev=False, cvss=None, exposure=_E.UNKNOWN, env=_V.UNKNOWN):
    return priority.Context(kev, epss, cvss, exposure, env)


def _prior(tier, rule):
    return records.PriorTier(tier, rule, _WHEN)


# One row per threshold: the context that makes the threshold change the
# tier, the threshold, and the (tier, rule) just below and at or above it.
_THRESHOLDS = {
    "0.05 internet": (
        {},
        0.05,
        (_T.TRACK, 11),
        (_T.ACT_SOON, 9),
    ),
    "0.05 internal non-production": (
        {"exposure": _E.INTERNAL, "env": _V.NON_PRODUCTION},
        0.05,
        (_T.DEFER, 12),
        (_T.TRACK, 10),
    ),
    "0.10 internal production": (
        {"exposure": _E.INTERNAL, "env": _V.PRODUCTION},
        0.10,
        (_T.TRACK, 10),
        (_T.ACT_SOON, 7),
    ),
    "0.50 internet": (
        {},
        0.50,
        (_T.ACT_SOON, 6),
        (_T.ACT_NOW, 5),
    ),
}
_IDS = list(_THRESHOLDS)


def _run(name, epss, prior, margin=_MARGIN, **extra):
    context, *_ = _THRESHOLDS[name]
    return priority.classify_with_hysteresis(
        _ctx(epss, **{**context, **extra}), prior, margin
    )


@pytest.mark.parametrize("name", _IDS)
def test_the_fixture_rows_reach_the_tiers_they_claim(name):
    context, threshold, below, above = _THRESHOLDS[name]
    low = priority.classify(_ctx(threshold - 0.001, **context))
    high = priority.classify(_ctx(threshold, **context))
    assert (low.tier, low.rule) == below
    assert (high.tier, high.rule) == above


@pytest.mark.parametrize("name", _IDS)
@pytest.mark.parametrize("offset", [0.0, 0.0005, 0.01, 0.02, 0.03, 0.04])
def test_up_across_the_threshold_moves_at_once(name, offset):
    """Escalation is immediate, whatever the margin (design 5.5)."""
    _, threshold, (loose, loose_rule), (strict, strict_rule) = _THRESHOLDS[name]
    result = _run(name, threshold + offset, _prior(loose, loose_rule))
    assert (result.tier, result.rule, result.held) == (
        strict,
        strict_rule,
        False,
    )


@pytest.mark.parametrize("name", _IDS)
@pytest.mark.parametrize("below", [0.0001, 0.005, 0.01, 0.0199])
def test_down_within_the_margin_is_held(name, below):
    _, threshold, (loose, loose_rule), (strict, strict_rule) = _THRESHOLDS[name]
    result = _run(name, threshold - below, _prior(strict, strict_rule))
    assert (result.tier, result.rule, result.held) == (
        strict,
        strict_rule,
        True,
    )
    assert (result.raw.tier, result.raw.rule) == (loose, loose_rule)


@pytest.mark.parametrize("name", _IDS)
@pytest.mark.parametrize("below", [0.0201, 0.021, 0.03, 0.04])
def test_down_past_the_margin_moves(name, below):
    _, threshold, (loose, loose_rule), (strict, strict_rule) = _THRESHOLDS[name]
    result = _run(name, threshold - below, _prior(strict, strict_rule))
    assert (result.tier, result.rule, result.held) == (
        loose,
        loose_rule,
        False,
    )


@pytest.mark.parametrize("name", _IDS)
def test_margin_zero_never_holds(name):
    _, threshold, (loose, _), (strict, strict_rule) = _THRESHOLDS[name]
    result = _run(name, threshold - 0.0001, _prior(strict, strict_rule), 0)
    assert (result.tier, result.held) == (loose, False)


@pytest.mark.parametrize("name", _IDS)
def test_a_first_evaluation_has_no_prior_and_no_hold(name):
    _, threshold, (loose, _), _ = _THRESHOLDS[name]
    result = _run(name, threshold - 0.001, None)
    assert (result.tier, result.held) == (loose, False)


@pytest.mark.parametrize("name", _IDS)
def test_the_same_tier_as_before_is_not_a_hold(name):
    _, threshold, (loose, loose_rule), _ = _THRESHOLDS[name]
    result = _run(name, threshold - 0.05, _prior(loose, loose_rule))
    assert (result.tier, result.held) == (loose, False)


@pytest.mark.parametrize("name", _IDS)
def test_kev_is_never_held(name):
    _, threshold, _, (strict, strict_rule) = _THRESHOLDS[name]
    # Prior from an EPSS rule, KEV now: the KEV rules decide at once.
    result = _run(
        name, threshold - 0.005, _prior(strict, strict_rule), kev=True
    )
    assert not result.held and result.rule in (1, 2, 3, 4)


@pytest.mark.parametrize("name", _IDS)
def test_a_prior_from_a_kev_rule_is_not_held_when_kev_goes_away(name):
    _, threshold, (loose, _), _ = _THRESHOLDS[name]
    result = _run(name, threshold - 0.005, _prior(_T.ACT_NOW, 1))
    assert not result.held
    assert result.tier == loose or result.tier == _T.ACT_SOON


@pytest.mark.parametrize(
    "prior_rule, prior_tier",
    [(13, _T.ACT_SOON), (14, _T.TRACK), (15, _T.UNSCORED), (16, _T.DEFER)],
)
def test_a_prior_from_the_cvss_fallback_is_not_held(prior_rule, prior_tier):
    result = priority.classify_with_hysteresis(
        _ctx(0.04), _prior(prior_tier, prior_rule), _MARGIN
    )
    assert not result.held


@pytest.mark.parametrize("name", _IDS)
def test_a_missing_epss_is_not_held(name):
    _, _, _, (strict, strict_rule) = _THRESHOLDS[name]
    result = _run(name, None, _prior(strict, strict_rule), cvss=8.0)
    assert not result.held and result.rule == 14
    none = _run(name, None, _prior(strict, strict_rule))
    assert not none.held and none.rule == 15


def test_an_exposure_change_is_not_held():
    """Only EPSS crossings are held: the padded tier uses today's exposure."""
    result = priority.classify_with_hysteresis(
        _ctx(0.07, exposure=_E.INTERNAL, env=_V.PRODUCTION),
        _prior(_T.ACT_SOON, 9),  # Yesterday: internet-facing.
        _MARGIN,
    )
    assert (result.tier, result.rule, result.held) == (_T.TRACK, 10, False)


def test_a_drop_of_two_tiers_is_held_only_while_the_padded_tier_matches():
    prior = _prior(_T.ACT_NOW, 5)
    held = priority.classify_with_hysteresis(_ctx(0.49), prior, _MARGIN)
    assert (held.tier, held.rule, held.held) == (_T.ACT_NOW, 5, True)
    moved = priority.classify_with_hysteresis(_ctx(0.30), prior, _MARGIN)
    assert (moved.tier, moved.held) == (_T.ACT_SOON, False)


def test_the_held_rule_is_the_priors_so_a_hold_can_continue():
    first = priority.classify_with_hysteresis(
        _ctx(0.049), _prior(_T.ACT_SOON, 9), _MARGIN
    )
    again = priority.classify_with_hysteresis(
        _ctx(0.045), records.PriorTier(first.tier, first.rule, _WHEN), _MARGIN
    )
    assert (again.tier, again.rule, again.held) == (_T.ACT_SOON, 9, True)


def test_a_score_wobbling_around_0_05_does_not_flip_the_tier():
    prior = None
    tiers = []
    for epss in (0.049, 0.051, 0.048, 0.052, 0.047, 0.051, 0.045):
        result = priority.classify_with_hysteresis(_ctx(epss), prior, _MARGIN)
        tiers.append((result.tier, result.held))
        prior = records.PriorTier(result.tier, result.rule, _WHEN)
    assert [t for t, _ in tiers] == [
        _T.TRACK,
        _T.ACT_SOON,
        _T.ACT_SOON,
        _T.ACT_SOON,
        _T.ACT_SOON,
        _T.ACT_SOON,
        _T.ACT_SOON,
    ]
    assert [h for _, h in tiers] == [
        False,
        False,
        True,
        False,
        True,
        False,
        True,
    ]
    release = priority.classify_with_hysteresis(_ctx(0.029), prior, _MARGIN)
    assert (release.tier, release.held) == (_T.TRACK, False)


def test_rule_sets_stay_in_step_with_the_table():
    kev = {r.number for r in priority.RULES if r.kev}
    epss = {
        r.number for r in priority.RULES if not r.kev and 5 <= r.number <= 12
    }
    assert priority.EPSS_RULES == epss
    assert kev == {1, 2, 3, 4}


@pytest.mark.parametrize("margin", [0.02, 0.005, 0.00002, 0.015, 0.033])
@pytest.mark.parametrize("name", _IDS)
def test_exactly_threshold_minus_margin_is_still_held(name, margin):
    """Spec V1B-D32: padding to exactly the threshold holds; it never leaks.

    `0.04998 + 0.00002` is `0.049999999999999996` in floating point, which
    used to release the hold one step early.
    """
    _, threshold, below, above = _THRESHOLDS[name]
    prior = _prior(*above[:1], above[1])
    epss = float(f"{threshold - margin:.12f}")  # the decimal the feed holds
    result = _run(name, epss, prior, margin)
    assert (result.tier, result.rule, result.held) == (*above, True)
    under = _run(
        name, float(f"{threshold - margin - 0.0001:.12f}"), prior, margin
    )
    assert (under.tier, under.rule, under.held) == (*below, False)


def test_the_float_edge_case_that_released_early():
    assert 0.04998 + 0.00002 < 0.05  # Why the sum is rounded.
    held = _run("0.05 internet", 0.04998, _prior(_T.ACT_SOON, 9), 0.00002)
    assert held.held
