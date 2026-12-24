"""Stage 2 priority engine (design section 5.5, rules 1-16).

Pure functions with no I/O. The rules are an ordered table; the first rule that
matches wins, and its number is returned so decisions can record a rule trace.
"""

import dataclasses
from collections.abc import Callable
from typing import NamedTuple

from patchtrain.domain import enums
from patchtrain.domain import ranking
from patchtrain.domain import records

RULE_VERSION = "0.1b"
"""Version of the rule set; bump when any rule or threshold changes.

The bump applies to released versions: `0.1b` is tied to the four stages
shipping (V1B-D19), not to each edit made while a release is in progress.
"""

# EPSS thresholds (design section 5.5).
EPSS_HIGH = 0.50
EPSS_MID = 0.10
EPSS_LOW = 0.05
# CVSS fallback thresholds, used only when EPSS is missing.
CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0

_NEG_INF = float("-inf")
_INF = float("inf")


@dataclasses.dataclass(frozen=True)
class Context:
    """Inputs to the priority rules for one finding.

    Attributes:
        kev: True if the CVE is in CISA's Known Exploited Vulnerabilities list.
        epss: EPSS probability from 0 to 1, or None if unavailable.
        cvss: CVSS base score, or None if unavailable. Used only as a fallback
            when `epss` is None.
        exposure: Network exposure of the asset.
        environment: Deployment environment of the asset.
    """

    kev: bool
    epss: float | None
    cvss: float | None
    exposure: enums.Exposure = enums.Exposure.UNKNOWN
    environment: enums.Environment = enums.Environment.UNKNOWN

    @property
    def internet_like(self) -> bool:
        """True for internet exposure. Unknown is treated conservatively."""
        return self.exposure in (
            enums.Exposure.INTERNET,
            enums.Exposure.UNKNOWN,
        )

    @property
    def internal(self) -> bool:
        """True only when the asset is known to be internal."""
        return self.exposure == enums.Exposure.INTERNAL

    @property
    def prod_like(self) -> bool:
        """True for production. Unknown is treated conservatively."""
        return self.environment in (
            enums.Environment.PRODUCTION,
            enums.Environment.UNKNOWN,
        )

    @property
    def non_prod(self) -> bool:
        """True only when the asset is known to be non-production."""
        return self.environment == enums.Environment.NON_PRODUCTION


class Classification(NamedTuple):
    """Result of `classify`."""

    tier: enums.PriorityTier
    rule: int


@dataclasses.dataclass(frozen=True)
class Rule:
    """One row of the priority table.

    Attributes:
        number: Rule number from the design document.
        kev: Whether the rule applies to KEV (True) or non-KEV (False)
            findings.
        tier: Tier assigned when the rule matches.
        matches: Predicate over the remaining conditions.
        description: Short human-readable summary for rule traces.
    """

    number: int
    kev: bool
    tier: enums.PriorityTier
    matches: Callable[[Context], bool]
    description: str

    def applies(self, ctx: Context) -> bool:
        """Returns True if this rule matches `ctx`."""
        return ctx.kev == self.kev and self.matches(ctx)


def _epss_in(ctx: Context, low: float, high: float) -> bool:
    """Returns True if EPSS is present and within [low, high)."""
    return ctx.epss is not None and low <= ctx.epss < high


def _no_epss(ctx: Context) -> bool:
    """Returns True if no EPSS score is available."""
    return ctx.epss is None


def _cvss_at_least(ctx: Context, threshold: float) -> bool:
    """Returns True if a CVSS score is present and at or above `threshold`."""
    return ctx.cvss is not None and ctx.cvss >= threshold


_T = enums.PriorityTier

RULES: tuple[Rule, ...] = (
    Rule(
        1,
        True,
        _T.ACT_NOW,
        lambda c: c.internet_like and c.prod_like,
        "KEV, internet/unknown, prod/unknown",
    ),
    Rule(
        2,
        True,
        _T.ACT_NOW,
        lambda c: c.internal and c.prod_like,
        "KEV, internal, prod/unknown",
    ),
    Rule(
        3,
        True,
        _T.ACT_NOW,
        lambda c: c.internet_like and c.non_prod,
        "KEV, internet/unknown, non-prod",
    ),
    Rule(
        4,
        True,
        _T.ACT_SOON,
        lambda c: c.internal and c.non_prod,
        "KEV, internal, non-prod",
    ),
    Rule(
        5,
        False,
        _T.ACT_NOW,
        lambda c: _epss_in(c, EPSS_HIGH, _INF)
        and c.internet_like
        and c.prod_like,
        "EPSS >= 0.50, internet/unknown, prod/unknown",
    ),
    Rule(
        6,
        False,
        _T.ACT_SOON,
        lambda c: _epss_in(c, EPSS_MID, _INF) and c.internet_like,
        "EPSS >= 0.10, internet/unknown",
    ),
    Rule(
        7,
        False,
        _T.ACT_SOON,
        lambda c: _epss_in(c, EPSS_MID, _INF) and c.internal and c.prod_like,
        "EPSS >= 0.10, internal, prod/unknown",
    ),
    Rule(
        8,
        False,
        _T.TRACK,
        lambda c: _epss_in(c, EPSS_MID, _INF) and c.internal and c.non_prod,
        "EPSS >= 0.10, internal, non-prod",
    ),
    Rule(
        9,
        False,
        _T.ACT_SOON,
        lambda c: _epss_in(c, EPSS_LOW, EPSS_MID)
        and c.internet_like
        and c.prod_like,
        "EPSS [0.05, 0.10), internet/unknown, prod/unknown",
    ),
    Rule(
        10,
        False,
        _T.TRACK,
        lambda c: _epss_in(c, EPSS_LOW, EPSS_MID),
        "EPSS [0.05, 0.10), other",
    ),
    Rule(
        11,
        False,
        _T.TRACK,
        lambda c: _epss_in(c, _NEG_INF, EPSS_LOW)
        and c.internet_like
        and c.prod_like,
        "EPSS < 0.05, internet/unknown, prod/unknown",
    ),
    Rule(
        12,
        False,
        _T.DEFER,
        lambda c: _epss_in(c, _NEG_INF, EPSS_LOW),
        "EPSS < 0.05, other",
    ),
    Rule(
        13,
        False,
        _T.ACT_SOON,
        lambda c: _no_epss(c)
        and _cvss_at_least(c, CVSS_CRITICAL)
        and c.prod_like,
        "No EPSS, CVSS >= 9.0, prod/unknown",
    ),
    Rule(
        14,
        False,
        _T.TRACK,
        lambda c: _no_epss(c) and _cvss_at_least(c, CVSS_HIGH),
        "No EPSS, CVSS >= 7.0",
    ),
    # A missing EPSS score means unknown, not unlikely, so a finding with no
    # EPSS and a CVSS below 7.0 goes to triage, never to DEFER (owner,
    # 2026-12-19).
    Rule(
        15,
        False,
        _T.UNSCORED,
        _no_epss,
        "No EPSS, CVSS < 7.0 or none",
    ),
    Rule(16, False, _T.DEFER, lambda c: True, "Catch-all"),
)


def classify(ctx: Context) -> Classification:
    """Returns the priority tier and matching rule number for `ctx`.

    Args:
        ctx: Inputs for one finding.

    Returns:
        The tier from the first matching rule, and that rule's number.
    """
    for rule in RULES:
        if rule.applies(ctx):
            return Classification(rule.tier, rule.number)
    raise AssertionError("rules 1-4 and 16 must cover every input")


_CODE = enums.SourceSeverity

CODE_RULES: tuple[tuple[int, enums.PriorityTier, str], ...] = (
    (17, _T.ACT_NOW, "Code: security-severity >= 9.0"),
    (18, _T.ACT_SOON, "Code: security-severity >= 7.0"),
    (19, _T.TRACK, "Code: security-severity >= 4.0"),
    (20, _T.DEFER, "Code: security-severity < 4.0"),
    (21, _T.ACT_SOON, "Code: no security-severity, level error"),
    (22, _T.TRACK, "Code: no security-severity, level warning"),
    (23, _T.DEFER, "Code: no security-severity, level note"),
)
"""The priority table of a code scanner's findings (V4-D48).

KEV, EPSS, exposure and environment do not apply: a code weakness has no
CVE, so the tool's own `security-severity` decides, else its level."""


def classify_code(
    score: float | None, level: enums.SourceSeverity | None
) -> Outcome:
    """Classifies a code scanner's finding (V4-D48).

    Args:
        score: The rule's `security-severity`, 0 to 10, or None.
        level: The result's level as a source severity (`high` for
            `error`, `medium` for `warning`, `low` for `note`), or None,
            which reads as `warning`, SARIF's default.

    Returns:
        The tier and rule; a code finding is never held.
    """
    if score is not None:
        index = (
            0
            if score >= 9.0
            else 1
            if score >= 7.0
            else (2 if score >= 4.0 else 3)
        )
    else:
        index = {_CODE.HIGH: 4, _CODE.LOW: 6}.get(level or _CODE.MEDIUM, 5)
    number, tier, _ = CODE_RULES[index]
    raw = Classification(tier, number)
    return Outcome(tier, number, False, raw)


EPSS_RULES = frozenset(range(5, 13))
"""Rules whose tier depends on EPSS thresholds (design 5.5, rules 5 to 12)."""


_PAD_PLACES = 12
"""Decimal places kept when the margin is added (far finer than EPSS data)."""


@dataclasses.dataclass(frozen=True)
class Outcome:
    """The Stage 2 result with hysteresis applied.

    Attributes:
        tier: The tier to store.
        rule: The rule number to store. When the prior tier is held, the
            prior decision's rule, so tier and rule stay consistent.
        held: True when the prior tier was kept (`hysteresis_held`).
        raw: What the rules say for today's EPSS, with no hysteresis.
    """

    tier: enums.PriorityTier
    rule: int
    held: bool
    raw: Classification


def classify_with_hysteresis(
    ctx: Context, prior: records.PriorTier | None, margin: float
) -> Outcome:
    """Classifies a finding, holding the prior tier against EPSS noise.

    Escalation is immediate. If today's tier is looser than the prior one,
    the tier is recomputed with `epss + margin`; while that is still as
    strict as the prior tier, the prior tier is kept. Only EPSS threshold
    crossings are held: a KEV finding, a missing EPSS score (the CVSS
    fallback), or a prior decision made by a KEV or CVSS rule is never held.
    Exposure and environment changes are not held either, because the padded
    tier is computed with today's exposure and environment.

    Args:
        ctx: Inputs for one finding, with today's EPSS.
        prior: The previous decision's tier and rule, or None for a first
            evaluation (or a finding that was reopened).
        margin: The EPSS margin, 0 for no hysteresis.

    Returns:
        The tier and rule to store, and whether the prior tier was held.
    """
    raw = classify(ctx)
    plain = Outcome(raw.tier, raw.rule, False, raw)
    if (
        prior is None
        or margin <= 0
        or ctx.kev
        or ctx.epss is None
        or raw.rule not in EPSS_RULES
        or prior.rule not in EPSS_RULES
        or ranking.tier_sort_key(raw.tier) <= ranking.tier_sort_key(prior.tier)
    ):
        return plain
    # Rounded so that an EPSS of exactly threshold minus margin pads to the
    # threshold: 0.04998 + 0.00002 is 0.049999999999999996 in floating point,
    # which would release the hold one step early (V1B-D32).
    padded = classify(
        dataclasses.replace(ctx, epss=round(ctx.epss + margin, _PAD_PLACES))
    )
    if ranking.tier_sort_key(padded.tier) <= ranking.tier_sort_key(prior.tier):
        return Outcome(prior.tier, prior.rule, True, raw)
    return plain


def describe_rule(number: int) -> str:
    """Returns the short description of rule `number` for rule traces."""
    for rule in RULES:
        if rule.number == number:
            return rule.description
    for code, _, description in CODE_RULES:
        if code == number:
            return description
    raise ValueError(f"unknown rule {number}")
