"""Table tests for the Stage 3 SLA clock (policy/sla.py)."""

import datetime

import pytest

from patchtrain.domain import records
from patchtrain.policy import sla

_UTC = datetime.timezone.utc
_NOW = datetime.datetime(2026, 11, 25, 8, 0, tzinfo=_UTC)


def _at(hours):
    return _NOW + datetime.timedelta(hours=hours)


def _base(hours, due, breached=False, decided=-24):
    return records.SlaBaseline(hours, due, breached, _at(decided))


# (name, new hours, baseline, reopened_at, expected hours, due, breached)
_CASES = [
    ("first evaluation", 48, None, None, 48, _at(48), False),
    ("first evaluation, no SLA", None, None, None, None, None, False),
    (
        "reopen restarts and clears the flag",
        48,
        _base(48, _at(-100), True),
        _at(-1),
        48,
        _at(48),
        False,
    ),
    (
        "reopen already seen by the baseline run",
        48,
        _base(48, _at(10), False, decided=-1),
        _at(-5),
        48,
        _at(10),
        False,
    ),
    (
        "NULL baseline due (left DEFER)",
        336,
        _base(None, None),
        None,
        336,
        _at(336),
        False,
    ),
    (
        "NULL baseline keeps a breach flag",
        336,
        _base(None, None, True),
        None,
        336,
        _at(336),
        True,
    ),
    (
        "stricter, not yet due: the earlier date",
        48,
        _base(336, _at(300)),
        None,
        48,
        _at(48),
        False,
    ),
    (
        "stricter, existing date earlier than the new one",
        336,
        _base(2160, _at(100)),
        None,
        336,
        _at(100),
        False,
    ),
    (
        "stricter, due now exactly: fresh window and breached",
        48,
        _base(336, _at(0)),
        None,
        48,
        _at(48),
        True,
    ),
    (
        "stricter, long past due: fresh window and breached",
        48,
        _base(336, _at(-500)),
        None,
        48,
        _at(48),
        True,
    ),
    (
        "same SLA keeps the date",
        48,
        _base(48, _at(20)),
        None,
        48,
        _at(20),
        False,
    ),
    (
        "looser SLA keeps the date (EPSS fell)",
        2160,
        _base(48, _at(20)),
        None,
        2160,
        _at(20),
        False,
    ),
    (
        "same SLA, date passed: breached and the date stays",
        48,
        _base(48, _at(-3)),
        None,
        48,
        _at(-3),
        True,
    ),
    (
        "same SLA, due exactly now: not yet breached",
        48,
        _base(48, _at(0)),
        None,
        48,
        _at(0),
        False,
    ),
    (
        "breach flag is monotonic when stricter",
        48,
        _base(336, _at(300), True),
        None,
        48,
        _at(48),
        True,
    ),
    (
        "breach flag is monotonic when looser",
        2160,
        _base(48, _at(300), True),
        None,
        2160,
        _at(300),
        True,
    ),
    (
        "into DEFER: no clock, flag kept",
        None,
        _base(48, _at(-3), False),
        None,
        None,
        None,
        True,
    ),
    (
        "into DEFER, not yet due",
        None,
        _base(48, _at(30), False),
        None,
        None,
        None,
        False,
    ),
]


@pytest.mark.parametrize(
    "name, hours, baseline, reopened, want_hours, want_due, want_breached",
    _CASES,
    ids=[case[0] for case in _CASES],
)
def test_every_clock_transition(
    name, hours, baseline, reopened, want_hours, want_due, want_breached
):
    result = sla.advance(hours, sla.Clock(_NOW, baseline, reopened))
    assert (result.sla_hours, result.sla_due_at, result.prior_sla_breached) == (
        want_hours,
        want_due,
        want_breached,
    ), name


def test_repeating_a_run_never_moves_the_date():
    first = sla.advance(48, sla.Clock(_NOW))
    base = records.SlaBaseline(
        first.sla_hours, first.sla_due_at, first.prior_sla_breached, _NOW
    )
    later = _NOW + datetime.timedelta(hours=10)
    again = sla.advance(48, sla.Clock(later, base))
    assert again.sla_due_at == first.sla_due_at
