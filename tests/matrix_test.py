"""Table tests for the Stage 3 action matrix (policy/matrix.py)."""

import itertools

import pytest

from patchtrain.domain import enums
from patchtrain.policy import matrix

_T = enums.PriorityTier
_S = enums.LifecycleState
_Q = enums.PrimaryQueue

# Design section 5.5, written out cell by cell, independent of the module.
# Columns: PATCH_AVAILABLE, MAJOR_UPGRADE_REQUIRED, UPSTREAM_UNPATCHED, UNKNOWN.
_DESIGN = {
    _T.ACT_NOW: [
        (_Q.PATCH, False, 48),
        (_Q.MODERNIZATION, True, 48),
        (_Q.COMPENSATING_CONTROL, True, 48),
        (_Q.TRIAGE_REVIEW, False, 48),
    ],
    _T.ACT_SOON: [
        (_Q.PATCH, False, 336),
        (_Q.MODERNIZATION, True, 336),
        (_Q.COMPENSATING_CONTROL, True, 336),
        (_Q.TRIAGE_REVIEW, False, 168),
    ],
    _T.TRACK: [
        (_Q.PATCH, False, 2160),
        (_Q.MODERNIZATION, False, 2160),
        (_Q.COMPENSATING_CONTROL, False, 2160),
        (_Q.TRIAGE_REVIEW, False, 720),
    ],
    _T.UNSCORED: [(_Q.TRIAGE_REVIEW, False, 168)] * 4,
    _T.DEFER: [(_Q.DEFERRED, False, None)] * 4,
}
_COLUMNS = [
    _S.PATCH_AVAILABLE,
    _S.MAJOR_UPGRADE_REQUIRED,
    _S.UPSTREAM_UNPATCHED,
    _S.UNKNOWN,
]
_CELLS = [
    (tier, state, expected)
    for tier, row in _DESIGN.items()
    for state, expected in zip(_COLUMNS, row)
] + [
    (tier, state, (_Q.SUPPRESSED, False, None))
    for tier in _DESIGN
    for state in (_S.VENDOR_NOT_AFFECTED, _S.SCANNER_FALSE_POSITIVE)
]


@pytest.mark.parametrize("tier, state, expected", _CELLS)
def test_every_cell_matches_the_design(tier, state, expected):
    assert tuple(matrix.lookup(tier, state)) == expected


def test_the_table_has_exactly_one_cell_per_tier_and_state():
    every = set(itertools.product(_T, _S))
    assert set(matrix.MATRIX) == every
    assert len(_CELLS) == len(every) == 30


def test_suppressed_and_deferred_cells_have_no_clock():
    for (tier, state), cell in matrix.MATRIX.items():
        if cell.queue in (_Q.SUPPRESSED, _Q.DEFERRED):
            assert cell.sla_hours is None, (tier, state)
        else:
            assert cell.sla_hours, (tier, state)


def test_remediation_key_groups_one_action_for_one_owner():
    key = matrix.remediation_key(
        "sysadmin-ops", "os_package", "openssl", "1.1.1k-12.el8"
    )
    assert key == "sysadmin-ops:os_package:openssl:1.1.1k-12.el8"
    assert matrix.remediation_key("unknown", "unknown", "CVE-2099-1", None) == (
        "unknown:unknown:cve-2099-1:none"
    )
    assert matrix.remediation_key("a", "unknown", "p", "RHEL 9") == (
        "a:unknown:p:rhel-9"
    )


def test_remediation_key_cannot_be_split_by_scanner_text():
    key = matrix.remediation_key(
        "team:x", "os:package", "pkg\n:evil name", "1:2"
    )
    assert key.count(":") == 3
    assert "\n" not in key and " " not in key
