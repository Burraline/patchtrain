"""A report finding's `fixed_version`, read from the stored rationale.

Synthetic data only.
"""

import uuid

import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.services import report

_S = enums.LifecycleState
_R = enums.LifecycleReason


def _row(rationale, ecosystem=enums.PackageEcosystem.RPM):
    return records.ReportRow(
        finding_id=uuid.UUID(int=1),
        priority_tier=enums.PriorityTier.ACT_SOON,
        priority_rule=6,
        advisory_id="CVE-2099-1",
        title=None,
        asset_id="host-1",
        package_key="openssl",
        kev=False,
        epss=None,
        cvss=None,
        rationale=rationale,
        package_ecosystem=ecosystem,
    )


def _stored(result, ecosystem=enums.PackageEcosystem.RPM):
    return _row(
        f"rule 6 -> ACT_SOON; tier ACT_SOON; {result.describe()}", ecosystem
    )


@pytest.mark.parametrize(
    "result, expected",
    [
        (
            lifecycle.Result(
                _S.PATCH_AVAILABLE,
                _R.FIX_AVAILABLE,
                fixed_version="1:3.0.7-27.el9",
            ),
            "1:3.0.7-27.el9",
        ),
        (
            lifecycle.Result(
                _S.SCANNER_FALSE_POSITIVE,
                _R.FIXED_INSTALLED,
                fixed_version="0:3.0.7-27.el9",
                assumed_epoch="0",
            ),
            "0:3.0.7-27.el9",
        ),
        (
            lifecycle.Result(
                _S.MAJOR_UPGRADE_REQUIRED,
                _R.UPGRADE_FIXED,
                upgrade_target="Debian 13",
            ),
            None,
        ),
        (lifecycle.Result(_S.UNKNOWN, _R.NO_TARGET), None),
    ],
    ids=["red hat fix", "fix installed", "upgrade only", "no fix"],
)
def test_the_fixed_version_is_the_vendors_fix(result, expected):
    assert report.fixed_version(_stored(result)) == expected


@pytest.mark.parametrize(
    "rationale",
    [
        "",
        "rule 6 -> ACT_SOON",
        "rule 6; lifecycle PATCH_AVAILABLE: made-up reason (fix 1.2)",
        f"rule 6; lifecycle PATCH_AVAILABLE: {_R.FIX_AVAILABLE.value} (fix )",
    ],
    ids=["empty", "no lifecycle", "unknown reason", "empty fix"],
)
def test_text_that_is_not_a_fix_note_gives_none(rationale):
    assert report.fixed_version(_row(rationale)) is None


def test_the_report_gives_the_field_beside_the_reason():
    row = _stored(
        lifecycle.Result(
            _S.PATCH_AVAILABLE, _R.FIX_AVAILABLE, fixed_version="2.36-9"
        )
    )

    assert report.lifecycle_reason(row) == (
        f"{_R.FIX_AVAILABLE.value} (fix 2.36-9)"
    )
    assert report.fixed_version(row) == "2.36-9"


def test_a_fix_only_ubuntu_pro_publishes_is_given():
    row = _stored(
        lifecycle.Result(
            _S.PATCH_AVAILABLE,
            _R.UBUNTU_FIX_IN_PRO,
            fixed_version="3.0.2-0ubuntu1.18+esm1",
        ),
        enums.PackageEcosystem.DEB,
    )

    assert report.fixed_version(row) == "3.0.2-0ubuntu1.18+esm1"


@pytest.mark.parametrize(
    "ecosystem",
    [e for e in enums.PackageEcosystem if e.value not in {"rpm", "deb", "apk"}]
    + [None],
)
def test_only_an_rpm_deb_or_apk_package_has_one(ecosystem):
    row = _stored(
        lifecycle.Result(
            _S.PATCH_AVAILABLE, _R.FIX_AVAILABLE, fixed_version="10.0.5.0"
        ),
        ecosystem,
    )

    assert report.fixed_version(row) is None


def test_a_composer_product_with_a_scanner_fix_has_none():
    row = _stored(
        lifecycle.Result(
            _S.PATCH_AVAILABLE, _R.SCANNER_FIX_AVAILABLE, fixed_version="7.4.5"
        ),
        enums.PackageEcosystem.PRODUCT,
    )

    assert report.lifecycle_reason(row).endswith("(fix 7.4.5)")
    assert report.fixed_version(row) is None
