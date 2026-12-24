"""Upgrade-ceiling accuracy against labelled real upgrades.

The rules in `policy.ceiling` class an upgrade from version numbers alone.
This scores them against `tests/fixtures/upgrades/labelled_upgrades.csv`:
real upgrades of popular public packages, each labelled "broke" or
"not_broke" from the target release's own notes (rubric:
`tests/LABELING.md`). The headline is the precision of `SAME_BRANCH`, the
share of "safe" labels on upgrades that did not break, because a safe label
on a breaking upgrade is the error that matters (owner, 2026-12-11).

Each score is given twice: for the class alone, and for "quiet"
`SAME_BRANCH`, a same-branch class with no warning beside it (spec
upgrade-evidence UE-D4, UE-D6). The runtime requirements in the set were
read from the public PyPI and npm registries on 2026-12-12 (`-` where they
were not recorded, `none` where the registry states none).

The set was chosen to include known same-major breaks, so the numbers show
that misses happen and of what kind; they are not a fleet-wide rate.
"""

import collections
import csv
import pathlib

import pytest

from patchtrain.domain import enums
from patchtrain.policy import ceiling
from patchtrain.policy import upgrade_warnings

_SET = (
    pathlib.Path(__file__).parent
    / "fixtures"
    / "upgrades"
    / "labelled_upgrades.csv"
)
_ECOSYSTEMS = {
    "pypi": enums.PackageEcosystem.PYPI,
    "npm": enums.PackageEcosystem.NPM,
    "maven": enums.PackageEcosystem.MAVEN,
}
_U = enums.UpgradeClass


def _rows():
    with _SET.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _runtime(row):
    """The registry's runtime requirements as the set records them."""
    if row["from_runtime"] == "-":
        return None
    return {
        version: text
        for version, text in (
            (row["from"], row["from_runtime"]),
            (row["to"], row["to_runtime"]),
        )
        if text != "none"
    }


def _found(row):
    """The ceiling the rules give, with both versions published."""
    published = ceiling.Published(
        (row["from"], row["to"]), frozenset(), "labelled-set", _runtime(row)
    )
    return ceiling.compute(
        _ECOSYSTEMS[row["ecosystem"]], row["from"], row["to"], published
    )


def _class(row):
    return _found(row).upgrade_class


def _quiet_class(row, listed=False):
    """The class, with a warned `SAME_BRANCH` counted as flagged.

    Args:
        row: A row of the set.
        listed: Also count the shipped list (UE-D2), as `evaluate` does.
    """
    found = _found(row)
    warned = found.warnings or (
        listed
        and upgrade_warnings.listed_reason(
            _ECOSYSTEMS[row["ecosystem"]], row["package"]
        )
    )
    if found.upgrade_class == _U.SAME_BRANCH and warned:
        return _U.POTENTIALLY_BREAKING
    return found.upgrade_class


def _with_list(row):
    return _quiet_class(row, listed=True)


def _score(rows, classify=_class):
    counts = collections.Counter((classify(r), r["label"]) for r in rows)
    safe = (
        counts[(_U.SAME_BRANCH, "broke")]
        + counts[(_U.SAME_BRANCH, "not_broke")]
    )
    broke = sum(n for (_, label), n in counts.items() if label == "broke")
    flagged = sum(
        n
        for (kind, label), n in counts.items()
        if label == "broke"
        and kind in (_U.POTENTIALLY_BREAKING, _U.MAJOR_BREAKING)
    )
    return {
        "rows": len(rows),
        "drop_in_safe": safe,
        "safe_and_broke": counts[(_U.SAME_BRANCH, "broke")],
        "precision": round(counts[(_U.SAME_BRANCH, "not_broke")] / safe, 3),
        "broke": broke,
        "recall": round(flagged / broke, 3),
        "unknown": sum(n for (k, _), n in counts.items() if k == _U.UNKNOWN),
    }


def test_every_row_is_well_formed():
    rows = _rows()
    keys = [(r["ecosystem"], r["package"], r["from"], r["to"]) for r in rows]
    assert len(keys) == len(set(keys))
    for row in rows:
        assert row["ecosystem"] in _ECOSYSTEMS
        assert row["source"].startswith("https://")
        assert (row["label"], row["kind"] == "none") in {
            ("broke", False),
            ("not_broke", True),
        }
        assert row["kind"] in {"api", "behaviour", "runtime", "none"}
        recorded = (row["from_runtime"] == "-", row["to_runtime"] == "-")
        assert recorded in {(True, True), (False, False)}
        assert row["from_runtime"] == "-" or row["ecosystem"] != "maven"


def test_the_score_of_the_version_number_rules():
    assert _score(_rows()) == {
        "rows": 44,
        "drop_in_safe": 25,
        "safe_and_broke": 13,
        "precision": 0.48,
        "broke": 32,
        "recall": 0.594,
        "unknown": 0,
    }


def test_the_score_without_upgrades_that_only_drop_a_runtime():
    rows = [r for r in _rows() if r["kind"] != "runtime"]
    assert _score(rows) == {
        "rows": 39,
        "drop_in_safe": 23,
        "safe_and_broke": 11,
        "precision": 0.522,
        "broke": 27,
        "recall": 0.593,
        "unknown": 0,
    }


def test_the_score_of_quiet_same_branch_with_runtime_warnings():
    """UE-D1 alone: 7 of the 13 misses now carry a warning, and no upgrade
    that did not break does."""
    assert _score(_rows(), _quiet_class) == {
        "rows": 44,
        "drop_in_safe": 18,
        "safe_and_broke": 6,
        "precision": 0.667,
        "broke": 32,
        "recall": 0.812,
        "unknown": 0,
    }
    rows = [r for r in _rows() if r["kind"] != "runtime"]
    assert _score(rows, _quiet_class) == {
        "rows": 39,
        "drop_in_safe": 17,
        "safe_and_broke": 5,
        "precision": 0.706,
        "broke": 27,
        "recall": 0.815,
        "unknown": 0,
    }


def test_the_score_with_runtime_warnings_and_the_shipped_list():
    """UE-D6: runtime warnings and the shipped list together reach 0.75,
    and still warn no upgrade that did not break."""
    assert _score(_rows(), _with_list) == {
        "rows": 44,
        "drop_in_safe": 16,
        "safe_and_broke": 4,
        "precision": 0.75,
        "broke": 32,
        "recall": 0.875,
        "unknown": 0,
    }
    rows = [r for r in _rows() if r["kind"] != "runtime"]
    assert _score(rows, _with_list) == {
        "rows": 39,
        "drop_in_safe": 15,
        "safe_and_broke": 3,
        "precision": 0.8,
        "broke": 27,
        "recall": 0.889,
        "unknown": 0,
    }
    missed = sorted(
        r["package"]
        for r in _rows()
        if _with_list(r) == _U.SAME_BRANCH and r["label"] == "broke"
    )
    assert missed == [
        "com.fasterxml.jackson.core:jackson-core",
        "com.google.code.gson:gson",
        "junit:junit",
        "org.apache.logging.log4j:log4j-core",
    ]


def test_the_warnings_name_the_requirement_that_rose():
    warned = {
        (r["package"], r["to"]): _found(r).warnings
        for r in _rows()
        if _found(r).warnings
    }
    assert warned == {
        ("markupsafe", "2.1.0"): ("requires-python >=3.6 -> >=3.7",),
        ("itsdangerous", "2.1.0"): ("requires-python >=3.6 -> >=3.7",),
        ("werkzeug", "2.1.0"): ("requires-python >=3.6 -> >=3.7",),
        ("jinja2", "3.1.0"): ("requires-python >=3.6 -> >=3.7",),
        ("flask", "2.3.0"): ("requires-python >=3.7 -> >=3.8",),
        ("click", "8.1.0"): ("requires-python >=3.6 -> >=3.7",),
        ("typescript", "5.1.3"): ("engines.node >=12.20 -> >=14.17",),
    }


@pytest.mark.parametrize(
    "package, upgrade",
    [
        ("markupsafe", "2.0.1>2.1.0"),
        ("itsdangerous", "2.0.1>2.1.0"),
        ("werkzeug", "2.0.3>2.1.0"),
        ("jinja2", "3.0.3>3.1.0"),
        ("flask", "2.2.5>2.3.0"),
        ("click", "8.0.4>8.1.0"),
        ("numpy", "1.23.5>1.24.0"),
        ("typescript", "4.7.4>4.8.2"),
        ("com.fasterxml.jackson.core:jackson-core", "2.14.2>2.15.0"),
        ("org.apache.logging.log4j:log4j-core", "2.17.0>2.17.1"),
        ("junit:junit", "4.12>4.13"),
    ],
)
def test_the_misses_that_break_callers_are_labelled_safe(package, upgrade):
    """The same-major API or behaviour breaks in the set, by name.

    Most are a minor release that removes previously deprecated code
    (Pallets, NumPy), a project that does not follow SemVer (TypeScript),
    or a new default that rejects input (Jackson limits, Log4j JNDI).
    """
    start, end = upgrade.split(">")
    row = next(
        r
        for r in _rows()
        if (r["package"], r["from"], r["to"]) == (package, start, end)
    )
    assert (_class(row), row["label"], row["kind"] != "runtime") == (
        _U.SAME_BRANCH,
        "broke",
        True,
    )
