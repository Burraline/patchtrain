"""Scores Patchtrain's upgrade paths on real findings (UP-D4, UP-D5).

The labels are `tests/fixtures/benchmark/upgrade_paths.csv`: one row per
release line a vulnerable package crosses on the way to its minimum safe
version, with the line's runtime and its documented breaking changes
(rubric in `tests/LABELING.md`, spot-checked by the owner on 2026-12-14).
The decisions come from the same offline run as the scanner benchmark
(`scanner_benchmark_test.py`).

Four things are scored, as the spec says (section 5):

1. the minimum safe version, exactly;
2. the path, as the exact list of lines crossed;
3. the runtime floor of each line, exactly;
4. the breaking changes, as recall per category.

There is no pass mark (UP-D4): the exact counts are pinned, so any change
shows in review, and the table is printed (`pytest -s`). Patchtrain today
gives one minimum safe version per finding (from OSV), one runtime
warning when that version needs a newer runtime than the installed one,
and the path of the package target (V4-D6): each crossed line, its
newest release and whether that release is still vulnerable. It reads no
changelog, so a line's runtime counts only for the line of the minimum
safe version, and the only category it can find is a runtime floor on
that line.

The path is scored only for the 29 rows two or more lines ahead (a path
is shown only then), as the exact list of lines; `newest` and
`still_vulnerable` are scored per labelled line. The labels follow the
minimum safe version and Patchtrain's path follows the package target, so
the 7 path misses (S122, S136, U003, U004, U008 to U010) are targets above
the first fix: a newer advisory, the Spring train moving together (V4-D8), or
Spring Boot raised to 4.0 to pair with that Framework 7.0 (V4-D40).

U013 to U035 (V4-D18) are Go, Ruby and Rust findings (gitea, railsgoat
and ripgrep), one row each, labelled from the registries' own data: only the
runtime floor, and `not read` for every other category. Both counts of a
Go row whose installed version is a pseudo-version stay unmatched: that
version is not among the proxy's listed versions, so its floor is unknown
(V4-D19).
"""

import collections
import csv
import json
import re

import pytest

from scanner_benchmark_test import _ASSETS  # pylint: disable=import-error
from scanner_benchmark_test import _HERE  # pylint: disable=import-error
from scanner_benchmark_test import (  # pylint: disable=import-error,unused-import
    _evaluated,
)

_CATEGORIES = (
    "runtime_floor",
    "removed_api",
    "changed_default",
    "dropped_platform",
    "new_dependency",
    "paired_framework",
)


def _floor(text):
    """The lowest runtime version a stated requirement allows, or None.

    Args:
        text: A requirement such as `>=3.8`, `20 || >=22` or `Java 17`.

    Returns:
        The version as a tuple of numbers, or None when none is stated.
    """
    lows = []
    for alternative in (text or "").split("||"):
        found = re.search(r"\d+(?:\.\d+)*", alternative)
        if found is None:
            return None
        lows.append(tuple(int(part) for part in found.group().split(".")))
    return min(lows) if lows else None


@pytest.fixture(name="paths", scope="module")
def _paths(evaluated):
    """Each upgrade-set package version: its label rows and its decision."""
    upgrades = evaluated[2]
    fixtures = json.loads((_HERE / "upgrade_sample.json").read_text())
    sample = {
        r["id"]: r
        for r in json.loads((_HERE / "sample.json").read_text())["rows"]
    }
    rows = {r["id"]: r for r in fixtures["rows"]}
    rows |= {i: sample[i] for i in fixtures["sampled"]}
    with (_HERE / "upgrade_paths.csv").open(encoding="utf-8") as handle:
        labels = collections.defaultdict(list)
        for label in csv.DictReader(handle):
            labels[label["id"]].append(label)
    out = {}
    for row_id, lines in labels.items():
        row = rows[row_id]
        key = (
            _ASSETS[row["target"]],
            row["advisory"],
            row["package"],
            row["version"],
        )
        # A doubled finding must get one decision on both copies.
        (decision,) = upgrades[key]
        out[row_id] = (lines, decision)
    assert len(out) == 52
    return out


def _engine_floor(decision):
    """The runtime floor the decision's warning names for its fix, or None."""
    for warning in decision[2]:
        if "->" in warning:
            return _floor(warning.split("->", 1)[1])
    return None


def _score(paths):
    """Counts per measure: (labelled, matched)."""
    counts = collections.Counter()
    recall = collections.Counter()
    for lines, decision in paths.values():
        counts["min_safe", "labelled"] += 1
        counts["min_safe", "matched"] += decision[0] == lines[0]["min_safe"]
        steps = {step[0]: step for step in json.loads(decision[3])}
        # A path is shown only for a target two or more lines away (V4-D6);
        # the one-line rows (U013 to U035) label the fix's own line only.
        if len(lines) >= 2:
            counts["path", "labelled"] += 1
            counts["path", "matched"] += list(steps) == [
                line["line"] for line in lines
            ]
        for line in lines if len(lines) >= 2 else ():
            step = steps.get(line["line"])
            counts["newest", "labelled"] += 1
            counts["newest", "matched"] += bool(step) and (
                step[1] == line["newest"]
            )
            counts["still_vulnerable", "labelled"] += 1
            counts["still_vulnerable", "matched"] += bool(step) and step[2] == {
                "true": "yes",
                "false": "no",
            }.get(line["still_vulnerable"], line["still_vulnerable"])
        last = lines[-1]
        for line in lines:
            counts["runtime", "labelled"] += 1
            stated = _engine_floor(decision) if line is last else None
            want = _floor(line["runtime"])
            counts["runtime", "matched"] += (
                stated is not None and stated == want
            )
            for category in line["breaks"].split(";"):
                if category not in _CATEGORIES:
                    continue
                recall[category, "labelled"] += 1
                found = (
                    category == "runtime_floor"
                    and line is last
                    and _engine_floor(decision) is not None
                )
                recall[category, "found"] += found
    return counts, recall


def test_upgrade_path_scores(paths):
    counts, recall = _score(paths)
    table = []
    for name in ("min_safe", "path", "newest", "still_vulnerable", "runtime"):
        matched, labelled = counts[name, "matched"], counts[name, "labelled"]
        table.append(f"{name}: {matched}/{labelled}")
    for category in _CATEGORIES:
        found, labelled = (
            recall[category, "found"],
            recall[category, "labelled"],
        )
        table.append(f"  breaks {category:17} found {found:3} of {labelled:3}")
    print("\n" + "\n".join(table))
    misses = sorted(
        row_id
        for row_id, (lines, decision) in paths.items()
        if decision[0] != lines[0]["min_safe"]
    )
    print("  min_safe misses:", " ".join(misses))
    for row_id in misses:
        lines, decision = paths[row_id]
        want = lines[0]["min_safe"]
        print(f"    {row_id} label {want} got {decision[0]}")
    assert dict(counts) == {
        ("min_safe", "labelled"): 52,
        ("min_safe", "matched"): 52,
        ("path", "labelled"): 29,
        ("path", "matched"): 22,
        ("newest", "labelled"): 144,
        ("newest", "matched"): 144,
        ("still_vulnerable", "labelled"): 144,
        ("still_vulnerable", "matched"): 136,
        ("runtime", "labelled"): 167,
        ("runtime", "matched"): 18,
    }
    # U001 (Guava) matches since the installed flavour is kept.
    assert not misses
    assert dict(recall) == {
        ("runtime_floor", "labelled"): 58,
        ("runtime_floor", "found"): 13,
        ("removed_api", "labelled"): 81,
        ("removed_api", "found"): 0,
        ("changed_default", "labelled"): 61,
        ("changed_default", "found"): 0,
        ("dropped_platform", "labelled"): 18,
        ("dropped_platform", "found"): 0,
        ("new_dependency", "labelled"): 1,
        ("new_dependency", "found"): 0,
        ("paired_framework", "labelled"): 29,
        ("paired_framework", "found"): 0,
    }
