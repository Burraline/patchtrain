"""The benchmark sample draw (SB-D5 as amended 2026-12-13).

All findings here are synthetic.
"""

import csv
import json
import pathlib
import sys

sys.path.insert(
    0, str(pathlib.Path(__file__).parents[1] / "tools" / "benchmark")
)

import sample  # pylint: disable=wrong-import-position

from patchtrain.ingest import scanners  # pylint: disable=wrong-import-position


def _found(counts):
    """`counts`: (ecosystem, tools, how many) triples."""
    found = {}
    for ecosystem, tools, many in counts:
        for number in range(many):
            key = (
                "t",
                f"CVE-2099-{len(found):04d}",
                f"{ecosystem}-{number}",
                "1",
            )
            found[key] = sample.Finding(ecosystem, key[2], set(tools))
    return found


def test_each_ecosystem_and_scanner_gets_its_floor_then_the_rest_fills():
    found = _found(
        [
            ("deb", {"trivy", "grype"}, 500),
            ("apk", {"grype"}, 30),
            ("pypi", {"osv"}, 8),
        ]
    )
    drawn = sample.draw(
        found, seed=1, size=60, per_ecosystem=20, per_scanner=15
    )
    eco = [found[k].ecosystem for k in drawn]
    assert len(drawn) == 60
    assert eco.count("apk") >= 20
    # An ecosystem smaller than its floor gives every finding it has.
    assert eco.count("pypi") == 8
    assert drawn == sorted(set(drawn))


def test_a_scanner_below_its_floor_is_topped_up():
    found = _found([("deb", {"trivy"}, 200), ("npm", {"osv", "trivy"}, 40)])
    drawn = sample.draw(found, seed=2, size=30, per_ecosystem=5, per_scanner=25)
    assert sum(1 for k in drawn if "osv" in found[k].scanners) == 25
    assert len(drawn) == 30


def test_the_same_seed_draws_the_same_sample_and_another_seed_does_not():
    found = _found([("deb", {"trivy"}, 300)])
    first = sample.draw(found, seed=7, size=40, per_ecosystem=0, per_scanner=0)
    assert first == sample.draw(
        found, seed=7, size=40, per_ecosystem=0, per_scanner=0
    )
    assert first != sample.draw(
        found, seed=8, size=40, per_ecosystem=0, per_scanner=0
    )


def test_the_committed_sample_reads_back_from_the_committed_reports():
    # Each report holds its scanner's sampled findings plus the unlabelled
    # companions that keep version slots as the full report had them.
    fixtures = pathlib.Path(__file__).parent / "fixtures" / "benchmark"
    drawn = json.loads((fixtures / "sample.json").read_text(encoding="utf-8"))
    rows, extra = drawn["rows"], drawn["companions"]
    assert (len(rows), len(extra)) == (250, 93)
    # The upgrade-path set's Maven target (UP-D1) is chosen, not drawn.
    upgrade = json.loads(
        (fixtures / "upgrade_sample.json").read_text(encoding="utf-8")
    )["rows"]
    assert len(upgrade) == 35
    rows = rows + upgrade
    key = sample.trim._key  # pylint: disable=protected-access
    for tool, (parse, _) in sample.TOOLS.items():
        for path in sorted(fixtures.glob(f"*.{tool}.json")):
            target = path.name.split(".")[0]
            doc = json.loads(path.read_text(encoding="utf-8"))
            got = set(sample._findings(parse, doc))  # pylint: disable=protected-access
            want = {
                key(r["advisory"], r["package"], r["version"])
                for r in rows
                if r["target"] == target and tool in r["scanners"]
            } | {
                key(c["advisory"], c["package"], c["version"])
                for c in extra
                if (c["target"], c["tool"]) == (target, tool)
            }
            assert got == want, path.name


def test_a_slotted_package_keeps_one_finding_of_each_other_version():
    full = {
        ("CVE-2099-0001", "lib", "1.0"): {("lib", "", "1.0")},
        ("CVE-2099-0002", "lib", "2.0"): {("lib", "", "2.0")},
        ("CVE-2099-0003", "lib", "2.0"): {("lib", "", "2.0")},
        ("CVE-2099-0004", "solo", "1.0"): {("solo", "", "")},
    }
    keep = {("CVE-2099-0001", "lib", "1.0"), ("CVE-2099-0004", "solo", "1.0")}
    assert sample.companions(full, keep) == {("CVE-2099-0002", "lib", "2.0")}


def test_every_committed_report_is_detected_as_its_own_scanner():
    # A Grype report sorted by key starts with `descriptor`, which auto
    # detection does not take for Grype; `trim.dump` keeps `matches` first.
    fixtures = pathlib.Path(__file__).parent / "fixtures" / "benchmark"
    names = {"trivy": "trivy", "grype": "grype", "osv": "osv-scanner"}
    for path in sorted(fixtures.glob("*.*.json")):
        tool = path.name.split(".")[1]
        choice = scanners.choose(scanners.sniff(path), "auto", False)
        assert (choice.adapter.name, choice.how) == (names[tool], "detected")


_CATEGORIES = {
    "runtime_floor",
    "removed_api",
    "changed_default",
    "dropped_platform",
    "new_dependency",
    "paired_framework",
}


def test_the_upgrade_path_labels_cover_the_upgrade_set_line_by_line():
    # UP-D3: one row per crossed release line, in order, ending at the line
    # of the minimum safe version, which the newest release there clears.
    fixtures = pathlib.Path(__file__).parent / "fixtures" / "benchmark"
    with (fixtures / "upgrade_paths.csv").open(encoding="utf-8") as handle:
        paths = list(csv.DictReader(handle))
    upgrade = json.loads(
        (fixtures / "upgrade_sample.json").read_text(encoding="utf-8")
    )
    want = upgrade["sampled"] + [r["id"] for r in upgrade["rows"]]
    by_id = {}
    for row in paths:
        by_id.setdefault(row["id"], []).append(row)
    assert (len(paths), list(by_id)) == (167, want)
    for rows in by_id.values():
        lines = [tuple(int(p) for p in r["line"].split(".")) for r in rows]
        assert lines == sorted(set(lines)), rows[0]["id"]
        assert rows[-1]["still_vulnerable"] == "false", rows[0]["id"]
        assert {r["min_safe"] for r in rows} == {rows[0]["min_safe"]}
        for row in rows:
            assert row["still_vulnerable"] in {"true", "false", "unassessed"}
            assert row["source"].startswith("https://"), row
            breaks = row["breaks"]
            if breaks not in {"none documented", "not read"}:
                assert set(breaks.split(";")) <= _CATEGORIES, row
