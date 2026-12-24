"""Scores Patchtrain's routing on real scanner output (SB-D6).

The fixtures in `tests/fixtures/benchmark/` are trimmed Trivy, Grype and
OSV-Scanner reports of nine public, digest-pinned targets (SB-D1, SB-D2),
250 sampled findings labelled from vendor data (`labels.csv`, rubric in
`tests/LABELING.md`, spot-checked by the owner on 2026-12-13), synthetic
fleet rules, teams and exceptions (SB-D3), and the 2026-12-13 feed
snapshots trimmed to those findings (`feeds/`, built by
`tools/benchmark/trim_feeds.py`).

The test ingests every report, stores the feeds as snapshots, evaluates
offline at a fixed time, and compares each sampled finding's decision with
its label. There is no pass mark in the first round (SB-D6): the exact
counts are pinned, so any change shows in review, and the table is printed
(`pytest -s`). The scores say how well the rules route these findings, not
how well any scanner finds them.
"""

import collections
import csv
import datetime
import json
import pathlib

import pytest

from patchtrain.domain import enums
from patchtrain.feeds import debian
from patchtrain.feeds import debian_osv
from patchtrain.feeds import ubuntu
from patchtrain.feeds import ubuntu_vex
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import exceptions as exception_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import teams as team_service
from patchtrain.store import db
from patchtrain.store import snapshots

_HERE = pathlib.Path(__file__).parent / "fixtures" / "benchmark"
_UTC = datetime.timezone.utc
_INGESTED = datetime.datetime(2026, 12, 13, 6, 0, tzinfo=_UTC)
_NOW = datetime.datetime(2026, 12, 13, 12, 0, tzinfo=_UTC)
_ASSETS = {
    "dvwa": "image:vulnerables/web-dvwa:latest",
    "gitea": "repo:/benchmark/gitea",
    "juice-shop": "image:bkimminich/juice-shop:v15.0.0",
    "node14": "image:node:14-alpine",
    "nodegoat": "repo:/benchmark/nodegoat",
    "pygoat": "repo:/benchmark/pygoat",
    "python38": "image:python:3.8-slim-buster",
    "railsgoat": "repo:/benchmark/railsgoat",
    "ripgrep": "repo:/benchmark/ripgrep",
    "ubi8": "image:registry.access.redhat.com/ubi8/ubi:8.4",
    "ubuntu2004": "image:ubuntu:20.04",
    "webgoat": "image:webgoat/webgoat:v2023.8",
    "webgoat2023": "image:webgoat/webgoat:v2023.4",
}


def _store_vex_extract(con, directory, record, content, built_at):
    """Builds the VEX extract that `sync-feeds` builds beside the snapshot."""
    with pytest.MonkeyPatch.context() as patch:
        # The trimmed archive is far below the floor that tells a whole
        # download from a cut one; it is cut on purpose.
        patch.setattr(ubuntu_vex, "MIN_DOCUMENTS", 1)
        extract = ubuntu_vex.extract(content, ("focal", "jammy", "noble"))
    snapshots.write_extract(
        con,
        directory,
        record,
        extract,
        format_version=ubuntu_vex.EXTRACT_FORMAT,
        built_at=built_at,
    )


def _store_debian_osv_extract(con, directory, record, content, built_at):
    """Builds the OSV Debian extract that `sync-feeds` builds (V4-D70)."""
    with pytest.MonkeyPatch.context() as patch:
        # Trimmed to the benchmark's CVEs on purpose, below the floor.
        patch.setattr(debian_osv, "MIN_ADVISORIES", 1)
        extract = debian_osv.extract(content)
    snapshots.write_extract(
        con,
        directory,
        record,
        extract,
        format_version=debian_osv.EXTRACT_FORMAT,
        built_at=built_at,
    )


def _store_feeds(con, directory):
    """Stores the trimmed feeds as snapshots, as `sync-feeds` would."""
    for entry in json.loads((_HERE / "feeds" / "feeds.json").read_text()):
        content = (_HERE / "feeds" / entry["file"]).read_bytes()
        assert snapshots.sha256_hex(content) == entry["sha256"]
        name = pathlib.PurePosixPath(entry["file"]).name
        fetched = datetime.datetime.strptime(
            entry["fetched_at"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=_UTC)
        record, _ = snapshots.write_snapshot(
            con,
            directory,
            enums.FeedName(entry["feed"]),
            content,
            fetched_at=fetched,
            extension=name.split(".", 1)[1],
        )
        if record.feed_name == enums.FeedName.UBUNTU_VEX:
            _store_vex_extract(con, directory, record, content, fetched)
        if record.feed_name == enums.FeedName.OSV_DEBIAN:
            _store_debian_osv_extract(con, directory, record, content, fetched)
    for blob in sorted((_HERE / "feeds" / "redhat_csaf" / "files").iterdir()):
        snapshots.write_blob(
            directory,
            enums.FeedName.REDHAT_CSAF,
            blob.name.split(".", 1)[0],
            blob.read_bytes(),
        )


@pytest.fixture(name="doubled", scope="module")
def _doubled(evaluated):
    return evaluated[1]


@pytest.fixture(name="scored", scope="module")
def _scored(evaluated):
    assert len(evaluated[0]) == 250
    return evaluated[0]


@pytest.fixture(name="evaluated", scope="module")
def _evaluated(tmp_path_factory):
    """Ingests, evaluates, and pairs each label with its decision."""
    tmp = tmp_path_factory.mktemp("benchmark")
    con = db.connect(tmp / "vr.duckdb")
    directory = tmp / "vr.duckdb.snapshots"
    _store_feeds(con, directory)
    reports = sorted(
        p
        for p in _HERE.glob("*.json")
        if p.name
        not in ("sample.json", "exceptions.json", "upgrade_sample.json")
    )
    for minute, path in enumerate(reports):
        ingest_service.ingest_file(
            con, path, now=_INGESTED + datetime.timedelta(minutes=minute)
        )
    for item in json.loads((_HERE / "exceptions.json").read_text()):
        exception_service.add_exception(
            con,
            scope=enums.ScopeType(item["scope"]),
            target=item["target"],
            exception_type=enums.ExceptionType(item["type"]),
            reason=item["reason"],
            approved_by="benchmark",
            expires=None if item["type"] == "false_positive" else "2027-03-01",
            advisory=item["advisory"],
            now=_INGESTED,
        )
    with pytest.MonkeyPatch.context() as patch:
        # The trimmed Debian and Ubuntu files are far below the floors that
        # tell a whole download from a cut one; they are cut on purpose.
        patch.setattr(debian, "MIN_PACKAGES", 1)
        patch.setattr(ubuntu, "MIN_DEFINITIONS", 1)
        evaluate_service.evaluate(
            con,
            directory,
            now=_NOW,
            run_id="benchmark",
            fleet_rules_path=_HERE / "fleet_rules.yaml",
            loaded_teams=team_service.load(_HERE / "teams.yaml"),
        )
    decided = collections.defaultdict(list)
    upgrades = collections.defaultdict(set)
    for row in con.execute(
        "SELECT f.asset_id, f.advisory_id, f.package_name,"
        " f.installed_version, d.lifecycle_state, d.evaluated_owner,"
        " d.primary_queue, d.priority_tier, d.min_safe_version,"
        " d.upgrade_class, d.upgrade_warnings, d.upgrade_path"
        " FROM decisions d JOIN findings f USING (finding_id)"
        " WHERE d.run_id = 'benchmark'"
    ).fetchall():
        decided[row[:4]].append(row[4:8])
        upgrades[row[:4]].add(
            (row[8], row[9], tuple(row[10] or ()), row[11] or "[]")
        )
    con.close()
    sample = {
        r["id"]: r
        for r in json.loads((_HERE / "sample.json").read_text())["rows"]
    }
    with (_HERE / "labels.csv").open(encoding="utf-8", newline="") as f:
        labels = list(csv.DictReader(f))
    pairs, doubled = [], []
    for label in labels:
        row = sample[label["id"]]
        key = (
            _ASSETS[row["target"]],
            row["advisory"],
            row["package"],
            row["version"],
        )
        found = decided[key]
        if len(found) > 1:
            doubled.append(label["id"])
        # A doubled finding must get one decision on both copies.
        (decision,) = set(found)
        pairs.append((label, row, dict(zip(_FIELDS, decision))))
    return pairs, doubled, dict(upgrades)


_FIELDS = ("lifecycle", "owner", "queue", "tier")


def _counts(pairs, field):
    """Per label value: (labelled, decided, both) for one field."""
    out = collections.defaultdict(lambda: [0, 0, 0])
    for label, _, decision in pairs:
        want, got = label[field], decision[field]
        out[want][0] += 1
        out[got][1] += 1
        out[want][2] += want == got
    return {k: tuple(v) for k, v in sorted(out.items())}


def _table(pairs):
    lines = []
    for field in _FIELDS:
        agree = sum(l[field] == d[field] for l, _, d in pairs)
        lines.append(f"{field}: {agree}/{len(pairs)} agree")
        for value, (want, got, both) in _counts(pairs, field).items():
            precision = f"{both / got:.2f}" if got else "  - "
            recall = f"{both / want:.2f}" if want else "  - "
            lines.append(
                f"  {value:24} label {want:3}  decided {got:3}"
                f"  precision {precision}  recall {recall}"
            )
    return "\n".join(lines)


def test_every_sampled_finding_is_decided(doubled):
    # Before pointers joined them, four were stored twice, because scanners
    # list different version sets (S119, S127, S129, S134). A pointer now joins
    # each pair, so every sampled finding is one finding with one decision
    # (V2-D25).
    assert doubled == []


def test_owner_and_tier_agree_on_every_row(scored):
    print("\n" + _table(scored))
    for field in ("owner", "tier"):
        assert [l["id"] for l, _, d in scored if l[field] != d[field]] == []


def test_lifecycle_counts(scored):
    # Pinned on 2026-12-13 (round one, no pass mark: SB-D6). Re-scored on
    # 2026-12-23 with Debian 9 to 11, Ubuntu 20.04 and the past-support
    # target check: UNKNOWN went from 92 to 34. S196, S197 and
    # S200 were relabelled PATCH_AVAILABLE the same day (V4-D71: a fix only
    # in Ubuntu Pro counts; owner's answer of 2026-12-23). A Grype source
    # name with no version takes the package's version (V4-D73):
    # UNKNOWN went from 34 to 26, and all 8 rows moved to their label.
    assert _counts(scored, "lifecycle") == {
        "MAJOR_UPGRADE_REQUIRED": (55, 57, 54),
        "PATCH_AVAILABLE": (148, 139, 139),
        "UNKNOWN": (11, 26, 9),
        "UPSTREAM_UNPATCHED": (32, 28, 26),
        "VENDOR_NOT_AFFECTED": (4, 0, 0),
    }


def test_queue_counts(scored):
    assert _counts(scored, "queue") == {
        "COMPENSATING_CONTROL": (31, 28, 26),
        "MODERNIZATION": (55, 57, 54),
        "PATCH": (145, 136, 136),
        "SUPPRESSED": (6, 2, 2),
        "TRIAGE_REVIEW": (13, 27, 11),
    }


def test_definite_answers_are_almost_always_right(scored):
    # Where the engine commits to a state, it matches the label 219 of 224
    # times (211 of 216 before V4-D73, 157 of 158 before V4-D70 to V4-D72).
    # The misses:
    # - S204 (jammy) and S198 (20.04, its target noble): no status in
    #   Canonical's VEX data, so it cannot be told from "needed".
    #   S233, "needs-triage" on jammy, is UNKNOWN since `--ubuntu-vex`.
    # - S003, S008, S033 (Debian 9): the stretch fix the tracker's page
    #   shows is in no DSA or DLA record of OSV's file, so the target check
    #   gives MAJOR_UPGRADE_REQUIRED where a patch exists. The tracker's CVE
    #   list has that fix (V4-D76), but its data states no licence,
    #   so these trimmed feeds hold no copy of it. With the real file of
    #   2026-12-23 there are 230 definite answers and only S198 and S204
    #   are wrong.
    definite = [(l, d) for l, _, d in scored if d["lifecycle"] != "UNKNOWN"]
    wrong = sorted(
        l["id"] for l, d in definite if l["lifecycle"] != d["lifecycle"]
    )
    assert (len(definite), wrong) == (
        224,
        ["S003", "S008", "S033", "S198", "S204"],
    )


def test_misses_by_reason(scored):
    """Every lifecycle miss, grouped by why Patchtrain could not know."""
    misses = collections.Counter()
    for label, row, decision in scored:
        if label["lifecycle"] == decision["lifecycle"]:
            continue
        if row["ecosystem"] == "deb" and row["target"] in (
            "dvwa",
            "juice-shop",
            "python38",
            "ubuntu2004",
        ):
            misses["OS release not read"] += 1
        elif row["ecosystem"] == "apk":
            misses["Alpine past support"] += 1
        elif row["target"] == "webgoat" and row["ecosystem"] == "deb":
            misses["Ubuntu needs-triage"] += 1
        else:
            misses["other: " + label["id"]] += 1
    print("\n" + "\n".join(f"  {n:3}  {k}" for k, n in misses.most_common()))
    # On 2026-12-23 the 26 past-support OS misses (78 before V4-D70 and V4-D71)
    # are: 13 where the scanner gave no source package name (the tracker and
    # SecDB name source packages), 9 Debian 9 fixes in no DSA or DLA record, 2
    # php7.0 rows the target release does not ship, S198 of the test above, and
    # S192 (no `login` entry in 24.04). The 3 Alpine rows (4 before V4-D72)
    # have no origin name from the scanner either. V4-D73 then gave 8 of the
    # rows with no source a source name with the package's version: 5 Debian or
    # Ubuntu rows and the 3 Alpine.
    assert dict(misses) == {
        "OS release not read": 21,
        "Ubuntu needs-triage": 1,
    }


def test_rows_seen_by_several_scanners(scored):
    # Cross-scanner view: the rows two or three scanners reported, and how
    # often the decision on them matches the label.
    several = [(l, d) for l, r, d in scored if len(r["scanners"]) >= 2]
    agree = sum(l["lifecycle"] == d["lifecycle"] for l, d in several)
    print(f"\n  seen by 2+ scanners: {len(several)}, lifecycle agree {agree}")
    assert (len(several), agree) == (184, 173)  # 134 before V4-D70 to V4-D72
