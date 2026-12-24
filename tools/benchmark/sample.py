#!/usr/bin/env python3
"""Draws the scanner benchmark's sample and writes its fixtures.

SB-D5 (`docs/spec-rows.md`), as the owner amended it on
2026-12-13: a seeded random sample of about 250 distinct findings, at least
20 for each ecosystem that has that many, and every scanner's version of
each sampled finding is kept, so agreement between scanners is still
measured. SB-D5's floor of 50 findings for each scanner is kept as well.

A finding is distinct by target, advisory, package and installed version,
as the Patchtrain adapters read them (`trim._key`). The input is a folder of
reports already trimmed and stripped by `trim.py` (`<target>.<tool>.json`,
tool one of trivy, grype, osv). For each report the tool:

1. reads it with the Patchtrain adapter,
2. draws the sample (fixed seed, so a rerun draws the same rows),
3. trims the report again to the sampled findings and reads it back, and
   stops if the adapter does not read exactly the sampled findings that
   scanner reported, or stores one under another version slot than the
   full report gives it,
4. writes the trimmed report and `sample.json`, one row for each sampled
   finding, in a stable order, with the scanners that reported it.

Usage: sample.py TRIMMED_DIR OUT_DIR [--seed N] [--size N]
"""

import argparse
import collections
import dataclasses
import datetime
import io
import json
import pathlib
import random
import sys
from typing import Any, Callable

import trim

from patchtrain.domain import records
from patchtrain.ingest import grype as grype_adapter
from patchtrain.ingest import osv_scanner as osv_adapter
from patchtrain.ingest import trivy as trivy_adapter

_Parse = Callable[..., records.ParsedScan]
# Tool file suffix: (the adapter, the trimmer).
TOOLS: dict[str, tuple[_Parse, Callable[..., dict[str, Any]]]] = {
    "trivy": (trivy_adapter.parse, trim.trivy),
    "grype": (grype_adapter.parse, trim.grype),
    "osv": (osv_adapter.parse, trim.osv_scanner),
}
SEED = 20261213
SIZE = 250
PER_ECOSYSTEM = 20
PER_SCANNER = 50
_WHEN = datetime.datetime(2026, 12, 13, tzinfo=datetime.timezone.utc)

Key = tuple[str, str, str, str]
"""A distinct finding: target, then `trim._key` (advisory, package, version)."""


@dataclasses.dataclass
class Finding:
    """One distinct finding and the scanners that reported it.

    Attributes:
        ecosystem: The package ecosystem the first scanner (by name) gave.
        name: The package name as that scanner's adapter reads it.
        scanners: The tools that reported it.
    """

    ecosystem: str
    name: str
    scanners: set[str] = dataclasses.field(default_factory=set)


def _findings(parse: _Parse, doc: dict[str, Any]) -> dict[Any, tuple[str, str]]:
    """Maps each finding's `trim._key` to its ecosystem and package name."""
    stream = io.BytesIO(json.dumps(doc).encode("utf-8"))
    return {
        trim._key(  # pylint: disable=protected-access
            f.advisory_id, f.package_name or "", f.installed_version or ""
        ): (
            f.package_ecosystem.value if f.package_ecosystem else "none",
            f.package_name or "",
        )
        for f in parse(stream, observed_at=_WHEN).findings
    }


def _slots(
    parse: _Parse, doc: dict[str, Any]
) -> dict[Any, set[tuple[str, str, str]]]:
    """Maps each finding's `trim._key` to the name, arch and slot stored."""
    stream = io.BytesIO(json.dumps(doc).encode("utf-8"))
    slots: dict[Any, set[tuple[str, str, str]]] = collections.defaultdict(set)
    for f in parse(stream, observed_at=_WHEN).findings:
        key = trim._key(  # pylint: disable=protected-access
            f.advisory_id, f.package_name or "", f.installed_version or ""
        )
        slots[key].add((f.package_name or "", f.arch, f.package_slot))
    return slots


def companions(
    full: dict[Any, set[tuple[str, str, str]]], keep: set[Any]
) -> set[Any]:
    """Finds the unsampled findings a trimmed report needs to keep its slots.

    A version slot is set when a report lists more than one version of a
    package, so a trimmed report keeps one finding (the first by advisory)
    of every other version of each slotted package it keeps. These
    companions are not labelled or scored; `sample.json` lists them.

    Args:
        full: Every finding of the full report, as `_slots` gives it.
        keep: The sampled findings this report holds.

    Returns:
        The companion findings, not already in `keep`.
    """
    extra: set[Any] = set()
    for key in sorted(keep):
        if not any(slot for _, _, slot in full[key]):
            continue
        _, package, version = key
        versions: dict[str, Any] = {}
        for other in sorted(full):
            if other[1] == package and other[2] != version:
                versions.setdefault(other[2], other)
        extra.update(k for k in versions.values() if k not in keep)
    return extra


def draw(
    found: dict[Key, Finding],
    *,
    seed: int = SEED,
    size: int = SIZE,
    per_ecosystem: int = PER_ECOSYSTEM,
    per_scanner: int = PER_SCANNER,
) -> list[Key]:
    """Draws the sample.

    The findings are shuffled once with the seed. Each ecosystem then takes
    its first `per_ecosystem` (or all it has), each scanner is topped up to
    `per_scanner`, and the rest of the shuffled order fills up to `size`.

    Args:
        found: Every distinct finding.
        seed: The random seed.
        size: The sample size to fill up to.
        per_ecosystem: The floor for each ecosystem.
        per_scanner: The floor for each scanner.

    Returns:
        The sampled keys, sorted.
    """
    order = sorted(found)
    # A seeded draw must repeat, so this is not a secret: nosec B311.
    random.Random(seed).shuffle(order)  # nosec B311
    chosen: dict[Key, None] = {}

    def take(group: set[Key], count: int) -> None:
        have = len(group.intersection(chosen))
        for key in order:
            if have >= count:
                return
            if key not in chosen and key in group:
                chosen[key] = None
                have += 1

    for ecosystem in sorted({f.ecosystem for f in found.values()}):
        group = {k for k, f in found.items() if f.ecosystem == ecosystem}
        take(group, per_ecosystem)
    for scanner in sorted({s for f in found.values() for s in f.scanners}):
        take(
            {k for k, f in found.items() if scanner in f.scanners}, per_scanner
        )
    take(set(found), size)
    return sorted(chosen)


def main(argv: list[str]) -> int:
    """Draws the sample and writes the fixtures.

    Args:
        argv: The command-line arguments, without the program name.

    Returns:
        The exit status.
    """
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--size", type=int, default=SIZE)
    args = parser.parse_args(argv)
    reports: dict[tuple[str, str], dict[str, Any]] = {}
    found: dict[Key, Finding] = {}
    for path in sorted(args.source.glob("*.json")):
        target, _, tool = path.stem.rpartition(".")
        if tool not in TOOLS:
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        reports[(target, tool)] = doc
        for key, (ecosystem, name) in _findings(TOOLS[tool][0], doc).items():
            finding = found.setdefault((target, *key), Finding(ecosystem, name))
            finding.scanners.add(tool)
    sample = draw(found, seed=args.seed, size=args.size)
    by_target: dict[str, set[tuple[str, str, str]]] = collections.defaultdict(
        set
    )
    for target, *rest in sample:
        by_target[target].add((rest[0], rest[1], rest[2]))
    args.out.mkdir(parents=True, exist_ok=True)
    context: list[dict[str, str]] = []
    for (target, tool), doc in sorted(reports.items()):
        parse, trimmer = TOOLS[tool]
        full = _slots(parse, doc)
        expected = {
            key
            for key in by_target.get(target, set())
            if tool in found[(target, *key)].scanners
        }
        extra = companions(full, expected)
        context.extend(
            {
                "target": target,
                "tool": tool,
                "advisory": a,
                "package": p,
                "version": v,
            }
            for a, p, v in sorted(extra)
        )
        expected |= extra
        trimmed = trimmer(doc, None, target, expected)
        kept = _slots(parse, trimmed)
        got = set(kept)
        # A version slot depends on the other versions a report lists, so
        # trimming must not change one (design 4.1, V2-D2).
        moved = sum(1 for key in got if kept[key] != full[key])
        if moved:
            print(
                f"{target}.{tool}: trimming changed the slot of {moved}"
                " sampled findings",
                file=sys.stderr,
            )
            return 1
        if got != expected:
            print(
                f"{target}.{tool}: the trimmed report reads {len(got)}"
                f" findings, not the {len(expected)} sampled and companions",
                file=sys.stderr,
            )
            return 1
        if expected:
            (args.out / f"{target}.{tool}.json").write_text(
                trim.dump(trimmed),
                encoding="utf-8",
            )
    rows = [
        {
            "id": f"S{number:03d}",
            "target": target,
            "ecosystem": found[(target, a, p, v)].ecosystem,
            "advisory": a,
            "package": found[(target, a, p, v)].name,
            "version": v,
            "scanners": sorted(found[(target, a, p, v)].scanners),
        }
        for number, (target, a, p, v) in enumerate(sample, start=1)
    ]
    (args.out / "sample.json").write_text(
        json.dumps(
            {
                "seed": args.seed,
                "size": args.size,
                "rows": rows,
                "companions": context,
            },
            indent=1,
        )
        + "\n",
        encoding="utf-8",
    )
    counts = collections.Counter(row["ecosystem"] for row in rows)
    scanners = collections.Counter(s for row in rows for s in row["scanners"])
    shared = sum(1 for row in rows if len(row["scanners"]) > 1)
    print(
        f"{len(found)} distinct findings; sampled {len(rows)}."
        f" By ecosystem: {dict(sorted(counts.items()))}."
        f" By scanner: {dict(sorted(scanners.items()))}."
        f" Reported by 2 or more: {shared}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
