"""Speed and memory of ingest on a large synthetic scan (V1B-D20).

Goals, not gates: a `.nessus` of about 50 MB
should ingest in under 30 s with under 300 MB of memory. A later speed
target that this test does check: under 8 s per 100,000 findings (measured at
3 s on 2026-11-28, from 12.8 s before the bulk insert took one parameter per
column). The always-on guard is `tests/bulk_test.py`, which checks that the
number of parameters does not grow with the number of rows. The file is
generated here and never committed. The test only runs when asked, because
it takes a while and the numbers depend on the machine:

    PATCHTRAIN_PERF=1 pytest tests/synthetic_scan_perf_test.py -s

It prints the measured numbers, which go into the change's description.
"""

import datetime
import importlib.util
import os
import pathlib
import subprocess
import sys
import time

import pytest

_ROOT = pathlib.Path(__file__).parent.parent
_NOW = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_RUN = os.environ.get("PATCHTRAIN_PERF") == "1"
_SECONDS_PER_100K_FINDINGS = 8

pytestmark = pytest.mark.skipif(
    not _RUN, reason="set PATCHTRAIN_PERF=1 to measure ingest speed and memory"
)

# Run in a child process, so the peak memory is the ingest's own and not the
# test runner's.
_CHILD = """
import datetime, resource, sys, time
from patchtrain.services import ingest
from patchtrain.store import db
path, database = sys.argv[1], sys.argv[2]
con = db.connect(database)
now = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
start = time.monotonic()
result = ingest.ingest_file(con, path, now=now, max_bytes=2**31)
elapsed = time.monotonic() - start
peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
if sys.platform != "darwin":
    peak *= 1024  # Linux reports kilobytes, macOS bytes.
print(f"{elapsed:.2f} {peak} {result.assets} {result.findings}")
"""


def _generate(path, hosts, per_host, fmt):
    spec = importlib.util.spec_from_file_location(
        "gen_synthetic_scan", _ROOT / "tools" / "gen_synthetic_scan.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["gen_synthetic_scan"] = module
    spec.loader.exec_module(module)
    start = time.monotonic()
    with path.open("w", encoding="utf-8", newline="") as stream:
        summary = module.generate(
            stream,
            hosts=hosts,
            findings_per_host=per_host,
            seed=42,
            output_format=fmt,
        )
    return summary, time.monotonic() - start


@pytest.mark.parametrize("fmt", ["nessus", "csv"])
def test_a_large_scan_ingests_within_the_goals(tmp_path, fmt):
    path = tmp_path / f"large.{fmt}"
    summary, made = _generate(path, 1100, 30, fmt)
    size_mb = summary.size / (1024 * 1024)
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            _CHILD,
            str(path),
            str(tmp_path / "vr.duckdb"),
        ],
        capture_output=True,
        text=True,
        check=True,
        cwd=_ROOT,
    )
    elapsed, peak, assets, findings = done.stdout.split()
    print(
        f"\nPERF {fmt}: {size_mb:.1f} MB, {summary.hosts} hosts,"
        f" {summary.items} items; generated in {made:.1f} s;"
        f" ingest {float(elapsed):.1f} s, peak {int(peak) / 1048576:.0f} MB,"
        f" {assets} assets, {findings} findings"
    )
    assert int(assets) == summary.hosts
    assert int(findings) == summary.findings
    per_100k = float(elapsed) / (int(findings) / 100_000)
    assert per_100k < _SECONDS_PER_100K_FINDINGS, (
        f"ingest took {per_100k:.1f} s per 100,000 findings; the target is"
        f" under {_SECONDS_PER_100K_FINDINGS} s"
    )
