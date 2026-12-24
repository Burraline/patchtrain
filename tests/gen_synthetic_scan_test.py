"""The synthetic scan generator (`tools/gen_synthetic_scan.py`)."""

import csv
import datetime
import importlib.util
import io
import pathlib
import re
import sys

import pytest

from patchtrain.ingest import nessus_xml
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_ROOT = pathlib.Path(__file__).parent.parent
_SAMPLES = pathlib.Path(__file__).parent / "fixtures" / "nessus"
_NOW = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)


def _load():
    spec = importlib.util.spec_from_file_location(
        "gen_synthetic_scan", _ROOT / "tools" / "gen_synthetic_scan.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["gen_synthetic_scan"] = module
    spec.loader.exec_module(module)
    return module


gen = _load()


def _text(fmt, **kwargs):
    stream = io.StringIO(newline="")
    options = {"hosts": 6, "findings_per_host": 8, "seed": 1}
    options.update(kwargs)
    summary = gen.generate(stream, output_format=fmt, **options)
    return stream.getvalue(), summary


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


# --- determinism -----------------------------------------------------------


@pytest.mark.parametrize("fmt", ["nessus", "csv"])
def test_one_seed_gives_the_same_bytes(fmt):
    first, one = _text(fmt, seed=7)
    second, two = _text(fmt, seed=7)
    assert first == second and one == two


@pytest.mark.parametrize("fmt", ["nessus", "csv"])
def test_another_seed_gives_another_file(fmt):
    assert _text(fmt, seed=1)[0] != _text(fmt, seed=2)[0]


def test_the_summary_size_is_the_byte_count():
    for fmt in ("nessus", "csv"):
        text, summary = _text(fmt)
        assert summary.size == len(text.encode("utf-8"))


def test_the_committed_samples_are_what_the_generator_writes():
    for fmt, name in (
        ("nessus", "synthetic_small.nessus"),
        ("csv", "synthetic_small.csv"),
    ):
        text, _ = _text(fmt)
        assert (_SAMPLES / name).read_bytes() == text.encode("utf-8"), name


# --- it parses, and the counts agree ---------------------------------------


@pytest.mark.parametrize("fmt", ["nessus", "csv"])
@pytest.mark.parametrize(
    "hosts, per_host, seed", [(1, 1, 1), (6, 8, 1), (40, 25, 3), (12, 60, 9)]
)
def test_ingest_stores_exactly_the_expected_findings(
    con, tmp_path, fmt, hosts, per_host, seed
):
    path = tmp_path / ("scan.nessus" if fmt == "nessus" else "scan.csv")
    with path.open("w", encoding="utf-8", newline="") as stream:
        summary = gen.generate(
            stream,
            hosts=hosts,
            findings_per_host=per_host,
            seed=seed,
            output_format=fmt,
        )
    result = ingest_service.ingest_file(con, path, now=_NOW)
    assert result.findings == summary.findings
    assert result.assets == hosts


def test_both_formats_hold_the_same_scan():
    xml, one = _text("nessus", seed=4, hosts=10, findings_per_host=12)
    csv_text, two = _text("csv", seed=4, hosts=10, findings_per_host=12)
    assert (one.hosts, one.items, one.findings) == (
        two.hosts,
        two.items,
        two.findings,
    )
    assert xml.count("<ReportItem ") == one.items
    rows = list(csv.reader(io.StringIO(csv_text, newline="")))
    assert len(rows) - 1 == one.items  # The header is the first row.


def test_the_small_sample_parses_cleanly_through_the_xml_reader():
    with (_SAMPLES / "synthetic_small.nessus").open("rb") as stream:
        parsed = nessus_xml.parse(stream, observed_at=_NOW)
    assert parsed.scan_policy_name == "Synthetic Credentialed Linux Audit"
    assert len(parsed.assets) == 6 and parsed.findings


# --- synthetic data only ---------------------------------------------------

_HOST = re.compile(r"host-\d{4}\.example\.test")
_DOC_IP = re.compile(r"(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}")


@pytest.mark.parametrize("fmt", ["nessus", "csv"])
def test_nothing_falls_outside_the_synthetic_ranges(fmt):
    text, _ = _text(fmt, hosts=80, findings_per_host=15, seed=5)
    for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        # A version such as 4.18.0 or 8.0p1 has fewer than four numbers.
        assert _DOC_IP.fullmatch(address), address
    for name in re.findall(r"host-\w+\.\S*?test", text):
        assert _HOST.fullmatch(name), name
    for cve in re.findall(r"CVE-\d{4}-\d+", text):
        assert cve.startswith("CVE-2099-"), cve
    for banned in ("@", "http://", "https://", "/home/", "/etc/", "\\"):
        assert banned not in text, banned
    assert "example.test" in text


def test_hosts_are_unique_even_when_addresses_wrap():
    text, summary = _text("nessus", hosts=800, findings_per_host=1)
    names = re.findall(r'<ReportHost name="([^"]+)"', text)
    assert len(names) == len(set(names)) == 800 == summary.hosts
    assert len(set(re.findall(r'"host-ip">([^<]+)<', text))) == 762


# --- realistic content -----------------------------------------------------


def test_a_larger_scan_has_each_kind_of_content():
    text, _ = _text("nessus", hosts=120, findings_per_host=24, seed=11)
    for needle in (
        "Red Hat Enterprise Linux release 8</tag>",  # No minor release.
        "Rocky Linux release 9.4",
        "AlmaLinux release 8.9",
        "Linux Kernel 4.18.0 on",
        "Credentialed checks : yes",
        "Credentialed checks : no",
        "Running kernel : ",
        "Remote package installed : openssl-1:",  # An epoch.
        ".aarch64",
        ".i686",
        "el8_9",
        "el9_4",
        "<cvss3_base_score>",
        "<cvss_base_score>",
        "Example informational item with a CVE",
        'pluginFamily="Rocky Linux Local Security Checks"',
    ):
        assert needle in text, needle
    names = re.findall(r'<ReportHost name="([^"]+)"', text)
    assert any(_DOC_IP.fullmatch(name) for name in names)  # IP-only hosts.
    hosts = text.split("<ReportHost ")[1:]
    assert any(
        'pluginID="19506"' not in host for host in hosts
    )  # No scan info.
    assert any("operating-system" not in host for host in hosts)


def test_cves_repeat_across_plugins_and_hosts():
    text, _ = _text("nessus", hosts=30, findings_per_host=20, seed=2)
    counts = {}
    for cve in re.findall(r"<cve>(CVE-2099-\d+)</cve>", text):
        counts[cve] = counts.get(cve, 0) + 1
    assert max(counts.values()) > 5


def test_items_with_no_cve_become_nessus_advisories(con, tmp_path):
    path = tmp_path / "scan.nessus"
    with path.open("w", encoding="utf-8", newline="") as stream:
        gen.generate(
            stream,
            hosts=30,
            findings_per_host=20,
            seed=2,
            output_format="nessus",
        )
    ingest_service.ingest_file(con, path, now=_NOW)
    assert (
        con.execute(
            "SELECT count(*) FROM findings WHERE advisory_id LIKE 'NESSUS-%'"
        ).fetchone()[0]
        > 0
    )
    assert (
        con.execute(
            "SELECT count(DISTINCT package_slot) FROM findings"
            " WHERE package_slot <> ''"
        ).fetchone()[0]
        > 1
    )  # Several installed kernels.


def test_every_distinct_os_string_resolves_or_is_left_unknown(con, tmp_path):
    path = tmp_path / "scan.nessus"
    with path.open("w", encoding="utf-8", newline="") as stream:
        gen.generate(
            stream,
            hosts=60,
            findings_per_host=6,
            seed=8,
            output_format="nessus",
        )
    ingest_service.ingest_file(con, path, now=_NOW)
    branches = {
        row[0]
        for row in con.execute(
            "SELECT os_major_branch FROM assets"
            " WHERE os_major_branch IS NOT NULL"
        ).fetchall()
    }
    assert branches <= {
        "rhel-8",
        "rhel-9",
        "rocky-8",
        "rocky-9",
        "alma-8",
        "alma-9",
    }
    assert len(branches) >= 4


# --- the command line ------------------------------------------------------


def test_the_command_writes_a_file_and_reports_the_counts(tmp_path, capsys):
    out = tmp_path / "scan.csv"
    code = gen.main(
        [
            str(out),
            "--hosts",
            "4",
            "--findings-per-host",
            "5",
            "--seed",
            "2",
            "--format",
            "csv",
        ]
    )
    assert code == 0 and out.stat().st_size > 0
    err = capsys.readouterr().err
    assert re.fullmatch(
        rf"{re.escape(str(out))}: 4 hosts, \d+ items, \d+ findings expected,"
        rf" {out.stat().st_size} bytes\n",
        err,
    )


@pytest.mark.parametrize(
    "args",
    [
        ["--hosts", "0"],
        ["--findings-per-host", "0"],
        ["--hosts", "-3"],
        ["--format", "yaml"],
        ["--hosts", "many"],
    ],
)
def test_a_bad_argument_is_refused_with_a_usage_error(tmp_path, args):
    with pytest.raises(SystemExit) as caught:
        gen.main([str(tmp_path / "x"), *args])
    assert caught.value.code == 2


def test_the_library_refuses_bad_sizes_and_formats():
    with pytest.raises(ValueError, match="at least 1"):
        gen.generate(
            io.StringIO(),
            hosts=0,
            findings_per_host=1,
            seed=1,
            output_format="csv",
        )
    with pytest.raises(ValueError, match="nessus or csv"):
        gen.generate(
            io.StringIO(),
            hosts=1,
            findings_per_host=1,
            seed=1,
            output_format="xml",
        )


def test_wrapped_addresses_still_give_one_asset_per_host(con, tmp_path):
    path = tmp_path / "scan.nessus"
    with path.open("w", encoding="utf-8", newline="") as stream:
        summary = gen.generate(
            stream,
            hosts=800,
            findings_per_host=1,
            seed=6,
            output_format="nessus",
        )
    result = ingest_service.ingest_file(con, path, now=_NOW)
    assert result.assets == 800
    assert result.findings == summary.findings


def test_every_host_name_is_unique_even_past_the_address_wrap():
    """Host names, including IP-only ones, never repeat (asset identity)."""
    text, summary = _text("nessus", hosts=3000, findings_per_host=1, seed=6)
    names = re.findall(r'<ReportHost name="([^"]+)"', text)
    assert len(names) == len(set(names)) == 3000 == summary.hosts
    assert any(_DOC_IP.fullmatch(name) for name in names)
