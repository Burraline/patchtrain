"""`sync-feeds --redhat-mirror` when the mirror stops.

The KEV, EPSS and endoflife.date snapshots are stored before Red Hat is
contacted, so their result lines must be printed even when Red Hat fails. Fakes
only: no network, and every CVE ID is synthetic (`CVE-2099-*`).
"""

import datetime

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.services import feeds as feed_service

_NOW = datetime.datetime(2099, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
_runner = testing.CliRunner()
_ARCHIVE = feed_fakes.archive_for(["CVE-2099-20001", "CVE-2099-20002"])


@pytest.fixture(name="path")
def _path(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: _NOW)
    monkeypatch.setattr(
        feed_service,
        "default_downloader",
        lambda: feed_fakes.Downloader(_ARCHIVE),
    )
    return tmp_path / "vr.duckdb"


def _use(monkeypatch, fetcher):
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)


def _go(path, *args):
    return _runner.invoke(
        cli.app, ["--db", str(path), "sync-feeds", "--redhat-mirror", *args]
    )


def test_a_stopped_mirror_exits_1_and_still_prints_the_stored_feeds(
    path, monkeypatch
):
    good = feed_fakes.Fetcher(vex_cves=(), archive=_ARCHIVE)
    _use(monkeypatch, good)
    assert _go(path).exit_code == 0  # Seeded.
    bad = feed_fakes.Fetcher(vex_cves={"CVE-2099-30001"}, archive=_ARCHIVE)
    bad.overrides["changes.csv"] = (
        b'"2099/cve-2099-30001.json","2099-01-02T00:00:00+00:00"\n'
    )
    bad.overrides["cve-2099-30001.json"] = b"{bad"
    _use(monkeypatch, bad)
    result = _go(path)
    assert result.exit_code == 1
    lines = result.stdout.splitlines()
    assert [line.split(":")[0] for line in lines] == [
        "cisa_kev",
        "first_epss",
        "endoflife",
        "endoflife_nodejs",
        "endoflife_java_temurin",
        "endoflife_java_corretto",
        "endoflife_java_redhat",
        "endoflife_java_oracle",
        "endoflife_debian",
        "endoflife_ubuntu",
        "endoflife_alpine",
    ]  # The stored feeds; Red Hat's line is not printed.
    assert all(line.endswith("unchanged") for line in lines)
    assert result.stderr.splitlines()[-1] == (
        "error: redhat_csaf: CVE-2099-30001: VEX file failed validation"
        " (1 problems)"
    )
    assert "Finished in" not in result.stdout + result.stderr


def test_a_stop_after_good_files_says_they_are_kept(path, monkeypatch):
    good = feed_fakes.Fetcher(vex_cves=(), archive=_ARCHIVE)
    _use(monkeypatch, good)
    assert _go(path).exit_code == 0
    bad = feed_fakes.Fetcher(
        vex_cves={"CVE-2099-30001", "CVE-2099-30002"}, archive=_ARCHIVE
    )
    bad.overrides["changes.csv"] = (
        b'"2099/cve-2099-30001.json","2099-01-02T00:00:00+00:00"\n'
        b'"2099/cve-2099-30002.json","2099-01-03T00:00:00+00:00"\n'
    )
    bad.overrides["cve-2099-30002.json"] = b"{bad"
    _use(monkeypatch, bad)
    result = _go(path)
    assert result.exit_code == 1
    assert (
        len(result.stdout.splitlines()) == 11
    )  # KEV, EPSS, endoflife (RHEL, Node.js, four JDK and three OS lists).
    assert result.stderr.splitlines()[-1] == (
        "error: redhat_csaf: CVE-2099-30002: VEX file failed validation"
        " (1 problems). The files fetched before it are kept; run"
        " sync-feeds again to continue"
    )


def test_a_run_that_finishes_prints_every_feed(path, monkeypatch):
    _use(monkeypatch, feed_fakes.Fetcher(vex_cves=(), archive=_ARCHIVE))
    result = _go(path)
    assert result.exit_code == 0
    assert [line.split(":")[0] for line in result.stdout.splitlines()] == [
        "cisa_kev",
        "first_epss",
        "endoflife",
        "endoflife_nodejs",
        "endoflife_java_temurin",
        "endoflife_java_corretto",
        "endoflife_java_redhat",
        "endoflife_java_oracle",
        "endoflife_debian",
        "endoflife_ubuntu",
        "endoflife_alpine",
        "redhat_csaf",
        "amazon_al2",
        "amazon_al2023",
        "debian_tracker",
        "alpine_secdb",
        "ubuntu_focal",
        "ubuntu_jammy",
        "ubuntu_noble",
    ]
