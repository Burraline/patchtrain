"""`sync-feeds --ubuntu-vex` (V4-D22).

Off by default. With it on the command says what it downloads and that nothing
of the user's is sent, before the request.
"""

import datetime

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.feeds import ubuntu_vex
from patchtrain.services import feeds as feed_service

_NOW = datetime.datetime(2099, 1, 15, tzinfo=datetime.timezone.utc)
_OFF = ["--no-debian", "--no-alpine", "--no-ubuntu", "--no-registry"]


@pytest.fixture(name="network", autouse=True)
def network_fixture(monkeypatch):
    monkeypatch.setattr(ubuntu_vex, "MIN_DOCUMENTS", 1)
    monkeypatch.setattr(cli, "_now", lambda: _NOW)
    network = feed_fakes.Fetcher()
    network.ubuntu_vex = feed_fakes.ubuntu_vex_archive(
        {"CVE-2099-0001": [("under_investigation", "jammy", "curl")]}
    )
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: network)
    return network


def _sync(tmp_path, *args, env=None):
    return testing.CliRunner().invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), "sync-feeds", *_OFF, *args],
        env=env,
    )


def test_it_is_off_by_default(tmp_path, network):
    result = _sync(tmp_path)
    assert result.exit_code == 0, result.output
    assert ubuntu_vex.URL not in network.urls
    assert "ubuntu_vex" not in result.output


def test_the_flag_downloads_it_and_says_so_first(tmp_path, network):
    result = _sync(tmp_path, "--ubuntu-vex")
    assert result.exit_code == 0, result.output
    assert ubuntu_vex.URL in network.urls
    assert "Ubuntu's VEX archive" in result.stderr
    assert "No package or CVE of yours is sent" in result.stderr
    assert "ubuntu_vex" in result.output


def test_the_environment_variable_turns_it_on(tmp_path, network):
    result = _sync(tmp_path, env={"PATCHTRAIN_UBUNTU_VEX": "1"})
    assert result.exit_code == 0, result.output
    assert ubuntu_vex.URL in network.urls


def test_no_flag_wins_over_the_environment(tmp_path, network):
    result = _sync(
        tmp_path, "--no-ubuntu-vex", env={"PATCHTRAIN_UBUNTU_VEX": "1"}
    )
    assert result.exit_code == 0, result.output
    assert ubuntu_vex.URL not in network.urls


def test_a_selection_without_ubuntu_leaves_it_out(tmp_path, network):
    result = _sync(
        tmp_path, "--ubuntu-vex", "--operating-system", "debian,alpine"
    )
    assert result.exit_code == 0, result.output
    assert ubuntu_vex.URL not in network.urls


def test_offline_asks_for_nothing(tmp_path, network):
    first = _sync(tmp_path, "--ubuntu-vex")
    assert first.exit_code == 0, first.output
    network.calls.clear()
    result = _sync(tmp_path, "--ubuntu-vex", "--offline")
    assert result.exit_code == 0, result.output
    assert not network.calls
