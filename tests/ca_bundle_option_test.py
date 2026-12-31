"""`sync-feeds --ca-bundle` (V1B-D37).

The option reaches the fetchers through the service layer, not a module
global, so these tests record what the command passes on. No network is used.
"""

import datetime

import feed_fakes
import pytest
import typer.main
from typer import testing

from patchtrain import cli
from patchtrain.services import feeds as feed_service

_NOW = datetime.datetime(2099, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
_runner = testing.CliRunner()


@pytest.fixture(name="calls")
def _calls(monkeypatch):
    """Replaces the bundle factories with recorders that return the fakes."""
    monkeypatch.setattr(cli, "_now", lambda: _NOW)
    recorded = {"fetcher": [], "downloader": [], "gzip_fetcher": []}
    fetcher = feed_fakes.Fetcher()

    def bundle_fetcher(path):
        recorded["fetcher"].append(path)
        return fetcher

    def bundle_gzip_fetcher(path):
        recorded["gzip_fetcher"].append(path)
        return fetcher

    def bundle_downloader(path):
        recorded["downloader"].append(path)
        return feed_service.default_downloader()

    monkeypatch.setattr(feed_service, "bundle_fetcher", bundle_fetcher)
    monkeypatch.setattr(feed_service, "bundle_downloader", bundle_downloader)
    monkeypatch.setattr(
        feed_service, "bundle_gzip_fetcher", bundle_gzip_fetcher
    )
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fetcher)
    return recorded


def _go(tmp_path, *args, env=None):
    return _runner.invoke(
        cli.app,
        ["--db", str(tmp_path / "vr.duckdb"), *args],
        env=env,
        prog_name="patchtrain",
    )


def test_the_option_is_passed_to_both_fetchers(calls, tmp_path):
    bundle = tmp_path / "ca.pem"
    result = _go(tmp_path, "sync-feeds", "--ca-bundle", str(bundle))
    assert result.exit_code == 0, result.output
    assert calls["fetcher"] == [bundle]
    assert calls["downloader"] == [bundle]
    # The Debian file is asked for gzipped, through the same bundle.
    assert calls["gzip_fetcher"] == [bundle]


def test_the_environment_variable_is_the_same_option(calls, tmp_path):
    bundle = tmp_path / "ca.pem"
    result = _go(
        tmp_path, "sync-feeds", env={"PATCHTRAIN_CA_BUNDLE": str(bundle)}
    )
    assert result.exit_code == 0, result.output
    assert calls["fetcher"] == [bundle]


def test_without_the_option_the_defaults_are_used(calls, tmp_path):
    result = _go(tmp_path, "sync-feeds", env={"PATCHTRAIN_CA_BUNDLE": ""})
    assert result.exit_code == 0, result.output
    assert calls == {"fetcher": [], "downloader": [], "gzip_fetcher": []}


def test_an_unreadable_bundle_stops_the_run_and_hides_its_path(tmp_path):
    missing = tmp_path / "private-name" / "nope.pem"
    result = _go(tmp_path, "sync-feeds", "--ca-bundle", str(missing))
    assert result.exit_code == 1
    assert result.stderr.strip().splitlines()[-1] == (
        "error: cisa_kev: --ca-bundle (or PATCHTRAIN_CA_BUNDLE) is not a "
        "readable CA bundle file"
    )
    assert "private-name" not in result.stdout + result.stderr


def test_the_option_is_registered_with_its_variable():
    command = typer.main.get_command(cli.app).commands["sync-feeds"]
    (option,) = [p for p in command.params if "--ca-bundle" in p.opts]
    assert option.envvar == "PATCHTRAIN_CA_BUNDLE"
    assert option.default is None  # No bundle means the system store.


@pytest.mark.parametrize("value", ["", "   "])
def test_an_empty_option_is_refused_with_its_own_message(
    calls, tmp_path, value
):
    """An explicit empty option is a mistake, not a fall-back."""
    result = _go(
        tmp_path,
        "sync-feeds",
        "--ca-bundle",
        value,
        env={"PATCHTRAIN_CA_BUNDLE": str(tmp_path / "ca.pem")},
    )
    assert result.exit_code == 2
    assert result.stderr.strip().splitlines() == [
        "error: --ca-bundle is empty; give a CA bundle file, or leave the"
        " option out to use PATCHTRAIN_CA_BUNDLE or the system store",
        "hint: see patchtrain sync-feeds --help",
    ]
    assert calls == {"fetcher": [], "downloader": [], "gzip_fetcher": []}
    assert not (tmp_path / "vr.duckdb").exists()  # Stopped before any work.


@pytest.mark.parametrize(
    "value", [" /y/ca.pem ", "/y/ca.pem\t", "\u200b", "/y/c\u200ba.pem"]
)
def test_a_padded_option_is_refused_with_its_own_message(
    calls, tmp_path, value
):
    """A padded or zero-width value gets a message that says so,
    and the message does not print the value."""
    result = _go(tmp_path, "sync-feeds", "--ca-bundle", value)
    assert result.exit_code == 2
    assert result.stderr.strip().splitlines() == [
        "error: --ca-bundle starts or ends with a space, or has a character"
        " that does not print; check the file name",
        "hint: see patchtrain sync-feeds --help",
    ]
    assert calls == {"fetcher": [], "downloader": [], "gzip_fetcher": []}
    assert not (tmp_path / "vr.duckdb").exists()


def test_a_space_inside_the_option_is_kept(calls, tmp_path):
    """A space inside a file name is legitimate; only the ends are checked."""
    bundle = tmp_path / "my ca.pem"
    result = _go(tmp_path, "sync-feeds", "--ca-bundle", str(bundle))
    assert result.exit_code == 0, result.output
    assert calls["fetcher"] == [bundle]


def test_a_padded_variable_keeps_the_old_message(calls, tmp_path):
    """The check is for the typed option; the variable is unchanged."""
    result = _go(
        tmp_path,
        "sync-feeds",
        env={"PATCHTRAIN_CA_BUNDLE": str(tmp_path / "ca.pem") + " "},
    )
    assert result.exit_code == 0, result.output
    assert calls["fetcher"] == [tmp_path / "ca.pem "]


def test_an_empty_variable_is_ignored(calls, tmp_path):
    result = _go(tmp_path, "sync-feeds", env={"PATCHTRAIN_CA_BUNDLE": "  "})
    assert result.exit_code == 0, result.output
    assert calls == {"fetcher": [], "downloader": [], "gzip_fetcher": []}
