"""Selecting OS families with `--operating-system` (V2B-D27).

The end-to-end check over every family is in `v02b_acceptance_test.py`
(`test_an_unselected_os_family_is_unknown_and_still_ranked`).
"""

import datetime

import pytest
from typer import testing

from patchtrain import cli

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.policy import lifecycle
from patchtrain.services import errors
from patchtrain.services import feeds as feed_service

_OS = enums.OperatingSystem
_E = enums.PackageEcosystem
_TODAY = datetime.date(2099, 2, 1)
_runner = testing.CliRunner()


def _facts(ecosystem, branch):
    return lifecycle.Facts(
        ecosystem=ecosystem,
        cve_id="CVE-2099-0001",
        package="libfoo",
        arch="x86_64",
        installed="1.0-1",
        os=records.AssetOs(branch=branch),
    )


@pytest.mark.parametrize(
    "ecosystem, branch, family",
    [
        (_E.RPM, "rhel-8", _OS.RHEL),
        (_E.RPM, "rocky-9", _OS.RHEL),
        (_E.RPM, "alma-8", _OS.RHEL),
        (_E.RPM, "amazon-2023", _OS.AMAZON_LINUX),
        (_E.RPM, "amazon-2", _OS.AMAZON_LINUX),
        (_E.DEB, "debian-12", _OS.DEBIAN),
        (_E.DEB, "ubuntu-22.04", _OS.UBUNTU),
        (_E.APK, "alpine-3.20", _OS.ALPINE),
        # Not an OS-package finding, or the OS is not recognised: no family,
        # so the finding keeps its own reason.
        (_E.PYPI, "ubuntu-22.04", None),
        (_E.RPM, None, None),
        (_E.DEB, None, None),
        (_E.APK, "debian-12", None),
        (None, "rhel-8", None),
    ],
)
def test_each_finding_maps_to_the_family_whose_data_decides_it(
    ecosystem, branch, family
):
    assert lifecycle.operating_system(_facts(ecosystem, branch)) == family


def _classify(facts, enabled):
    return lifecycle.classify(
        facts, lifecycle.RedHat(), {}, _TODAY, enabled=enabled
    )


@pytest.mark.parametrize(
    "ecosystem, branch",
    [
        (_E.RPM, "rhel-8"),
        (_E.RPM, "amazon-2023"),
        (_E.DEB, "debian-12"),
        (_E.DEB, "ubuntu-24.04"),
        (_E.APK, "alpine-3.20"),
    ],
)
def test_a_family_left_out_is_unknown_with_the_decided_reason(
    ecosystem, branch
):
    facts = _facts(ecosystem, branch)
    family = lifecycle.operating_system(facts)
    result = _classify(facts, frozenset(set(_OS) - {family}))
    assert (result.state, result.reason) == (
        enums.LifecycleState.UNKNOWN,
        enums.LifecycleReason.OS_FAMILY_NOT_ENABLED,
    )
    assert result.reason.value == "OS family not enabled"
    # Selected, or no selection: the result is the one it always was.
    assert _classify(facts, frozenset({family})) == _classify(facts, None)


def test_a_language_package_is_not_changed_by_the_selection():
    facts = _facts(_E.PYPI, "ubuntu-22.04")
    assert _classify(facts, frozenset()) == _classify(facts, None)


# --- parsing the option -----------------------------------------------------


@pytest.mark.parametrize("values", [None, [], [""], [" ", ","]])
def test_no_name_means_every_family(values):
    assert feed_service.parse_operating_systems(values) is None


def test_names_repeat_or_come_comma_separated_in_any_case():
    assert feed_service.parse_operating_systems(
        ["RHEL, ubuntu", "debian", "rhel"]
    ) == frozenset({_OS.RHEL, _OS.UBUNTU, _OS.DEBIAN})


def test_an_unknown_name_is_refused_without_echoing_it():
    with pytest.raises(errors.UserError) as raised:
        feed_service.parse_operating_systems(["rhel", "plan9-secret"])
    assert str(raised.value) == (
        "unknown operating system; choose rhel, amazon-linux, debian,"
        " alpine, ubuntu"
    )


# --- sync-feeds --------------------------------------------------------------


@pytest.fixture(name="synced")
def _synced(monkeypatch):
    seen = {}

    def fake(con, directory, **kwargs):
        del con, directory
        seen.update(kwargs)
        return []

    monkeypatch.setattr(cli.feed_service, "sync_feeds", fake)
    monkeypatch.delenv("PATCHTRAIN_OPERATING_SYSTEMS", raising=False)
    return seen


def _sync(tmp_path, *args, env=None):
    return _runner.invoke(
        cli.app,
        [
            "--db",
            str(tmp_path / "vr.duckdb"),
            "sync-feeds",
            "--no-registry",
            *args,
        ],
        env=env,
    )


def _enabled(seen):
    return {
        name: seen[f"{name}_enabled"]
        for name in ("amazon", "debian", "alpine", "ubuntu")
    } | {"redhat_mirror": seen["redhat_mirror_enabled"]}


_ALL = {
    "amazon": True,
    "debian": True,
    "alpine": True,
    "ubuntu": True,
    "redhat_mirror": True,
}


def test_by_default_every_family_is_downloaded(tmp_path, synced):
    result = _sync(tmp_path, "--redhat-mirror")
    assert result.exit_code == 0, result.output
    assert _enabled(synced) == _ALL


def test_only_the_selected_families_are_downloaded(tmp_path, synced):
    result = _sync(
        tmp_path,
        "--redhat-mirror",
        "--operating-system",
        "rhel",
        "--operating-system",
        "ubuntu",
    )
    assert result.exit_code == 0, result.output
    assert _enabled(synced) == _ALL | {
        "amazon": False,
        "debian": False,
        "alpine": False,
    }
    assert "Downloading Ubuntu's OVAL data." in result.stderr
    assert "Amazon" not in result.stderr


def test_a_no_option_still_turns_a_selected_family_off(tmp_path, synced):
    result = _sync(
        tmp_path, "--operating-system", "debian,alpine", "--no-debian"
    )
    assert result.exit_code == 0, result.output
    assert _enabled(synced) == {
        "amazon": False,
        "debian": False,
        "alpine": True,
        "ubuntu": False,
        "redhat_mirror": False,
    }


def test_the_red_hat_mirror_is_ignored_without_rhel_and_says_so(
    tmp_path, synced
):
    result = _sync(
        tmp_path, "--redhat-mirror", "--operating-system", "amazon-linux"
    )
    assert result.exit_code == 0, result.output
    assert not synced["redhat_mirror_enabled"]
    assert "--redhat-mirror is ignored: rhel is not selected." in result.stderr
    assert "Mirroring Red Hat" not in result.stderr


def test_the_environment_variable_selects_and_the_option_wins(tmp_path, synced):
    env = {"PATCHTRAIN_OPERATING_SYSTEMS": "alpine ubuntu"}
    result = _sync(tmp_path, env=env)
    assert result.exit_code == 0, result.output
    assert _enabled(synced)["alpine"] and _enabled(synced)["ubuntu"]
    assert not _enabled(synced)["debian"]
    result = _sync(tmp_path, "--operating-system", "debian", env=env)
    assert result.exit_code == 0, result.output
    assert _enabled(synced)["debian"]
    assert not _enabled(synced)["alpine"]


def test_a_bad_name_stops_sync_feeds_before_any_download(tmp_path, synced):
    result = _sync(tmp_path, "--operating-system", "windows")
    assert result.exit_code == 2
    assert "unknown operating system; choose" in result.stderr
    assert "windows" not in result.stderr
    assert not synced


# --- evaluate and run --------------------------------------------------------


@pytest.mark.parametrize("command", ["evaluate", "run"])
def test_evaluate_and_run_refuse_a_bad_name(tmp_path, command):
    extra = [str(tmp_path / "missing.csv")] if command == "run" else []
    result = _runner.invoke(
        cli.app,
        [
            "--db",
            str(tmp_path / "vr.duckdb"),
            command,
            *extra,
            "--operating-system",
            "windows",
        ],
    )
    assert result.exit_code == 2
    assert "unknown operating system; choose" in result.stderr


def test_evaluate_passes_the_selection_on(tmp_path, monkeypatch):
    seen = {}

    def fake(*args, **kwargs):
        del args
        seen.update(kwargs)
        raise errors.UserError("stop here", code="FEED_SYNC_FAILED")

    monkeypatch.setattr(cli.evaluate_service, "evaluate", fake)
    result = _runner.invoke(
        cli.app,
        [
            "--db",
            str(tmp_path / "vr.duckdb"),
            "evaluate",
            "--operating-system",
            "rhel",
        ],
        env={"PATCHTRAIN_OPERATING_SYSTEMS": "ubuntu"},
    )
    assert result.exit_code == 1
    assert seen["operating_systems"] == frozenset({_OS.RHEL})
