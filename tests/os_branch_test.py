"""Tests for OS branch normalization."""

import pytest

from patchtrain.domain import enums
from patchtrain.ingest import os_branch


@pytest.mark.parametrize(
    "text, branch, derivative",
    [
        ("Red Hat Enterprise Linux 8", "rhel-8", False),
        ("Red Hat Enterprise Linux release 8", "rhel-8", False),
        (
            "Linux Kernel 4.18.0 on Red Hat Enterprise Linux release 8",
            "rhel-8",
            False,
        ),
        (
            "Red Hat Enterprise Linux Server release 7.9 (Maipo)",
            "rhel-7",
            False,
        ),
        ("Red Hat Enterprise Linux Workstation 9.2", "rhel-9", False),
        (
            "Linux Kernel 5.14.0-284.el9.x86_64 on Red Hat Enterprise Linux 9",
            "rhel-9",
            False,
        ),
        ("RED HAT ENTERPRISE LINUX 9", "rhel-9", False),
        ("Redhat Enterprise Linux 8", "rhel-8", False),
        ("Rocky Linux 9.2", "rocky-9", True),
        ("Linux Kernel 4.18.0 on Rocky Linux release 8.9", "rocky-8", True),
        ("RockyLinux 8", "rocky-8", True),
        ("AlmaLinux 9", "alma-9", True),
        ("Alma Linux release 8.8", "alma-8", True),
        (
            "Linux Kernel 5.14.0 on AlmaLinux release 9.3 (Shamrock)",
            "alma-9",
            True,
        ),
        # Only the first line counts.
        ("Rocky Linux 9.2\nRed Hat Enterprise Linux 8", "rocky-9", True),
    ],
)
def test_recognized_systems(text, branch, derivative):
    result = os_branch.normalize(text)
    assert result is not None
    assert result.branch == branch
    assert result.is_derivative_approx is derivative


@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "   ",
        "Microsoft Windows Server 2019 Standard",
        "CentOS Linux release 7.9.2009 (Core)",
        "Oracle Linux Server release 8.6",
        "Debian GNU/Linux 12",
        "SUSE Linux Enterprise Server 15",
        "Linux Kernel 4.18.0",
        # The name without a release number is not enough.
        "Red Hat Enterprise Linux",
        "Rocky Linux",
        # A mention that is not the OS name.
        "Fedora, similar to Red Hat Enterprise Linux but newer",
    ],
)
def test_unrecognized_systems_return_none(text):
    assert os_branch.normalize(text) is None


def test_family_and_major_are_exposed():
    result = os_branch.normalize("Rocky Linux 9.2")
    assert result.family == enums.OsFamily.ROCKY
    assert result.major == 9


# Synthetic text in the shapes Nessus writes for an Ubuntu host.
@pytest.mark.parametrize(
    "text, branch",
    [
        ("Ubuntu 22.04", "ubuntu-22.04"),
        ("Ubuntu 22.04.4 LTS", "ubuntu-22.04"),
        ("Ubuntu 24.04 LTS (Noble Numbat)", "ubuntu-24.04"),
        ("Linux Kernel 5.15.0-91-generic on Ubuntu 22.04", "ubuntu-22.04"),
        ("Linux Kernel 6.8.0-31-generic on Ubuntu 24.04.1", "ubuntu-24.04"),
        ("Linux Kernel 5.15.0 on Ubuntu Linux 22.04", "ubuntu-22.04"),
        ("UBUNTU 22.04", "ubuntu-22.04"),
        ("Ubuntu 20.04", "ubuntu-20.04"),
        ("Ubuntu 24.10", "ubuntu-24.10"),
        ("Ubuntu 22.04, kernel 5.15", "ubuntu-22.04"),
        ("Ubuntu 22.04 (Jammy Jellyfish)", "ubuntu-22.04"),
        # Only the month is checked, not whether the year has come yet.
        ("Ubuntu 99.04", "ubuntu-99.04"),
        # Only the first line counts.
        ("Ubuntu 22.04\nRocky Linux 9.2", "ubuntu-22.04"),
    ],
)
def test_ubuntu_text_gives_a_branch(text, branch):
    result = os_branch.normalize(text)
    assert result is not None
    assert result.branch == branch
    assert result.family == enums.OsFamily.UBUNTU
    assert result.is_derivative_approx is False
    assert result.major == int(branch.split("-")[1].split(".")[0])


@pytest.mark.parametrize(
    "text",
    [
        # The name without a release, or with a month other than 04 or 10.
        "Ubuntu",
        "Ubuntu Linux",
        "Ubuntu 22",
        "Ubuntu 22.05",
        "Ubuntu 2.04",
        "Ubuntu 22.045",
        "Ubuntu 22.04.123",
        "Ubuntu 22.04.1.2",
        "Ubuntu jammy",
        "Ubuntu 22.04x",
        # A release with a suffix is not that release.
        "Ubuntu 22.04-rc",
        "Ubuntu 22.04+dev",
        "Ubuntu 22.04~beta",
        "Ubuntu 22.04.4-rc1 LTS",
        # A line that also names a Red Hat family is not guessed at.
        "Red Hat Enterprise Linux release 9 on Ubuntu 22.04",
        "Ubuntu 22.04 (Rocky Linux 9 container host)",
        # A kernel version is not the release.
        "Linux Kernel 5.15.0-91-generic on Ubuntu",
        "Linux Kernel 22.04.0",
        # A mention that is not the OS name.
        "Linux Mint 21 (based on Ubuntu 22.04)",
        "xubuntu 22.04",
    ],
)
def test_unreadable_ubuntu_text_gives_no_branch(text):
    assert os_branch.normalize(text) is None
