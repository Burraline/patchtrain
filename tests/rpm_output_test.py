"""Tests for the RPM plugin output extractor, using synthetic output."""

import pytest

from patchtrain.ingest import rpm_output


def _one(text):
    (package,) = rpm_output.extract(text)
    return package


def test_installed_and_should_be():
    package = _one(
        "Remote package installed : openssl-1.1.1k-9.el8.x86_64\n"
        "Should be                : openssl-1.1.1k-12.el8.x86_64\n"
    )
    assert package == rpm_output.RpmPackage(
        name="openssl",
        arch="x86_64",
        installed_version="1.1.1k-9.el8",
        fixed_version="1.1.1k-12.el8",
        package_slot="",
        is_running_kernel=False,
    )


def test_epoch_is_kept_and_zero_epoch_is_dropped():
    assert _one("Remote package installed : bind-32:9.11-8.el8").arch == ""
    assert (
        _one("Remote package installed : bind-32:9.11-8.el8").installed_version
        == "32:9.11-8.el8"
    )
    zero = _one("Remote package installed : bind-0:9.11-8.el8.noarch")
    assert zero.installed_version == "9.11-8.el8"


def test_multi_arch_packages_are_separate():
    packages = rpm_output.extract(
        "Remote package installed : glibc-2.28-225.el8.x86_64\n"
        "Should be                : glibc-2.28-226.el8.x86_64\n"
        "Remote package installed : glibc-2.28-225.el8.i686\n"
        "Should be                : glibc-2.28-226.el8.i686\n"
    )
    assert [(p.name, p.arch, p.fixed_version) for p in packages] == [
        ("glibc", "x86_64", "2.28-226.el8"),
        ("glibc", "i686", "2.28-226.el8"),
    ]


def test_each_kernel_gets_its_own_slot_and_running_one_is_marked():
    packages = rpm_output.extract(
        "Running kernel : 4.18.0-477.el8.x86_64\n"
        "Remote package installed : kernel-4.18.0-477.el8\n"
        "Should be                : kernel-4.18.0-513.el8\n"
        "Remote package installed : kernel-4.18.0-425.el8\n"
        "Should be                : kernel-4.18.0-513.el8\n"
    )
    assert [(p.package_slot, p.is_running_kernel) for p in packages] == [
        ("4.18.0-477.el8", True),
        ("4.18.0-425.el8", False),
    ]


def test_no_running_kernel_line_marks_nothing():
    package = _one("Remote package installed : kernel-core-4.18.0-1.el8")
    assert package.package_slot == "4.18.0-1.el8"
    assert not package.is_running_kernel


def test_non_kernel_package_never_gets_a_slot_or_running_flag():
    package = _one(
        "Running kernel : 1.0-1\nRemote package installed : foo-1.0-1.el8"
    )
    assert package.package_slot == ""
    assert not package.is_running_kernel


def test_installed_without_should_be_has_no_fixed_version():
    assert (
        _one("Remote package installed : foo-1.0-1.el8").fixed_version is None
    )


def test_should_be_for_a_different_package_is_ignored():
    package = _one(
        "Remote package installed : foo-1.0-1.el8\n"
        "Should be : bar-2.0-1.el8\n"
    )
    assert package.fixed_version is None


def test_should_be_before_any_installed_line_is_ignored():
    assert not rpm_output.extract("Should be : foo-2.0-1.el8")


def test_duplicate_package_is_kept_once():
    packages = rpm_output.extract(
        "Remote package installed : foo-1.0-1.el8.x86_64\n"
        "Remote package installed : foo-1.0-2.el8.x86_64\n"
    )
    assert [p.installed_version for p in packages] == ["1.0-1.el8"]


def test_matching_ignores_case_and_spacing():
    package = _one("  remote PACKAGE installed:foo-1.0-1.el8  ")
    assert package.name == "foo"


@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "nothing useful here",
        "Remote package installed : ",
        "Remote package installed : notapackage",
        "Remote package installed : -1.0-1.el8",
    ],
)
def test_unparseable_output_yields_no_packages(text):
    assert not rpm_output.extract(text)


@pytest.mark.parametrize(
    "text",
    [
        # Debian, dpkg name_version form.
        "Remote package installed : libssl1.1_1.1.1n-0+deb11u3\n"
        "Should be                : libssl1.1_1.1.1n-0+deb11u5\n",
        # Debian, name and version split by a space.
        "Remote package installed : openssl 1.1.1n-0+deb11u3\n"
        "Fixed package            : openssl 1.1.1n-0+deb11u5\n",
        # Ubuntu, name_version form.
        "Remote package installed : openssl_1.1.1f-1ubuntu2.16\n"
        "Should be                : openssl_1.1.1f-1ubuntu2.20\n",
        # Ubuntu, multiarch name with a colon.
        "Remote package installed : libssl1.1:amd64-1.1.1f-1ubuntu2.16\n",
        # Dash-joined dpkg strings, the case that parses as RPM without
        # the marker guard.
        "Remote package installed : openssl-1.1.1n-0+deb11u3\n"
        "Should be                : openssl-1.1.1n-0+deb11u5\n",
        "Remote package installed : openssl-1.1.1f-1ubuntu2.16\n"
        "Should be                : openssl-1.1.1f-1ubuntu2.20\n",
        "Remote package installed : "
        "linux-image-5.4.0-150-generic-5.4.0-150.167ubuntu1\n",
        # Tilde form (Debian point-release and security uploads) and a
        # bare `+debN` (V1B-D35 widened).
        "Remote package installed : openssl-1.1.1n-0~deb11u1\n",
        "Remote package installed : foo-1.2-3+deb11\n",
    ],
)
def test_debian_and_ubuntu_output_is_not_rpm(text):
    assert not rpm_output.extract(text)


def test_rpm_output_still_parses_beside_a_debian_line():
    package = _one(
        "Remote package installed : openssl-1.1.1n-0+deb11u3\n"
        "Remote package installed : openssl-1.1.1k-9.el8.x86_64\n"
    )
    assert (package.name, package.installed_version) == (
        "openssl",
        "1.1.1k-9.el8",
    )


@pytest.mark.parametrize(
    "line, name, release",
    [
        # A marker-like text in the NAME is not a marker.
        ("ubuntu1pkg-1.0-1.el8.x86_64", "ubuntu1pkg", "1.0-1.el8"),
        ("libfoo+deb11-1.0-1.el8.x86_64", "libfoo+deb11", "1.0-1.el8"),
        ("ubuntu2-tools-2.3-4.el9_2.noarch", "ubuntu2-tools", "2.3-4.el9_2"),
        # `+debug` and `~debug` releases are RPM: no digit follows `deb`.
        ("foo-1.0-1.el8_4+debug.x86_64", "foo", "1.0-1.el8_4+debug"),
        ("foo-1.0-1.el8_4~debug.x86_64", "foo", "1.0-1.el8_4~debug"),
        (
            "kernel-4.18.0-477.el8+debug.x86_64",
            "kernel",
            "4.18.0-477.el8+debug",
        ),
    ],
)
def test_a_name_with_marker_like_text_and_a_debug_release_are_rpm(
    line, name, release
):
    package = _one(f"Remote package installed : {line}\n")
    assert (package.name, package.installed_version) == (name, release)


@pytest.mark.parametrize(
    "line",
    [
        "openssl-1.1.1n-0~deb11u1",
        "foo-1.2-3+deb11",
        "pkg-1.0-1ubuntu2",
        "ubuntu1pkg-1.0-1ubuntu2.1",  # The name is clean, the release is not.
        "libfoo+deb11-1.0-1+deb12u1",
    ],
)
def test_a_marker_in_the_version_or_release_is_still_refused(line):
    assert not rpm_output.extract(f"Remote package installed : {line}\n")


@pytest.mark.parametrize(
    "name",
    [
        "kernel",
        "kernel-core",
        "kernel-devel",
        "kernel-modules",
        "kernel-modules-core",
        "kernel-modules-extra",
        "kernel-debug-core",
        "kernel-debug-modules",
        "kernel-rt-core",
        "kernel-64k-devel",
        "kernel-uki-virt-addons",  # RHEL 9 and 10.
        "kernel-debuginfo-common-x86_64",
        "kernel-rt-kvm",  # RHEL 8 realtime.
    ],
)
def test_every_multi_install_kernel_package_gets_a_slot(name):
    packages = rpm_output.extract(
        "Running kernel : 5.14.0-427.el9.x86_64\n"
        f"Remote package installed : {name}-5.14.0-427.el9\n"
        f"Remote package installed : {name}-5.14.0-362.el9\n"
    )
    assert [(p.package_slot, p.is_running_kernel) for p in packages] == [
        ("5.14.0-427.el9", True),
        ("5.14.0-362.el9", False),
    ]


@pytest.mark.parametrize(
    "name",
    [
        "kernel-headers",
        "kernel-tools",
        "kernel-tools-libs",
        "kernel-doc",
        "kernel-abi-stablelists",
        "kernel-srpm-macros",
        "kernel-rpm-macros",
        "kernelx",
        "kernel-core-extra",
    ],
)
def test_single_version_kernel_related_packages_get_no_slot(name):
    package = _one(
        "Running kernel : 5.14.0-427.el9.x86_64\n"
        f"Remote package installed : {name}-5.14.0-427.el9"
    )
    assert package.package_slot == ""
    assert not package.is_running_kernel


def test_the_slotted_set_is_exactly_the_documented_families():
    assert {"kernel", "kernel-core", "kernel-devel"} <= (
        rpm_output.SLOTTED_PACKAGES
    )
    # 7 variants x 11 parts, plus 7 names from RHEL 8 and debuginfo-common.
    assert len(rpm_output.SLOTTED_PACKAGES) == 84
    assert {
        "kernel-uki-virt-addons",
        "kernel-64k-uki-virt-addons",
        "kernel-debuginfo-common-x86_64",
        "kernel-debuginfo-common-aarch64",
        "kernel-debuginfo-common-ppc64le",
        "kernel-debuginfo-common-s390x",
        "kernel-rt-debuginfo-common-x86_64",
        "kernel-rt-kvm",
        "kernel-rt-debug-kvm",
    } <= rpm_output.SLOTTED_PACKAGES
    assert "kernel-uki-virt-modules" not in rpm_output.SLOTTED_PACKAGES
    assert all(n.startswith("kernel") for n in rpm_output.SLOTTED_PACKAGES)
    assert "kernel-headers" not in rpm_output.SLOTTED_PACKAGES
