"""Tests for RPM package string parsing."""

import pytest

from patchtrain.domain import nevra


@pytest.mark.parametrize(
    "text, epoch, version, release",
    [
        ("1.0-1", 0, "1.0", "1"),
        ("2:1.1.1k-9.el8_7", 2, "1.1.1k", "9.el8_7"),
        ("1.0", 0, "1.0", None),
        ("0:1.0", 0, "1.0", None),
        (" 3:4.5.6-7.el9 ", 3, "4.5.6", "7.el9"),
        # Only the last hyphen separates the release.
        ("1.0-rc-2", 0, "1.0-rc", "2"),
    ],
)
def test_parse_evr(text, epoch, version, release):
    assert nevra.parse_evr(text) == nevra.Evr(epoch, version, release)


@pytest.mark.parametrize("text", ["", "   ", "1:", "-1"])
def test_parse_evr_rejects_empty_versions(text):
    with pytest.raises(ValueError):
        nevra.parse_evr(text)


@pytest.mark.parametrize(
    "text, name, evr, arch",
    [
        (
            "openssl-libs-1:1.1.1k-9.el8_7.x86_64",
            "openssl-libs",
            "1:1.1.1k-9.el8_7",
            "x86_64",
        ),
        (
            "kernel-0:4.18.0-425.19.2.el8_7.src",
            "kernel",
            "0:4.18.0-425.19.2.el8_7",
            "src",
        ),
        (
            "python3-libs-3.6.8-51.el8.aarch64",
            "python3-libs",
            "3.6.8-51.el8",
            "aarch64",
        ),
        (
            "kernel-core-4.18.0-477.el8.noarch",
            "kernel-core",
            "4.18.0-477.el8",
            "noarch",
        ),
        (
            "jbcs-httpd24-openssl-1:1.1.1k-14.el8jbcs.x86_64",
            "jbcs-httpd24-openssl",
            "1:1.1.1k-14.el8jbcs",
            "x86_64",
        ),
    ],
)
def test_parse_nevra(text, name, evr, arch):
    result = nevra.parse_nevra(text)
    assert result.name == name
    assert result.evr == nevra.parse_evr(evr)
    assert result.arch == arch


@pytest.mark.parametrize(
    "text",
    [
        "",
        "openssl",
        "openssl-1.0-1",
        "openssl-1.0-1.unknownarch",
        "-1.0-1.x86_64",
        "x86_64",
    ],
)
def test_parse_nevra_rejects_non_nevras(text):
    with pytest.raises(ValueError):
        nevra.parse_nevra(text)


@pytest.mark.parametrize(
    "text, name, evr, arch",
    [
        ("kernel-4.18.0-477.el8", "kernel", "4.18.0-477.el8", ""),
        ("openssl-1.1.1k-9.el8.x86_64", "openssl", "1.1.1k-9.el8", "x86_64"),
        ("bind-32:9.11.36-8.el8", "bind", "32:9.11.36-8.el8", ""),
    ],
)
def test_parse_package_makes_arch_optional(text, name, evr, arch):
    result = nevra.parse_package(text)
    assert (result.name, result.arch) == (name, arch)
    assert result.evr == nevra.parse_evr(evr)


@pytest.mark.parametrize("text", ["", "openssl", "openssl-1.0", "-1.0-1"])
def test_parse_package_rejects_garbage(text):
    with pytest.raises(ValueError):
        nevra.parse_package(text)
