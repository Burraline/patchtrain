"""What counts as one change (V2-D24 (b)).

Synthetic keys and IDs only.
"""

import pytest

from patchtrain.policy import changes


def _decided(
    finding_id,
    key,
    *,
    asset="fqdn:host-001.example.test",
    package=None,
    source=None,
    application=None,
    own=False,
):
    return changes.Decided(
        finding_id,
        asset,
        key.split(":")[1].upper() if key.count(":") == 3 else "UNKNOWN",
        key,
        own,
        package,
        source,
        application,
    )


def test_binaries_of_one_source_package_are_one_change():
    found = changes.group(
        [
            _decided("f1", "ops:os_package:brotli:1.0.9-2", package="brotli"),
            _decided(
                "f2",
                "ops:os_package:libbrotli1:1.0.9-2",
                package="libbrotli1",
                source="brotli",
            ),
        ]
    )
    assert found == [["f1", "f2"]]


def test_a_different_fix_is_a_different_change():
    found = changes.group(
        [
            _decided("f1", "ops:os_package:brotli:1.0.9-2", package="brotli"),
            _decided("f2", "ops:os_package:brotli:1.1.0-1", package="brotli"),
        ]
    )
    assert found == [["f1"], ["f2"]]


def test_the_kernel_family_is_one_change():
    fix = "4.18.0-553.el8"
    found = changes.group(
        [
            _decided("f1", f"ops:os_package:kernel:{fix}", package="kernel"),
            _decided(
                "f2",
                f"ops:os_package:kernel-headers:{fix}",
                package="kernel-headers",
            ),
            _decided(
                "f3",
                f"ops:os_package:kernel-tools:{fix}",
                package="kernel-tools",
            ),
            _decided(
                "f4", f"ops:os_package:kernelshark:{fix}", package="kernelshark"
            ),
        ]
    )
    assert found == [["f1", "f2", "f3"], ["f4"]]


def test_one_image_is_one_rebuild_whatever_its_packages():
    image = "registry.example.test/team/app"
    found = changes.group(
        [
            _decided(
                "f1", "dev:container_image:openssl:3.0.13", application=image
            ),
            _decided("f2", "dev:container_image:zlib:1.3.1", application=image),
            _decided(
                "f3",
                "dev:container_image:zlib:1.3.1",
                application="registry.example.test/team/worker",
            ),
        ]
    )
    assert found == [["f1", "f2"], ["f3"]]


def test_an_image_with_no_application_name_is_its_own_rebuild():
    found = changes.group(
        [
            _decided("f1", "dev:container_image:zlib:1.3.1", asset="image:a"),
            _decided("f2", "dev:container_image:zlib:1.3.1", asset="image:b"),
        ]
    )
    assert found == [["f1"], ["f2"]]


def test_one_package_in_one_repository_is_one_bump():
    found = changes.group(
        [
            _decided(
                "f1",
                "dev:application_dependency:lodash:4.17.21",
                application="repo-a",
            ),
            _decided(
                "f2",
                "dev:application_dependency:lodash:4.17.22",
                application="repo-a",
            ),
            _decided(
                "f3",
                "dev:application_dependency:lodash:4.17.21",
                application="repo-b",
            ),
            _decided(
                "f4",
                "dev:application_dependency:axios:1.7.4",
                application="repo-a",
            ),
        ]
    )
    assert found == [["f1", "f2"], ["f3"], ["f4"]]


def test_owners_are_never_one_change():
    found = changes.group(
        [
            _decided("f1", "ops:os_package:brotli:1.0.9-2", package="brotli"),
            _decided("f2", "web:os_package:brotli:1.0.9-2", package="brotli"),
        ]
    )
    assert found == [["f1"], ["f2"]]


@pytest.mark.parametrize(
    "key",
    [
        "ops:installed_software:apache-tomcat:9.0.99",
        "ops:appliance:example-gw:7.2",
        "ops:package:1.0",  # stored before v0.2a
    ],
)
def test_other_domains_and_old_keys_count_as_the_action(key):
    found = changes.group([_decided("f1", key), _decided("f2", key)])
    assert found == [["f1", "f2"]]


def test_an_own_action_finding_is_its_own_change():
    key = "ops:installed_software:apache-tomcat:none"
    found = changes.group(
        [_decided("f1", key, own=True), _decided("f2", key, own=True)]
    )
    assert found == [["f1"], ["f2"]]
