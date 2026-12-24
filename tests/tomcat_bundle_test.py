"""Tests for weighing Tomcat advisories for the embed jars (V4-D79)."""

# pylint: disable=missing-function-docstring,protected-access

import types
import uuid

from patchtrain.domain import enums
from patchtrain.domain import osv_record
from patchtrain.domain import records
from patchtrain.feeds import registry
from patchtrain.policy import bundles
from patchtrain.services import evaluate

_MAVEN = enums.PackageEcosystem.MAVEN
_CORE = "org.apache.tomcat.embed:tomcat-embed-core"
_SOCKET = "org.apache.tomcat.embed:tomcat-embed-websocket"
_CATALINA = "org.apache.tomcat:tomcat-catalina"


def test_every_entry_is_a_valid_maven_name_with_a_source():
    assert set(bundles.BUNDLES) == {
        _CORE,
        "org.apache.tomcat.embed:tomcat-embed-el",
        "org.apache.tomcat.embed:tomcat-embed-jasper",
        _SOCKET,
    }
    for name, held in bundles.BUNDLES.items():
        assert registry.is_valid_name(_MAVEN, name)
        assert held and len(set(held)) == len(held) and name not in held
        assert all(registry.is_valid_name(_MAVEN, n) for n in held)
    assert "https://github.com/apache/tomcat" in bundles.BUNDLES_SOURCE
    assert "11.0.x" in bundles.BUNDLES_SOURCE


def test_the_core_jar_bundles_catalina_and_coyote_but_not_jasper():
    held = bundles.bundled(_CORE)

    assert _CATALINA in held
    assert "org.apache.tomcat:tomcat-coyote" in held
    assert "org.apache.tomcat:tomcat-coyote-ffm" in held
    assert "org.apache.tomcat:tomcat-jasper" not in held
    assert bundles.bundled(_CATALINA) == ()
    assert bundles.bundled("g:a") == ()


def _stored(name, ecosystem=_MAVEN):
    return records.StoredFinding(
        uuid.UUID(int=1),
        "scan-1",
        records.FindingRecord(
            asset_id="repo:example.test/app",
            advisory_id="CVE-2099-0401",
            cve_id="CVE-2099-0401",
            package_key=name,
            raw_plugin_id=None,
            title=None,
            cvss_score=None,
            package_name=name,
            installed_version="9.0.1",
            package_ecosystem=ecosystem,
        ),
    )


def test_the_run_reads_the_bundled_artifacts_of_its_embed_jars():
    stored = [_stored(_CORE), _stored("org.example:lib")]

    found = evaluate.run_bundles(stored)

    assert found == {_CORE: bundles.BUNDLES[_CORE]}
    names = evaluate.osv_packages(stored, found)[enums.FeedName.OSV_MAVEN]
    assert names == {_CORE, "org.example:lib", *bundles.BUNDLES[_CORE]}
    assert evaluate.osv_packages(stored)[enums.FeedName.OSV_MAVEN] == {
        _CORE,
        "org.example:lib",
    }


def test_an_npm_package_of_the_same_name_reads_no_bundle():
    stored = [_stored(_CORE, enums.PackageEcosystem.NPM)]

    assert not evaluate.run_bundles(stored)


def _advisory(osv_id, *names):
    return osv_record.Advisory(
        osv_id,
        ("CVE-2099-0401",),
        "2099-01-01T00:00:00Z",
        False,
        tuple(
            osv_record.Affected(
                name,
                (
                    osv_record.Range(
                        "ECOSYSTEM",
                        (("introduced", "9.0.0"), ("fixed", "9.0.5")),
                    ),
                ),
                (),
            )
            for name in names
        ),
    )


def _feeds(by_package, held=None):
    return types.SimpleNamespace(
        osv={enums.FeedName.OSV_MAVEN: (None, by_package)},
        registry={},
        installed={},
        bundles=held or {},
    )


def test_a_catalina_advisory_is_weighed_for_the_core_jar():
    advisory = _advisory(
        "GHSA-2099-0001", _CATALINA, "org.apache.tomcat:tomcat"
    )
    feeds = _feeds({_CATALINA: (advisory,)}, {_CORE: bundles.BUNDLES[_CORE]})

    found = evaluate._osv_advisories(_stored(_CORE).finding, feeds)

    assert [a.osv_id for a in found.advisories] == ["GHSA-2099-0001"]
    assert found.advisories[0].ranges[0].events == (
        ("introduced", "9.0.0"),
        ("fixed", "9.0.5"),
    )


def test_an_advisory_listed_twice_is_read_once_with_each_entry():
    advisory = _advisory("GHSA-2099-0002", _CORE, _CATALINA)
    feeds = _feeds(
        {_CORE: (advisory,), _CATALINA: (advisory,)},
        {_CORE: bundles.BUNDLES[_CORE]},
    )

    found = evaluate._osv_advisories(_stored(_CORE).finding, feeds)

    assert [a.osv_id for a in found.advisories] == ["GHSA-2099-0002"] * 2


def test_without_a_bundle_entry_only_the_jars_own_advisories_count():
    advisory = _advisory("GHSA-2099-0003", _CATALINA)
    feeds = _feeds({_CATALINA: (advisory,)})

    found = evaluate._osv_advisories(_stored(_CORE).finding, feeds)

    assert not found.advisories
