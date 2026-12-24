"""Tests for domain records, identity resolution, and tier ranking."""

import datetime
import uuid

import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import ranking
from patchtrain.domain import records

_NOW = datetime.datetime(2026, 11, 24, 8, 15, tzinfo=datetime.timezone.utc)
_C = enums.IdentityConfidence


@pytest.mark.parametrize(
    "kwargs, asset_id, confidence",
    [
        (dict(agent_id=" a-1 ", fqdn="x.example.test"), "agent:a-1", _C.HIGH),
        (
            dict(fqdn=" Host-001.Example.TEST. ", ip_address="192.0.2.5"),
            "fqdn:host-001.example.test",
            _C.HIGH,
        ),
        (
            dict(hostname="Host-001", ip_address="192.0.2.77"),
            "host:host-001@192.0.2.0/24",
            _C.MEDIUM,
        ),
        (dict(ip_address="192.0.2.77"), "ip:192.0.2.77", _C.LOW),
        # IPv6 skips the hostname rule.
        (
            dict(hostname="h", ip_address="2001:DB8::1"),
            "ip:2001:db8::1",
            _C.LOW,
        ),
        # Blank values count as absent.
        (
            dict(agent_id=" ", fqdn="", ip_address="192.0.2.9"),
            "ip:192.0.2.9",
            _C.LOW,
        ),
        # A hostname with no usable address cannot use rule 3.
        (dict(hostname="h", ip_address="not-an-ip", fqdn=None), None, None),
    ],
)
def test_resolve_asset_identity(kwargs, asset_id, confidence):
    if asset_id is None:
        with pytest.raises(ValueError):
            identity.resolve_asset_identity(**kwargs)
        return
    result = identity.resolve_asset_identity(**kwargs)
    assert (result.asset_id, result.confidence) == (asset_id, confidence)


def test_resolve_with_nothing_raises():
    with pytest.raises(ValueError):
        identity.resolve_asset_identity()


def test_same_subnet_hosts_share_a_prefix_and_other_subnets_differ():
    a = identity.resolve_asset_identity(hostname="h", ip_address="192.0.2.1")
    b = identity.resolve_asset_identity(hostname="h", ip_address="192.0.2.200")
    c = identity.resolve_asset_identity(hostname="h", ip_address="192.0.3.1")
    assert a.asset_id == b.asset_id != c.asset_id


def test_finding_id_is_deterministic_and_key_sensitive():
    base = ("fqdn:a", "CVE-2099-1", "plugin-1")
    first = identity.finding_id(*base)
    assert first == identity.finding_id(*base)
    assert isinstance(first, uuid.UUID)
    assert first != identity.finding_id("fqdn:b", "CVE-2099-1", "plugin-1")
    assert first != identity.finding_id(*base, arch="x86_64")
    assert first != identity.finding_id(*base, package_slot="4.18.0-1")


def test_finding_id_parts_cannot_collide_by_concatenation():
    assert identity.finding_id("ab", "c", "p") != identity.finding_id(
        "a", "bc", "p"
    )


def _scan(**overrides):
    values = dict(
        scan_id="scan-abc",
        source_format=enums.SourceFormat.NESSUS_XML,
        source_filename="weekly.nessus",
        scan_policy_name=None,
        ingested_at=_NOW,
        asset_count=1,
        finding_count=1,
    )
    values.update(overrides)
    return records.ScanRecord(**values)


def test_scan_record_accepts_valid_values():
    assert _scan().scan_id == "scan-abc"


@pytest.mark.parametrize(
    "overrides",
    [
        dict(scan_id=" "),
        dict(source_filename="/etc/passwd"),
        dict(source_filename="..\\x"),
        dict(ingested_at=datetime.datetime(2026, 1, 1)),
        dict(asset_count=-1),
        dict(finding_count=-1),
    ],
)
def test_scan_record_rejects_bad_values(overrides):
    with pytest.raises(ValueError):
        _scan(**overrides)


def _asset(**overrides):
    values = dict(
        asset_id="fqdn:a",
        asset_type=enums.AssetType.HOST,
        identity_confidence=_C.HIGH,
        hostname=None,
        fqdn="a",
        ip_address=None,
        operating_system=None,
        first_seen=_NOW,
        last_seen=_NOW,
    )
    values.update(overrides)
    return records.AssetRecord(**values)


def test_asset_record_rejects_bad_values():
    with pytest.raises(ValueError):
        _asset(asset_id="")
    with pytest.raises(ValueError):
        _asset(first_seen=datetime.datetime(2026, 1, 1))
    with pytest.raises(ValueError):
        _asset(last_seen=_NOW - datetime.timedelta(days=1))


def _finding(**overrides):
    values = dict(
        asset_id="fqdn:a",
        advisory_id="CVE-2099-1",
        cve_id="CVE-2099-1",
        package_key="12345",
        raw_plugin_id="12345",
        title="Example",
        cvss_score=7.5,
    )
    values.update(overrides)
    return records.FindingRecord(**values)


def test_finding_natural_key_order():
    f = _finding(arch="x86_64", package_slot="slot")
    assert f.natural_key == ("fqdn:a", "CVE-2099-1", "12345", "x86_64", "slot")


@pytest.mark.parametrize(
    "overrides",
    [
        dict(asset_id=""),
        dict(advisory_id=" "),
        dict(package_key=""),
        dict(cvss_score=-0.1),
        dict(cvss_score=10.1),
    ],
)
def test_finding_rejects_bad_values(overrides):
    with pytest.raises(ValueError):
        _finding(**overrides)


def test_finding_accepts_cvss_bounds_and_none():
    assert _finding(cvss_score=0.0).cvss_score == 0.0
    assert _finding(cvss_score=10.0).cvss_score == 10.0
    assert _finding(cvss_score=None).cvss_score is None


def test_every_tier_has_a_unique_rank():
    ranks = [ranking.tier_sort_key(t) for t in enums.PriorityTier]
    assert sorted(ranks) == list(range(len(enums.PriorityTier)))


def test_tier_order_matches_the_design():
    ordered = sorted(enums.PriorityTier, key=ranking.tier_sort_key)
    assert [t.value for t in ordered] == [
        "ACT_NOW",
        "ACT_SOON",
        "UNSCORED",
        "TRACK",
        "DEFER",
    ]


@pytest.mark.parametrize(
    "text, valid",
    [
        ("CVE-2099-0001", True),
        ("CVE-2099-12345", True),
        ("CVE-2099-1", False),
        ("cve-2099-0001", False),
        ("CVE-99-0001", False),
        ("CVE-2099-0001 ", False),
        ("CVE-2099-0001\n", False),
        # Non-ASCII digits (Arabic-Indic, full-width) are not CVE digits.
        ("CVE-2099-\u0661\u0662\u0663\u0664", False),
        ("CVE-\uff12\uff10\uff19\uff19-0001", False),
        ("XCVE-2099-0001", False),
        ("", False),
    ],
)
def test_cve_id_pattern_is_the_single_definition(text, valid):
    found = identity.CVE_ID.fullmatch(text)
    assert bool(found) == valid
    if found:
        assert found.group(1) == text[4:8]


def test_the_upgrade_classes_are_exactly_these_in_this_order():
    # V2B-D30 renamed the same-branch class; any change here is a change to
    # stored decisions and reports.
    assert [kind.value for kind in enums.UpgradeClass] == [
        "SAME_BRANCH",
        "POTENTIALLY_BREAKING",
        "MAJOR_BREAKING",
        "UNKNOWN",
    ]
