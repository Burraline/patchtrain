"""context-coverage and names a cloud provider generated (V2-D23).

An EC2 instance ID (`i-` and hex) or an AWS private DNS name (`ip-` and four
numbers) says what kind of name it is, never the environment or owner, so
no prefix is suggested from it. A suggestion that covers every host still
unknown is flagged. All names are synthetic (`example.test`, `ec2.internal`).
"""

import datetime
import json

import pytest

from patchtrain.services import context_coverage
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report
from patchtrain.store import db

_NOW = datetime.datetime(2026, 12, 12, 8, 0, tzinfo=datetime.timezone.utc)
_HEAD = "HostName,CveId,ProductVendor,ProductName,ProductVersion,Title\n"
_EC2 = [
    "i-0123456789abcdef0.ec2.internal",
    "i-0fedcba9876543210.ec2.internal",
    "i-0a1b2c3d.ec2.internal",
]
_PRIVATE_DNS = ["ip-10-0-0-1.ec2.internal", "ip-10-0-0-2.ec2.internal"]
_REAL = ["web-prod-01.example.test", "web-prod-02.example.test"]


def _build(tmp_path, hosts):
    con = db.connect(tmp_path / "vr.duckdb")
    path = tmp_path / "scan.csv"
    path.write_text(
        _HEAD
        + "".join(
            f"{host},CVE-2099-0001,Example Corp,Widget,1.0,t\n"
            for host in hosts
        ),
        encoding="utf-8",
    )
    ingest_service.ingest_file(con, path, now=_NOW, scanner="generic")
    data = context_coverage.build(con)
    con.close()
    return data


def _values(data, field):
    return [s.value for s in data.suggestions if s.field == field]


def test_no_prefix_is_suggested_from_instance_ids(tmp_path):
    data = _build(tmp_path, _EC2 + _PRIVATE_DNS)
    assert _values(data, "environment") == []
    assert _values(data, "owner") == []
    assert data.skipped_provider_ids == 5
    text = context_coverage.render(data, report.ReportFormat.TABLE)
    assert text.endswith(
        "No name prefix was suggested for 5 assets named by a cloud provider"
        " ID\n(such as an EC2 instance ID); cloud tags or a cidr rule fit"
        " them better."
    )
    assert "^i-" not in text and "^ip-" not in text


def test_a_real_shared_prefix_is_still_suggested(tmp_path):
    data = _build(tmp_path, _EC2 + _REAL)
    assert _values(data, "environment") == ["web"]
    assert _values(data, "owner") == ["web"]
    assert data.skipped_provider_ids == 3
    # web covers two of the five unknown hosts, so it is not flagged.
    assert not any(s.covers_all for s in data.suggestions)


def test_a_suggestion_covering_every_unknown_host_is_flagged(tmp_path):
    data = _build(tmp_path, _REAL)
    flagged = [(s.field, s.value) for s in data.suggestions if s.covers_all]
    assert flagged == [("environment", "web"), ("owner", "web")]
    text = context_coverage.render(data, report.ReportFormat.TABLE)
    assert (
        text.count(
            "# covers every host still unknown: check that it means something"
        )
        == 2
    )
    assert "No name prefix was suggested" not in text


@pytest.mark.parametrize(
    "host",
    [
        "i-0123.ec2.internal",  # Too short to be an instance ID.
        "i-0123456789abcdefg.example.test",  # Not hex.
        "ip-10-0-0.ec2.internal",  # Three numbers.
        "ipa-10-0-0-1.example.test",
    ],
)
def test_names_that_only_look_alike_still_give_their_prefix(tmp_path, host):
    data = _build(tmp_path, [host])
    assert data.skipped_provider_ids == 0


def test_the_json_keys_are_additive_and_name_no_host(tmp_path):
    data = _build(tmp_path, _EC2 + _REAL)
    document = json.loads(
        context_coverage.render(data, report.ReportFormat.JSON)
    )
    assert document["skipped_provider_ids"] == 3
    assert {
        "total_assets",
        "total_findings",
        "rules_loaded",
        "coverage",
        "suggestions",
    } < set(document)
    assert all("covers_all" in s for s in document["suggestions"])
    for fmt in report.ReportFormat:
        text = context_coverage.render(data, fmt)
        for leaked in ("0123456789abcdef0", "ec2.internal", "example.test"):
            assert leaked not in text
