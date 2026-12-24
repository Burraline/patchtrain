"""Asset identities: cloud instances, scanner asset IDs, matching.

Spec v0.2d ID-D1 to ID-D8. Every host name, account, region and instance ID
is synthetic (`example.test`, RFC 5737, invented hex).
"""

import datetime
import io
import json

import feed_fakes
import pytest

from patchtrain.domain import identity
from patchtrain.ingest import common
from patchtrain.ingest import generic_csv
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import merges

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=_UTC)
_T1 = datetime.datetime(2026, 11, 21, 8, 0, tzinfo=_UTC)
_T2 = datetime.datetime(2026, 11, 22, 8, 0, tzinfo=_UTC)
_I1 = "i-0123456789abcdef0"
_I2 = "i-0fedcba9876543210"
_ACCT = "111122223333"
_ACCT2 = "444455556666"
_REGION = "ap-southeast-2"
_FQDN = "web-01.example.test"
_CVE = "CVE-2099-10001"  # In the sample KEV file.
_HEAD = "HostName,EC2 Instance ID,AWS Account ID,AWS Region,CveId,ProductName\n"


def _parse(text, mapping=None):
    return generic_csv.parse(
        io.BytesIO(text.encode("utf-8")), observed_at=_T0, mapping=mapping
    )


def _mapping(extra="", columns=None):
    columns = columns or (
        "  host: [HostName]\n  cloud_instance_id: [Instance]\n"
        "  cloud_account_id: [Account]\n  cloud_region: [Region]\n"
        "  cve: [CveId]\n  product: [ProductName]\n"
    )
    return generic_csv.parse_mapping(
        f"columns:\n{columns}{extra}".encode("utf-8")
    )


# --- identity kinds and patterns (ID-D2, ID-D7) -----------------------------


def test_a_scoped_instance_keeps_its_account_and_region():
    assert (
        identity.aws_instance(" I-0123456789ABCDEF0 ", _ACCT, "AP-Southeast-2")
        == f"aws:{_ACCT}:{_REGION}:{_I1}"
    )


def test_an_instance_without_account_and_region_is_unscoped():
    assert identity.aws_instance(_I1, None, " ") == f"aws:{_I1}"
    assert identity.aws_instance("i-0123abcd", None, None) == "aws:i-0123abcd"


@pytest.mark.parametrize(
    "instance, account, region, message",
    [
        ("i-0123abc", None, None, "unusable instance ID"),
        ("i-0123456789abcdef", None, None, "unusable instance ID"),
        ("i-0123456789abcdefg", None, None, "unusable instance ID"),
        ("x-0123abcd", None, None, "unusable instance ID"),
        ("i-0123abcd" + "0" * 200, None, None, "unusable instance ID"),
        (_I1, _ACCT, None, "give both the account ID and the region"),
        (_I1, None, _REGION, "give both the account ID and the region"),
        (_I1, "11112222333", _REGION, "unusable account ID"),
        (_I1, "11112222333x", _REGION, "unusable account ID"),
        (_I1, _ACCT, "sydney", "unusable region"),
        (_I1, _ACCT, "ap-southeast-2;drop", "unusable region"),
    ],
)
def test_an_unusable_part_is_refused_without_echo(
    instance, account, region, message
):
    with pytest.raises(ValueError) as caught:
        identity.aws_instance(instance, account, region)
    assert str(caught.value).startswith(message)
    for value in (instance, account, region):
        if value and len(value) > 3:
            assert value.lower() not in str(caught.value)


def test_an_agent_id_is_namespaced_by_its_source():
    assert identity.agent("ExampleScanner", " Dev-42.A ") == (
        "examplescanner:dev-42.a"
    )
    for source, agent_id in (("", "x"), ("a b", "x"), ("s", ""), ("s", "a:b")):
        with pytest.raises(ValueError):
            identity.agent(source, agent_id)


def test_a_cloud_instance_wins_over_an_agent_and_an_fqdn():
    cloud = identity.aws_instance(_I1, _ACCT, _REGION)
    assert (
        identity.resolve_asset_identity(
            cloud=cloud, agent_id="s:a1", fqdn=_FQDN
        ).asset_id
        == f"cloud:{cloud}"
    )
    assert (
        identity.resolve_asset_identity(agent_id="s:a1", fqdn=_FQDN).asset_id
        == "agent:s:a1"
    )


def test_every_identity_is_listed_once_lowercase():
    asset_id = f"cloud:aws:{_ACCT}:{_REGION}:{_I1}"
    assert identity.identities(
        asset_id,
        fqdn="WEB-01.Example.Test.",
        hostname="Web-01",
        ip_address="192.0.2.5",
    ) == (
        (identity.IdentityKind.CLOUD, f"aws:{_ACCT}:{_REGION}:{_I1}"),
        (identity.IdentityKind.INSTANCE, f"aws:{_I1}"),
        (identity.IdentityKind.FQDN, _FQDN),
        (identity.IdentityKind.HOSTNAME, "web-01"),
        (identity.IdentityKind.IP, "192.0.2.5"),
    )
    assert identity.identities(f"cloud:aws:{_I1}") == (
        (identity.IdentityKind.INSTANCE, f"aws:{_I1}"),
    )


@pytest.mark.parametrize(
    "asset_id, names, expected",
    [
        (f"cloud:aws:{_I1}", {"fqdn": _FQDN, "hostname": "web-01"}, _FQDN),
        (f"cloud:aws:{_I1}", {"hostname": "web-01"}, "web-01"),
        (
            f"cloud:aws:{_ACCT}:{_REGION}:{_I1}",
            {"ip_address": "192.0.2.5"},
            _I1,
        ),
        ("agent:s:a1", {"ip_address": "192.0.2.5"}, "a1"),
        ("ip:192.0.2.5", {"ip_address": "192.0.2.5"}, "192.0.2.5"),
        ("image:app:1.0", {}, "image:app:1.0"),
    ],
)
def test_people_see_the_most_meaningful_real_name(asset_id, names, expected):
    assert identity.display_name(asset_id, **names) == expected


def test_the_rank_follows_the_order_of_id_d2():
    ids = [
        f"cloud:aws:{_ACCT}:{_REGION}:{_I1}",
        f"cloud:aws:{_I1}",
        "agent:s:a1",
        f"fqdn:{_FQDN}",
        "host:web-01@192.0.2.0/24",
        "ip:192.0.2.5",
        "image:app:1.0",
    ]
    assert [identity.rank(i) for i in ids] == [6, 5, 4, 3, 2, 1, 0]


# --- the generic CSV columns (ID-D5, ID-D7, ID-D8) --------------------------


def test_a_row_keyed_by_instance_alone_needs_no_host():
    parsed = _parse(
        f"{_HEAD},{_I1},,,{_CVE},Widget\n", generic_csv.default_mapping()
    )
    assert [a.asset_id for a in parsed.assets] == [f"cloud:aws:{_I1}"]
    assert parsed.unscoped_instances == 1


def test_a_scoped_row_and_a_short_name_need_no_suffix():
    parsed = _parse(
        f"{_HEAD}web-01,{_I1},{_ACCT},{_REGION},{_CVE},Widget\n",
        generic_csv.default_mapping(),
    )
    (asset,) = parsed.assets
    assert asset.asset_id == f"cloud:aws:{_ACCT}:{_REGION}:{_I1}"
    assert (asset.hostname, asset.fqdn) == ("web-01", None)
    assert parsed.suffix_hosts == 0
    assert parsed.unscoped_instances == 0


def test_a_short_name_alone_still_needs_a_suffix():
    with pytest.raises(common.ScanParseError, match="set domain_suffix"):
        _parse(
            f"{_HEAD}web-01,,,,{_CVE},Widget\n", generic_csv.default_mapping()
        )


def test_two_hosts_with_one_short_name_stay_two_assets():
    parsed = _parse(
        f"{_HEAD}web-01,{_I1},,,{_CVE},Widget\n"
        f"web-01,{_I2},,,{_CVE},Widget\n",
        generic_csv.default_mapping(),
    )
    assert sorted(a.asset_id for a in parsed.assets) == [
        f"cloud:aws:{_I1}",
        f"cloud:aws:{_I2}",
    ]


def test_the_mapping_scopes_a_one_account_file_and_a_row_wins():
    mapping = _mapping(
        f"cloud_account_id: '{_ACCT}'\ncloud_region: {_REGION}\n"
    )
    head = "HostName,Instance,Account,Region,CveId,ProductName\n"
    parsed = _parse(
        f"{head},{_I1},,,{_CVE},Widget\n"
        f",{_I2},{_ACCT2},us-east-1,{_CVE},Widget\n",
        mapping,
    )
    assert sorted(a.asset_id for a in parsed.assets) == [
        f"cloud:aws:{_ACCT}:{_REGION}:{_I1}",
        f"cloud:aws:{_ACCT2}:us-east-1:{_I2}",
    ]


@pytest.mark.parametrize(
    "extra, message",
    [
        ("cloud_account_id: '111122223333'\n", "set both cloud_account_id"),
        ("cloud_region: sydney\n", "expected an AWS region"),
        ("agent_source: 'Bad Source'\n", "expected lowercase letters"),
    ],
)
def test_unusable_file_wide_settings_are_refused(extra, message):
    with pytest.raises(common.ScanParseError, match=message):
        _mapping(extra)


def test_an_agent_id_needs_a_source_name():
    columns = "  agent_id: [Agent]\n  cve: [CveId]\n  product: [ProductName]\n"
    with pytest.raises(
        common.ScanParseError, match="agent_id needs agent_source"
    ):
        _mapping(columns=columns)
    mapping = _mapping("agent_source: examplescanner\n", columns)
    parsed = _parse(f"Agent,CveId,ProductName\nAB-12,{_CVE},Widget\n", mapping)
    assert [a.asset_id for a in parsed.assets] == ["agent:examplescanner:ab-12"]


def test_an_unusable_instance_id_stops_the_file_without_echo():
    bad_id = "i-0123zz99"
    with pytest.raises(common.ScanParseError) as caught:
        _parse(
            f"{_HEAD},{bad_id},,,{_CVE},Widget\n", generic_csv.default_mapping()
        )
    assert str(caught.value) == "row 2: unusable instance ID"


def test_a_file_without_host_or_instance_is_refused():
    with pytest.raises(
        common.ScanParseError, match="row 2 has an unusable host"
    ):
        _parse(f"{_HEAD},,,,{_CVE},Widget\n", generic_csv.default_mapping())


# --- matching and merging in the database (ID-D3, ID-D4, ID-D8) ------------


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    yield con, directory, tmp_path
    con.close()


def _csv(tmp_path, name, rows):
    path = tmp_path / name
    path.write_text(_HEAD + "".join(f"{r},{_CVE},Widget\n" for r in rows))
    return path


def _nessus(tmp_path, name, fqdn, ip="192.0.2.30"):
    path = tmp_path / name
    path.write_text(
        '<?xml version="1.0" ?><NessusClientData_v2><Report name="r">'
        f'<ReportHost name="{fqdn}"><HostProperties>'
        f'<tag name="host-ip">{ip}</tag><tag name="host-fqdn">{fqdn}</tag>'
        "</HostProperties>"
        '<ReportItem port="0" svc_name="general" protocol="tcp" severity="3"'
        ' pluginID="900001" pluginName="Example finding"'
        f' pluginFamily="General"><cve>{_CVE}</cve></ReportItem>'
        "</ReportHost></Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    return path


def _ingest(con, path, when, scanner="auto"):
    return ingest_service.ingest_file(con, path, now=when, scanner=scanner)


def _roots(con):
    return {
        row[0]: row[1]
        for row in con.execute(
            "SELECT asset_id, root_asset_id FROM asset_root"
        ).fetchall()
    }


_SCOPED = f"cloud:aws:{_ACCT}:{_REGION}:{_I1}"


def test_a_scanner_fqdn_asset_joins_the_instance_that_names_it(env):
    con, _, tmp_path = env
    _ingest(con, _nessus(tmp_path, "a.nessus", _FQDN), _T0)
    result = _ingest(
        con, _csv(tmp_path, "b.csv", [f"{_FQDN},{_I1},{_ACCT},{_REGION}"]), _T1
    )
    assert [(m.legacy_id, m.canonical_id) for m in result.history.merges] == [
        (f"fqdn:{_FQDN}", _SCOPED)
    ]
    assert _roots(con)[f"fqdn:{_FQDN}"] == _SCOPED
    # The scanner's finding (a plugin) and the CSV's (a product) differ, so
    # both stay, and both now resolve to the one host.
    assert (
        con.execute(
            "SELECT count(*) FROM findings f JOIN asset_root r"
            " ON r.asset_id = f.asset_id WHERE r.root_asset_id = ?",
            [_SCOPED],
        ).fetchone()[0]
        == 2
    )
    # The same host scanned again by name stays one asset.
    _ingest(con, _nessus(tmp_path, "c.nessus", _FQDN), _T2)
    assert set(_roots(con).values()) == {_SCOPED}


def test_an_instance_seen_first_absorbs_a_later_fqdn_asset(env):
    con, _, tmp_path = env
    _ingest(
        con, _csv(tmp_path, "a.csv", [f"{_FQDN},{_I1},{_ACCT},{_REGION}"]), _T0
    )
    result = _ingest(con, _nessus(tmp_path, "b.nessus", _FQDN), _T1)
    assert [(m.legacy_id, m.canonical_id) for m in result.history.merges] == [
        (f"fqdn:{_FQDN}", _SCOPED)
    ]


def test_one_instance_id_in_two_accounts_is_two_assets(env):
    con, _, tmp_path = env
    _ingest(
        con,
        _csv(
            tmp_path,
            "a.csv",
            [f",{_I1},{_ACCT},{_REGION}", f",{_I1},{_ACCT2},{_REGION}"],
        ),
        _T0,
    )
    result = _ingest(con, _csv(tmp_path, "b.csv", [f",{_I1},,"]), _T1)
    assert result.unscoped_instances == 1
    assert result.history.ambiguous_instances == 1
    assert not result.history.merges
    assert _roots(con)[f"cloud:aws:{_I1}"] == f"cloud:aws:{_I1}"


def test_an_unscoped_row_joins_the_only_scoped_asset_with_its_instance(env):
    con, _, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [f",{_I1},{_ACCT},{_REGION}"]), _T0)
    result = _ingest(con, _csv(tmp_path, "b.csv", [f",{_I1},,"]), _T1)
    assert [(m.legacy_id, m.canonical_id) for m in result.history.merges] == [
        (f"cloud:aws:{_I1}", _SCOPED)
    ]
    assert result.history.ambiguous_instances == 0


def test_a_scoped_row_absorbs_an_earlier_unscoped_asset(env):
    con, _, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [f",{_I1},,"]), _T0)
    result = _ingest(
        con, _csv(tmp_path, "b.csv", [f",{_I1},{_ACCT},{_REGION}"]), _T1
    )
    assert [(m.legacy_id, m.canonical_id) for m in result.history.merges] == [
        (f"cloud:aws:{_I1}", _SCOPED)
    ]


def test_a_rebuilt_instance_with_the_same_name_is_a_new_asset(env):
    con, _, tmp_path = env
    _ingest(
        con, _csv(tmp_path, "a.csv", [f"{_FQDN},{_I1},{_ACCT},{_REGION}"]), _T0
    )
    result = _ingest(
        con, _csv(tmp_path, "b.csv", [f"{_FQDN},{_I2},{_ACCT},{_REGION}"]), _T1
    )
    assert not result.history.merges
    assert result.history.merges_skipped == 1
    rebuilt = f"cloud:aws:{_ACCT}:{_REGION}:{_I2}"
    assert _roots(con)[rebuilt] == rebuilt
    assert _roots(con)[_SCOPED] == _SCOPED


def test_a_short_name_or_an_ip_never_merges_on_its_own(env):
    con, _, tmp_path = env
    _ingest(
        con, _csv(tmp_path, "a.csv", [f"web-01,{_I1},{_ACCT},{_REGION}"]), _T0
    )
    result = _ingest(
        con, _csv(tmp_path, "b.csv", [f"web-01,{_I2},{_ACCT},{_REGION}"]), _T1
    )
    assert (result.history.merges, result.history.merges_skipped) == ((), 0)


def test_an_unmerged_pair_is_never_merged_again(env):
    con, _, tmp_path = env
    _ingest(con, _nessus(tmp_path, "a.nessus", _FQDN), _T0)
    _ingest(
        con, _csv(tmp_path, "b.csv", [f"{_FQDN},{_I1},{_ACCT},{_REGION}"]), _T1
    )
    assert merges.undo_asset_merge(
        con, f"fqdn:{_FQDN}", actor="tester", reason="wrong host", at=_T1
    )
    result = _ingest(con, _nessus(tmp_path, "c.nessus", _FQDN), _T2)
    assert not result.history.merges
    assert _roots(con)[f"fqdn:{_FQDN}"] == f"fqdn:{_FQDN}"


def test_an_old_database_asset_matches_by_its_own_id(env):
    con, _, tmp_path = env
    _ingest(con, _nessus(tmp_path, "a.nessus", _FQDN), _T0)
    con.execute("DELETE FROM asset_identities")  # As before migration 0028.
    result = _ingest(
        con, _csv(tmp_path, "b.csv", [f"{_FQDN},{_I1},{_ACCT},{_REGION}"]), _T1
    )
    assert [m.legacy_id for m in result.history.merges] == [f"fqdn:{_FQDN}"]


def test_identities_are_recorded_with_their_kinds(env):
    con, _, tmp_path = env
    _ingest(
        con,
        _csv(tmp_path, "a.csv", [f"web-01,{_I1},{_ACCT},{_REGION}"]),
        _T0,
    )
    assert con.execute(
        "SELECT kind, value FROM asset_identities ORDER BY kind"
    ).fetchall() == [
        ("cloud", f"aws:{_ACCT}:{_REGION}:{_I1}"),
        ("hostname", "web-01"),
        ("instance", f"aws:{_I1}"),
    ]


# --- what people see (ID-D6) ------------------------------------------------


def test_the_report_names_an_asset_by_its_best_real_identity(env):
    con, directory, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [f",{_I1},{_ACCT},{_REGION}"]), _T0)
    _ingest(con, _nessus(tmp_path, "b.nessus", _FQDN, ip="192.0.2.31"), _T0)
    evaluate_service.evaluate(con, directory, now=_T1, run_id="r")
    data = report_service.stored_report(con)
    text = report_service.render(data, report_service.ReportFormat.TABLE)
    assert _I1 in text and _FQDN in text
    assert "cloud:aws" not in text and f"fqdn:{_FQDN}" not in text
    rows = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )["findings"]
    assert sorted(
        (r["asset"]["asset_id"], r["asset"]["name"]) for r in rows
    ) == [
        (_SCOPED, _I1),
        (f"fqdn:{_FQDN}", _FQDN),
    ]


def test_a_count_report_prints_no_identity(env):
    con, directory, tmp_path = env
    _ingest(
        con, _csv(tmp_path, "a.csv", [f"web-01,{_I1},{_ACCT},{_REGION}"]), _T0
    )
    evaluate_service.evaluate(con, directory, now=_T1, run_id="r")
    for report_format in report_service.ReportFormat:
        text = report_service.render_actions(
            report_service.actions_report(con), report_format
        )
        for value in (_I1, _ACCT, "web-01"):
            assert value not in text


def test_the_same_finding_on_both_assets_merges_into_the_instance(env):
    con, _, tmp_path = env
    _ingest(con, _csv(tmp_path, "a.csv", [f"{_FQDN},,,"]), _T0)
    result = _ingest(
        con, _csv(tmp_path, "b.csv", [f"{_FQDN},{_I1},{_ACCT},{_REGION}"]), _T1
    )
    (merge,) = result.history.merges
    assert (merge.legacy_id, merge.canonical_id, merge.findings_merged) == (
        f"fqdn:{_FQDN}",
        _SCOPED,
        1,
    )


# --- names shared across networks stay weak -------------


@pytest.mark.parametrize(
    "name, shared",
    [
        ("ip-10-0-1-5.ap-southeast-2.compute.internal", True),
        ("ip-10-0-1-5.ec2.internal", True),
        ("localhost", True),
        ("localhost.localdomain", True),
        ("db.localdomain", True),
        ("web-01.example.test", False),
        ("compute.internal.example.test", False),
        ("notlocalhost", False),
    ],
)
def test_a_name_shared_across_networks_is_weak(name, shared):
    assert identity.is_shared_name(name) is shared
    kinds = [k for k, _ in identity.identities(f"fqdn:{name}", fqdn=name)]
    assert kinds == [
        identity.IdentityKind.HOSTNAME if shared else identity.IdentityKind.FQDN
    ]


def test_a_private_aws_name_never_merges_two_sources(env):
    con, _, tmp_path = env
    private = "ip-10-0-1-5.ap-southeast-2.compute.internal"
    _ingest(
        con,
        _csv(tmp_path, "a.csv", [f"{private},{_I1},{_ACCT},{_REGION}"]),
        _T0,
    )
    result = _ingest(con, _nessus(tmp_path, "b.nessus", private), _T1)
    assert not result.history.merges
    assert _roots(con)[f"fqdn:{private}"] == f"fqdn:{private}"
