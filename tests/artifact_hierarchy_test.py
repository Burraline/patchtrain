"""Artifact hierarchy: host runs image, embedded components.

Spec v0.2e HI-D1 to HI-D9. Every host name, image and product is synthetic
(`example.test`, invented names).
"""

import datetime
import io
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.ingest import common
from patchtrain.ingest import generic_csv
from patchtrain.policy import domain as remediation_domain
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db
from patchtrain.store import links

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=_UTC)
_T1 = datetime.datetime(2026, 11, 21, 8, 0, tzinfo=_UTC)
_T40 = datetime.datetime(2026, 12, 30, 8, 0, tzinfo=_UTC)
_CVE = "CVE-2099-10001"  # In the sample KEV file.
_CVE2 = "CVE-2099-10002"
_REF = "registry.example.test/shop/api:1.4"
_IMAGE = f"image:{_REF}"
_MAPPING = (
    "columns:\n  host: [Host]\n  cve: [CVE]\n  vendor: [Vendor]\n"
    "  product: [Product]\n  version: [Version]\n  container_image: [Image]\n"
    "  parent_vendor: [Parent Vendor]\n  parent_product: [Parent Product]\n"
    "  parent_fixed_version: [Parent Fix]\n"
)
_HEAD = (
    "Host,CVE,Vendor,Product,Version,Image,Parent Vendor,Parent Product,"
    "Parent Fix\n"
)


def _mapping(text=_MAPPING):
    return generic_csv.parse_mapping(text.encode("utf-8"))


def _parse(rows):
    return generic_csv.parse(
        io.BytesIO((_HEAD + "".join(f"{r}\n" for r in rows)).encode("utf-8")),
        observed_at=_T0,
        mapping=_mapping(),
    )


def _row(host, image="", cve=_CVE, product="openssl", parent=",,"):
    return f"{host},{cve},,{product},3.0.1,{image},{parent}"


# --- parsing (HI-D2, HI-D3, HI-D8) -----------------------------------------


def test_three_hosts_running_one_image_give_one_finding_and_three_links():
    parsed = _parse([_row(f"web-0{n}.example.test", _REF) for n in (1, 2, 3)])
    assert sorted(a.asset_id for a in parsed.assets) == [
        "fqdn:web-01.example.test",
        "fqdn:web-02.example.test",
        "fqdn:web-03.example.test",
        _IMAGE,
    ]
    image = next(a for a in parsed.assets if a.asset_id == _IMAGE)
    assert (image.asset_type, image.cluster) == (
        enums.AssetType.CONTAINER,
        "registry.example.test/shop/api",
    )
    assert [(f.asset_id, f.advisory_id) for f in parsed.findings] == [
        (_IMAGE, _CVE)
    ]
    assert parsed.links == tuple(
        (f"fqdn:web-0{n}.example.test", _IMAGE) for n in (1, 2, 3)
    )


def test_an_image_with_no_tag_is_latest_as_in_a_trivy_report():
    parsed = _parse([_row("web-01.example.test", "registry.example.test/a")])
    assert parsed.links == (
        ("fqdn:web-01.example.test", "image:registry.example.test/a:latest"),
    )


def test_a_row_without_an_image_stays_on_the_host():
    parsed = _parse([_row("web-01.example.test")])
    assert [f.asset_id for f in parsed.findings] == ["fqdn:web-01.example.test"]
    assert not parsed.links


def test_an_unusable_image_stops_the_file_without_echo():
    with pytest.raises(common.ScanParseError) as caught:
        _parse([_row("web-01.example.test", "bad image;$(id)")])
    assert str(caught.value) == "row 2: unusable container image"


def test_the_image_name_is_its_application_not_the_rows():
    mapping = _mapping(_MAPPING + "  application: [App]\n")
    parsed = generic_csv.parse(
        io.BytesIO(
            (
                _HEAD.rstrip("\n")
                + ",App\n"
                + _row("web-01.example.test", _REF)
                + ",billing\n"
            ).encode("utf-8")
        ),
        observed_at=_T0,
        mapping=mapping,
    )
    clusters = {a.asset_id: a.cluster for a in parsed.assets}
    assert clusters == {
        "fqdn:web-01.example.test": None,
        _IMAGE: "registry.example.test/shop/api",
    }


def test_the_parent_is_read_as_vendor_and_product():
    parsed = _parse([_row("web-01.example.test", parent="Acme,Agent,7.2;7.3")])
    finding = parsed.findings[0]
    assert (finding.parent_component, finding.parent_fixed_ver) == (
        "acme/agent",
        "7.2, 7.3",
    )


def test_a_parent_vendor_without_a_product_is_an_error():
    with pytest.raises(common.ScanParseError) as caught:
        _parse([_row("web-01.example.test", parent="Acme,,7.2")])
    assert str(caught.value) == (
        "row 2 names a parent vendor or fixed version but no parent product"
    )


def test_a_mapping_with_a_parent_vendor_needs_a_parent_product():
    with pytest.raises(common.ScanParseError) as caught:
        _mapping(
            "columns:\n  host: [H]\n  cve: [C]\n  product: [P]\n"
            "  parent_vendor: [PV]\n"
        )
    assert "parent_vendor and parent_fixed_version need parent_product" in str(
        caught.value
    )


def test_the_packaged_mapping_names_no_hierarchy_column():
    aliases = generic_csv.default_mapping().aliases
    assert not set(aliases.values()) & {
        "container_image",
        "parent_vendor",
        "parent_product",
        "parent_fixed_version",
    }


# --- domain and key (HI-D5) -------------------------------------------------


def _placed(asset_type, ecosystem, parent):
    return remediation_domain.with_parent(
        remediation_domain.classify(
            remediation_domain.Inputs(asset_type, ecosystem)
        ),
        parent,
    )


def test_a_parent_puts_a_library_in_installed_software():
    result = _placed(enums.AssetType.HOST, enums.PackageEcosystem.GO, "acme/a")
    assert result == remediation_domain.Result(
        enums.RemediationDomain.INSTALLED_SOFTWARE,
        "parent: the source names the component that carries it",
    )


def test_an_appliance_keeps_its_domain_beside_a_parent():
    result = _placed(enums.AssetType.APPLIANCE, None, "acme/a")
    assert result.domain == enums.RemediationDomain.APPLIANCE


def test_no_parent_changes_nothing():
    result = _placed(enums.AssetType.HOST, enums.PackageEcosystem.GO, None)
    assert result.domain == enums.RemediationDomain.APPLICATION_DEPENDENCY


@pytest.mark.parametrize(
    "domain, product, expected",
    [
        (enums.RemediationDomain.INSTALLED_SOFTWARE, None, "acme/agent"),
        (enums.RemediationDomain.APPLIANCE, "vend/box", "vend/box"),
        (enums.RemediationDomain.APPLIANCE, None, "acme/agent"),
    ],
)
def test_the_parent_is_the_component_unless_the_appliance_is_named(
    domain, product, expected
):
    assert (
        remediation_domain.component(
            domain, "net", "golang/net", _CVE, product, "acme/agent"
        )
        == expected
    )


# --- in the database --------------------------------------------------------


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    mapping = tmp_path / "map.yaml"
    mapping.write_text(_MAPPING, encoding="utf-8")
    yield con, directory, tmp_path, mapping
    con.close()


def _ingest(env, name, rows, when):
    con, _, tmp_path, mapping = env
    path = tmp_path / name
    path.write_text(_HEAD + "".join(f"{r}\n" for r in rows), encoding="utf-8")
    return ingest_service.ingest_file(
        con, path, now=when, scanner="generic", mapping_path=mapping
    )


def _decisions(con):
    return {
        (row[0], row[1]): (row[2], row[3])
        for row in con.execute(
            "SELECT f.asset_id, f.advisory_id, d.remediation_domain,"
            " d.remediation_key FROM decisions d"
            " JOIN findings f USING (finding_id) WHERE d.run_id = 'r'"
        ).fetchall()
    }


def test_ingest_keeps_the_host_the_image_and_their_link(env):
    con = env[0]
    result = _ingest(
        env,
        "a.csv",
        [_row(f"web-0{n}.example.test", _REF) for n in (1, 2, 3)],
        _T0,
    )
    assert (result.image_links, result.linked_images) == (3, 1)
    assert con.execute(
        "SELECT parent_asset_id, child_asset_id, relation FROM asset_links"
        " ORDER BY 1"
    ).fetchall() == [
        (f"fqdn:web-0{n}.example.test", _IMAGE, "runs") for n in (1, 2, 3)
    ]
    assert links.hosts_running(con, [_IMAGE, "fqdn:web-01.example.test"]) == {
        _IMAGE: 3
    }


def test_a_link_seen_again_keeps_its_first_time(env):
    con = env[0]
    _ingest(env, "a.csv", [_row("web-01.example.test", _REF)], _T0)
    _ingest(
        env,
        "b.csv",
        [_row("web-01.example.test", _REF), _row("web-02.example.test")],
        _T1,
    )
    first, last = con.execute(
        "SELECT first_seen_at, last_seen_at FROM asset_links"
    ).fetchone()
    assert (first.day, last.day) == (20, 21)


def test_a_link_not_seen_for_30_days_is_not_counted(env):
    con = env[0]
    _ingest(
        env,
        "a.csv",
        [_row(f"web-0{n}.example.test", _REF) for n in (1, 2)],
        _T0,
    )
    _ingest(env, "b.csv", [_row("web-01.example.test", _REF)], _T40)
    assert links.hosts_running(con, [_IMAGE]) == {_IMAGE: 1}


def test_image_findings_are_the_images_and_never_take_the_hosts_owner(
    env, tmp_path
):
    con, directory = env[0], env[1]
    _ingest(
        env,
        "a.csv",
        [
            _row("web-01.example.test", _REF),
            _row("web-01.example.test", cve=_CVE2, product="toolkit"),
        ],
        _T0,
    )
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "asset_ownership_rules:\n"
        "  - name: Web hosts\n"
        '    match_hostname: "web-.*"\n'
        "    owner: host-ops\n",
        encoding="utf-8",
    )
    evaluate_service.evaluate(
        con, directory, now=_T1, run_id="r", fleet_rules_path=rules
    )
    placed = _decisions(con)
    host_finding = placed[("fqdn:web-01.example.test", _CVE2)]
    image_finding = placed[(_IMAGE, _CVE)]
    assert host_finding == (
        "INSTALLED_SOFTWARE",
        "host-ops:installed_software:toolkit:none",
    )
    # A product row gives no package ecosystem, and no image rule places a
    # product, so the image finding is UNKNOWN; never the host's domain.
    assert image_finding == ("UNKNOWN", "unknown:unknown:openssl:none")


def test_an_image_rule_by_application_owns_the_image_findings(env, tmp_path):
    con, directory = env[0], env[1]
    _ingest(env, "a.csv", [_row("web-01.example.test", _REF)], _T0)
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "asset_ownership_rules:\n"
        "  - name: Shop API image\n"
        "    match_application: registry.example.test/shop/api\n"
        "    owner: shop-dev\n",
        encoding="utf-8",
    )
    evaluate_service.evaluate(
        con, directory, now=_T1, run_id="r", fleet_rules_path=rules
    )
    assert _decisions(con)[(_IMAGE, _CVE)][1].startswith("shop-dev:")


def test_two_embedded_libraries_are_one_upgrade_of_their_parent(env):
    con, directory = env[0], env[1]
    _ingest(
        env,
        "a.csv",
        [
            _row("web-01.example.test", product="net", parent="Acme,Agent,7.2"),
            _row(
                "web-01.example.test",
                cve=_CVE2,
                product="crypto",
                parent="Acme,Agent,7.2",
            ),
        ],
        _T0,
    )
    evaluate_service.evaluate(con, directory, now=_T1, run_id="r")
    keys = {key for _, key in _decisions(con).values()}
    assert keys == {"unknown:installed_software:acme-agent:7.2"}


def test_a_later_scan_without_the_parent_clears_it(env):
    con = env[0]
    _ingest(
        env,
        "a.csv",
        [_row("web-01.example.test", parent="Acme,Agent,7.2")],
        _T0,
    )
    _ingest(env, "b.csv", [_row("web-01.example.test")], _T1)
    assert con.execute(
        "SELECT parent_component, parent_fixed_ver FROM findings"
    ).fetchall() == [(None, None)]


def test_a_host_and_its_image_never_merge(env):
    con = env[0]
    _ingest(env, "a.csv", [_row("web-01.example.test", _REF)], _T0)
    assert con.execute(
        "SELECT count(*) FROM assets WHERE merged_into_asset_id IS NOT NULL"
    ).fetchone() == (0,)


def test_the_report_counts_hosts_and_count_reports_name_none(env):
    con, directory = env[0], env[1]
    _ingest(
        env,
        "a.csv",
        [_row(f"web-0{n}.example.test", _REF) for n in (1, 2)]
        + [_row("web-03.example.test", cve=_CVE2, parent="Acme,Agent,7.2")],
        _T0,
    )
    evaluate_service.evaluate(con, directory, now=_T1, run_id="r")
    data = report_service.stored_report(con)
    rows = json.loads(
        report_service.render(data, report_service.ReportFormat.JSON)
    )["findings"]
    assert {(r["asset"]["asset_id"], r["runs_on_hosts"]) for r in rows} == {
        (_IMAGE, 2),
        ("fqdn:web-03.example.test", 0),
    }
    for report_format in report_service.ReportFormat:
        counts = report_service.render_actions(
            report_service.actions_report(con), report_format
        )
        for name in ("web-0", "registry.example.test", "acme", "agent"):
            assert name not in counts


# --- image names follow the OCI reference grammar -------


@pytest.mark.parametrize(
    "reference, asset_id",
    [
        ("registry.example.test/shop/api:1.4", _IMAGE),
        ("localhost:5000/team/app:1", "image:localhost:5000/team/app:1"),
        ("registry:5000/team/app", "image:registry:5000/team/app:latest"),
        ("a__b/c-d.e--f:1", "image:a__b/c-d.e--f:1"),
        ("Team/App:1", "image:team/app:1"),
        ("nginx", "image:nginx:latest"),
    ],
)
def test_a_valid_image_name_is_accepted(reference, asset_id):
    assert identity.image_identity(reference).asset_id == asset_id


@pytest.mark.parametrize(
    "reference",
    [
        "AKIAEXAMPLESECRET!!/x::y",
        "a//b",
        "-a/b",
        "a/b-",
        "a/.b",
        "[::1]:5000/a",
        "bad_registry.example.test/x",
        "registry.example.test:port/x",
    ],
)
def test_an_invalid_image_name_is_refused_without_echo(reference):
    with pytest.raises(ValueError) as caught:
        identity.image_identity(reference)
    assert str(caught.value) == "the image name is not valid"
