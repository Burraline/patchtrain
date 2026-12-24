"""The generic CSV `os`, `os_release` and `ecosystem` columns (DI-D2 to D6).

Every host name and product is synthetic (`example.test`, `CVE-2099-*`).
"""

# pylint: disable=missing-function-docstring

import datetime
import io

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.ingest import common
from patchtrain.ingest import generic_csv
from patchtrain.ingest import generic_evidence
from patchtrain.ingest import os_branch
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db

_E = enums.PackageEcosystem
_T0 = datetime.datetime(2026, 11, 20, 8, 0, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_HEAD = "HostName,CveId,ProductName,ProductVersion,OS,OSVersion,Ecosystem\n"
_RUNNER = testing.CliRunner()


def _parse(rows, head=_HEAD):
    return generic_csv.parse(
        io.BytesIO((head + rows).encode()), observed_at=_NOW
    )


def _row(host="h1", product="openssl", version="1.0", os="", rel="", eco=""):
    cells = (f"{host}.example.test", "CVE-2099-10001", product, version)
    return ",".join((*cells, os, rel, eco)) + "\n"


def _assets(parsed):
    return {
        a.asset_id: (a.operating_system, a.os_major_branch)
        for a in parsed.assets
    }


def _ecosystems(parsed):
    return {
        (f.asset_id, f.package_name): f.package_ecosystem
        for f in parsed.findings
    }


# --- os and os_release -------------------------------------------------------


@pytest.mark.parametrize(
    ("os", "rel", "branch"),
    [
        ("RHEL", "9.4", "rhel-9"),
        ("Red Hat Enterprise Linux", "8.10", "rhel-8"),
        ("redhat", "9", "rhel-9"),
        ("Rocky Linux", "9.3", "rocky-9"),
        ("AlmaLinux", "8", "alma-8"),
        ("Amazon Linux", "2023", "amazon-2023"),
        ("amazon", "2", "amazon-2"),
        ("Debian", "12", "debian-12"),
        ("Ubuntu", "22.04", "ubuntu-22.04"),
        ("Alpine", "3.20.1", "alpine-3.20"),
    ],
)
def test_a_known_family_gets_its_branch(os, rel, branch):
    parsed = _parse(_row(os=os, rel=rel))
    assert _assets(parsed) == {"fqdn:h1.example.test": (f"{os} {rel}", branch)}


@pytest.mark.parametrize(
    ("os", "rel"),
    [
        ("Windows", "11"),
        ("Windows Server 2022", ""),
        ("macOS", "14.5"),
        ("CentOS", "7"),
        ("Linux", "5.15"),
        ("Amazon Linux", "2025"),
    ],
)
def test_another_family_keeps_its_text_and_gets_no_branch(os, rel):
    parsed = _parse(_row(os=os, rel=rel))
    text = f"{os} {rel}" if rel else os
    assert _assets(parsed) == {"fqdn:h1.example.test": (text, None)}


def test_a_release_with_no_family_is_not_used():
    parsed = _parse(_row(rel="9.4"))
    assert _assets(parsed) == {"fqdn:h1.example.test": (None, None)}


def test_rows_that_disagree_give_the_host_no_os_and_are_counted():
    parsed = _parse(
        _row(os="RHEL", rel="9")
        + _row(product="curl", os="RHEL", rel="8")
        + _row(host="h2", os="Ubuntu", rel="22.04")
        + _row(host="h2", product="curl", os="ubuntu", rel="22.04")
        + _row(host="h2", product="bash")
    )
    assert _assets(parsed) == {
        "fqdn:h1.example.test": (None, None),
        "fqdn:h2.example.test": ("Ubuntu 22.04", "ubuntu-22.04"),
    }
    assert parsed.os_conflicts == 1


@pytest.mark.parametrize("os", ["R" * 101, "RHEL\x07"])
def test_an_unusable_os_is_refused_without_echoing_it(os):
    with pytest.raises(common.ScanParseError) as caught:
        _parse(_row(os=os))
    assert str(caught.value) == "row 2 has an unusable OS"


def test_the_os_of_an_image_row_is_the_hosts():
    head = "HostName,CveId,ProductName,ProductVersion,OS,OSVersion,Image\n"
    mapping = generic_csv.parse_mapping(
        b"columns:\n  host: [HostName]\n  cve: [CveId]\n"
        b"  product: [ProductName]\n  version: [ProductVersion]\n"
        b"  os: [OS]\n  os_release: [OSVersion]\n"
        b"  container_image: [Image]\n"
    )
    parsed = generic_csv.parse(
        io.BytesIO(
            (
                head
                + "h1.example.test,CVE-2099-10001,openssl,1.0-1.el9,RHEL,9,"
                "registry.example.test/app:1\n"
            ).encode()
        ),
        observed_at=_NOW,
        mapping=mapping,
    )
    assert _assets(parsed) == {
        "fqdn:h1.example.test": ("RHEL 9", "rhel-9"),
        "image:registry.example.test/app:1": (None, None),
    }
    # The image has no OS, so the dist tag is not evidence for it.
    assert _ecosystems(parsed) == {
        ("image:registry.example.test/app:1", "openssl"): _E.PRODUCT
    }


# --- ecosystem ---------------------------------------------------------------


@pytest.mark.parametrize("value", generic_evidence.ECOSYSTEMS)
def test_the_column_names_the_ecosystem(value):
    parsed = _parse(_row(eco=value.upper()))
    assert _ecosystems(parsed) == {
        ("fqdn:h1.example.test", "openssl"): _E(value)
    }


@pytest.mark.parametrize("value", ["appliance", "rpm2", "os", "java"])
def test_an_unknown_ecosystem_is_refused_with_the_accepted_list(value):
    with pytest.raises(common.ScanParseError) as caught:
        _parse(_row(eco=value))
    assert str(caught.value) == (
        "row 2 has an unknown ecosystem; accepted: rpm, deb, apk, pypi, npm,"
        " maven, go, cargo, rubygems, product"
    )


def test_a_package_keeps_its_case_and_a_product_is_lower_cased():
    parsed = _parse(
        _row(product="github.com/Example/Mod", version="v1.0.0", eco="go")
        + _row(product="Widget")
    )
    assert _ecosystems(parsed) == {
        ("fqdn:h1.example.test", "github.com/Example/Mod"): _E.GO,
        ("fqdn:h1.example.test", "widget"): _E.PRODUCT,
    }


def test_the_column_keeps_the_finding_id_of_the_product_finding():
    # The key stays the component, so adding the column later updates the
    # same findings instead of opening new ones.
    plain = _parse(_row(version="1.1.1k-12.el9"))
    named = _parse(_row(version="1.1.1k-12.el9", os="RHEL", rel="9"))
    assert [f.natural_key for f in plain.findings] == [
        f.natural_key for f in named.findings
    ]
    assert [f.package_ecosystem for f in named.findings] == [_E.RPM]


@pytest.mark.parametrize(
    ("version", "os", "rel", "ecosystem"),
    [
        ("1.1.1k-12.el9", "RHEL", "9.4", _E.RPM),
        ("1:1.1.1k-12.el9_3", "Rocky Linux", "9", _E.RPM),
        ("3.0.7-27.el9.alma.1", "AlmaLinux", "9", _E.RPM),
        ("1.1.1k-12.el8", "RHEL", "9", _E.PRODUCT),
        ("1.1.1k-12.el10", "RHEL", "1", _E.PRODUCT),
        ("3.0.8-1.amzn2023.0.1", "Amazon Linux", "2023", _E.RPM),
        ("1.0.2k-24.amzn2.0.7", "Amazon Linux", "2", _E.RPM),
        ("1.0.2k-24.amzn2.0.7", "Amazon Linux", "2023", _E.PRODUCT),
        ("1.1.1k-12.el9", "Amazon Linux", "2023", _E.PRODUCT),
        ("1.1.1k-12.el9", "Ubuntu", "22.04", _E.PRODUCT),
        ("1.1.1k-12.el9", "Windows", "11", _E.PRODUCT),
        ("1.1.1k-12.el9", "", "", _E.PRODUCT),
        ("1.el9", "RHEL", "9", _E.PRODUCT),
        ("2.el9-1", "RHEL", "9", _E.PRODUCT),
        ("1.1.1k-12.el9", "RHEL", "9", _E.RPM),
    ],
)
def test_a_dist_tag_is_evidence_only_on_its_own_release(
    version, os, rel, ecosystem
):
    parsed = _parse(_row(version=version, os=os, rel=rel))
    assert _ecosystems(parsed) == {
        ("fqdn:h1.example.test", "openssl"): ecosystem
    }


def test_the_column_wins_over_a_dist_tag():
    parsed = _parse(
        _row(version="1.1.1k-12.el9", os="RHEL", rel="9", eco="product")
    )
    assert _ecosystems(parsed) == {
        ("fqdn:h1.example.test", "openssl"): _E.PRODUCT
    }


def test_a_host_with_conflicting_os_gives_no_dist_tag_evidence():
    parsed = _parse(
        _row(version="1.1.1k-12.el9", os="RHEL", rel="9")
        + _row(product="curl", os="RHEL", rel="8")
    )
    assert set(_ecosystems(parsed).values()) == {_E.PRODUCT}


def test_a_product_name_alone_is_never_evidence():
    parsed = _parse(_row(product="openssl-libs", os="RHEL", rel="9"))
    assert _ecosystems(parsed) == {
        ("fqdn:h1.example.test", "openssl-libs"): _E.PRODUCT
    }


def test_a_row_with_a_finding_id_only_has_no_ecosystem():
    head = "HostName,CveId,Finding ID,Ecosystem\n"
    parsed = _parse("h1.example.test,CVE-2099-10001,F-1,rpm\n", head=head)
    assert [f.package_ecosystem for f in parsed.findings] == [None]


def test_an_old_mapping_without_the_columns_reads_as_before():
    mapping = generic_csv.parse_mapping(
        b"columns:\n  host: [HostName]\n  cve: [CveId]\n"
        b"  product: [ProductName]\n  version: [ProductVersion]\n"
    )
    parsed = generic_csv.parse(
        io.BytesIO(
            (
                _HEAD + _row(version="1-1.el9", os="RHEL", rel="9", eco="rpm")
            ).encode()
        ),
        observed_at=_NOW,
        mapping=mapping,
    )
    assert _assets(parsed) == {"fqdn:h1.example.test": (None, None)}
    assert _ecosystems(parsed) == {
        ("fqdn:h1.example.test", "openssl"): _E.PRODUCT
    }


def test_the_dist_tag_reader_needs_a_branch():
    assert generic_evidence.from_dist_tag("1-1.el9", None) is None
    branch = os_branch.from_family("redhat", "9")
    assert generic_evidence.from_dist_tag("1-1.el9", branch) == _E.RPM


# --- through the store, evaluate and the report ------------------------------


@pytest.fixture(name="env")
def _env(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    feed_service.sync_feeds(
        con, directory, now=_T0, fetcher=feed_fakes.Fetcher()
    )
    yield con, directory, tmp_path
    con.close()


def _reasons(result):
    return {
        (row.asset_id, row.package_key): report_service.lifecycle_reason(row)
        for row in result.rows
    }


def test_an_rpm_row_reaches_the_os_sources_and_the_rest_stay_product(env):
    con, directory, tmp_path = env
    path = tmp_path / "g.csv"
    path.write_text(
        _HEAD
        + _row(version="1.1.1k-12.el8", os="RHEL", rel="8.10")
        + _row(host="h2", version="1.1.1k-12.el8", os="Windows", rel="11")
        + _row(
            host="h3",
            version="3.0.8-1.amzn2023.0.1",
            os="Amazon Linux",
            rel="2023",
        )
        + _row(
            host="h4",
            product="bash",
            version="5.1",
            os="Debian",
            rel="12",
            eco="deb",
        ),
        encoding="utf-8",
    )
    ingest_service.ingest_file(con, path, now=_T0, scanner="generic")
    result = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r1")
    assert _reasons(result) == {
        ("fqdn:h1.example.test", "openssl"): "Red Hat lookup not enabled",
        ("fqdn:h2.example.test", "openssl"): (
            "no lifecycle source for product-version findings"
        ),
        # The fake feeds hold no record for this CVE, so each OS source
        # answers with its own "no entry" reason.
        ("fqdn:h3.example.test", "openssl"): (
            "Amazon Linux published no advisory for this CVE and package"
        ),
        ("fqdn:h4.example.test", "bash"): (
            "Debian tracker has no entry for this CVE under the package's"
            " name (none yet, or its source package has another name)"
        ),
    }


def test_a_later_scan_with_no_os_keeps_the_stored_os(env):
    con, _, tmp_path = env
    first = tmp_path / "a.csv"
    first.write_text(_HEAD + _row(os="RHEL", rel="9"), encoding="utf-8")
    second = tmp_path / "b.csv"
    second.write_text(_HEAD + _row(product="curl"), encoding="utf-8")
    ingest_service.ingest_file(con, first, now=_T0, scanner="generic")
    ingest_service.ingest_file(con, second, now=_NOW, scanner="generic")
    stored = con.execute(
        "SELECT operating_system, os_major_branch FROM assets"
    ).fetchall()
    assert stored == [("RHEL 9", "rhel-9")]


def test_the_cli_says_how_many_hosts_had_two_oses(tmp_path):
    path = tmp_path / "g.csv"
    path.write_text(
        _HEAD + _row(os="RHEL", rel="9") + _row(product="curl", os="Windows"),
        encoding="utf-8",
    )
    result = _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "t.duckdb"), "ingest", str(path)],
    )
    assert result.exit_code == 0, result.output
    assert (
        "1 host had more than one OS in the file; none was kept (DI-D5)."
        in (result.output)
    )
