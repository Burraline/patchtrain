"""Tests for pairing an ID OSV lacks with one that cites its report (V4-D77)."""

# pylint: disable=missing-function-docstring,protected-access

import types

import grype_adapter_test as grype_case
import osv_scanner_adapter_test as osv_case
import pytest
import trivy_adapter_test as trivy_case

from patchtrain.domain import enums
from patchtrain.domain import osv_record
from patchtrain.domain import records
from patchtrain.ingest import common
from patchtrain.policy import osv as osv_policy
from patchtrain.policy import report_links
from patchtrain.services import evaluate
from patchtrain.store import db
from patchtrain.store import repository

_REPORT = "https://reports.example.test/311"
_Refs = records.AdvisoryReferences


# --- reading the URLs --------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "kept"),
    [
        (_REPORT, _REPORT),
        ("http://reports.example.test/1", "http://reports.example.test/1"),
        ("ftp://reports.example.test/1", None),
        ("javascript:alert(1)", None),
        ("https://reports.example.test/a b", None),
        ("https://reports.example.test/\x07", None),
        ("https://reports.example.test/" + "a" * 500, None),
        (42, None),
        (None, None),
    ],
)
def test_only_a_bounded_http_url_is_kept(value, kept):
    assert common.reference_url(value) == kept


def test_urls_are_kept_once_in_order_up_to_the_cap():
    urls = [f"https://reports.example.test/{n % 70}" for n in range(200)]

    found = common.references("not a url", ["bad", *urls])

    assert found.primary is None
    assert found.urls == tuple(
        f"https://reports.example.test/{n}" for n in range(common.MAX_URLS)
    )
    assert common.references(_REPORT, "not a list") == _Refs(_REPORT, ())


def test_trivy_keeps_each_kept_ids_urls_once():
    data = trivy_case._with_vulnerabilities(
        trivy_case._vulnerability(
            VulnerabilityID="NSWG-ECO-9001",
            FixedVersion=">=1.0.1",
            PrimaryURL=_REPORT,
            References=[_REPORT],
        ),
        trivy_case._vulnerability(
            VulnerabilityID="cve-2099-50001",
            FixedVersion="1.0.1",
            PrimaryURL="https://avd.example.test/cve-2099-50001",
            References=["https://advisories.example.test/1", _REPORT],
        ),
        trivy_case._vulnerability(
            VulnerabilityID="CVE-2099-50001",
            PkgName="other-lib",
            FixedVersion="2.0.1",
            PrimaryURL="https://later.example.test/ignored",
        ),
    )

    parsed = trivy_case._parse_bytes(data)

    assert dict(parsed.references) == {
        "CVE-2099-50001": _Refs(
            "https://avd.example.test/cve-2099-50001",
            ("https://advisories.example.test/1", _REPORT),
        ),
        "NSWG-ECO-9001": _Refs(_REPORT, (_REPORT,)),
    }


def test_trivy_keeps_no_urls_for_an_id_it_refused():
    data = trivy_case._with_vulnerabilities(
        trivy_case._vulnerability(
            VulnerabilityID="CVE-2099-50002",
            InstalledVersion=None,
            PrimaryURL=_REPORT,
        )
    )

    assert not trivy_case._parse_bytes(data).references


def test_grype_reads_the_entry_whose_id_the_finding_took():
    match = grype_case._match(vid="GHSA-2099-aaaa-0001", related=())
    match["vulnerability"]["dataSource"] = "https://ghsa.example.test/1"
    match["vulnerability"]["urls"] = [_REPORT, "nope"]
    related = grype_case._match(vid="GHSA-2099-aaaa-0002", name="other-lib")
    related["relatedVulnerabilities"] = [
        {
            "id": "CVE-2099-50002",
            "dataSource": "https://nvd.example.test/2",
            "urls": [_REPORT],
        }
    ]

    parsed = grype_case._parse(grype_case._report(match, related))

    found = dict(parsed.references)
    assert found["GHSA-2099-AAAA-0001"] == _Refs(
        "https://ghsa.example.test/1", (_REPORT,)
    )
    cited = {f.advisory_id.upper() for f in parsed.findings}
    assert set(found) <= cited


def test_osv_scanner_reads_the_records_references():
    record = osv_case._record("GHSA-test-0001", aliases=["CVE-2099-50001"])
    record["references"] = [{"type": "REPORT", "url": _REPORT}, {"url": 3}]

    parsed = osv_case._parse(
        osv_case._report(osv_case._package(records=[record]))
    )

    (finding,) = parsed.findings
    assert dict(parsed.references) == {
        finding.advisory_id.upper(): _Refs(None, (_REPORT,))
    }


def _scan(asset, references, *ids):
    return types.SimpleNamespace(
        references=tuple(references.items()),
        findings=[
            types.SimpleNamespace(asset_id=asset, advisory_id=i) for i in ids
        ],
    )


def test_the_store_keeps_each_assets_newest_urls(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    old = {"NSWG-ECO-9001": _Refs("https://a.test/1")}
    new = {"NSWG-ECO-9001": _Refs(_REPORT, (_REPORT, "https://b.test/2"))}
    repository._upsert_references(con, _scan("app", old, "nswg-eco-9001"))
    repository._upsert_references(con, _scan("other", old, "NSWG-ECO-9001"))
    repository._upsert_references(con, _scan("app", new, "NSWG-ECO-9001"))
    repository._upsert_references(con, _scan("app", new, "X-1"))

    found = repository.advisory_references(
        con,
        {("app", "NSWG-ECO-9001"), ("other", "NSWG-ECO-9001"), ("app", "X-1")},
    )

    assert found == {
        ("app", "NSWG-ECO-9001"): _Refs(_REPORT, (_REPORT, "https://b.test/2")),
        ("other", "NSWG-ECO-9001"): _Refs("https://a.test/1"),
    }
    assert not repository.advisory_references(con, set())


# --- links that name one report ---------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://hackerone.com/reports/311333",
        "https://hackerone.com/reports/311333/",
        "https://github.com/acme/widget/issues/12",
        "https://github.com/acme/widget/pull/12",
        "https://github.com/acme/widget/commit/0123abc",
        "https://github.com/acme/widget/security/advisories/"
        "GHSA-2c2c-3c3c-4c4c",
        "https://github.com/advisories/GHSA-2c2c-3c3c-4c4c",
        "https://gitlab.com/acme/tools/widget/-/issues/7",
        "https://nvd.nist.gov/vuln/detail/CVE-2099-50001",
        "https://www.npmjs.com/advisories/1234",
        "https://security.snyk.io/vuln/SNYK-JS-WIDGET-123456",
        "https://huntr.com/bounties/0b1c2d3e-aaaa",
    ],
)
def test_a_link_to_one_report_counts(url):
    assert report_links.names_one_report(url)


@pytest.mark.parametrize(
    "url",
    [
        None,
        "",
        "https://github.com/acme/widget",
        "https://github.com/acme/widget/",
        "https://github.com/acme/widget/issues",
        "https://github.com/acme/widget/releases/tag/v1.0.1",
        "https://github.com/acme/widget/blob/main/CHANGELOG.md",
        "https://nvd.nist.gov/",
        "https://nvd.nist.gov",
        "https://www.npmjs.com/package/widget",
        "https://hackerone.com/reports/311333?x=1",
        "https://hackerone.com:8443/reports/311333",
        "ftp://hackerone.com/reports/311333",
        "https://hackerone.com.example.test/reports/311333",
        "https://reports.example.test/311",
        "https://avd.aquasec.com/nvd/cve-2099-50001",
    ],
)
def test_a_general_link_does_not_count(url):
    assert not report_links.names_one_report(url)


# --- the pairing -------------------------------------------------------------

_ASSET = "repo:example.test/app"
_H1 = "https://hackerone.com/reports/311333"


def _finding(advisory, fix, asset=_ASSET):
    return records.FindingRecord(
        asset_id=asset,
        advisory_id=advisory,
        cve_id=advisory if advisory.startswith("CVE-") else None,
        package_key="example-lib",
        raw_plugin_id=None,
        title=None,
        cvss_score=None,
        package_name="example-lib",
        installed_version="1.0.0",
        scanner_fixed_ver=fix,
        package_ecosystem=enums.PackageEcosystem.NPM,
    )


def _advisory(osv_id="GHSA-2099-0001", alias="CVE-2099-50001"):
    return osv_record.Advisory(osv_id, (alias,), "2099", False, ())


def _feeds(references, asset=_ASSET):
    return types.SimpleNamespace(
        references={(asset, k): v for k, v in references.items()},
        osv_named={},
    )


_CITED = {
    "NSWG-ECO-9001": _Refs(_H1, (_H1,)),
    "CVE-2099-50001": _Refs("https://avd.example.test/1", (_H1,)),
}
_WEIGHED = [("CVE-2099-50001", [_advisory()]), ("NSWG-ECO-9001", [])]
_FINDINGS = [
    _finding("CVE-2099-50001", "1.0.1"),
    _finding("NSWG-ECO-9001", ">=1.0.1"),
]


def test_an_id_osv_lacks_pairs_with_the_one_citing_its_report():
    found = evaluate._same_reports(
        ["NSWG-ECO-9001"], _FINDINGS, _WEIGHED, _feeds(_CITED)
    )

    assert found == {"NSWG-ECO-9001": ("CVE-2099-50001", ">=1.0.1")}


@pytest.mark.parametrize(
    "link",
    ["https://github.com/acme/widget", "https://nvd.nist.gov/"],
)
def test_a_general_link_pairs_nothing(link):
    # From the V4-D77 review: a project home page and a bare host each
    # paired two unrelated IDs.
    cited = {
        "NSWG-ECO-9001": _Refs(link, (link,)),
        "CVE-2099-50001": _Refs("https://avd.example.test/1", (link,)),
    }

    assert not evaluate._same_reports(
        ["NSWG-ECO-9001"], _FINDINGS, _WEIGHED, _feeds(cited)
    )


def test_a_link_two_listed_ids_cite_pairs_nothing():
    cited = {**_CITED, "CVE-2099-50002": _Refs(None, (_H1,))}
    weighed = [
        *_WEIGHED,
        ("CVE-2099-50002", [_advisory("GHSA-2099-0002", "CVE-2099-50002")]),
    ]

    assert not evaluate._same_reports(
        ["NSWG-ECO-9001"], _FINDINGS, weighed, _feeds(cited)
    )


def test_another_assets_links_pair_nothing():
    assert not evaluate._same_reports(
        ["NSWG-ECO-9001"], _FINDINGS, _WEIGHED, _feeds(_CITED, "other")
    )


@pytest.mark.parametrize(
    "cited",
    [
        {},
        {**_CITED, "NSWG-ECO-9001": _Refs(None, (_H1,))},
        {**_CITED, "CVE-2099-50001": _Refs("https://avd.example.test/1")},
        {"NSWG-ECO-9001": _Refs(_H1, (_H1,))},
    ],
)
def test_without_a_shared_primary_url_nothing_pairs(cited):
    findings = [_finding("NSWG-ECO-9001", ">=1.0.1")]

    assert not evaluate._same_reports(
        ["NSWG-ECO-9001"], findings, _WEIGHED, _feeds(cited)
    )


def _target(version="1.0.1"):
    return osv_policy.PackageTarget(version, "clears its one open advisory")


@pytest.mark.parametrize(
    ("fix", "version", "reason"),
    [
        (
            ">=1.0.1",
            "1.0.1",
            "clears its one open advisory; NSWG-ECO-9001 is the same report"
            " as CVE-2099-50001",
        ),
        (
            "1.0.0",
            "1.0.1",
            "clears its one open advisory; NSWG-ECO-9001 is the same report"
            " as CVE-2099-50001",
        ),
        (
            ">=1.2.0",
            None,
            "NSWG-ECO-9001 is not in OSV, so no single version can be checked"
            " against it",
        ),
        (
            None,
            None,
            "NSWG-ECO-9001 is not in OSV, so no single version can be checked"
            " against it",
        ),
        (
            "not a version",
            None,
            "NSWG-ECO-9001 is not in OSV, so no single version can be checked"
            " against it",
        ),
    ],
)
def test_a_pair_counts_only_when_its_fix_is_at_or_below_the_target(
    fix, version, reason
):
    paired = {"NSWG-ECO-9001": ("CVE-2099-50001", fix)}
    first = _finding("CVE-2099-50001", "1.0.1")

    found = evaluate._with_pairs(
        enums.PackageEcosystem.NPM, _target(), paired, first, _feeds({})
    )

    assert (found.version, found.reason) == (version, reason)


def test_no_pair_or_no_target_is_left_as_it_is():
    first = _finding("CVE-2099-50001", "1.0.1")
    none = osv_policy.PackageTarget(None, "no release clears it")
    paired = {"NSWG-ECO-9001": ("CVE-2099-50001", "1.0.1")}

    assert (
        evaluate._with_pairs(
            enums.PackageEcosystem.NPM, _target(), {}, first, _feeds({})
        )
        == _target()
    )
    assert (
        evaluate._with_pairs(
            enums.PackageEcosystem.NPM, none, paired, first, _feeds({})
        )
        == none
    )
