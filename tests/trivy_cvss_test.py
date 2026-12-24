"""A Trivy finding's CVSS score (V4-D23).

The score is the one of the vendor Trivy took the severity from
(`SeveritySource`), V3 over V2 over V4.0, and empty when that vendor
has none. Synthetic reports only (`example.test`, `CVE-2099-*`).
"""

import datetime
import io
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.ingest import trivy
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_T0 = datetime.datetime(2099, 1, 3, tzinfo=datetime.timezone.utc)
_NOW = datetime.datetime(2026, 11, 27, 8, 0, tzinfo=datetime.timezone.utc)
_UNSCORED_CVE = "CVE-2099-48001"  # In neither the KEV nor the EPSS sample.


def _vulnerability(cve=_UNSCORED_CVE, name="pkg", **fields):
    item = {
        "VulnerabilityID": cve,
        "PkgName": name,
        "InstalledVersion": "1.0.0",
        "Severity": "HIGH",
    }
    item.update(fields)
    return item


def _report(*vulnerabilities):
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "registry.example.test/team/app:1",
            "ArtifactType": "container_image",
            "Results": [
                {
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Vulnerabilities": list(vulnerabilities),
                }
            ],
        }
    ).encode()


def _score(*vulnerabilities):
    scan = trivy.parse(io.BytesIO(_report(*vulnerabilities)), observed_at=_T0)
    return [f.cvss_score for f in scan.findings]


def _cvss(**vendors):
    return {"CVSS": vendors}


# --- which score ------------------------------------------------------------


def test_the_score_is_the_severity_sources_v3_score():
    assert _score(
        _vulnerability(
            SeveritySource="ghsa",
            **_cvss(
                ghsa={"V3Score": 8.1, "V2Score": 5.0},
                nvd={"V3Score": 9.8, "V2Score": 7.5},
            ),
        )
    ) == [8.1]


def test_without_a_v3_score_it_is_the_v2_score():
    assert _score(
        _vulnerability(SeveritySource="nvd", **_cvss(nvd={"V2Score": 6.8}))
    ) == [6.8]


def test_with_only_a_v4_score_it_is_the_v4_score():
    # New GHSA records often carry only CVSS 4.0.
    assert _score(
        _vulnerability(
            SeveritySource="ghsa",
            **_cvss(ghsa={"V40Score": 8.7}, nvd={"V3Score": 9.8}),
        )
    ) == [8.7]


def test_v3_and_v2_come_before_the_v4_score():
    assert _score(
        _vulnerability(
            SeveritySource="ghsa",
            **_cvss(ghsa={"V40Score": 8.7, "V3Score": 7.5}),
        ),
        _vulnerability(
            cve="CVE-2099-48002",
            SeveritySource="ghsa",
            **_cvss(ghsa={"V40Score": 8.7, "V2Score": 5.0}),
        ),
    ) == [7.5, 5.0]


@pytest.mark.parametrize("value", [10.5, -1, "8.7", True, None])
def test_a_bad_v4_score_gives_no_score(value):
    assert _score(
        _vulnerability(SeveritySource="ghsa", **_cvss(ghsa={"V40Score": value}))
    ) == [None]


def test_a_v3_score_of_zero_is_a_score_not_a_gap():
    assert _score(
        _vulnerability(
            SeveritySource="nvd",
            **_cvss(nvd={"V3Score": 0.0, "V2Score": 6.8}),
        )
    ) == [0.0]


def test_an_integer_score_is_read_as_a_float():
    (score,) = _score(
        _vulnerability(SeveritySource="nvd", **_cvss(nvd={"V3Score": 7}))
    )
    assert score == 7.0 and isinstance(score, float)


def test_no_vendor_is_guessed_when_the_source_has_no_score():
    assert _score(
        _vulnerability(
            SeveritySource="redhat",
            **_cvss(nvd={"V3Score": 9.8}, ghsa={"V3Score": 8.1}),
        )
    ) == [None]


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"SeveritySource": "nvd"},
        {"CVSS": {"nvd": {"V3Score": 9.8}}},
        {"SeveritySource": 7, "CVSS": {"nvd": {"V3Score": 9.8}}},
        {"SeveritySource": "nvd", "CVSS": []},
        {"SeveritySource": "nvd", "CVSS": {"nvd": "9.8"}},
        {"SeveritySource": "nvd", "CVSS": {"nvd": {}}},
    ],
)
def test_a_missing_or_malformed_part_gives_no_score_and_no_refusal(fields):
    scan = trivy.parse(
        io.BytesIO(_report(_vulnerability(**fields))), observed_at=_T0
    )
    assert [f.cvss_score for f in scan.findings] == [None]
    assert scan.refused_rows == 0


@pytest.mark.parametrize(
    "value", [-0.1, 10.1, 100, "9.8", True, False, None, [9.8], {"x": 1}]
)
def test_a_score_that_is_not_a_number_in_range_is_ignored(value):
    assert _score(
        _vulnerability(SeveritySource="nvd", **_cvss(nvd={"V3Score": value}))
    ) == [None]


def test_a_bad_v3_score_falls_back_to_the_v2_score():
    assert _score(
        _vulnerability(
            SeveritySource="nvd",
            **_cvss(nvd={"V3Score": 12.0, "V2Score": 6.8}),
        )
    ) == [6.8]


def test_each_finding_has_its_own_score():
    assert _score(
        _vulnerability(
            name="a", SeveritySource="nvd", **_cvss(nvd={"V3Score": 9.8})
        ),
        _vulnerability(name="b"),
        _vulnerability(
            name="c", SeveritySource="ghsa", **_cvss(ghsa={"V3Score": 4.3})
        ),
    ) == [9.8, None, 4.3]


# --- what it changes --------------------------------------------------------


def _decision(tmp_path, data):
    con = db.connect(tmp_path / "t.duckdb")
    directory = tmp_path / "t.duckdb.snapshots"
    feed_service.sync_feeds(
        con,
        directory,
        now=_T0,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
    )
    path = tmp_path / "r.json"
    path.write_bytes(data)
    ingest_service.ingest_file(con, path, now=_T0)
    result = evaluate_service.evaluate(con, directory, now=_NOW)
    con.close()
    (decision,) = result.decisions
    return decision


def test_a_finding_with_no_epss_is_scored_by_its_cvss(tmp_path):
    decision = _decision(
        tmp_path,
        _report(
            _vulnerability(SeveritySource="nvd", **_cvss(nvd={"V3Score": 9.8}))
        ),
    )
    assert decision.evaluated_cvss == 9.8
    assert decision.priority_tier == enums.PriorityTier.ACT_SOON


def test_a_finding_with_no_score_stays_unscored(tmp_path):
    decision = _decision(tmp_path, _report(_vulnerability()))
    assert decision.evaluated_cvss is None
    assert decision.priority_tier == enums.PriorityTier.UNSCORED
