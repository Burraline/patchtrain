"""Tests for user VEX files (spec v0.4 V4-D41 to V4-D45)."""

# pylint: disable=missing-function-docstring

import datetime
import json

import pytest
from java_runtime_test import _env  # pylint: disable=unused-import
from java_runtime_test import _evaluate
from java_runtime_test import _ingest
from java_runtime_test import _NOW
from java_runtime_test import _REPO
from typer.testing import CliRunner

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.ingest import vex
from patchtrain.policy import vex as vex_policy
from patchtrain.services import errors
from patchtrain.services import vex as vex_service
from patchtrain.store import db
from patchtrain.store import vex as vex_store

_T = datetime.datetime(2099, 1, 15, tzinfo=datetime.UTC)
_LIB = "pkg:maven/org.example.test/lib"


def _openvex(statements, doc_id="https://example.test/vex/1", when=None):
    return json.dumps(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": doc_id,
            "author": "Example Security",
            "timestamp": when or "2099-01-15T00:00:00Z",
            "version": 1,
            "statements": statements,
        }
    ).encode()


def _statement(**fields):
    item = {
        "vulnerability": {
            "name": "CVE-2099-71001",
            "aliases": ["GHSA-aaaa-bbbb-cccc"],
        },
        "products": [{"@id": _LIB + "@1.0.0"}],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
    }
    item.update(fields)
    return item


# --- package URLs ------------------------------------------------------------


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        (
            "pkg:maven/org.example/lib@1.2.3",
            ("maven", "org.example:lib", "1.2.3"),
        ),
        ("pkg:maven/org.example/lib", ("maven", "org.example:lib", None)),
        ("pkg:npm/%40scope/kit@1.0.0", ("npm", "@scope/kit", "1.0.0")),
        ("pkg:npm/@scope/kit", ("npm", "@scope/kit", None)),
        ("pkg:npm/qs@6.5.0?x=1#sub", ("npm", "qs", "6.5.0")),
        (
            "pkg:pypi/Django_Rest.Framework@3.0",
            ("pypi", "django-rest-framework", "3.0"),
        ),
        (
            "pkg:golang/golang.org/x/text@v0.13.0",
            ("golang", "golang.org/x/text", "v0.13.0"),
        ),
        ("pkg:deb/debian/openssl@1.1.1", None),
        ("pkg:maven/onlygroup@1.0", None),
        ("cpe:2.3:a:example:lib:1.0", None),
        ("pkg:npm/qs@bad version", None),
        (42, None),
    ],
)
def test_package_urls_split_into_what_findings_store(purl, expected):
    assert vex.package(purl) == expected


# --- parsing -----------------------------------------------------------------


def test_an_openvex_file_gives_one_statement_per_advisory_and_package():
    read = vex.parse(_openvex([_statement()]))
    assert (read.kind, read.document_id, read.author) == (
        "openvex",
        "https://example.test/vex/1",
        "Example Security",
    )
    assert read.issued_at == _T
    assert read.statements == (
        records.UserVexStatement(
            "CVE-2099-71001",
            "maven",
            "org.example.test:lib",
            "1.0.0",
            "not_affected",
            "vulnerable_code_not_in_execute_path",
            None,
            _T,
        ),
        records.UserVexStatement(
            "GHSA-AAAA-BBBB-CCCC",
            "maven",
            "org.example.test:lib",
            "1.0.0",
            "not_affected",
            "vulnerable_code_not_in_execute_path",
            None,
            _T,
        ),
    )


def test_not_affected_without_a_reason_is_refused_and_counted():
    read = vex.parse(
        _openvex(
            [
                _statement(justification=None),
                _statement(status="affected", justification=None),
            ]
        )
    )
    assert read.refused == 1
    assert [s.status for s in read.statements] == ["affected", "affected"]


def test_subcomponents_count_and_other_types_are_unmatched():
    product = {
        "@id": "pkg:oci/app@sha256%3Aabc",
        "subcomponents": [
            {"@id": "pkg:npm/qs@6.5.0"},
            {"@id": "pkg:apk/wolfi/openssl@3"},
        ],
    }
    read = vex.parse(_openvex([_statement(products=[product])]))
    assert read.unmatched == 2
    assert {(s.purl_type, s.name) for s in read.statements} == {("npm", "qs")}


def test_a_csaf_vex_file_reads_flags_threats_and_relationships():
    document = {
        "document": {
            "category": "csaf_vex",
            "publisher": {"name": "Example PSIRT"},
            "tracking": {
                "id": "EX-2099-0001",
                "current_release_date": "2099-01-15T00:00:00+00:00",
            },
        },
        "product_tree": {
            "branches": [
                {
                    "product": {
                        "product_id": "LIB",
                        "product_identification_helper": {
                            "purl": _LIB + "@1.0.0"
                        },
                    }
                }
            ],
            "full_product_names": [
                {
                    "product_id": "QS",
                    "product_identification_helper": {
                        "purl": "pkg:npm/qs@6.5.0"
                    },
                }
            ],
            "relationships": [
                {
                    "product_reference": "QS",
                    "relates_to_product_reference": "APP",
                    "full_product_name": {"product_id": "APP:QS"},
                }
            ],
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2099-71001",
                "product_status": {
                    "known_not_affected": ["LIB", "APP:QS"],
                    "fixed": ["QS"],
                },
                "flags": [
                    {"label": "component_not_present", "product_ids": ["LIB"]}
                ],
                "threats": [
                    {
                        "category": "impact",
                        "details": "Only reachable with a debug flag.",
                        "product_ids": ["APP:QS"],
                    }
                ],
            }
        ],
    }
    read = vex.parse(json.dumps(document).encode())
    assert (read.kind, read.document_id, read.author) == (
        "csaf_vex",
        "EX-2099-0001",
        "Example PSIRT",
    )
    assert [
        (s.name, s.status, s.justification, s.impact) for s in read.statements
    ] == [
        ("org.example.test:lib", "not_affected", "component_not_present", None),
        ("qs", "not_affected", None, "Only reachable with a debug flag."),
        ("qs", "fixed", None, None),
    ]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"\xff", "not valid UTF-8"),
        (b"{", "not valid JSON"),
        (b'{"a": 1, "a": 2}', "names a key twice"),
        (b'{"x": NaN}', "not valid JSON"),
        (b'{"bomFormat": "CycloneDX"}', "not an OpenVEX or CSAF VEX"),
        (_openvex([_statement(status="maybe")]), "no known status"),
        (
            _openvex([_statement(justification="trust_me")]),
            "unknown justification",
        ),
        (
            _openvex([_statement(vulnerability={"name": "<script>"})]),
            "advisory ID",
        ),
        (_openvex([_statement()], when="yesterday"), "no usable timestamp"),
        (_openvex([_statement(products=[])]), "names no product"),
    ],
)
def test_bad_files_are_refused_without_echo(data, message):
    with pytest.raises(vex.VexError, match=message) as caught:
        vex.parse(data)
    assert "script" not in str(caught.value)


def test_a_file_over_the_cap_is_refused(monkeypatch):
    monkeypatch.setattr(vex, "MAX_BYTES", 10)
    with pytest.raises(vex.VexError, match="larger than 10 bytes"):
        vex.parse(_openvex([_statement()]))


# --- matching ----------------------------------------------------------------


def _said(status, version="1.0.0", when=_T, advisory="CVE-2099-71001"):
    statement = records.UserVexStatement(
        advisory,
        "maven",
        "org.example.test:lib",
        version,
        status,
        "component_not_present" if status == "not_affected" else None,
        None,
        when,
    )
    return ("Example", "a" * 64, statement)


def _decide(rows, installed="1.0.0", advisories=("CVE-2099-71001",)):
    found = vex_policy.decide(
        vex_policy.index(rows),
        enums.PackageEcosystem.MAVEN,
        "org.example.test:lib",
        installed,
        advisories,
    )
    return None if found is None else found.statement.status


def test_a_versioned_statement_matches_that_version_only():
    rows = [_said("not_affected")]
    assert _decide(rows) == "not_affected"
    assert _decide(rows, installed="1.0.1") is None
    assert _decide([_said("not_affected", version=None)], installed="9") == (
        "not_affected"
    )


def test_the_newest_statement_decides_and_a_tie_goes_to_affected():
    later = _T + datetime.timedelta(days=1)
    assert _decide([_said("not_affected"), _said("affected", when=later)]) == (
        "affected"
    )
    assert _decide([_said("affected"), _said("not_affected", when=later)]) == (
        "not_affected"
    )
    assert _decide([_said("not_affected"), _said("affected")]) == "affected"


def test_an_alias_the_finding_names_matches():
    rows = [_said("not_affected", advisory="GHSA-AAAA-BBBB-CCCC")]
    assert _decide(rows, advisories=("ghsa-aaaa-bbbb-cccc",)) == "not_affected"
    assert _decide(rows) is None


def test_go_versions_match_with_or_without_v():
    statement = records.UserVexStatement(
        "CVE-1",
        "golang",
        "golang.org/x/text",
        "v0.13.0",
        "fixed",
        None,
        None,
        _T,
    )
    found = vex_policy.decide(
        vex_policy.index([("a", "b" * 64, statement)]),
        enums.PackageEcosystem.GO,
        "golang.org/x/text",
        "0.13.0",
        ("CVE-1",),
    )
    assert found is not None


# --- storing -----------------------------------------------------------------


def test_a_newer_version_replaces_and_an_older_one_is_not_kept(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    first = vex.parse(_openvex([_statement()]))
    assert vex_store.save(con, first, "1" * 64, _NOW).outcome == "added"
    assert vex_store.save(con, first, "1" * 64, _NOW).outcome == "unchanged"
    newer = vex.parse(
        _openvex([_statement(status="affected")], when="2099-01-16T00:00:00Z")
    )
    saved = vex_store.save(con, newer, "2" * 64, _NOW)
    assert (saved.outcome, saved.replaced_sha256) == ("replaced", "1" * 64)
    assert {s.status for _, _, s in vex_store.statements(con)} == {"affected"}
    assert vex_store.save(con, first, "3" * 64, _NOW).outcome == "older"
    assert vex_store.hashes(con) == ["2" * 64]


# --- end to end --------------------------------------------------------------


def _vex_file(tmp_path, statements, name="vex.json"):
    path = tmp_path / name
    path.write_bytes(_openvex(statements))
    return path


def _lifecycle(result):
    (decision,) = result.decisions
    return decision.lifecycle_state, decision.rationale


def test_not_affected_clears_the_finding_and_the_run_keeps_the_hash(
    env, tmp_path
):
    con, directory, _, report = env
    _ingest(con, report)
    path = _vex_file(tmp_path, [_statement()])
    assert vex_service.looks_like_vex(path)
    assert not vex_service.looks_like_vex(report)
    done = vex_service.ingest_vex(con, path, now=_NOW)
    assert (done.outcome, done.statements) == ("added", 2)
    result = _evaluate(con, directory)
    state, rationale = _lifecycle(result)
    assert state == enums.LifecycleState.VENDOR_NOT_AFFECTED
    assert "lifecycle VENDOR_NOT_AFFECTED: VEX: not affected" in rationale
    assert (
        "VEX not_affected by Example Security:"
        " vulnerable_code_not_in_execute_path"
    ) in rationale
    assert result.run.vex_sha256s == tuple(vex_store.hashes(con))
    assert len(result.run.vex_sha256s) == 1


def test_other_statuses_only_add_evidence(env, tmp_path):
    con, directory, _, report = env
    _ingest(con, report)
    before = _lifecycle(_evaluate(con, directory))[0]
    vex_service.ingest_vex(
        con,
        _vex_file(tmp_path, [_statement(status="fixed", justification=None)]),
        now=_NOW,
    )
    state, rationale = _lifecycle(_evaluate(con, directory))
    assert state == before
    assert "VEX fixed by Example Security: no reason given" in rationale


def test_a_kev_advisory_is_not_cleared_and_is_flagged(env, tmp_path):
    con, directory, folder, _ = env
    report = folder / "kev.json"
    data = json.loads((folder / "report.json").read_text())
    data["Results"][0]["Vulnerabilities"][0][
        "VulnerabilityID"
    ] = "CVE-2099-10001"
    report.write_text(json.dumps(data))
    _ingest(con, report)
    before = _lifecycle(_evaluate(con, directory))[0]
    statement = _statement(vulnerability={"name": "CVE-2099-10001"})
    vex_service.ingest_vex(con, _vex_file(tmp_path, [statement]), now=_NOW)
    state, rationale = _lifecycle(_evaluate(con, directory))
    assert state == before != enums.LifecycleState.VENDOR_NOT_AFFECTED
    assert "not applied: the advisory is on the KEV list" in rationale


def test_the_cli_ingests_a_vex_file_and_refuses_scan_options(env, tmp_path):
    con, _, folder, _ = env
    con.close()
    db_path = str(folder / "t.duckdb")
    path = _vex_file(tmp_path, [_statement(), _statement(justification=None)])
    runner = CliRunner()
    stored = runner.invoke(cli.app, ["--db", db_path, "ingest", str(path)])
    assert stored.exit_code == 0, stored.output
    assert stored.stdout == (
        "Stored OpenVEX https://example.test/vex/1 by Example Security:"
        " 2 statements for the whole fleet; evaluate applies them.\n"
    )
    assert "1 not_affected statements were left out" in stored.stderr
    again = runner.invoke(cli.app, ["--db", db_path, "ingest", str(path)])
    assert "nothing to do" in again.stdout
    refused = runner.invoke(
        cli.app, ["--db", db_path, "ingest", str(path), "--complete"]
    )
    assert refused.exit_code != 0
    assert "is a VEX document" in refused.output


def test_an_unreadable_vex_names_the_file_only(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    path = tmp_path / "bad.json"
    path.write_bytes(_openvex([_statement(status="maybe")]))
    with pytest.raises(errors.UserError, match=r"^bad\.json: a statement"):
        vex_service.ingest_vex(con, path, now=_NOW)
    assert _REPO  # The scan fixture's asset is untouched here.
