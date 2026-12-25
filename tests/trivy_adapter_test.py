"""The Trivy adapter (V2B-D2 and V2B-D3).

Every report is synthetic (`example.test`, `CVE-2099-*`); the fixtures are the
Trivy adapter's own. Messages must never repeat what a file says.
"""

import datetime
import io
import json
import pathlib

import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.ingest import common
from patchtrain.ingest import scanners
from patchtrain.ingest import trivy
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "trivy"
_NOW = datetime.datetime(2099, 1, 3, tzinfo=datetime.timezone.utc)
_LATER = datetime.datetime(2099, 1, 4, tzinfo=datetime.timezone.utc)
_RUNNER = testing.CliRunner()
_DIGEST = "sha256:" + "9" * 64


def _parse(name):
    with open(_FIXTURES / f"{name}.json", "rb") as stream:
        return trivy.parse(stream, observed_at=_NOW)


def _parse_bytes(data):
    return trivy.parse(io.BytesIO(data), observed_at=_NOW)


def _report(**changes):
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "registry.example.test/team/app:1",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Class": "lang-pkgs",
                "Type": "npm",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2099-50001",
                        "PkgName": "example-lib",
                        "InstalledVersion": "1.0.0",
                        "FixedVersion": "1.0.1",
                        "Severity": "HIGH",
                    }
                ],
            }
        ],
    }
    report.update(changes)
    return json.dumps(report).encode()


def _vulnerability(**changes):
    vulnerability = {
        "VulnerabilityID": "CVE-2099-50001",
        "PkgName": "example-lib",
        "InstalledVersion": "1.0.0",
        "Severity": "HIGH",
    }
    vulnerability.update(changes)
    return vulnerability


def _with_vulnerabilities(*vulnerabilities, result_type="npm"):
    result = {
        "Class": "lang-pkgs",
        "Type": result_type,
        "Vulnerabilities": list(vulnerabilities),
    }
    return _report(Results=[result])


# --- identity ------------------------------------------------------------


def test_a_report_over_the_cap_says_what_to_do(monkeypatch):
    # A 96.7 MB report was refused with only the byte counts.
    monkeypatch.setattr(trivy, "MAX_JSON_BYTES", 10)
    with pytest.raises(common.ScanParseError) as raised:
        _parse_bytes(b'{"SchemaVersion": 2, "Results": []}')

    assert str(raised.value) == (
        "the report is larger than the 10 byte limit (Trivy reports are held"
        " to 10 bytes). Most of a report this size is its vulnerability"
        " entries: scan the image with Grype instead, or with Trivy's"
        " --severity or --ignore-unfixed, which leave findings out of the"
        " report"
    )


def test_the_cap_is_256_mib():
    # About 2.6 times the 96.7 MB report of the old-stack trial.
    assert trivy.MAX_JSON_BYTES == 256 * 1024 * 1024


@pytest.mark.parametrize(
    "title",
    ["caf\u00e9 \u65e5\u672c", "emoji \U0001f600 and \u00e9", "plain"],
)
def test_text_outside_ascii_reads_the_same(title):
    # Other characters are read through their JSON escapes, so the
    # report's text stays one byte a character in memory.
    data = _with_vulnerabilities(_vulnerability(Title=title))
    raw = json.dumps(json.loads(data), ensure_ascii=False).encode()
    for given in (raw, b"\xef\xbb\xbf" + raw):
        (finding,) = _parse_bytes(given).findings
        assert finding.title == title


def test_a_character_split_across_pieces_reads_the_same(monkeypatch):
    monkeypatch.setattr(common, "_CHUNK", 7)
    data = json.dumps(
        json.loads(
            _with_vulnerabilities(_vulnerability(Title="\u65e5\U0001f600"))
        ),
        ensure_ascii=False,
    ).encode()
    (finding,) = _parse_bytes(data).findings
    assert finding.title == "\u65e5\U0001f600"


def _load(raw):
    return common.load_json(io.BytesIO(raw), 1 << 20, 1 << 20, "reports")


# A backslash before a character outside ASCII: refused by json.loads when
# the run is odd. Escaping the character must not make it valid.
_ESCAPE_CASES = [
    ('"\\\u00e9"', None),
    ('"\\\\\u00e9"', "\\\u00e9"),
    ('"\\\\\\\u00e9"', None),
    ('"a\\\U0001f600"', None),
    ('"\\\\\U0001f600\\\u00e9"', None),
    ('"\\\\\U0001f600\\\\\u00e9"', "\\\U0001f600\\\u00e9"),
    ('"\\n\u00e9"', "\n\u00e9"),
]


@pytest.mark.parametrize(("text", "value"), _ESCAPE_CASES)
def test_a_backslash_before_other_text_is_judged_as_json_loads_does(
    text, value
):
    raw = ('{"a": %s}' % text).encode()
    if value is None:
        with pytest.raises(ValueError):
            json.loads(raw)
        with pytest.raises(common.ScanParseError, match="not valid JSON"):
            _load(raw)
    else:
        assert json.loads(raw) == {"a": value}
        assert _load(raw) == {"a": value}


@pytest.mark.parametrize("chunk", [1, 2, 3, 7, 8, 9])
@pytest.mark.parametrize(("text", "value"), _ESCAPE_CASES)
def test_a_backslash_run_split_across_pieces_is_judged_the_same(
    monkeypatch, chunk, text, value
):
    monkeypatch.setattr(common, "_CHUNK", chunk)
    raw = ('{"a": %s}' % text).encode()
    if value is None:
        with pytest.raises(common.ScanParseError, match="not valid JSON"):
            _load(raw)
    else:
        assert _load(raw) == {"a": value}


def test_an_odd_run_in_an_earlier_piece_is_refused(monkeypatch):
    # The piece boundary falls between the backslashes and the character.
    monkeypatch.setattr(common, "_CHUNK", 8)
    raw = '{"a": "\\\u00e9"}'.encode()
    assert raw[:8].endswith(b"\\")
    with pytest.raises(common.ScanParseError, match="not valid JSON"):
        _load(raw)


def test_bad_utf8_is_refused_and_size_is_checked_first(monkeypatch):
    with pytest.raises(common.ScanParseError, match="not valid UTF-8"):
        _parse_bytes(b'{"SchemaVersion": 2, "ArtifactName": "\xff"}')
    monkeypatch.setattr(trivy, "MAX_JSON_BYTES", 10)
    monkeypatch.setattr(common, "_CHUNK", 4)
    with pytest.raises(common.ScanParseError, match="larger than the 10"):
        _parse_bytes(b'{"\xff": 2, "SchemaVersion": 2}')


def test_a_repeated_key_in_a_finding_keeps_its_last_value():
    # As json.loads does; the cut builds each object the same way.
    data = _with_vulnerabilities(_vulnerability(Title="first"))
    data = data.replace(
        b'"Title": "first"', b'"Title": "first", "Title": "last"'
    )
    (finding,) = _parse_bytes(data).findings
    assert finding.title == "last"


def test_cutting_unread_fields_changes_no_finding():
    full = _vulnerability(
        Description="long text",
        References=["https://example.test/a"],
        CweIDs=["CWE-79"],
        PublishedDate="2099-01-01T00:00:00Z",
        LastModifiedDate="2099-01-02T00:00:00Z",
        VendorSeverity={"nvd": 3},
        PrimaryURL="https://example.test/b",
        DataSource={"ID": "ghsa"},
        CVSS={"nvd": {"V3Score": 7.5}},
    )
    bare = _vulnerability(CVSS={"nvd": {"V3Score": 7.5}})
    assert (
        _parse_bytes(_with_vulnerabilities(full)).findings
        == _parse_bytes(_with_vulnerabilities(bare)).findings
    )


@pytest.mark.parametrize(
    ("reference", "asset_id", "cluster", "tag"),
    [
        (
            "registry.example.test/team/app:1.4.2",
            "image:registry.example.test/team/app:1.4.2",
            "registry.example.test/team/app",
            "1.4.2",
        ),
        ("Team/App", "image:team/app:latest", "team/app", "latest"),
        (
            "registry.example.test:5000/team/app",
            "image:registry.example.test:5000/team/app:latest",
            "registry.example.test:5000/team/app",
            "latest",
        ),
        (
            f"team/app@{_DIGEST}",
            "image:team/app:@999999999999",
            "team/app",
            "@999999999999",
        ),
        (
            f"team/app:v1@{_DIGEST}",
            "image:team/app:v1",
            "team/app",
            "v1",
        ),
    ],
)
def test_image_identity(reference, asset_id, cluster, tag):
    result = identity.image_identity(reference)
    assert (result.asset_id, result.cluster, result.tag) == (
        asset_id,
        cluster,
        tag,
    )
    assert result.asset_type == enums.AssetType.CONTAINER


def test_two_tags_are_two_assets_with_one_cluster():
    one = identity.image_identity("team/app:1")
    two = identity.image_identity("team/app:2")
    assert one.asset_id != two.asset_id
    assert one.cluster == two.cluster == "team/app"


@pytest.mark.parametrize(
    "reference",
    [
        "",
        "   ",
        "a b",
        "app:",
        "app:Bad Tag",
        "app@sha256:xyz",
        f"@{_DIGEST}",
        "/app",
        "team/",
        "x" * 300,
        "app\x1b[31m",
        "app" + chr(0x202E),
        "app" + chr(0x200B),
        "ap\np",
    ],
)
def test_bad_image_references_are_refused(reference):
    with pytest.raises(ValueError):
        identity.image_identity(reference)


def test_repository_and_filesystem_identity():
    repo = identity.repository_identity("https://Git.example.test/Team/App.git")
    assert repo.asset_id == "repo:https://git.example.test/team/app.git"
    assert repo.asset_type == enums.AssetType.REPO
    assert repo.cluster == "https://git.example.test/team/app.git"
    path = identity.filesystem_identity("/srv/App")
    assert path.asset_id == "fs:/srv/App"
    assert path.cluster is None


@pytest.mark.parametrize(
    ("name", "asset_id"),
    [
        ("/home/a/app", "repo:/home/a/app"),
        ("/home/b/app", "repo:/home/b/app"),
        ("C:\\src\\app", "repo:c:\\src\\app"),
        ("c:/src/app", "repo:c:/src/app"),
        ("\\\\share\\src\\app", "repo:\\\\share\\src\\app"),
        (
            "git@git.example.test:team/app.git",
            "repo:git@git.example.test:team/app.git",
        ),
        (
            "https://user:s3cret@Git.example.test/team/app.git",
            "repo:https://git.example.test/team/app.git",
        ),
        (
            "https://tok@git.example.test:8443/team/a@b.git",
            "repo:https://git.example.test:8443/team/a@b.git",
        ),
        (
            "ssh://git@git.example.test/team/app",
            "repo:ssh://git.example.test/team/app",
        ),
        # Owner, 2026-12-08: the query and fragment are dropped too.
        (
            "https://git.example.test/team/app.git?token=abc",
            "repo:https://git.example.test/team/app.git",
        ),
        (
            "https://git.example.test/team/app.git#frag",
            "repo:https://git.example.test/team/app.git",
        ),
        (
            "https://git.example.test?token=abc",
            "repo:https://git.example.test",
        ),
        (
            "https://u:p@git.example.test:8443/a/b?x=1#y",
            "repo:https://git.example.test:8443/a/b",
        ),
        ("https://[2001:db8::1]:8443/a", "repo:https://[2001:db8::1]:8443/a"),
        ("https://git.example.test:/a", "repo:https://git.example.test:/a"),
    ],
)
def test_a_repository_name_is_a_url_or_a_full_path(name, asset_id):
    """Two checkouts with the same folder name are two assets, and a
    URL's user name and password never reach the ID."""
    built = identity.repository_identity(name)
    assert (built.asset_id, built.cluster) == (asset_id, asset_id[5:])


@pytest.mark.parametrize(
    "name", [".", "./", "app", "../app", "team/app", "~/app", "C:app"]
)
def test_a_relative_path_is_refused_for_a_repository_or_a_folder(name):
    for build in (identity.repository_identity, identity.filesystem_identity):
        with pytest.raises(ValueError) as caught:
            build(name)
        assert str(caught.value) == (
            "it is a relative path (such as `.`), which names a different"
            " folder depending on where Trivy ran, so two folders could"
            " become one asset; re-run Trivy with the folder's full path,"
            " from inside the folder: trivy fs --format json --output"
            ' report.json "$PWD"'
        )


@pytest.mark.parametrize(
    "name", ["https://", "https:///team/app", "https://user:pw@/team/app"]
)
def test_a_repository_url_with_no_host_is_refused(name):
    with pytest.raises(ValueError, match=r"^the repository URL has no host$"):
        identity.repository_identity(name)


@pytest.mark.parametrize(
    "name",
    [
        # An unencoded `/` in the password ends the host part at `user:p`.
        "https://user:p/ss@git.example.test/x",
        "https://git.example.test:84a3/x",
        "https://[2001:db8::1/x",
        "https://git.example.test]:8443/x",
    ],
)
def test_a_repository_url_whose_port_is_not_a_number_is_refused(name):
    """The user part must never stay."""
    with pytest.raises(ValueError) as caught:
        identity.repository_identity(name)
    assert str(caught.value) == (
        "the repository URL's host part is not a host with an optional"
        " numeric port (is there an unencoded `/` in a password?)"
    )


@pytest.mark.parametrize(
    "name",
    [
        # Documented as not detected: the text before the
        # first `/` reads as `host:port`, and `@` is legal in a path.
        "https://user:123/abc@git.example.test/x",
        "https://user:/tok@git.example.test/x",
        "https://to/ken@git.example.test/x",
    ],
)
def test_a_slash_in_a_password_is_not_detected_when_the_host_part_is_valid(
    name,
):
    asset = identity.repository_identity(name)
    assert asset.asset_id == "repo:" + name
    assert "@" in asset.asset_id


@pytest.mark.parametrize("kind", ["repository", "filesystem"])
def test_a_report_of_a_relative_folder_is_refused(kind):
    """`trivy fs .` writes `ArtifactName` `.` for any folder."""
    with pytest.raises(common.ScanParseError) as caught:
        _parse_bytes(_report(ArtifactName=".", ArtifactType=kind))
    assert str(caught.value).startswith(
        "the artifact name: it is a relative path (such as `.`)"
    )


# --- reading the fixtures --------------------------------------------------


def test_rhel_image_exact():
    scan = _parse("image_rhel9")
    (asset,) = scan.assets
    assert asset.asset_id == "image:registry.example.test/team/app:1.4.2"
    assert asset.asset_type == enums.AssetType.CONTAINER
    assert asset.identity_confidence == enums.IdentityConfidence.HIGH
    assert asset.operating_system == "redhat 9.4"
    assert asset.cluster == "registry.example.test/team/app"
    assert asset.hostname is None and asset.ip_address is None
    by_id = {f.advisory_id: f for f in scan.findings}
    openssl = by_id["CVE-2099-30001"]
    assert (
        openssl.package_name,
        openssl.arch,
        openssl.installed_version,
        openssl.scanner_fixed_ver,
        openssl.package_ecosystem,
        openssl.cve_id,
    ) == (
        "openssl-libs",
        "x86_64",
        "1:3.0.7-27.el9",
        "1:3.0.7-28.el9",
        enums.PackageEcosystem.RPM,
        "CVE-2099-30001",
    )
    assert by_id["CVE-2099-30002"].scanner_fixed_ver is None
    npm = by_id["GHSA-2099-aaaa-bbbb"]
    assert npm.cve_id is None
    assert npm.package_ecosystem == enums.PackageEcosystem.NPM
    assert npm.arch == ""
    # The severity source is redhat, whose V3 score is 9.8 (V4-D23).
    assert all(f.cvss_score == 9.8 for f in scan.findings)
    assert all(f.raw_plugin_id is None for f in scan.findings)
    assert scan.coverage[0].credentialed_checks_passed is True


@pytest.mark.parametrize(
    ("name", "asset_id", "ecosystem"),
    [
        (
            "image_alpine",
            "image:registry.example.test/tools/runner:3.20",
            enums.PackageEcosystem.APK,
        ),
        (
            "image_debian",
            "image:registry.example.test/tools/builder:12",
            enums.PackageEcosystem.DEB,
        ),
        (
            "image_amazon2023",
            "image:registry.example.test/team/app:2.0.0-al2023",
            enums.PackageEcosystem.RPM,
        ),
        (
            "image_no_tag",
            "image:registry.example.test/team/app:latest",
            None,
        ),
        (
            "image_digest_only",
            "image:registry.example.test/team/app:@999999999999",
            None,
        ),
        ("repository", "repo:https://git.example.test/team/app.git", None),
        ("filesystem", "fs:/srv/app", None),
    ],
)
def test_artifact_kinds(name, asset_id, ecosystem):
    scan = _parse(name)
    assert scan.assets[0].asset_id == asset_id
    assert {f.asset_id for f in scan.findings} == {asset_id}
    if ecosystem is not None:
        assert ecosystem in {f.package_ecosystem for f in scan.findings}


def test_same_package_at_two_versions_is_two_findings():
    scan = _parse("two_versions")
    slots = {
        (f.advisory_id, f.package_name, f.package_slot, f.installed_version)
        for f in scan.findings
    }
    assert slots == {
        (
            "CVE-2099-37001",
            "kernel-modules",
            "5.14.0-362.el9",
            "5.14.0-362.el9",
        ),
        (
            "CVE-2099-37001",
            "kernel-modules",
            "5.14.0-427.el9",
            "5.14.0-427.el9",
        ),
        ("CVE-2099-37002", "example-lib", "1.0.0", "1.0.0"),
        ("CVE-2099-37002", "example-lib", "2.0.0", "2.0.0"),
    }


def test_a_single_version_has_no_slot():
    assert {f.package_slot for f in _parse("image_rhel9").findings} == {""}


def test_missing_required_fields_are_refused_and_counted():
    scan = _parse("missing_fields")
    assert [f.advisory_id for f in scan.findings] == ["CVE-2099-38001"]
    assert scan.refused_rows == 4


def test_results_that_are_not_packages_are_skipped_and_counted():
    scan = _parse("no_vulnerabilities")
    assert not scan.findings
    assert scan.skipped_results == 3


def test_every_status_and_severity_is_read():
    scan = _parse("statuses_and_severities")
    severities = {f.advisory_id: f.source_facts.severity for f in scan.findings}
    assert len(severities) == 8
    assert severities["CVE-2099-39000"] is None
    assert severities["CVE-2099-39001"] == enums.SourceSeverity.LOW
    assert severities["CVE-2099-39004"] == enums.SourceSeverity.CRITICAL
    assert scan.refused_rows == 0


def test_hostile_values_are_refused_not_stored():
    scan = _parse("hostile_values")
    assert scan.refused_rows == 2
    for finding in scan.findings:
        for text in (finding.package_name, finding.title):
            assert text is None or text.isprintable()
        assert len(finding.title or "") <= 300


@pytest.mark.parametrize(
    "name",
    ["not_trivy", "wrong_types", "wrong_vulnerabilities_type", "malformed"],
)
def test_files_that_are_not_readable_are_refused(name):
    with pytest.raises(common.ScanParseError):
        _parse(name)


# --- parsing details -------------------------------------------------------


def test_an_unknown_severity_word_is_no_severity_not_a_refusal():
    scan = _parse_bytes(
        _with_vulnerabilities(_vulnerability(Severity="EXTREME"))
    )
    assert scan.refused_rows == 0
    assert scan.findings[0].source_facts.severity is None


def test_a_missing_severity_is_a_refusal():
    bad = _vulnerability()
    del bad["Severity"]
    scan = _parse_bytes(_with_vulnerabilities(bad))
    assert (scan.findings, scan.refused_rows) == ((), 1)


@pytest.mark.parametrize(
    "bad",
    [
        {"VulnerabilityID": "CVE 2099 1"},
        {"VulnerabilityID": "=cmd|' /c calc'!A0"},
        {"VulnerabilityID": 12},
        {"PkgName": ""},
        {"PkgName": "x" * 300},
        {"PkgName": "a\x1bb"},
        {"InstalledVersion": None},
        {"InstalledVersion": 1.5},
        {"Severity": ["HIGH"]},
        {"FixedVersion": "a\nb"},
        {"FixedVersion": 5},
    ],
)
def test_unusable_vulnerabilities_are_refused(bad):
    scan = _parse_bytes(_with_vulnerabilities(_vulnerability(**bad)))
    assert (scan.findings, scan.refused_rows) == ((), 1)


def test_a_vulnerability_that_is_not_an_object_is_refused():
    data = _with_vulnerabilities(_vulnerability(), "text", 3, None)
    scan = _parse_bytes(data)
    assert (len(scan.findings), scan.refused_rows) == (1, 3)


def test_an_empty_fixed_version_means_no_fix():
    scan = _parse_bytes(_with_vulnerabilities(_vulnerability(FixedVersion="")))
    assert scan.findings[0].scanner_fixed_ver is None


@pytest.mark.parametrize(
    ("title", "stored"),
    [
        ("=cmd|calc", "'=cmd|calc"),
        ("+1", "'+1"),
        ("-1", "'-1"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("plain title", "plain title"),
        ("=" + "x" * 299, "'=" + "x" * 298),
    ],
)
def test_a_title_a_spreadsheet_would_run_is_neutralised(title, stored):
    scan = _parse_bytes(_with_vulnerabilities(_vulnerability(Title=title)))
    assert scan.findings[0].title == stored


def test_a_lower_case_cve_is_normalised():
    scan = _parse_bytes(
        _with_vulnerabilities(_vulnerability(VulnerabilityID="cve-2099-50001"))
    )
    assert scan.findings[0].advisory_id == "CVE-2099-50001"
    assert scan.findings[0].cve_id == "CVE-2099-50001"


def test_a_duplicate_finding_is_kept_once():
    scan = _parse_bytes(
        _with_vulnerabilities(_vulnerability(), _vulnerability())
    )
    assert len(scan.findings) == 1


def test_an_unknown_type_is_a_product_and_counted():
    scan = _parse_bytes(
        _with_vulnerabilities(_vulnerability(), result_type="composer")
    )
    assert scan.findings[0].package_ecosystem == enums.PackageEcosystem.PRODUCT
    assert scan.unmapped_findings == 1


def test_architecture_is_read_from_the_purl_only_for_os_packages():
    purl = "pkg:rpm/redhat/glibc@2.34?arch=aarch64&distro=redhat-9.4"
    vulnerability = _vulnerability(PkgIdentifier={"PURL": purl})
    os_scan = _parse_bytes(
        _report(
            Results=[
                {
                    "Class": "os-pkgs",
                    "Type": "redhat",
                    "Vulnerabilities": [vulnerability],
                }
            ]
        )
    )
    assert os_scan.findings[0].arch == "aarch64"
    lang_scan = _parse_bytes(_with_vulnerabilities(vulnerability))
    assert lang_scan.findings[0].arch == ""


@pytest.mark.parametrize(
    "purl", ["pkg:rpm/x?arch=bad arch", "pkg:rpm/x?arch=", "nothing", 7, None]
)
def test_a_bad_purl_gives_no_architecture(purl):
    vulnerability = _vulnerability(PkgIdentifier={"PURL": purl})
    scan = _parse_bytes(
        _report(
            Results=[
                {
                    "Class": "os-pkgs",
                    "Type": "redhat",
                    "Vulnerabilities": [vulnerability],
                }
            ]
        )
    )
    assert scan.findings[0].arch == ""


@pytest.mark.parametrize(
    "changes",
    [
        {"SchemaVersion": 1},
        {"SchemaVersion": True},
        {"SchemaVersion": "2"},
        {"ArtifactType": "cyclonedx"},
        {"ArtifactType": 3},
        {"ArtifactName": None},
        {"ArtifactName": ""},
        {"ArtifactName": "a b"},
        {"Results": {"Class": "os-pkgs"}},
        {"Results": ["text"]},
        {"Results": [{"Class": "os-pkgs", "Vulnerabilities": "no"}]},
    ],
)
def test_structural_problems_refuse_the_file(changes):
    with pytest.raises(common.ScanParseError):
        _parse_bytes(_report(**changes))


def test_no_results_key_is_an_empty_report():
    report = json.loads(_report())
    del report["Results"]
    scan = _parse_bytes(json.dumps(report).encode())
    assert (scan.findings, scan.skipped_results) == ((), 0)


def test_a_report_is_not_an_object():
    with pytest.raises(common.ScanParseError):
        _parse_bytes(b"[1, 2]")


@pytest.mark.parametrize(
    "data",
    [b"\xff\xfe{", b"{", b'{"SchemaVersion": NaN}', b"", b"nul\x00"],
)
def test_bad_encoding_or_json_is_refused_without_echo(data):
    with pytest.raises(common.ScanParseError) as caught:
        _parse_bytes(data)
    assert "NaN" not in str(caught.value)


def test_deep_nesting_is_refused():
    data = b"[" * 100_000 + b"]" * 100_000
    with pytest.raises(
        common.ScanParseError, match="not a Trivy report|nested"
    ):
        _parse_bytes(data)


def test_messages_never_echo_the_file():
    marker = "SECRET-MARKER-7"
    for data in (
        _report(ArtifactName=f"{marker} {marker}"),
        _report(ArtifactType=marker),
        _report(Results=marker),
    ):
        with pytest.raises(common.ScanParseError) as caught:
            _parse_bytes(data)
        assert marker not in str(caught.value)


def test_size_limit():
    data = _report()
    with pytest.raises(common.ScanParseError, match="larger than"):
        trivy.parse(io.BytesIO(data), observed_at=_NOW, max_bytes=len(data) - 1)
    assert trivy.parse(io.BytesIO(data), observed_at=_NOW, max_bytes=len(data))


def test_result_and_vulnerability_caps(monkeypatch):
    monkeypatch.setattr(trivy, "MAX_RESULTS", 1)
    results = [{"Class": "secret"}, {"Class": "secret"}]
    with pytest.raises(common.ScanParseError, match="more than 1 results"):
        _parse_bytes(_report(Results=results))
    monkeypatch.setattr(trivy, "MAX_RESULTS", 10)
    monkeypatch.setattr(trivy, "MAX_VULNERABILITIES", 1)
    with pytest.raises(common.ScanParseError, match="more than 1 vuln"):
        _parse_bytes(
            _with_vulnerabilities(
                _vulnerability(), _vulnerability(VulnerabilityID="CVE-2099-2")
            )
        )


def test_a_utf8_byte_order_mark_is_accepted():
    scan = _parse_bytes(b"\xef\xbb\xbf" + _report())
    assert len(scan.findings) == 1


# --- choosing the adapter --------------------------------------------------


def _sniff(path):
    return scanners.sniff(path)


@pytest.mark.parametrize(
    "name",
    [p.stem for p in sorted(_FIXTURES.glob("image_*.json"))]
    + ["repository", "filesystem", "missing_fields", "no_vulnerabilities"],
)
def test_auto_detects_a_trivy_report(name):
    seen = _sniff(_FIXTURES / f"{name}.json")
    assert seen.trivy
    choice = scanners.choose(seen, scanners.AUTO, False)
    assert (choice.adapter.name, choice.how, choice.note) == (
        "trivy",
        scanners.DETECTED,
        None,
    )


def test_a_named_trivy_scanner_is_specified():
    seen = _sniff(_FIXTURES / "image_rhel9.json")
    choice = scanners.choose(seen, scanners.TRIVY, False)
    assert (choice.adapter.name, choice.how) == ("trivy", scanners.SPECIFIED)


def test_other_json_is_not_trivy(tmp_path):
    other = tmp_path / "other.json"
    other.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
    seen = _sniff(other)
    assert seen.is_json and not seen.trivy
    with pytest.raises(common.ScanParseError, match="JSON that is not a Trivy"):
        scanners.choose(seen, scanners.AUTO, False)


def _pre_schema_2_report():
    # Trivy before v0.20.0 wrote a bare list of results, with no
    # SchemaVersion, ArtifactName or ArtifactType.
    return [
        {
            "Target": "registry.example.test/team/app:1 (alpine 3.99.0)",
            "Type": "alpine",
            "Vulnerabilities": [_vulnerability()],
        }
    ]


def test_a_report_from_before_schema_2_is_not_trivy(tmp_path):
    old = tmp_path / "old.json"
    old.write_text(json.dumps(_pre_schema_2_report()), encoding="utf-8")
    seen = _sniff(old)
    assert seen.is_json and not seen.trivy
    with pytest.raises(common.ScanParseError, match="JSON that is not a Trivy"):
        scanners.choose(seen, scanners.AUTO, False)


@pytest.mark.parametrize(
    ("content", "is_json"),
    [
        ("[]", True),
        ("[ \n {}]", True),
        ("[id],host,cve\n1,h,CVE-2099-1\n", False),
        ("[1, 2]", True),
        ("[-1]", True),
        ('["a"]', True),
        ("[[1]]", True),
        ("[ true]", True),
        ("[null,1]", True),
        ("[false]", True),
        ("[trueish],host\n", False),
        ("[nullable],host\n", False),
        ("[true_x],host\n", False),
        ("[Host],CVE\nh,CVE-2099-1\n", False),
        ("[", False),
    ],
)
def test_a_json_list_sniffs_as_json(tmp_path, content, is_json):
    path = tmp_path / "x.txt"
    path.write_text(content, encoding="utf-8")
    seen = _sniff(path)
    assert (seen.is_json, seen.trivy) == (is_json, False)


@pytest.mark.parametrize(
    "data",
    [
        json.dumps(_pre_schema_2_report()).encode(),
        _report(SchemaVersion=1),
        _report(SchemaVersion=3),
        _report(SchemaVersion="2"),
    ],
)
def test_a_schema_other_than_2_is_refused(data):
    with pytest.raises(
        common.ScanParseError,
        match=r"^the file is not a Trivy report \(SchemaVersion 2 is read\)$",
    ):
        _parse_bytes(data)


@pytest.mark.parametrize("content", ["[1, 2, 3]", '{"a": 1}'])
def test_scanner_trivy_on_other_json_names_the_option(tmp_path, content):
    """The refusal says --scanner trivy was given."""
    path = tmp_path / "x.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(common.ScanParseError) as caught:
        scanners.choose(_sniff(path), scanners.TRIVY, False)
    assert str(caught.value) == (
        "--scanner trivy was given, but this file does not look like a Trivy"
        " report (expected a Trivy JSON report (with SchemaVersion,"
        " ArtifactName and ArtifactType); found JSON that is not a Trivy"
        " report)"
    )


@pytest.mark.parametrize(
    ("scanner", "mapping"),
    [
        (scanners.AUTO, False),
        (scanners.GENERIC, False),
        (scanners.TRIVY, True),
    ],
)
def test_a_json_list_of_numbers_is_refused_as_json(tmp_path, scanner, mapping):
    """`[1,2,3]` never reaches the CSV reader."""
    path = tmp_path / "x.json"
    path.write_text("[1,2,3]", encoding="utf-8")
    with pytest.raises(common.ScanParseError) as caught:
        scanners.choose(_sniff(path), scanner, mapping)
    assert str(caught.value) == (
        "the generic adapter reads CSV files, and this file is JSON that is"
        " not a Trivy report"
    )


def test_a_cyclonedx_fixture_is_not_trivy():
    seen = _sniff(_FIXTURES / "not_trivy.json")
    assert seen.is_json
    assert not seen.trivy


def test_scanner_trivy_on_a_csv_is_refused(tmp_path):
    """No fall back to the generic adapter for a named scanner (OS-D30)."""
    csv_file = tmp_path / "x.csv"
    csv_file.write_text("HostName,CveId\nh,CVE-2099-1\n", encoding="utf-8")
    with pytest.raises(common.ScanParseError) as caught:
        scanners.choose(_sniff(csv_file), scanners.TRIVY, False)
    assert str(caught.value) == (
        "--scanner trivy was given, but this file does not look like a Trivy"
        " report (expected a Trivy JSON report (with SchemaVersion,"
        " ArtifactName and ArtifactType); found a CSV)"
    )


def test_scanner_trivy_on_a_nessus_export_names_the_nessus_adapter():
    seen = scanners.Sniff(True, nessus_root=True)
    with pytest.raises(common.ScanParseError) as caught:
        scanners.choose(seen, scanners.TRIVY, False)
    assert str(caught.value).endswith(
        "; this is a Nessus export, which --scanner nessus reads"
    )


def test_scanner_generic_on_a_trivy_report_is_refused():
    seen = _sniff(_FIXTURES / "image_rhel9.json")
    with pytest.raises(common.ScanParseError, match="this is a Trivy report"):
        scanners.choose(seen, scanners.GENERIC, False)
    with pytest.raises(common.ScanParseError, match="this is a Trivy report"):
        scanners.choose(seen, scanners.AUTO, True)


def test_scanner_nessus_on_a_trivy_report_is_refused():
    seen = _sniff(_FIXTURES / "image_rhel9.json")
    with pytest.raises(common.ScanParseError, match="this is a Trivy report"):
        scanners.choose(seen, scanners.NESSUS, False)


def test_a_utf16_report_is_refused(tmp_path):
    path = tmp_path / "u16.json"
    path.write_bytes(_report().decode().encode("utf-16"))
    with pytest.raises(common.ScanParseError, match="UTF-16"):
        scanners.choose(_sniff(path), scanners.AUTO, False)


def test_a_csv_that_mentions_the_keys_is_still_a_csv(tmp_path):
    path = tmp_path / "x.csv"
    path.write_text(
        '"SchemaVersion","ArtifactName","ArtifactType"\n1,2,3\n',
        encoding="utf-8",
    )
    assert not _sniff(path).trivy


def test_mapping_cannot_be_used_with_trivy(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    mapping = tmp_path / "m.yaml"
    mapping.write_text("{}", encoding="utf-8")
    with pytest.raises(Exception, match="--scanner trivy"):
        ingest_service.ingest_file(
            con,
            _FIXTURES / "image_rhel9.json",
            now=_NOW,
            scanner="trivy",
            mapping_path=mapping,
        )


# --- stored ----------------------------------------------------------------


def _ingest(con, name, now=_NOW):
    return ingest_service.ingest_file(con, _FIXTURES / f"{name}.json", now=now)


def test_ingest_stores_the_artifact_and_its_findings(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    result = _ingest(con, "image_rhel9")
    assert (result.assets, result.findings, result.adapter) == (1, 5, "trivy")
    assert result.source_format == enums.SourceFormat.TRIVY_JSON
    rows = con.execute(
        "SELECT asset_id, asset_type, operating_system, cluster FROM assets"
    ).fetchall()
    assert rows == [
        (
            "image:registry.example.test/team/app:1.4.2",
            "container",
            "redhat 9.4",
            "registry.example.test/team/app",
        )
    ]
    assert con.execute("SELECT source_format FROM scans").fetchall() == [
        ("trivy_json",)
    ]


def test_ingesting_the_same_file_twice_changes_nothing(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    _ingest(con, "image_rhel9")
    again = _ingest(con, "image_rhel9", _LATER)
    assert again.already_ingested is True
    assert con.execute("SELECT count(*) FROM findings").fetchone() == (5,)


def test_a_package_the_next_scan_no_longer_reports_is_fixed(tmp_path):
    con = db.connect(tmp_path / "t.duckdb")
    first = _report(
        Results=[
            {
                "Class": "lang-pkgs",
                "Type": "npm",
                "Vulnerabilities": [
                    _vulnerability(),
                    _vulnerability(VulnerabilityID="CVE-2099-50002"),
                ],
            }
        ]
    )
    one = tmp_path / "one.json"
    two = tmp_path / "two.json"
    one.write_bytes(first)
    two.write_bytes(_with_vulnerabilities(_vulnerability()))
    ingest_service.ingest_file(con, one, now=_NOW)
    result = ingest_service.ingest_file(con, two, now=_LATER)
    assert result.history.fixed == 1


def test_cli_reports_a_trivy_scan_in_its_own_words(tmp_path):
    database = tmp_path / "t.duckdb"
    run = _RUNNER.invoke(
        cli.app,
        [
            "--db",
            str(database),
            "ingest",
            str(_FIXTURES / "missing_fields.json"),
        ],
    )
    assert run.exit_code == 0
    assert "1 artifact, 1 findings." in run.output
    assert "Read with the Trivy adapter (detected)." in run.output
    assert (
        "4 vulnerabilities refused: each needs a VulnerabilityID, a PkgName,"
        " an InstalledVersion and a Severity, and a readable FixedVersion."
    ) in run.output
    assert "informational" not in run.output
    assert "hosts" not in run.output


def test_cli_reports_skipped_results_and_unmapped_types(tmp_path):
    database = tmp_path / "t.duckdb"
    run = _RUNNER.invoke(
        cli.app,
        [
            "--db",
            str(database),
            "ingest",
            str(_FIXTURES / "no_vulnerabilities.json"),
        ],
    )
    assert "3 results skipped: only operating-system and language" in run.output
    odd = tmp_path / "odd.json"
    odd.write_bytes(
        _with_vulnerabilities(_vulnerability(), result_type="composer")
    )
    run = _RUNNER.invoke(cli.app, ["--db", str(database), "ingest", str(odd)])
    assert "1 finding in a package type with no known ecosystem" in run.output
    # Spec v0.4 V4-D24: a language result with no Packages names no parent.
    assert (
        "1 result with no dependency graph: run Trivy with --list-all-pkgs"
        " to name each transitive package's direct parent."
    ) in run.output
    graphed = tmp_path / "graphed.json"
    graphed.write_bytes(
        _report(
            Results=[
                {
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Packages": [
                        {"ID": "example-lib@1.0.0", "Relationship": "direct"}
                    ],
                    "Vulnerabilities": [_vulnerability()],
                }
            ]
        )
    )
    run = _RUNNER.invoke(
        cli.app, ["--db", str(database), "ingest", str(graphed)]
    )
    assert run.exit_code == 0
    assert "dependency graph" not in run.output
    # A graph that cannot be read is not told to add a flag.
    unreadable = tmp_path / "unreadable.json"
    unreadable.write_bytes(
        _report(
            Results=[
                {
                    "Class": "lang-pkgs",
                    "Type": "npm",
                    "Packages": [
                        {"ID": "example-lib@1.0.0", "Relationship": "sibling"}
                    ],
                    "Vulnerabilities": [_vulnerability()],
                }
            ]
        )
    )
    run = _RUNNER.invoke(
        cli.app, ["--db", str(database), "ingest", str(unreadable)]
    )
    assert run.exit_code == 0
    assert (
        "1 result with a dependency graph that could not be read (a package"
        " relationship this tool does not know), so no direct parent is named."
    ) in run.output
    assert "--list-all-pkgs" not in run.output
    assert "sibling" not in run.output


def test_scanner_trivy_is_accepted_by_the_cli(tmp_path):
    run = _RUNNER.invoke(
        cli.app,
        [
            "--db",
            str(tmp_path / "t.duckdb"),
            "ingest",
            str(_FIXTURES / "image_alpine.json"),
            "--scanner",
            "trivy",
        ],
    )
    assert run.exit_code == 0
    assert "Read with the Trivy adapter (specified)." in run.output


def test_a_pypi_name_is_normalised_and_its_versions_share_slots():
    # Owner, 2026-12-13: one PyPI package is one finding whichever
    # scanner wrote its name, so the name is normalised (PEP 503).
    report = json.loads(_report())
    result = report["Results"][0]
    result["Type"] = "pip"
    result["Vulnerabilities"] = [
        {
            "VulnerabilityID": "CVE-2099-50001",
            "PkgName": name,
            "InstalledVersion": version,
            "Severity": "HIGH",
        }
        for name, version in (("Example_Lib", "1.0"), ("example.lib", "2.0"))
    ]
    parsed = _parse_bytes(json.dumps(report).encode("utf-8"))
    assert sorted(
        (f.package_key, f.package_name, f.package_slot) for f in parsed.findings
    ) == [
        ("example-lib", "example-lib", "1.0"),
        ("example-lib", "example-lib", "2.0"),
    ]
    # Another ecosystem keeps its name as written.
    result["Type"] = "npm"
    parsed = _parse_bytes(json.dumps(report).encode("utf-8"))
    assert sorted(f.package_key for f in parsed.findings) == [
        "Example_Lib",
        "example.lib",
    ]


def test_unmapped_findings_count_stored_findings_not_raw_rows():
    # The same vulnerability in two lockfiles is one stored
    # finding, so the "kept as products" count must say 1, not 2.
    scan = _parse_bytes(
        _with_vulnerabilities(
            _vulnerability(),
            _vulnerability(),
            _vulnerability(PkgName="other-lib"),
            result_type="composer",
        )
    )
    assert len(scan.findings) == 2
    assert scan.unmapped_findings == 2


def test_mapped_findings_are_not_counted_as_unmapped_when_merged():
    scan = _parse_bytes(
        _with_vulnerabilities(_vulnerability(), _vulnerability())
    )
    assert scan.unmapped_findings == 0


# --- (2): Node Security WG IDs -------------------------------------


def test_an_nswg_id_with_one_known_cve_is_that_cve():
    scan = _parse_bytes(
        _with_vulnerabilities(_vulnerability(VulnerabilityID="NSWG-ECO-1"))
    )
    (finding,) = scan.findings
    assert (finding.advisory_id, finding.cve_id) == (
        "CVE-2014-7205",
        "CVE-2014-7205",
    )


def test_an_nswg_id_and_its_cve_are_one_finding():
    scan = _parse_bytes(
        _with_vulnerabilities(
            _vulnerability(VulnerabilityID="CVE-2014-7205"),
            _vulnerability(VulnerabilityID="NSWG-ECO-1"),
        )
    )
    assert len(scan.findings) == 1


def test_an_nswg_id_the_table_has_no_cve_for_is_kept_as_it_is():
    scan = _parse_bytes(
        _with_vulnerabilities(_vulnerability(VulnerabilityID="NSWG-ECO-408"))
    )
    (finding,) = scan.findings
    assert (finding.advisory_id, finding.cve_id) == ("NSWG-ECO-408", None)


def test_an_nswg_id_on_a_non_npm_package_is_left_alone():
    scan = _parse_bytes(
        _with_vulnerabilities(
            _vulnerability(VulnerabilityID="NSWG-ECO-1"), result_type="pip"
        )
    )
    (finding,) = scan.findings
    assert finding.advisory_id == "NSWG-ECO-1"


@pytest.mark.parametrize("kind", ["bundler", "gemspec"])
def test_ruby_types_are_the_rubygems_ecosystem(kind):
    # Gems are no longer kept as products.
    scan = _parse_bytes(
        _with_vulnerabilities(_vulnerability(), result_type=kind)
    )
    assert scan.findings[0].package_ecosystem == enums.PackageEcosystem.RUBYGEMS
    assert scan.unmapped_findings == 0
