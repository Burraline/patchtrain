"""The v0.2b acceptance run (spec v0.2b section 9).

One test group per line of "v0.2b is done when", on synthetic fixtures only
(`example.test` names, `CVE-2099` advisories and the sample feeds). The real
command line is used wherever the line is about what a person sees.

Lines already covered end to end elsewhere are not repeated; the module says
where:

* each tag of an image is its own asset, the image name is the cluster, and an
  exception or ownership rule by image name covers every tag, and every image
  and repository finding has a domain and an owner: `trivy_acceptance_test`
  (golden files);
* the comparators, each feed's parser and each ecosystem's Stage 1 rules: the
  per-source tests (`amazon_*`, `debian_alpine_*`, `osv_*`, `ubuntu_*`,
  `ceiling_test`).

This file adds what only a whole run can show: the same files through
`--scanner trivy` and `auto`, hostile files refused through the command, a
configurable domain through the command, every lifecycle source in one run
with the requests it made, the ceiling in the report, counts-only reports on
that whole fleet, and a v0.2a database and snapshots opened online and with
`--offline`.

Not covered here: "nox is green", which is the gate itself.
"""

import csv
import datetime
import io
import json
import pathlib
import re
import zipfile

import duckdb
import acceptance_support
import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.feeds import errors as feed_errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db

_HERE = pathlib.Path(__file__).parent
_TRIVY = _HERE / "fixtures" / "trivy"
_UTC = datetime.timezone.utc
# The sample endoflife file uses invented dates in 2099.
_FETCHED = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_RUNNER = testing.CliRunner()
_S = enums.LifecycleState
_U = enums.UpgradeClass
_CVE = feed_fakes.VEX_CVE  # CVE-2099-0001, in every fake feed.


# --- 1. Trivy files: image, filesystem, repository; `trivy` and `auto` ------


@pytest.mark.parametrize("name", ["image_debian", "filesystem", "repository"])
def test_each_kind_of_scan_ingests_with_trivy_and_with_auto(tmp_path, name):
    outputs = []
    for scanner in ("trivy", "auto"):
        database = tmp_path / f"{scanner}.duckdb"
        result = _RUNNER.invoke(
            cli.app,
            [
                "--db",
                str(database),
                "ingest",
                "--scanner",
                scanner,
                str(_TRIVY / f"{name}.json"),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "1 artifact" in result.output
        outputs.append(result.output.splitlines()[1])
    assert outputs == [
        "Read with the Trivy adapter (specified).",
        "Read with the Trivy adapter (detected).",
    ]


# --- 1b. hostile files are refused or cleaned, with a reason, no echo -------

_MARKER = "SECRET-MARKER-7"


def _hostile():
    """Hostile files by name: (bytes, extra ingest arguments)."""
    huge = json.loads((_TRIVY / "image_debian.json").read_text("utf-8"))
    huge["padding"] = "x" * (2 * 1024 * 1024)
    return {
        "nested": (b"[" * 100_000 + b"]" * 100_000, []),
        "huge": (json.dumps(huge).encode(), ["--max-size-mb", "1"]),
        "wrong_types": ((_TRIVY / "wrong_types.json").read_bytes(), []),
        "results_not_a_list": (
            json.dumps(
                {
                    "SchemaVersion": 2,
                    "ArtifactName": _MARKER,
                    "ArtifactType": "container_image",
                    "Results": _MARKER,
                }
            ).encode(),
            [],
        ),
        "not_utf8": (b'{"ArtifactName": "\xff\xfe"}', []),
    }


@pytest.mark.parametrize(
    "name",
    ["nested", "huge", "wrong_types", "results_not_a_list", "not_utf8"],
)
def test_a_hostile_file_is_refused_with_a_reason_and_nothing_stored(
    tmp_path, name
):
    data, extra = _hostile()[name]
    path = tmp_path / f"{name}.json"
    path.write_bytes(data)
    database = tmp_path / "t.duckdb"
    result = _RUNNER.invoke(
        cli.app,
        ["--db", str(database), "ingest", "--scanner", "trivy", *extra]
        + [str(path)],
    )
    assert result.exit_code == 1
    assert result.output.startswith(f"error: {name}.json")
    assert _MARKER not in result.output and "\xff" not in result.output
    con = duckdb.connect(str(database), read_only=True)
    try:
        assert con.execute("SELECT count(*) FROM findings").fetchone() == (0,)
    finally:
        con.close()


def test_formula_and_control_characters_are_cleaned_and_leave_neutralised(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(feed_service, "default_fetcher", feed_fakes.Fetcher)
    database = str(tmp_path / "t.duckdb")

    def run(*args):
        return _RUNNER.invoke(cli.app, ["--db", database, *args])

    done = run("ingest", str(_TRIVY / "hostile_values.json"))
    assert done.exit_code == 0, done.output
    assert "2 vulnerabilities refused" in done.output  # Counted, not echoed.
    assert run("sync-feeds", "--no-registry").exit_code == 0
    assert run("evaluate").exit_code == 0
    con = duckdb.connect(database, read_only=True)
    try:
        stored = con.execute(
            "SELECT package_name, title FROM findings"
        ).fetchall()
    finally:
        con.close()
    assert len(stored) == 3
    for name, title in stored:
        for text in (name, title):
            assert text is None or (text.isprintable() and len(text) <= 300)
    output = tmp_path / "out.csv"
    done = run("export", "--owner", "unknown", "--output", str(output))
    assert done.exit_code == 0, done.output
    cells = [
        cell
        for row in csv.reader(output.read_text("utf-8").splitlines())
        for cell in row
    ]
    assert any("HYPERLINK" in cell for cell in cells)
    assert not [c for c in cells if c.startswith(("=", "+", "-", "@"))]


# --- 3. domains: shipped six, configurable, a team can accept an image ------


_DOMAINS = (
    "domains:\n"
    "  - name: RUBY_GEMS\n"
    "    description: A gem in an image, which no shipped rule places.\n"
    "rules:\n"
    "  - domain: RUBY_GEMS\n"
    "    cases:\n"
    "      - when: {asset_type: [container], ecosystem: [product]}\n"
    '        because: "a {ecosystem} package in a {asset_type}"\n'
)
_RULES = (
    "domain_owners:\n  ruby_gems: ruby-team\n  container_image: image-team\n"
)
_TEAMS = (
    "teams:\n"
    "  - name: ruby-team\n    accepts: [ruby_gems]\n"
    "  - name: image-team\n    accepts: [container_image]\n"
)


def _two_ecosystem_image(tmp_path):
    """A Debian image with one OS package and one Ruby gem."""
    data = json.loads(_trivy("web", "debian", "12.7", "os", "expat", "2.5.0-1"))
    gem = dict(data["Results"][0]["Vulnerabilities"][0], PkgName="rack")
    data["Results"].append(
        {"Class": "lang-pkgs", "Type": "composer", "Vulnerabilities": [gem]}
    )
    path = tmp_path / "web.json"
    path.write_text(json.dumps(data), "utf-8")
    return path


def test_a_domains_file_places_what_the_shipped_rules_leave_and_a_team_accepts(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(feed_service, "default_fetcher", feed_fakes.Fetcher)
    for name, text in (
        ("domains.yaml", _DOMAINS),
        ("rules.yaml", _RULES),
        ("teams.yaml", _TEAMS),
    ):
        (tmp_path / name).write_text(text, "utf-8")
    database = str(tmp_path / "t.duckdb")

    def run(*args):
        done = _RUNNER.invoke(cli.app, ["--db", database, *args])
        assert done.exit_code == 0, done.output
        return done

    run("sync-feeds", "--no-registry")
    run("ingest", str(_two_ecosystem_image(tmp_path)))

    def placed():
        con = duckdb.connect(database, read_only=True)
        try:
            return dict(
                con.execute(
                    "SELECT f.package_name, d.remediation_domain"
                    " FROM decisions d JOIN findings f USING (finding_id)"
                    " WHERE d.run_id = (SELECT run_id FROM evaluation_runs"
                    " ORDER BY started_at DESC, run_id DESC LIMIT 1)"
                ).fetchall()
            )
        finally:
            con.close()

    run("evaluate")  # The shipped table: the gem is placed by no rule.
    assert placed() == {"expat": "CONTAINER_IMAGE", "rack": "UNKNOWN"}
    run(
        "evaluate",
        "--domains",
        str(tmp_path / "domains.yaml"),
        "--fleet-rules",
        str(tmp_path / "rules.yaml"),
        "--teams",
        str(tmp_path / "teams.yaml"),
    )
    # The shipped rule still places the OS package; only the gem moved.
    assert placed() == {"expat": "CONTAINER_IMAGE", "rack": "RUBY_GEMS"}
    report = json.loads(run("report", "--format", "json").output)
    owners = {f["package"]: f["owner"] for f in report["findings"]}
    assert owners == {"expat": "image-team", "rack": "ruby-team"}


# --- 4. every lifecycle source in one run, and what it asked for ------------


def _osv_zip(ecosystem, *packages):
    """One OSV file; each package is (name, kind, fixed, advisory, alias)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, kind, fixed, advisory, alias in packages:
            archive.writestr(
                f"{advisory}.json",
                json.dumps(
                    {
                        "id": advisory,
                        "modified": "2099-01-02T03:04:05Z",
                        "aliases": [alias],
                        "affected": [
                            {
                                "package": {
                                    "ecosystem": ecosystem,
                                    "name": name,
                                },
                                "ranges": [
                                    {
                                        "type": kind,
                                        "events": [
                                            {"introduced": "0"},
                                            {"fixed": fixed},
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
            )
    return buffer.getvalue()


_OSV = {
    "PyPI": _osv_zip(
        "PyPI",
        ("PyYAML", "ECOSYSTEM", "5.4", "GHSA-2099-pypi-0001", "CVE-2099-0011"),
    ),
    "npm": _osv_zip(
        "npm",
        ("example-parse", "SEMVER", "1.4.2", "GHSA-2099-npm0-0001", _CVE),
    ),
    "Maven": _osv_zip(
        "Maven",
        (
            "com.example:lib",
            "ECOSYSTEM",
            "1.2",
            "GHSA-2099-mvn0-0001",
            "CVE-2099-0013",
        ),
    ),
    "Go": _osv_zip(
        "Go",
        (
            "example.test/mod",
            "SEMVER",
            "1.0.5",
            "GHSA-2099-go00-0001",
            "CVE-2099-0014",
        ),
    ),
    "crates.io": _osv_zip(
        "crates.io",
        (
            "example-crate",
            "SEMVER",
            "0.1.5",
            "GHSA-2099-crat-0001",
            "CVE-2099-0015",
        ),
    ),
    "RubyGems": _osv_zip(
        "RubyGems",
        (
            "example-gem",
            "ECOSYSTEM",
            "1.0.5",
            "GHSA-2099-ruby-0001",
            "CVE-2099-0016",
        ),
    ),
}


def _trivy(name, family, release, kind, package, installed, cve=_CVE):
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": f"registry.example.test/team/{name}:1",
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": family, "Name": release}},
            "Results": [
                {
                    "Class": "os-pkgs" if kind == "os" else "lang-pkgs",
                    "Type": family if kind == "os" else kind,
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": cve,
                            "PkgName": package,
                            "InstalledVersion": installed,
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
    ).encode()


# (name, family, release, kind, package, installed, CVE, expected state)
_FLEET = (
    ("rhel", "redhat", "8.7", "os", "libfoo", "1.1.1k-5.el8_7", _CVE),
    ("al2023", "amazon", "2023", "os", "openssl", "1.0-0", _CVE),
    ("deb", "debian", "12.7", "os", "expat", "2.5.0-1", _CVE),
    ("apk", "alpine", "3.20.3", "os", "busybox", "1.36.1-r0", _CVE),
    ("jammy", "ubuntu", "22.04", "os", "expat", "2.4.7-1", _CVE),
    # Two images are at the fix their own source names, so the test shows a
    # source can give a state other than PATCH_AVAILABLE. Both are
    # past the first five, which the v0.2a test copies.
    ("noble", "ubuntu", "24.04", "os", "libexpat1", "2.4.7-1ubuntu0.3", _CVE),
    ("py", "debian", "12.7", "python-pkg", "pyyaml", "5.3.1", "CVE-2099-0011"),
    ("js", "debian", "12.7", "node-pkg", "example-parse", "1.3.0", _CVE),
    ("jar", "debian", "12.7", "jar", "com.example:lib", "1.0", "CVE-2099-0013"),
    (
        "go",
        "debian",
        "12.7",
        "gomod",
        "example.test/mod",
        "v1.0.0",
        "CVE-2099-0014",
    ),
    (
        "rust",
        "debian",
        "12.7",
        "cargo",
        "example-crate",
        "0.1.5",
        "CVE-2099-0015",
    ),
)
_EXPECTED = {
    "rhel": _S.PATCH_AVAILABLE,
    "al2023": _S.PATCH_AVAILABLE,
    "deb": _S.PATCH_AVAILABLE,
    "apk": _S.PATCH_AVAILABLE,
    "jammy": _S.PATCH_AVAILABLE,
    "noble": _S.SCANNER_FALSE_POSITIVE,
    "py": _S.PATCH_AVAILABLE,
    "js": _S.PATCH_AVAILABLE,
    "jar": _S.PATCH_AVAILABLE,
    "go": _S.PATCH_AVAILABLE,
    "rust": _S.SCANNER_FALSE_POSITIVE,
}


@pytest.fixture(name="fleet")
def _fleet(tmp_path):
    con = db.connect(tmp_path / "fleet.duckdb")
    directory = tmp_path / "fleet.duckdb.snapshots"
    for name, family, release, kind, package, installed, cve in _FLEET:
        path = tmp_path / f"{name}.json"
        path.write_bytes(
            _trivy(name, family, release, kind, package, installed, cve)
        )
        ingest_service.ingest_file(con, path, now=_FETCHED)
    yield con, directory, tmp_path
    con.close()


def _sync(con, directory, network, now=_FETCHED, **kwargs):
    for ecosystem, data in _OSV.items():
        network.overrides[f"osv-vulnerabilities/{ecosystem}/all.zip"] = data
    results = feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=network,
        sleep=lambda _: None,
        osv_feeds=list(feed_service.osv.FEEDS),
        **kwargs,
    )
    # The Red Hat data is the sample VEX file for the fleet's one CVE.
    acceptance_support.mirror(con, directory, {_CVE: feed_fakes.vex_for(_CVE)})
    return results


def _states(con, directory, **kwargs):
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, dry_run=True, **kwargs
    )
    return result, {
        row.asset_id.split("/")[-1].split(":")[0]: (
            row.lifecycle_state,
            row.rationale,
        )
        for row in result.rows
    }


def test_every_ecosystem_has_a_state_from_its_own_snapshot(fleet):
    con, directory, _ = fleet
    _sync(con, directory, feed_fakes.Fetcher())
    result, states = _states(con, directory)
    assert {key: state for key, (state, _) in states.items()} == _EXPECTED
    # Every decision names a reason: none is the old "no source" text.
    for key, (state, why) in states.items():
        assert "no lifecycle source" not in why.lower(), key
    snapshots = [i.rsplit("-", 1)[0] for i in result.run.feed_snapshot_ids]
    for feed in (
        "redhat_csaf",
        "amazon_al2023",
        "debian_tracker",
        "alpine_secdb",
        "ubuntu_jammy",
        "ubuntu_noble",
        "osv_pypi",
        "osv_npm",
        "osv_maven",
        "osv_go",
        "osv_crates_io",
    ):
        assert any(s.startswith(feed) for s in snapshots), feed


def test_no_request_names_a_package_or_a_cve_of_the_fleet(fleet):
    con, directory, _ = fleet
    network = feed_fakes.Fetcher()
    _sync(con, directory, network, registry_enabled=False)
    urls = [url for url, _ in network.calls]
    assert urls
    names = {row[4] for row in _FLEET} | {row[6] for row in _FLEET}
    # Version strings and hosts are not in the addresses either.
    for url in urls:
        for name in names:
            assert name not in url, (name, url)
    assert not any("example.test" in url for url in urls)


def test_offline_gives_the_same_states_with_no_request(fleet):
    con, directory, _ = fleet
    _sync(con, directory, feed_fakes.Fetcher())
    _, online = _states(con, directory)
    silent = feed_fakes.Fetcher()
    results = feed_service.sync_feeds(
        con, directory, now=_NOW, offline=True, fetcher=silent
    )
    assert not silent.calls
    assert results and not any(r.changed for r in results)
    _, offline = _states(con, directory)
    assert offline == online


def test_without_any_snapshot_each_finding_names_why_it_is_unknown(fleet):
    con, directory, _ = fleet
    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED,
        fetcher=feed_fakes.Fetcher(),
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        ubuntu_enabled=False,
    )
    _, states = _states(con, directory)
    for key, (state, why) in states.items():
        assert state == _S.UNKNOWN, key
        assert "lifecycle UNKNOWN:" in why, key


def test_an_unselected_os_family_is_unknown_and_still_ranked(fleet):
    # V2B-D27: only Ubuntu is selected. Every OS-package finding of another
    # family is UNKNOWN with the decided reason; Ubuntu and the language
    # packages keep their states, and every finding still gets a tier.
    con, directory, _ = fleet
    _sync(con, directory, feed_fakes.Fetcher())
    result, states = _states(
        con, directory, operating_systems={enums.OperatingSystem.UBUNTU}
    )
    off = {"rhel", "al2023", "deb", "apk"}
    assert {key: state for key, (state, _) in states.items()} == {
        key: _S.UNKNOWN if key in off else state
        for key, state in _EXPECTED.items()
    }
    assert {
        key
        for key, (_, why) in states.items()
        if "lifecycle UNKNOWN: OS family not enabled" in why
    } == off
    assert all(row.priority_tier is not None for row in result.rows)
    # Every family selected is the same as no selection.
    _, every = _states(
        con, directory, operating_systems=set(enums.OperatingSystem)
    )
    assert every == _states(con, directory)[1]


def test_a_stored_run_records_the_families_it_read(fleet):
    # The selection is stored with the run and reported.
    con, directory, _ = fleet
    _sync(con, directory, feed_fakes.Fetcher())
    evaluate_service.evaluate(
        con,
        directory,
        now=_NOW,
        run_id="r-some",
        operating_systems={
            enums.OperatingSystem.UBUNTU,
            enums.OperatingSystem.DEBIAN,
        },
    )
    stored = report_service.stored_report(con)
    assert stored.run.operating_systems == ("debian", "ubuntu")
    document = json.loads(
        report_service.render(stored, report_service.ReportFormat.JSON)
    )
    assert document["run"]["operating_systems"] == ["debian", "ubuntu"]
    # The JSON gives the families in run.operating_systems only.
    assert not any("OS families read" in c for c in document["credits"])
    table = report_service.render(stored, report_service.ReportFormat.TABLE)
    assert "OS families read: debian, ubuntu" in table
    # A run without the option read every family and says nothing.
    evaluate_service.evaluate(
        con, directory, now=_NOW + datetime.timedelta(hours=1), run_id="r-all"
    )
    stored = report_service.stored_report(con)
    assert stored.run.operating_systems is None
    document = json.loads(
        report_service.render(stored, report_service.ReportFormat.JSON)
    )
    assert document["run"]["operating_systems"] is None
    assert not any("OS families read" in c for c in document["credits"])


# --- 4b. the registry: names are sent only on the owner's terms -------------


class _Registry:
    """A fake registry; every answer is "not found" and every call is kept."""

    def __init__(self):
        self.calls = []

    def __call__(self, url, max_bytes, accept):
        del max_bytes, accept
        self.calls.append(url)
        raise feed_errors.NotFoundError("no file at that address")


def test_registry_lookups_send_names_only_and_not_the_excluded(fleet):
    con, directory, _ = fleet
    registry = _Registry()
    _sync(
        con,
        directory,
        feed_fakes.Fetcher(),
        registry_enabled=True,
        registry_fetcher=registry,
        registry_exclude=("example-parse",),
    )
    assert sorted(registry.calls) == sorted(
        [
            "https://index.crates.io/ex/am/example-crate",
            "https://proxy.golang.org/example.test/mod/@v/list",
            "https://pypi.org/simple/pyyaml/",
            "https://repo1.maven.org/maven2/com/example/lib/maven-metadata.xml",
        ]
    )
    assert all(
        not re.search(r"CVE-|registry\.example\.test|1\.3\.0|team/", url)
        for url in registry.calls
    )


# --- 5. the ceiling, with evidence, marked still vulnerable -----------------

_NPM_MAJOR = _osv_zip(
    "npm",
    ("example-parse", "SEMVER", "2.0.0", "GHSA-2099-npm0-0002", _CVE),
)


def _npm_registry(*versions):
    """A fake npm registry: the one package, and nothing else."""
    body = json.dumps(
        {
            "name": "x",
            "versions": {v: {"version": v} for v in versions},
            "dist-tags": {},
        }
    ).encode()

    def fetch(url, max_bytes, accept):
        del max_bytes, accept
        if url != "https://registry.npmjs.org/example-parse":
            raise feed_errors.NotFoundError("no file at that address")
        return body

    return fetch


def test_a_fix_past_the_ceiling_is_a_major_upgrade_and_the_report_says_so(
    fleet,
):
    con, directory, tmp_path = fleet
    network = feed_fakes.Fetcher()
    _sync(con, directory, network)
    network.overrides["osv-vulnerabilities/npm/all.zip"] = _NPM_MAJOR
    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED + datetime.timedelta(minutes=1),
        fetcher=network,
        sleep=lambda _: None,
        osv_feeds=[enums.FeedName.OSV_NPM],
        registry_enabled=True,
        registry_fetcher=_npm_registry("1.3.0", "1.9.9", "2.0.0"),
        registry_exclude=(),
    )
    result = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r-c")
    (row,) = [r for r in result.rows if r.package_key == "example-parse"]
    assert (
        row.lifecycle_state,
        row.min_safe_version,
        row.upgrade_ceiling,
        row.upgrade_class,
    ) == (_S.MAJOR_UPGRADE_REQUIRED, "2.0.0", "1.9.9", _U.MAJOR_BREAKING)
    assert "ceiling 1.9.9" in row.rationale
    stored = report_service.stored_report(con)
    document = json.loads(
        report_service.render(stored, report_service.ReportFormat.JSON)
    )
    found = next(
        f for f in document["findings"] if f["package"] == row.package_key
    )
    assert (found["min_safe_version"], found["upgrade_ceiling"]) == (
        "2.0.0",
        "1.9.9",
    )
    assert found["ceiling_note"] == "still vulnerable"
    # `actions` counts the ceilings, and what is still vulnerable.
    con.close()
    shown = _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "fleet.duckdb"), "actions"],
    )
    assert shown.exit_code == 0, shown.output
    header = next(l for l in shown.output.splitlines() if "CEILING" in l)
    assert "STILL_VULNERABLE" in header


# --- 6. counts-only reports leak nothing of the fleet -----------------------

_LEAKS = (
    "example.test",
    "registry.example.test",
    "team/",
    "image:",
    "fqdn:",
    "sha256:",
    "libfoo",
    "openssl",
    "expat",
    "busybox",
    "pyyaml",
    "example-parse",
    "com.example",
    "example-crate",
    "1.1.1k",
    "2.5.0-1",
)


@pytest.mark.parametrize(
    "command", ["actions", "priority-vs-source", "context-coverage"]
)
def test_counts_only_reports_print_nothing_of_the_fleet(fleet, command):
    con, directory, tmp_path = fleet
    _sync(con, directory, feed_fakes.Fetcher())
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="r-leak")
    con.close()
    database = str(tmp_path / "fleet.duckdb")
    for extra in ([], ["--format", "json"]):
        result = _RUNNER.invoke(cli.app, ["--db", database, command, *extra])
        # Every one of these commands has a JSON form, so a failure here is
        # a failure, never a skip.
        assert result.exit_code == 0, result.output
        for leak in _LEAKS:
            assert leak not in result.output, leak
        assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", result.output)


# --- 7. v0.2a databases and snapshots open, online and --offline ------------


# --- 4c. a crate's fix that needs a newer Rust (V4-D18) ----------------


def test_a_crate_fix_that_needs_a_newer_rust_is_warned_in_the_report(fleet):
    con, directory, _ = fleet
    network = feed_fakes.Fetcher()
    _sync(con, directory, network)
    network.overrides["osv-vulnerabilities/crates.io/all.zip"] = _osv_zip(
        "crates.io",
        (
            "example-crate",
            "SEMVER",
            "0.1.9",
            "GHSA-2099-crat-0001",
            "CVE-2099-0015",
        ),
    )
    index = (
        b'{"name":"example-crate","vers":"0.1.5","yanked":false}\n'
        b'{"name":"example-crate","vers":"0.1.9","yanked":false,'
        b'"rust_version":"1.70"}\n'
    )

    def crates(url, max_bytes, accept):
        del max_bytes, accept
        if url != "https://index.crates.io/ex/am/example-crate":
            raise feed_errors.NotFoundError("no file at that address")
        return index

    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED + datetime.timedelta(minutes=1),
        fetcher=network,
        sleep=lambda _: None,
        osv_feeds=[enums.FeedName.OSV_CRATES],
        registry_enabled=True,
        registry_fetcher=crates,
        registry_exclude=(),
    )
    result = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r-r")
    (row,) = [r for r in result.rows if r.package_key == "example-crate"]
    assert (row.lifecycle_state, row.min_safe_version) == (
        _S.PATCH_AVAILABLE,
        "0.1.9",
    )
    assert row.upgrade_ceiling is None  # Cargo has no ceiling.
    assert row.upgrade_warnings == ("rust none -> 1.70",)
    assert "warning: rust none -> 1.70" in row.rationale
    document = json.loads(
        report_service.render(
            report_service.stored_report(con), report_service.ReportFormat.JSON
        )
    )
    found = next(
        f for f in document["findings"] if f["package"] == "example-crate"
    )
    assert found["upgrade_warnings"] == ["rust none -> 1.70"]


# --- 4d. a Go module's fix that needs a newer Go (V4-D19) -------------


def test_a_go_fix_that_needs_a_newer_go_is_warned_and_no_version_is_sent(
    fleet,
):
    con, directory, _ = fleet
    network = feed_fakes.Fetcher()
    _sync(con, directory, network)
    served = {
        "https://proxy.golang.org/example.test/mod/@v/list": (
            b"v1.0.0\nv1.0.5\n"
        ),
        "https://proxy.golang.org/example.test/mod/@v/v1.0.0.mod": (
            b"module example.test/mod\n\ngo 1.13\n"
        ),
        "https://proxy.golang.org/example.test/mod/@v/v1.0.5.mod": (
            b"module example.test/mod\n\ngo 1.23.0\n"
        ),
    }
    asked = []

    def proxy(url, max_bytes, accept):
        del max_bytes, accept
        asked.append(url)
        if url not in served:
            raise feed_errors.NotFoundError("no file at that address")
        return served[url]

    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED + datetime.timedelta(minutes=1),
        fetcher=network,
        sleep=lambda _: None,
        registry_enabled=True,
        registry_fetcher=proxy,
        registry_exclude=(),
    )
    # The fleet runs v1.0.0, and the request never says so.
    go_asked = [u for u in asked if u.startswith("https://proxy.golang.org/")]
    assert len(go_asked) == 3
    assert all("/example.test/mod/@v/" in url for url in go_asked)
    result = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r-g")
    (row,) = [r for r in result.rows if r.package_key == "example.test/mod"]
    assert row.upgrade_warnings == ("go 1.13 -> 1.23.0",)
    assert "warning: go 1.13 -> 1.23.0" in row.rationale
    assert row.upgrade_ceiling is None  # Go has no ceiling.


# --- 4e. a gem's fix that needs a newer Ruby (V4-D20) ------------------


def test_a_gem_fix_that_needs_a_newer_ruby_is_warned_in_the_report(fleet):
    con, directory, tmp_path = fleet
    extra = tmp_path / "gem.json"
    extra.write_bytes(
        _trivy(
            "ruby-app",
            "debian",
            "12.7",
            "bundler",
            "example-gem",
            "1.0.0",
            "CVE-2099-0016",
        )
    )
    ingest_service.ingest_file(con, extra, now=_FETCHED)
    network = feed_fakes.Fetcher()
    _sync(con, directory, network)
    answer = json.dumps(
        [
            {"number": "1.0.5", "platform": "ruby", "ruby_version": ">= 3.2"},
            {"number": "1.0.0", "platform": "ruby", "ruby_version": ">= 2.5"},
        ]
    ).encode()

    def rubygems(url, max_bytes, accept):
        del max_bytes, accept
        if url != "https://rubygems.org/api/v1/versions/example-gem.json":
            raise feed_errors.NotFoundError("no file at that address")
        return answer

    feed_service.sync_feeds(
        con,
        directory,
        now=_FETCHED + datetime.timedelta(minutes=1),
        fetcher=network,
        sleep=lambda _: None,
        registry_enabled=True,
        registry_fetcher=rubygems,
        registry_exclude=(),
    )
    result = evaluate_service.evaluate(con, directory, now=_NOW, run_id="r-ru")
    (row,) = [r for r in result.rows if r.package_key == "example-gem"]
    assert (row.lifecycle_state, row.min_safe_version) == (
        _S.PATCH_AVAILABLE,
        "1.0.5",
    )
    assert row.upgrade_ceiling is None  # Gems have no ceiling.
    assert row.upgrade_warnings == ("ruby >= 2.5 -> >= 3.2",)
    assert "warning: ruby >= 2.5 -> >= 3.2" in row.rationale
