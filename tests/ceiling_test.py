"""The tier 1 upgrade ceiling (V2B-D7 and V2B-D22).

The ceiling is the newest release a registry publishes on the installed
version's branch. Synthetic data only (`CVE-2099-*`, `GHSA-2099-*`,
`example.test`).
"""

import datetime
import io
import json
import zipfile

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.domain import records
from patchtrain.feeds import errors as feed_errors
from patchtrain.policy import ceiling
from patchtrain.policy import lifecycle
from patchtrain.policy import osv
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import feeds as feed_service
from patchtrain.services import fleet_rules
from patchtrain.services import ingest as ingest_service
from patchtrain.services import report as report_service
from patchtrain.store import db

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=_UTC)
_E = enums.PackageEcosystem
_U = enums.UpgradeClass
_S = enums.LifecycleState
_R = enums.LifecycleReason
_M = ceiling.Missing
_SNAP = "registry_npm-20990115T000000Z"


def _published(*versions, withdrawn=()):
    return ceiling.Published(tuple(versions), frozenset(withdrawn), _SNAP)


def _compute(installed, fix, published, ecosystem=_E.NPM, missing=None):
    found = ceiling.compute(ecosystem, installed, fix, published, missing)
    return (
        found.upgrade_ceiling,
        found.upgrade_class,
        found.still_vulnerable,
        found.missing,
    )


# --- the ceiling -------------------------------------------------------------


def test_a_fix_at_or_below_the_ceiling_is_a_drop_in():
    published = _published("4.17.0", "4.18.2", "4.19.2", "4.21.1", "5.0.0")
    found = ceiling.compute(_E.NPM, "4.18.2", "4.19.2", published)
    assert found == ceiling.Ceiling(
        "4.19.2",
        "4.21.1",
        _U.SAME_BRANCH,
        evidence=f"newest of 4 published releases on the installed branch"
        f" ({_SNAP})",
    )


def test_withdrawn_and_pre_releases_are_never_the_ceiling():
    published = _published(
        "4.19.2",
        "4.21.0",
        "4.21.1",
        "4.22.0-beta.1",
        withdrawn=("4.21.1",),
    )
    assert _compute("4.18.2", "4.19.2", published) == (
        "4.21.0",
        _U.SAME_BRANCH,
        False,
        None,
    )


@pytest.mark.parametrize(
    "pre",
    [
        "1.2-ea",
        "1.2-dev",
        "1.2-EA2",
        "1.2.dev3",
        "1.2-preview",
        "1.2-pr1",
        # More Maven qualifiers:
        "1.2-ea+5",
        "1.2-early-access",
        "1.2-EAP",
        "1.2-devel",
        "1.2-pre1",
        "1.2-nightly",
        "1.2.0-nightly-20261201",
        # And after a plus sign:
        "1.2+ea",
        "1.2-x+ea",
        "1.2-ea_5",
        "1.2-early_access",
        "1.2-earlyaccess",
        "1.2-development",
        "1.2-canary",
        "1.2-unstable",
        "1.2-Canary2",
    ],
)
def test_maven_qualifiers_sorted_after_the_release_are_pre_releases(pre):
    # ComparableVersion sorts these after 1.2, so they must not pass for 1.2.
    published = _published("1.0", "1.1", pre)
    assert _compute("1.0", "1.2", published, ecosystem=_E.MAVEN) == (
        "1.1",
        _U.MAJOR_BREAKING,
        True,
        None,
    )


@pytest.mark.parametrize(
    "release",
    [
        "1.2-sp1",
        "1.2.GA",
        "1.2.Final",
        "1.2.redhat-00001",
        # A word that only starts like a qualifier, a build after
        # `+` and a vendor `_` join stay releases.
        "1.2.redhat_00001",
        "1.2+build5",
    ],
)
def test_maven_service_pack_and_vendor_builds_are_releases(release):
    published = _published("1.0", "1.1", release)
    assert _compute("1.0", "1.2", published, ecosystem=_E.MAVEN) == (
        release,
        _U.SAME_BRANCH,
        False,
        None,
    )


def test_a_same_branch_fix_past_every_published_release_is_still_vulnerable():
    published = _published("4.18.2", "4.19.0")
    assert _compute("4.18.2", "4.19.2", published) == (
        "4.19.0",
        _U.MAJOR_BREAKING,
        True,
        None,
    )


def test_a_fix_on_a_later_major_leaves_the_ceiling_still_vulnerable():
    published = _published("1.4.0", "1.9.9", "2.0.1")
    assert _compute("1.4.0", "2.0.1", published) == (
        "1.9.9",
        _U.MAJOR_BREAKING,
        True,
        None,
    )


@pytest.mark.parametrize(
    ("installed", "fix", "published", "expected"),
    [
        # Below 1.0 each minor is a branch (V2B-D19 c): a 0.x minor bump.
        (
            "0.4.2",
            "0.5.0",
            ("0.4.2", "0.4.7", "0.5.0"),
            ("0.4.7", _U.POTENTIALLY_BREAKING, True, None),
        ),
        # From 0.x to 1.0 is a major move.
        (
            "0.9.1",
            "1.0.0",
            ("0.9.1", "0.9.3", "1.0.0"),
            ("0.9.3", _U.MAJOR_BREAKING, True, None),
        ),
        # A fix in the same 0.x minor stays on the branch.
        (
            "0.4.2",
            "0.4.5",
            ("0.4.5", "0.4.7", "0.5.0"),
            ("0.4.7", _U.SAME_BRANCH, False, None),
        ),
    ],
)
def test_zero_x(installed, fix, published, expected):
    assert _compute(installed, fix, _published(*published)) == expected


@pytest.mark.parametrize(
    ("ecosystem", "installed", "fix", "published", "withdrawn", "expected"),
    [
        (
            _E.PYPI,
            "2.25.0",
            "2.31.0",
            ("2.25.0", "2.31.0", "2.32.3", "2.33.0rc1", "2.32.4", "3.0.0"),
            ("2.32.4",),
            "2.32.3",
        ),
        # An epoch is part of the branch: 1!2.0 is not on 2.x's branch.
        (
            _E.PYPI,
            "2.0",
            "2.1",
            ("2.1", "2.2", "1!2.5"),
            (),
            "2.2",
        ),
        (
            _E.MAVEN,
            "2.14.1",
            "2.17.1",
            ("2.14.1", "2.17.1", "2.17.2", "2.18.0-rc1", "2.19.0-SNAPSHOT"),
            (),
            "2.17.2",
        ),
        (
            _E.NPM,
            "1.2.0",
            "1.3.0",
            ("v1.3.0", "1.4.0"),
            (),
            "1.4.0",
        ),
    ],
)
def test_each_registry_ecosystem(
    ecosystem, installed, fix, published, withdrawn, expected
):
    found = _compute(
        installed,
        fix,
        _published(*published, withdrawn=withdrawn),
        ecosystem=ecosystem,
    )
    assert found == (expected, _U.SAME_BRANCH, False, None)


@pytest.mark.parametrize(
    "hostile", ["1.5-<b>x</b>", "1.5-'x;--", "1.5-x>", "1.5-x;y", '1.5-x"y']
)
def test_a_maven_version_with_markup_or_quotes_is_never_the_ceiling(hostile):
    """Only letters, digits and `. _ + ! -` can be a ceiling."""
    found = ceiling.compute(
        _E.MAVEN, "1.0", "1.2", _published("1.0", "1.1", hostile)
    )
    assert (found.upgrade_ceiling, found.upgrade_class) == (
        "1.1",
        _U.MAJOR_BREAKING,
    )
    assert found.evidence == (
        "newest of 2 published releases on the installed branch, 1"
        f" unreadable skipped ({_SNAP})"
    )


def test_a_pypi_epoch_can_still_be_the_ceiling():
    found = ceiling.compute(
        _E.PYPI, "1!1.0", "1!1.2", _published("1!1.0", "1!1.3")
    )
    assert (found.upgrade_ceiling, found.upgrade_class) == (
        "1!1.3",
        _U.SAME_BRANCH,
    )


def test_unreadable_published_versions_are_skipped_and_counted():
    published = _published("1.2.0", "1.3.0", "not a version", "1.3", "")
    found = ceiling.compute(_E.NPM, "1.2.0", "1.3.0", published)
    assert (found.upgrade_ceiling, found.upgrade_class) == (
        "1.3.0",
        _U.SAME_BRANCH,
    )
    assert found.evidence == (
        "newest of 2 published releases on the installed branch, 3"
        f" unreadable skipped ({_SNAP})"
    )


@pytest.mark.parametrize(
    ("installed", "fix", "published", "missing", "expected"),
    [
        # No registry data: no ceiling, never a guess. A fix on the installed
        # branch is still a same-branch move: the class reads version numbers
        # only.
        (
            "1.2.0",
            "1.3.0",
            None,
            None,
            (None, _U.SAME_BRANCH, False, _M.NOT_DOWNLOADED),
        ),
        (
            "1.2.0",
            "1.3.0",
            None,
            _M.NOT_FOUND,
            (None, _U.SAME_BRANCH, False, _M.NOT_FOUND),
        ),
        (
            "1.2.0",
            "1.3.0",
            None,
            _M.NO_REGISTRY,
            (None, _U.SAME_BRANCH, False, _M.NO_REGISTRY),
        ),
        (
            "0.2.5",
            "0.2.9",
            None,
            _M.NOT_ASKED,
            (None, _U.SAME_BRANCH, False, _M.NOT_ASKED),
        ),
        # The move off the branch is still known without a registry.
        (
            "1.2.0",
            "2.0.0",
            None,
            _M.NO_REGISTRY,
            (None, _U.MAJOR_BREAKING, False, _M.NO_REGISTRY),
        ),
        (
            "0.2.0",
            "0.3.0",
            None,
            _M.NOT_ASKED,
            (None, _U.POTENTIALLY_BREAKING, False, _M.NOT_ASKED),
        ),
        # Nothing published on the installed branch.
        (
            "1.2.0",
            "1.3.0",
            ("2.0.0",),
            None,
            (None, _U.UNKNOWN, False, _M.NONE_ON_BRANCH),
        ),
    ],
)
def test_no_ceiling_says_why(installed, fix, published, missing, expected):
    data = _published(*published) if published is not None else None
    assert _compute(installed, fix, data, missing=missing) == expected


def test_go_and_cargo_have_no_registry():
    for ecosystem, installed, fix in (
        (_E.GO, "v1.2.0", "v1.3.0"),
        (_E.CARGO, "1.2.0", "1.3.0"),
    ):
        assert _compute(
            installed, fix, None, ecosystem=ecosystem, missing=_M.NO_REGISTRY
        ) == (None, _U.SAME_BRANCH, False, _M.NO_REGISTRY)


# --- Stage 1 -----------------------------------------------------------------


def _facts(installed="4.18.2"):
    return lifecycle.Facts(
        ecosystem=_E.NPM,
        cve_id="CVE-2099-0001",
        package="example-web",
        arch="",
        installed=installed,
        os=records.AssetOs(),
        advisory_id="CVE-2099-0001",
    )


def _classify(installed, fix, published, missing=None):
    advisory = osv.Advisory(
        "GHSA-2099-aaaa-0001",
        ("CVE-2099-0001",),
        (osv.Range((("introduced", "0"), ("fixed", fix))),),
    )
    return lifecycle.classify(
        _facts(installed),
        lifecycle.RedHat(),
        {},
        _NOW.date(),
        osv_data=lifecycle.Osv(
            (advisory,), published=published, published_missing=missing
        ),
    )


def test_stage1_carries_the_ceiling_and_its_evidence():
    result = _classify(
        "4.18.2", "4.19.2", _published("4.18.2", "4.19.2", "4.21.1")
    )
    assert (
        result.state,
        result.min_safe_version,
        result.upgrade_ceiling,
        result.upgrade_class,
    ) == (_S.PATCH_AVAILABLE, "4.19.2", "4.21.1", _U.SAME_BRANCH)
    assert result.describe().endswith(
        "(range: introduced 0, fixed 4.19.2); ceiling 4.21.1, newest of 3"
        f" published releases on the installed branch ({_SNAP})"
    )


def test_an_unpublished_same_branch_fix_needs_a_major_upgrade():
    result = _classify("4.18.2", "4.19.2", _published("4.18.2", "4.19.0"))
    assert (result.state, result.reason, result.fixed_version) == (
        _S.MAJOR_UPGRADE_REQUIRED,
        _R.OSV_FIX_NOT_PUBLISHED,
        "4.19.2",
    )
    assert result.describe().endswith(
        "; ceiling 4.19.0 is still vulnerable, newest of 2 published releases"
        f" on the installed branch ({_SNAP})"
    )


def test_stage1_says_when_the_ceiling_is_not_computed():
    result = _classify("4.18.2", "4.19.2", None, _M.NOT_FOUND)
    assert result.state == _S.PATCH_AVAILABLE
    assert (result.upgrade_ceiling, result.upgrade_class) == (
        None,
        _U.SAME_BRANCH,
    )
    assert result.describe().endswith(
        "; ceiling not computed: the registry does not know the package"
        " (private or internal)"
    )


def test_a_result_with_no_fix_has_no_ceiling():
    advisory = osv.Advisory(
        "GHSA-2099-aaaa-0001",
        ("CVE-2099-0001",),
        (osv.Range((("introduced", "0"),)),),
    )
    result = lifecycle.classify(
        _facts(),
        lifecycle.RedHat(),
        {},
        _NOW.date(),
        osv_data=lifecycle.Osv((advisory,), published=_published("4.18.2")),
    )
    assert result.state == _S.UPSTREAM_UNPATCHED
    assert (result.min_safe_version, result.upgrade_class) == (None, None)
    assert "ceiling" not in result.describe()


# --- end to end --------------------------------------------------------------


def _osv_zip():
    record = {
        "id": "GHSA-2099-aaaa-0001",
        "modified": "2099-01-02T03:04:05Z",
        "aliases": ["CVE-2099-0001"],
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": name},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": fix}],
                    }
                ],
            }
            for name, fix in (
                ("example-web", "4.19.2"),
                ("example-cli", "2.0.1"),
                ("example-old", "4.19.2"),
            )
        ],
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("GHSA-2099-aaaa-0001.json", json.dumps(record))
    return buffer.getvalue()


def _npm(*versions):
    return json.dumps(
        {
            "name": "x",
            "versions": {v: {"version": v} for v in versions},
            "dist-tags": {},
        }
    ).encode()


class _Registry:
    """A fake npm registry; anything else is not found."""

    def __init__(self):
        self.calls = []
        self.answers = {
            "https://registry.npmjs.org/example-web": _npm(
                "4.18.2", "4.19.2", "4.21.1"
            ),
            "https://registry.npmjs.org/example-cli": _npm(
                "1.4.0", "1.9.9", "2.0.1"
            ),
            "https://registry.npmjs.org/example-old": _npm("4.18.2", "4.19.0"),
        }

    def __call__(self, url, max_bytes, accept):
        del max_bytes, accept
        self.calls.append(url)
        if url not in self.answers:
            raise feed_errors.NotFoundError("no file at that address")
        return self.answers[url]


def _report():
    def vulnerability(name, installed):
        return {
            "VulnerabilityID": "CVE-2099-0001",
            "PkgName": name,
            "InstalledVersion": installed,
            "Severity": "HIGH",
        }

    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "registry.example.test/team/web:1",
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": "debian", "Name": "12.7"}},
            "Results": [
                {
                    "Class": "lang-pkgs",
                    "Type": "node-pkg",
                    "Vulnerabilities": [
                        vulnerability("example-web", "4.18.2"),
                        vulnerability("example-cli", "1.4.0"),
                        vulnerability("example-old", "4.18.2"),
                        vulnerability("example-private", "4.18.2"),
                    ],
                }
            ],
        }
    ).encode()


def _sync(con, directory, now, **kwargs):
    network = feed_fakes.Fetcher()
    network.overrides["osv-vulnerabilities/npm/all.zip"] = _osv_zip()
    return feed_service.sync_feeds(
        con,
        directory,
        now=now,
        fetcher=network,
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        sleep=lambda _: None,
        **kwargs,
    )


def _ceilings(con, directory):
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    return {
        row.package_key: (
            row.lifecycle_state,
            row.min_safe_version,
            row.upgrade_ceiling,
            row.upgrade_class,
            report_service.ceiling_note(row),
        )
        for row in result.rows
    }


def test_ceilings_online_then_offline_and_without_a_registry(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "trivy.json"
    path.write_bytes(_report())
    ingest_service.ingest_file(con, path, now=_T0)
    # Without the registry: every fix is there, no ceiling is computed.
    _sync(con, directory, _T0, osv_feeds=[enums.FeedName.OSV_NPM])
    without = _ceilings(con, directory)
    assert without["example-web"] == (
        _S.PATCH_AVAILABLE,
        "4.19.2",
        None,
        _U.SAME_BRANCH,
        "ceiling not computed",
    )
    assert without["example-cli"][3] == _U.MAJOR_BREAKING
    # With it.
    registry = _Registry()
    _sync(
        con,
        directory,
        _T0,
        osv_feeds=[enums.FeedName.OSV_NPM],
        registry_enabled=True,
        registry_fetcher=registry,
        registry_exclude=(),
    )
    assert sorted(registry.calls) == [
        f"https://registry.npmjs.org/{name}"
        for name in (
            "example-cli",
            "example-old",
            "example-private",
            "example-web",
        )
    ]
    online = _ceilings(con, directory)
    assert online == {
        "example-web": (
            _S.PATCH_AVAILABLE,
            "4.19.2",
            "4.21.1",
            _U.SAME_BRANCH,
            None,
        ),
        "example-cli": (
            _S.MAJOR_UPGRADE_REQUIRED,
            "2.0.1",
            "1.9.9",
            _U.MAJOR_BREAKING,
            "still vulnerable",
        ),
        "example-old": (
            _S.MAJOR_UPGRADE_REQUIRED,
            "4.19.2",
            "4.19.0",
            _U.MAJOR_BREAKING,
            "still vulnerable",
        ),
        # Not in OSV: no fix, so no ceiling at all.
        "example-private": (_S.UNKNOWN, None, None, None, None),
    }
    # Stored and reported in JSON, and the same offline with no request.
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="run-c1")
    document = json.loads(
        report_service.render(
            report_service.stored_report(con),
            report_service.ReportFormat.JSON,
        )
    )
    web = next(f for f in document["findings"] if f["package"] == "example-web")
    assert {
        k: web[k]
        for k in web
        if "ceiling" in k or "safe" in k or k == "upgrade_class"
    } == {
        "min_safe_version": "4.19.2",
        "upgrade_ceiling": "4.21.1",
        "upgrade_class": "SAME_BRANCH",
        "ceiling_note": None,
    }
    assert any(
        i.startswith("registry_npm-")
        for i in document["run"]["feed_snapshot_ids"]
    )
    silent = feed_fakes.Fetcher()
    feed_service.sync_feeds(
        con,
        directory,
        now=_NOW,
        offline=True,
        fetcher=silent,
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
    )
    assert not silent.calls
    assert _ceilings(con, directory) == online
    con.close()


def test_actions_count_ceilings_only_when_there_are_some(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "trivy.json"
    path.write_bytes(_report())
    ingest_service.ingest_file(con, path, now=_T0)
    _sync(con, directory, _T0, osv_feeds=[enums.FeedName.OSV_NPM])
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="run-a1")
    table = report_service.render_actions(
        report_service.actions_report(con), report_service.ReportFormat.TABLE
    )
    assert "CEILING" not in table
    _sync(
        con,
        directory,
        _T0,
        osv_feeds=[enums.FeedName.OSV_NPM],
        registry_enabled=True,
        registry_fetcher=_Registry(),
        registry_exclude=(),
    )
    evaluate_service.evaluate(
        con, directory, now=_NOW + datetime.timedelta(hours=1), run_id="run-a2"
    )
    data = report_service.actions_report(con)
    assert [(r.with_ceiling, r.still_vulnerable) for r in data.rows] == [(3, 2)]
    table = report_service.render_actions(
        data, report_service.ReportFormat.TABLE
    )
    assert table.splitlines()[2].split() == [
        "QUEUE",
        "DOMAIN",
        "ACTIONS",
        "CHANGES",
        "FINDINGS",
        "ACT_NOW",
        "CEILING",
        "STILL_VULNERABLE",
    ]
    for leak in ("example-", "4.19", "registry.example.test"):
        assert leak not in table
    # A class this version does not know (a row written outside the CLI):
    # the report reads it as None, and actions counts it in neither column.
    con.execute("UPDATE decisions SET upgrade_class = 'SOMETHING_NEW'")
    data = report_service.actions_report(con)
    assert [(r.with_ceiling, r.still_vulnerable) for r in data.rows] == [(0, 0)]
    rows = report_service.stored_report(con).rows
    assert {report_service.ceiling_note(r) for r in rows} == {None}
    con.close()


def test_a_database_with_decisions_from_before_ceilings_reports_nulls(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    path = tmp_path / "trivy.json"
    path.write_bytes(_report())
    ingest_service.ingest_file(con, path, now=_T0)
    directory = tmp_path / "vr.duckdb.snapshots"
    _sync(con, directory, _T0)
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="run-old")
    # As a v0.2a database holds them: the reserved columns were never set.
    con.execute(
        "UPDATE decisions SET min_safe_version = NULL, upgrade_ceiling = NULL,"
        " upgrade_class = NULL"
    )
    rows = report_service.stored_report(con).rows
    assert {
        (r.min_safe_version, r.upgrade_ceiling, r.upgrade_class) for r in rows
    } == {(None, None, None)}
    assert {report_service.ceiling_note(r) for r in rows} == {None}
    con.close()


def test_an_unknown_stored_upgrade_class_reads_as_none(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    path = tmp_path / "trivy.json"
    path.write_bytes(_report())
    ingest_service.ingest_file(con, path, now=_T0)
    directory = tmp_path / "vr.duckdb.snapshots"
    _sync(con, directory, _T0)
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="run-x")
    con.execute("UPDATE decisions SET upgrade_class = 'SOMETHING_NEW'")
    rows = report_service.stored_report(con).rows
    assert {r.upgrade_class for r in rows} == {None}
    con.close()


def test_a_fix_that_needs_a_newer_node_is_warned_beside_the_class(tmp_path):
    """UE-D1, UE-D4: the warning travels from the registry answer to the
    stored decision, the rationale and both report formats, and changes
    nothing else."""
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "trivy.json"
    path.write_bytes(_report())
    ingest_service.ingest_file(con, path, now=_T0)
    registry = _Registry()
    plain = _ceilings_with(con, directory, registry)
    registry.answers["https://registry.npmjs.org/example-web"] = json.dumps(
        {
            "name": "x",
            "versions": {
                "4.18.2": {"engines": {"node": ">=12"}},
                "4.19.2": {"engines": {"node": ">=14.17", "npm": ">=7"}},
                "4.21.1": {"engines": {"node": ">=14.17"}},
            },
        }
    ).encode()
    warned = _ceilings_with(con, directory, registry, _NOW)
    assert warned == plain
    evaluate_service.evaluate(con, directory, now=_NOW, run_id="run-w1")
    stored = report_service.stored_report(con)
    (row,) = [r for r in stored.rows if r.package_key == "example-web"]
    assert row.upgrade_warnings == ("engines.node >=12 -> >=14.17",)
    assert row.rationale.endswith(
        "ceiling 4.21.1, newest of 3 published releases on the installed"
        f" branch ({_registry_snapshot(con)}), warning: engines.node >=12"
        " -> >=14.17"
    )
    others = [r for r in stored.rows if r.package_key != "example-web"]
    assert all(r.upgrade_warnings == () for r in others)
    document = json.loads(
        report_service.render(stored, report_service.ReportFormat.JSON)
    )
    web = next(f for f in document["findings"] if f["package"] == "example-web")
    assert (web["upgrade_class"], web["upgrade_warnings"]) == (
        "SAME_BRANCH",
        ["engines.node >=12 -> >=14.17"],
    )
    table = report_service.render(stored, report_service.ReportFormat.TABLE)
    marked = [line for line in table.splitlines() if "WARN" in line]
    assert len(marked) == 1
    assert "PATCH_AVAILABLE WARN" in marked[0]
    assert "example-web" in marked[0]
    con.close()


def _ceilings_with(con, directory, registry, now=_T0):
    _sync(
        con,
        directory,
        now,
        osv_feeds=[enums.FeedName.OSV_NPM],
        registry_enabled=True,
        registry_fetcher=registry,
        registry_exclude=(),
    )
    return _ceilings(con, directory)


def _registry_snapshot(con):
    return con.execute(
        "SELECT snapshot_id FROM feed_snapshots WHERE feed_name ="
        " 'registry_npm' ORDER BY fetched_at DESC LIMIT 1"
    ).fetchone()[0]


def test_a_package_the_fleet_rules_list_is_warned_beside_its_class(tmp_path):
    """UE-D2: the team's own entry warns a same-branch fix, and only that.

    example-web moves on its branch, so it is warned; example-cli moves to
    a new major, which is already flagged, so it is not.
    """
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    path = tmp_path / "trivy.json"
    path.write_bytes(_report())
    ingest_service.ingest_file(con, path, now=_T0)
    _ceilings_with(con, directory, _Registry())
    rules = fleet_rules.parse(
        b"minor_releases_may_break:\n  npm: [example-web, example-cli]\n"
    )
    result = evaluate_service.evaluate(
        con, directory, now=_NOW, run_id="run-l1", loaded_rules=rules
    )
    warned = {
        row.package_key: (row.upgrade_class, row.upgrade_warnings)
        for row in result.rows
    }
    assert warned == {
        "example-web": (
            _U.SAME_BRANCH,
            ("listed: minor releases may break (example-web, fleet rules)",),
        ),
        "example-cli": (_U.MAJOR_BREAKING, ()),
        "example-old": (_U.MAJOR_BREAKING, ()),
        "example-private": (None, ()),
    }
    (web,) = [r for r in result.rows if r.package_key == "example-web"]
    assert web.rationale.endswith(
        ", warning: listed: minor releases may break (example-web, fleet"
        " rules)"
    )
    con.close()


def test_a_scanner_fix_gets_its_ceiling_without_osv_data(tmp_path):
    """Registry data is read even when OSV was not downloaded,
    so a fix the scanner gives gets its ceiling, and the reason is honest
    when the registry was not asked either."""
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    document = json.loads(_report())
    for item in document["Results"][0]["Vulnerabilities"]:
        item["FixedVersion"] = {"example-web": "4.19.2"}.get(
            item["PkgName"], ""
        )
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps(document))
    ingest_service.ingest_file(con, path, now=_T0)
    _sync(con, directory, _T0)
    before = _ceilings(con, directory)["example-web"]
    _sync(
        con,
        directory,
        _T0,
        registry_enabled=True,
        registry_fetcher=_Registry(),
        registry_exclude=(),
    )
    after = _ceilings(con, directory)
    assert (before, after["example-web"]) == (
        (
            _S.PATCH_AVAILABLE,
            "4.19.2",
            None,
            _U.SAME_BRANCH,
            "ceiling not computed",
        ),
        (_S.PATCH_AVAILABLE, "4.19.2", "4.21.1", _U.SAME_BRANCH, None),
    )
    # No scanner fix and no OSV: still no fix, so no ceiling.
    assert after["example-cli"] == (_S.UNKNOWN, None, None, None, None)
    result = evaluate_service.evaluate(con, directory, now=_NOW, dry_run=True)
    (web,) = [r for r in result.rows if r.package_key == "example-web"]
    assert "OSV data for npm not downloaded" in web.rationale
    assert web.rationale.endswith(
        "ceiling 4.21.1, newest of 3 published releases on the installed"
        f" branch ({_registry_snapshot(con)})"
    )
    con.close()


# --- a deprecated release line ----------------------------------


def _deprecated(*published, withdrawn):
    return ceiling.compute(
        _E.NPM,
        "1.1.2",
        "1.2.11",
        _published(*published, withdrawn=withdrawn),
    )


def test_a_fully_deprecated_line_says_so_and_names_the_way_out():
    # fsevents 1.x: published, but every release is deprecated; 2.x is the way.
    found = _deprecated(
        "1.1.2",
        "1.2.11",
        "2.0.0-beta.1",
        "2.3.3",
        withdrawn=("1.1.2", "1.2.11"),
    )
    assert found.upgrade_ceiling is None
    assert found.missing == _M.DEPRECATED_LINE
    assert found.evidence == (
        "the first release on a later line that is not deprecated is 2.3.3"
    )
    # The fix is on the installed line, so the class reads same branch.
    assert found.upgrade_class == _U.SAME_BRANCH
    assert not found.still_vulnerable


def test_the_way_out_skips_a_deprecated_later_release():
    found = _deprecated(
        "1.1.2",
        "1.2.11",
        "2.0.0",
        "2.3.3",
        withdrawn=("1.1.2", "1.2.11", "2.0.0"),
    )
    assert found.evidence == (
        "the first release on a later line that is not deprecated is 2.3.3"
    )


def test_a_deprecated_line_with_nothing_published_after_it_says_that():
    found = _deprecated("1.1.2", "1.2.11", withdrawn=("1.1.2", "1.2.11"))
    assert found.missing == _M.DEPRECATED_LINE
    assert found.evidence == (
        "no release on a later line is published that is not deprecated"
    )


def test_no_release_at_all_on_the_line_is_still_none_on_branch():
    found = ceiling.compute(
        _E.NPM, "1.2.0", "1.3.0", _published("2.0.0", "2.1.0")
    )
    assert found.missing == _M.NONE_ON_BRANCH
    assert found.evidence == ""
    assert found.upgrade_class == _U.UNKNOWN


def test_pre_releases_alone_on_the_line_are_not_a_deprecated_line():
    found = ceiling.compute(
        _E.NPM, "1.2.0", "1.3.0", _published("1.3.0-beta.1", "2.0.0")
    )
    assert found.missing == _M.NONE_ON_BRANCH


def test_the_report_names_the_deprecated_line_and_the_way_out():
    published = _published(
        "4.18.2", "4.19.2", "5.0.0", withdrawn=("4.18.2", "4.19.2")
    )
    result = _classify("4.18.2", "4.19.2", published)
    assert result.state == _S.PATCH_AVAILABLE
    assert result.upgrade_ceiling is None
    assert (
        "; ceiling not computed: every release on the installed line is"
        " deprecated, and the first release on a later line that is not"
        " deprecated is 5.0.0"
    ) in result.describe()
