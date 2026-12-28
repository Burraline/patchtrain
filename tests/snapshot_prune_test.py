"""`snapshots prune` keeps recent and run-named snapshots.

Spec v0.2b V2B-D25: keep the newest N of each feed (default 3) and every
snapshot a stored run names; prune only on request; print counts and IDs.
All data is synthetic.
"""

import datetime
import json
import shutil

import pytest
import run_documents_test as documents
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.feeds import redhat_csaf
from patchtrain.services import errors
from patchtrain.services import feeds as feed_service
from patchtrain.services import snapshot_prune
from patchtrain.store import db, snapshots

_T0 = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
_NPM = enums.FeedName.OSV_NPM
_KEV = enums.FeedName.CISA_KEV
_JAMMY = enums.FeedName.UBUNTU_JAMMY


@pytest.fixture(name="env")
def _env(tmp_path):
    path = tmp_path / "vr.duckdb"
    con = db.connect(path)
    yield con, feed_service.snapshot_directory(path), path
    con.close()


def _store(con, directory, feed, count, start=0):
    """Stores `count` snapshots of `feed`, one day apart, and their IDs."""
    ids = []
    for day in range(start, start + count):
        record, written = snapshots.write_snapshot(
            con,
            directory,
            feed,
            f"{feed.value} content {day}".encode(),
            fetched_at=_T0 + datetime.timedelta(days=day),
            extension="json",
        )
        assert written
        ids.append(record.snapshot_id)
    return ids


def _name_in_run(con, *snapshot_ids):
    con.execute(
        "INSERT INTO evaluation_runs (run_id, started_at, rule_version,"
        " fleet_rules_hash, included_scan_ids, feed_snapshot_ids,"
        " teams_hash, domains_hash) VALUES ('run-1', ?, 'r', 'h', [], ?,"
        " 't', 'd')",
        [_T0.replace(tzinfo=None), list(snapshot_ids)],
    )


def _ids(con, feed):
    return [s.snapshot_id for s in snapshots.all_snapshots(con, feed)]


def test_the_newest_n_of_each_feed_stay_and_the_rest_go(env):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 5)
    kev = _store(con, directory, _KEV, 2)
    result = snapshot_prune.prune(con, directory, 3)
    assert _ids(con, _NPM) == npm[2:]
    assert _ids(con, _KEV) == kev
    assert not (directory / f"osv_npm/{npm[0]}.json").exists()
    assert not (directory / f"osv_npm/{npm[1]}.json").exists()
    assert (directory / f"osv_npm/{npm[2]}.json").exists()
    assert snapshot_prune.render(result).splitlines() == [
        "cisa_kev: kept 2",
        f"osv_npm: kept 3, removed 2: {npm[0]}, {npm[1]} (34 bytes)",
        "2 snapshots removed, 34 bytes freed (kept the newest 3 of each"
        " feed).",
    ]


def test_a_snapshot_a_stored_run_names_is_kept(env):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 5)
    _name_in_run(con, npm[0])
    result = snapshot_prune.prune(con, directory, 3)
    assert _ids(con, _NPM) == [npm[0], *npm[2:]]
    (feed,) = result.feeds
    assert (feed.kept, feed.kept_for_runs, feed.removed) == (4, 1, (npm[1],))
    assert snapshot_prune.render(result).splitlines()[0] == (
        f"osv_npm: kept 4 (1 named by a stored run), removed 1: {npm[1]}"
        " (17 bytes)"
    )


def test_a_dry_run_removes_nothing_and_says_what_it_would(env):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 4)
    result = snapshot_prune.prune(con, directory, 1, dry_run=True)
    assert _ids(con, _NPM) == npm
    assert all((directory / f"osv_npm/{i}.json").exists() for i in npm)
    assert snapshot_prune.render(result).splitlines() == [
        f"osv_npm: kept 1, would remove 3: {npm[0]}, {npm[1]}, {npm[2]}"
        " (51 bytes)",
        "3 snapshots would be removed, 51 bytes freed"
        " (kept the newest 1 of each feed).",
    ]


def test_dry_run_matches_real_prune_freed_bytes_including_extracts(
    tmp_path,
):
    dry_path = tmp_path / "dry" / "vr.duckdb"
    real_path = tmp_path / "real" / "vr.duckdb"
    dry_path.parent.mkdir()
    real_path.parent.mkdir()
    dry_con = db.connect(dry_path)
    real_con = db.connect(real_path)
    dry_dir = feed_service.snapshot_directory(dry_path)
    real_dir = feed_service.snapshot_directory(real_path)
    old_jammy_id = ""
    try:
        for con, directory in ((dry_con, dry_dir), (real_con, real_dir)):
            npm = _store(con, directory, _NPM, 2)
            jammy = _store(con, directory, _JAMMY, 2)
            old_jammy_id = jammy[0]
            extract = (
                directory / "ubuntu_jammy" / f"{old_jammy_id}.extract.json.gz"
            )
            extract.parent.mkdir(parents=True, exist_ok=True)
            extract.write_bytes(b"extracted-data")
            assert len(npm) == 2

        dry_result = snapshot_prune.prune(dry_con, dry_dir, 1, dry_run=True)
        real_result = snapshot_prune.prune(real_con, real_dir, 1, dry_run=False)
    finally:
        dry_con.close()
        real_con.close()

    assert dry_result.feeds == real_result.feeds
    assert dry_result.missing_files == real_result.missing_files
    assert dry_result.redhat_files == real_result.redhat_files
    assert all(feed.freed_bytes > 0 for feed in dry_result.feeds)
    assert (
        dry_dir / "ubuntu_jammy" / f"{old_jammy_id}.extract.json.gz"
    ).exists()
    assert not (
        real_dir / "ubuntu_jammy" / f"{old_jammy_id}.extract.json.gz"
    ).exists()


def test_the_default_keep_is_three():
    assert snapshot_prune.DEFAULT_KEEP == 3


@pytest.mark.parametrize("keep", [0, -1, snapshot_prune.MAX_KEEP + 1])
def test_a_keep_outside_the_range_is_refused(env, keep):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 2)
    with pytest.raises(errors.UserError, match="between 1 and 1000"):
        snapshot_prune.prune(con, directory, keep)
    assert _ids(con, _NPM) == npm


def test_nothing_to_remove_says_so(env):
    con, directory, _ = env
    _store(con, directory, _NPM, 2)
    result = snapshot_prune.prune(con, directory, 3)
    assert result.removed == 0
    assert snapshot_prune.render(result).splitlines() == [
        "osv_npm: kept 2",
        "0 snapshots removed, 0 bytes freed (kept the newest 3 of each feed).",
    ]


def test_an_empty_database_prunes_nothing(env):
    con, directory, _ = env
    result = snapshot_prune.prune(con, directory, 3)
    assert not result.feeds
    assert snapshot_prune.render(result) == (
        "0 snapshots removed, 0 bytes freed (kept the newest 3 of each feed)."
    )


def test_a_row_whose_file_is_gone_is_removed_and_counted(env):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 2)
    (directory / f"osv_npm/{npm[0]}.json").unlink()
    result = snapshot_prune.prune(con, directory, 1)
    assert _ids(con, _NPM) == [npm[1]]
    assert result.missing_files == 1
    assert snapshot_prune.render(result).splitlines()[-1] == (
        "1 removed snapshot had no file to delete (already missing, or left"
        " alone in a linked folder)."
    )


def test_a_linked_feed_folder_is_not_deleted_through(env, tmp_path):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 2)
    elsewhere = tmp_path / "elsewhere"
    (directory / "osv_npm").rename(elsewhere)
    (directory / "osv_npm").symlink_to(elsewhere)
    result = snapshot_prune.prune(con, directory, 1)
    assert (elsewhere / f"{npm[0]}.json").exists()
    assert result.missing_files == 1
    assert _ids(con, _NPM) == [npm[1]]


def test_the_newest_snapshot_still_reads_after_a_prune(env):
    con, directory, _ = env
    _store(con, directory, _NPM, 4)
    snapshot_prune.prune(con, directory, 1)
    newest = snapshots.latest_snapshot(con, _NPM)
    assert snapshots.read_snapshot(directory, newest) == (b"osv_npm content 3")


def _manifest(con, directory, files, day):
    hashes = {}
    for cve, raw in files.items():
        digest = snapshots.sha256_hex(raw)
        snapshots.write_blob(
            directory,
            enums.FeedName.REDHAT_CSAF,
            digest,
            redhat_csaf.compress(raw),
        )
        hashes[cve] = digest
    snapshots.write_snapshot(
        con,
        directory,
        enums.FeedName.REDHAT_CSAF,
        redhat_csaf.encode_manifest(redhat_csaf.Manifest(hashes, {}, None)),
        fetched_at=_T0 + datetime.timedelta(days=day),
        extension="json",
    )
    return hashes


def test_red_hat_files_only_a_removed_manifest_lists_are_removed(env):
    con, directory, _ = env
    old = _manifest(con, directory, {"CVE-2099-0001": b"old"}, 0)
    new = _manifest(con, directory, {"CVE-2099-0002": b"new"}, 1)
    files = directory / "redhat_csaf" / "files"
    result = snapshot_prune.prune(con, directory, 1)
    old_hash = old["CVE-2099-0001"]
    new_hash = new["CVE-2099-0002"]
    assert not (files / f"{old_hash}.gz").exists()
    assert (files / f"{new_hash}.gz").exists()
    assert result.redhat_files == 1
    assert snapshot_prune.render(result).splitlines()[-1] == (
        "1 Red Hat mirror file that no remaining manifest lists also removed."
    )


def test_red_hat_files_a_kept_manifest_lists_stay(env):
    con, directory, _ = env
    shared = {"CVE-2099-0001": b"same"}
    _manifest(con, directory, shared, 0)
    hashes = _manifest(con, directory, {**shared, "CVE-2099-0002": b"x"}, 1)
    result = snapshot_prune.prune(con, directory, 1)
    files = directory / "redhat_csaf" / "files"
    assert all((files / f"{h}.gz").exists() for h in hashes.values())
    assert result.redhat_files == 0


def _cli(path, *args):
    return testing.CliRunner().invoke(
        cli.app, ["--db", str(path), "snapshots", "prune", *args]
    )


def test_the_command_prunes_and_prints_the_ids(env):
    con, directory, path = env
    kev = _store(con, directory, _KEV, 4)
    con.close()
    result = _cli(path)
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines()[0] == (
        f"cisa_kev: kept 3, removed 1: {kev[0]} (18 bytes)"
    )
    check = db.connect(path)
    try:
        assert _ids(check, _KEV) == kev[1:]
    finally:
        check.close()


def test_the_command_refuses_a_bad_keep(env):
    con, _, path = env
    con.close()
    result = _cli(path, "--keep", "0")
    assert result.exit_code == 2
    assert "error: --keep must be between 1 and 1000" in result.stderr


# --- review follow-ups ------------------------------------------


def _edit_path(con, snapshot_id, local_path):
    """Writes a stored path by hand, as a person editing the database would."""
    con.execute(
        "UPDATE feed_snapshots SET local_path = ? WHERE snapshot_id = ?",
        [local_path, snapshot_id],
    )


def test_a_row_with_a_path_that_climbs_is_a_one_line_error_naming_its_id(env):
    con, directory, path = env
    npm = _store(con, directory, _NPM, 2)
    _edit_path(con, npm[0], "../../outside.json")
    con.close()
    result = _cli(path, "--keep", "1")
    assert result.exit_code == 1
    assert result.stderr.splitlines() == [
        f"error: the stored row of snapshot '{npm[0]}' is not valid;"
        " edit or delete the row by hand"
    ]
    assert "Traceback" not in result.output
    assert ".." not in result.stderr
    assert "outside" not in result.output
    check = duckdb_rows(path)
    assert check == [(npm[0],), (npm[1],)]
    assert (directory / f"osv_npm/{npm[0]}.json").exists()


def test_every_command_that_reads_snapshots_gives_the_same_error(env):
    con, directory, path = env
    kev = _store(con, directory, _KEV, 1)
    _edit_path(con, kev[0], "/etc/passwd")
    con.close()
    result = testing.CliRunner().invoke(
        cli.app, ["--db", str(path), "sync-feeds", "--offline"]
    )
    assert result.exit_code == 1
    assert f"snapshot '{kev[0]}' is not valid" in result.stderr
    assert "Traceback" not in result.output
    assert "passwd" not in result.output


def test_a_refused_row_still_has_its_own_file_removed(env):
    # A hand-edited path points into another feed's folder. The path is
    # refused, but the file named by the row's own ID is its own.
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 2)
    kev = _store(con, directory, _KEV, 1)
    _edit_path(con, npm[0], f"cisa_kev/{kev[0]}.json")
    result = snapshot_prune.prune(con, directory, 1)
    assert not (directory / f"osv_npm/{npm[0]}.json").exists()
    assert (directory / f"cisa_kev/{kev[0]}.json").exists()
    assert result.missing_files == 0
    assert result.feeds[1].freed_bytes > 0


def test_a_refused_row_removes_only_files_named_by_its_own_id(env):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 2)
    neighbours = [
        directory / f"osv_npm/{npm[0]}-2.json",  # another snapshot's ID
        directory / f"osv_npm/{npm[0]}.json.bak",  # not `<id>.<extension>`
        directory / f"osv_npm/x{npm[0]}.json",
    ]
    for neighbour in neighbours:
        neighbour.write_bytes(b"keep")
    _edit_path(con, npm[0], "elsewhere/file.json")
    snapshot_prune.prune(con, directory, 1)
    assert not (directory / f"osv_npm/{npm[0]}.json").exists()
    assert all(neighbour.exists() for neighbour in neighbours)


def test_a_refused_row_in_a_linked_folder_is_still_left_alone(env, tmp_path):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 2)
    elsewhere = tmp_path / "elsewhere"
    (directory / "osv_npm").rename(elsewhere)
    (directory / "osv_npm").symlink_to(elsewhere)
    _edit_path(con, npm[0], "nowhere/file.json")
    result = snapshot_prune.prune(con, directory, 1)
    assert (elsewhere / f"{npm[0]}.json").exists()
    assert result.missing_files == 1


def test_a_refused_row_with_no_file_of_its_own_is_counted_as_missing(env):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 2)
    (directory / f"osv_npm/{npm[0]}.json").unlink()
    _edit_path(con, npm[0], "elsewhere/file.json")
    assert snapshot_prune.prune(con, directory, 1).missing_files == 1


def test_a_refused_row_whose_feed_folder_is_missing_is_counted_as_missing(
    env,
):
    con, directory, _ = env
    npm = _store(con, directory, _NPM, 2)
    shutil.rmtree(directory / "osv_npm")
    _edit_path(con, npm[0], "elsewhere/file.json")
    assert snapshot_prune.prune(con, directory, 1).missing_files == 1


def duckdb_rows(path):
    """The snapshot IDs stored, read with a fresh connection."""
    check = db.connect(path)
    try:
        return check.execute(
            "SELECT snapshot_id FROM feed_snapshots ORDER BY snapshot_id"
        ).fetchall()
    finally:
        check.close()


@pytest.mark.parametrize("dry_run", [False, True])
def test_the_command_prints_change_1_with_no_actor(env, dry_run):
    con, directory, path = env
    kev = _store(con, directory, _KEV, 4)
    con.close()
    args = ("--format", "json", *(("--dry-run",) if dry_run else ()))
    result = _cli(path, *args)
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    documents.check_change(document)
    assert document["changed"] == [{"kind": "feed_snapshot", "id": kev[0]}]
    assert (document["action"], document["dry_run"]) == (
        "snapshots_prune",
        dry_run,
    )
    assert (document["actor"], document["reason"]) == (None, None)
    assert document["prune"] == {
        "keep": 3,
        "keep_runs": None,
        "feeds": [
            {
                "feed": "cisa_kev",
                "kept": 3,
                "kept_for_runs": 0,
                "removed": 1,
                "freed_bytes": 18,
            }
        ],
        "missing_files": 0,
        "redhat_files": 0,
    }
    check = db.connect(path)
    try:
        assert _ids(check, _KEV) == (kev if dry_run else kev[1:])
    finally:
        check.close()


# --- --keep-runs (OS-D35) ----------------------------------------------------


def _runs(con, ids):
    """Stores one run a day, each naming that day's snapshot, oldest first."""
    for day, snapshot_id in enumerate(ids):
        con.execute(
            "INSERT INTO evaluation_runs (run_id, started_at, rule_version,"
            " fleet_rules_hash, included_scan_ids, feed_snapshot_ids,"
            " teams_hash, domains_hash) VALUES (?, ?, 'r', 'h', [], ?, 't',"
            " 'd')",
            [
                f"run-{day}",
                (_T0 + datetime.timedelta(days=day, hours=1)).replace(
                    tzinfo=None
                ),
                [snapshot_id],
            ],
        )


def test_without_keep_runs_every_run_keeps_its_snapshots(env):
    con, directory, _ = env
    kev = _store(con, directory, _KEV, 6)
    _runs(con, kev)
    result = snapshot_prune.prune(con, directory, 1)
    assert result.removed == 0
    assert _ids(con, _KEV) == kev
    assert result.keep_runs is None


def test_keep_runs_keeps_only_what_the_newest_runs_name(env):
    con, directory, _ = env
    kev = _store(con, directory, _KEV, 6)
    _runs(con, kev)
    result = snapshot_prune.prune(con, directory, 1, keep_runs=2)
    # The newest is kept by --keep, the one before by the newest two runs.
    assert _ids(con, _KEV) == kev[4:]
    (feed,) = result.feeds
    assert (feed.kept, feed.kept_for_runs, feed.removed) == (
        2,
        1,
        tuple(kev[:4]),
    )
    assert all(not (directory / f"cisa_kev/{i}.json").exists() for i in kev[:4])
    assert snapshot_prune.render(result).splitlines()[-1] == (
        "4 snapshots removed, 72 bytes freed (kept the newest 1 of each feed"
        " and what the newest 2 runs name)."
    )


def test_keep_runs_of_one_reads_in_the_singular(env):
    con, directory, _ = env
    kev = _store(con, directory, _KEV, 3)
    _runs(con, kev)
    result = snapshot_prune.prune(con, directory, 1, keep_runs=1, dry_run=True)
    assert _ids(con, _KEV) == kev
    assert snapshot_prune.render(result).splitlines() == [
        f"cisa_kev: kept 1, would remove 2: {kev[0]}, {kev[1]} (36 bytes)",
        "2 snapshots would be removed, 36 bytes freed"
        " (kept the newest 1 of each feed and what the newest run names).",
    ]


def test_an_old_run_naming_a_kept_snapshot_changes_nothing(env):
    con, directory, _ = env
    kev = _store(con, directory, _KEV, 4)
    # The oldest run names the newest snapshot; it is kept by --keep anyway.
    _runs(con, [kev[3], kev[0], kev[1], kev[2]])
    snapshot_prune.prune(con, directory, 1, keep_runs=1)
    assert _ids(con, _KEV) == [kev[2], kev[3]]


@pytest.mark.parametrize("keep_runs", [0, -1, snapshot_prune.MAX_KEEP + 1])
def test_a_keep_runs_outside_the_range_is_refused(env, keep_runs):
    con, directory, _ = env
    kev = _store(con, directory, _KEV, 3)
    _runs(con, kev)
    with pytest.raises(errors.UserError) as caught:
        snapshot_prune.prune(con, directory, 1, keep_runs=keep_runs)
    assert str(caught.value) == "--keep-runs must be between 1 and 1000"
    assert _ids(con, _KEV) == kev


@pytest.mark.parametrize("dry_run", [False, True])
def test_the_command_takes_keep_runs_and_reports_it(env, dry_run):
    con, directory, path = env
    kev = _store(con, directory, _KEV, 6)
    _runs(con, kev)
    con.close()
    args = ["--keep", "1", "--keep-runs", "2", "--format", "json"]
    result = _cli(path, *args, *(["--dry-run"] if dry_run else []))
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    documents.check_change(document)
    assert document["changed"] == [
        {"kind": "feed_snapshot", "id": i} for i in kev[:4]
    ]
    assert (document["prune"]["keep"], document["prune"]["keep_runs"]) == (
        1,
        2,
    )
    assert document["prune"]["feeds"][0]["kept_for_runs"] == 1
    bad = _cli(path, "--keep-runs", "0")
    assert bad.exit_code == 2
    assert "error: --keep-runs must be between 1 and 1000" in bad.stderr
