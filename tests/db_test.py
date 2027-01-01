"""Tests for migrations, merge views, and exception constraints."""

import datetime
import uuid

import duckdb
import pytest

from patchtrain.services import database
from patchtrain.services import errors
from patchtrain.store import db


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


def _add_asset(con, asset_id, merged_into=None):
    con.execute(
        "INSERT INTO assets (asset_id, merged_into_asset_id, asset_type,"
        " identity_confidence, first_seen, last_seen)"
        " VALUES (?, ?, 'host', 'high', now(), now())",
        [asset_id, merged_into],
    )


def _add_finding(con, finding_id, asset_id, advisory_id):
    con.execute(
        "INSERT INTO findings (finding_id, asset_id, advisory_id,"
        " package_key, arch, package_slot) VALUES (?, ?, ?, 'pkg', '', '')",
        [str(finding_id), asset_id, advisory_id],
    )


def test_migrations_load_in_order_with_unique_versions():
    versions = [m.version for m in db.load_migrations()]
    assert versions == sorted(set(versions))
    assert versions[0] == 1


def test_connect_is_idempotent(tmp_path):
    path = tmp_path / "vr.duckdb"
    db.connect(path).close()
    con = db.connect(path)
    count = con.execute("SELECT count(*) FROM schema_migrations").fetchone()[0]
    con.close()
    assert count == len(db.load_migrations())


def test_a_new_database_is_one_schema_file_with_its_marker(tmp_path):
    # MV-D2: one initial schema replaced the chain of 50 migrations.
    con = db.connect(tmp_path / "vr.duckdb")
    rows = con.execute(
        "SELECT version, description FROM schema_migrations"
    ).fetchall()
    marker = con.execute("SELECT generation FROM schema_generation").fetchall()
    tables = con.execute(
        "SELECT count(*) FROM duckdb_tables() WHERE schema_name = 'main'"
    ).fetchall()[0][0]
    views = con.execute(
        "SELECT count(*) FROM duckdb_views() WHERE NOT internal"
        " AND schema_name = 'main'"
    ).fetchall()[0][0]
    con.close()
    assert rows == [
        (1, "initial schema"),
        (2, "artifact path given"),
        (3, "advisory references"),
        (4, "run assets"),
        (5, "owner source"),
        (6, "feed attempts"),
        (7, "package locations"),
    ]
    assert marker == [(2,)]
    # 31, schema_migrations and the marker.
    assert (tables, views) == (33, 3)


def _chain_database(path):
    """A database as the old chain left it: versions recorded, no marker."""
    con = duckdb.connect(str(path))
    con.execute(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY,"
        " description VARCHAR NOT NULL, applied_at TIMESTAMP NOT NULL)"
    )
    for version in range(1, 51):
        con.execute(
            "INSERT INTO schema_migrations VALUES (?, 'old', now())", [version]
        )
    con.execute("CREATE TABLE assets (asset_id VARCHAR PRIMARY KEY)")
    con.execute("INSERT INTO assets VALUES ('host:old-1')")
    con.close()


@pytest.mark.parametrize("readonly", [False, True])
def test_an_old_chain_database_is_refused_unchanged(tmp_path, readonly):
    path = tmp_path / "old.duckdb"
    _chain_database(path)
    before = path.read_bytes()
    opener = db.connect_readonly if readonly else db.connect
    with pytest.raises(db.OldDatabaseError):
        opener(path)
    assert path.read_bytes() == before
    assert not list(tmp_path.glob("old.duckdb.bak.*"))
    # The connection was closed, so the file opens again at once.
    duckdb.connect(str(path)).close()


def test_the_refusal_says_to_start_a_new_database(tmp_path):
    path = tmp_path / "old.duckdb"
    _chain_database(path)
    with pytest.raises(errors.UserError) as raised:
        with database.connection(path):
            pass
    assert str(raised.value) == (
        f"{path} was made by an older Patchtrain, before its schema was"
        " started afresh, and cannot be opened. Start a new database"
        " (another --db path) and ingest the scans again; nothing in this"
        " file was changed"
    )


def test_new_database_file_is_private(tmp_path):
    path = tmp_path / "vr.duckdb"
    db.connect(path).close()
    assert path.stat().st_mode & 0o777 == 0o600


def test_asset_root_resolves_three_level_chain(con):
    _add_asset(con, "C")
    _add_asset(con, "B", "C")
    _add_asset(con, "A", "B")
    rows = dict(
        con.execute("SELECT asset_id, root_asset_id FROM asset_root").fetchall()
    )
    assert rows == {"A": "C", "B": "C", "C": "C"}


def test_finding_root_resolves_chain(con):
    _add_asset(con, "H")
    root, middle, leaf = (uuid.uuid4() for _ in range(3))
    for number, finding_id in enumerate((root, middle, leaf)):
        _add_finding(con, finding_id, "H", f"CVE-{number}")
    con.execute(
        "INSERT INTO finding_merges VALUES (?, ?)", [str(middle), str(root)]
    )
    con.execute(
        "INSERT INTO finding_merges VALUES (?, ?)", [str(leaf), str(middle)]
    )
    rows = con.execute(
        "SELECT finding_id, root_finding_id FROM finding_root"
    ).fetchall()
    assert {(str(a), str(b)) for a, b in rows} == {
        (str(root), str(root)),
        (str(middle), str(root)),
        (str(leaf), str(root)),
    }


def test_a_finding_with_history_and_decisions_can_be_merged(con):
    """Recording a merge must not touch the
    merged finding's row, because other tables reference it."""
    _add_asset(con, "H")
    scan_time = datetime.datetime(2026, 11, 24)
    con.execute(
        "INSERT INTO scans (scan_id, source_format, source_filename,"
        " ingested_at, asset_count, finding_count)"
        " VALUES ('s1', 'nessus_xml', 'f', ?, 1, 1)",
        [scan_time],
    )
    legacy, canonical = uuid.uuid4(), uuid.uuid4()
    _add_finding(con, legacy, "H", "CVE-1")
    _add_finding(con, canonical, "H", "CVE-1-canonical")
    con.execute(
        "INSERT INTO finding_history (finding_id, scan_id, status,"
        " observed_at) VALUES (?, 's1', 'open', ?)",
        [str(legacy), scan_time],
    )
    con.execute(
        "INSERT INTO finding_merges VALUES (?, ?)",
        [str(legacy), str(canonical)],
    )
    root = con.execute(
        "SELECT root_finding_id FROM finding_root WHERE finding_id = ?",
        [str(legacy)],
    ).fetchone()
    assert str(root[0]) == str(canonical)


@pytest.fixture(name="scratch")
def _scratch():
    connection = duckdb.connect()
    connection.execute(
        "CREATE TABLE parent (id VARCHAR PRIMARY KEY, pointer VARCHAR"
        " REFERENCES parent(id), names VARCHAR[], label VARCHAR)"
    )
    connection.execute("CREATE TABLE child (id VARCHAR REFERENCES parent(id))")
    connection.execute(
        "INSERT INTO parent VALUES ('a', NULL, NULL, NULL),"
        " ('b', NULL, NULL, NULL)"
    )
    connection.execute("INSERT INTO child VALUES ('a')")
    yield connection
    connection.close()


def test_updating_a_foreign_key_column_on_a_referenced_row_fails(scratch):
    """Documents why finding merges are inserts (decision 0012).

    DuckDB updates a foreign-key column as delete plus insert, which a
    row that another table references cannot survive.
    """
    with pytest.raises(duckdb.ConstraintException):
        scratch.execute("UPDATE parent SET pointer = 'b' WHERE id = 'a'")


@pytest.mark.parametrize("value", ["NULL", "['cpe:/a:example:x']"])
def test_updating_a_list_column_on_a_referenced_row_fails(scratch, value):
    """Documents why CPEs live in `asset_cpes` (decision 0018)."""
    with pytest.raises(duckdb.ConstraintException):
        scratch.execute(f"UPDATE parent SET names = {value} WHERE id = 'a'")


def test_updating_a_plain_column_on_a_referenced_row_works(scratch):
    scratch.execute("UPDATE parent SET label = 'x' WHERE id = 'a'")
    assert scratch.execute(
        "SELECT label FROM parent WHERE id = 'a'"
    ).fetchone() == ("x",)


def test_asset_pointer_update_works_on_a_referenced_asset(con):
    _add_asset(con, "OLD")
    _add_asset(con, "NEW")
    _add_finding(con, uuid.uuid4(), "OLD", "CVE-1")
    con.execute(
        "UPDATE assets SET merged_into_asset_id = 'NEW' WHERE asset_id = 'OLD'"
    )
    rows = dict(
        con.execute("SELECT asset_id, root_asset_id FROM asset_root").fetchall()
    )
    assert rows == {"OLD": "NEW", "NEW": "NEW"}


@pytest.mark.parametrize(
    "exception_type, expires_at",
    [
        ("risk_accepted", None),
        ("compensating_control", None),
        ("risk_accepted", datetime.datetime(2026, 1, 1)),
    ],
)
def test_exception_constraints_reject_bad_rows(con, exception_type, expires_at):
    _add_asset(con, "H")
    finding_id = uuid.uuid4()
    _add_finding(con, finding_id, "H", "CVE-1")
    with pytest.raises(duckdb.ConstraintException):
        con.execute(
            "INSERT INTO exceptions (exception_id, scope_type, finding_id,"
            " exception_type, approved_by, reason, created_at, expires_at)"
            " VALUES ('e1', 'finding', ?, ?, 'alice', 'r', ?, ?)",
            [
                str(finding_id),
                exception_type,
                datetime.datetime(2025, 1, 1),
                expires_at,
            ],
        )


def test_false_positive_exception_needs_no_expiry(con):
    _add_asset(con, "H")
    finding_id = uuid.uuid4()
    _add_finding(con, finding_id, "H", "CVE-1")
    con.execute(
        "INSERT INTO exceptions (exception_id, scope_type, finding_id,"
        " exception_type, approved_by, reason, created_at)"
        " VALUES ('e1', 'finding', ?, 'false_positive', 'alice', 'r', now())",
        [str(finding_id)],
    )
