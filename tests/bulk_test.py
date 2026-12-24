"""Bulk inserts pass one list per column, not one parameter per value.

Binding every value separately was most of the time of a large ingest.
These tests pin what the faster form must still do: keep every value as it
was (NULL, empty text, Unicode, numbers, timestamps, UUIDs), keep the order
across chunks, honour `ON CONFLICT`, and never build SQL from data.
"""

import datetime
import uuid

import duckdb
import pytest

from patchtrain.store import bulk

_HEAD = "INSERT INTO t (id, name, note, flag, score, seen, ref) VALUES"
_NOW = datetime.datetime(2026, 11, 20, 8, 0, 0)


@pytest.fixture(name="con")
def _con():
    connection = duckdb.connect(":memory:")
    connection.execute(
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name VARCHAR, note VARCHAR,"
        " flag BOOLEAN, score DOUBLE, seen TIMESTAMP, ref UUID)"
    )
    yield connection
    connection.close()


def _row(number, **changes):
    values = {
        "id": number,
        "name": f"name-{number}",
        "note": None,
        "flag": number % 2 == 0,
        "score": number / 4,
        "seen": _NOW + datetime.timedelta(seconds=number),
        "ref": str(uuid.UUID(int=number)),
    }
    values.update(changes)
    return list(values.values())


def _all(con):
    return con.execute("SELECT * FROM t ORDER BY id").fetchall()


def test_every_kind_of_value_round_trips():
    connection = duckdb.connect(":memory:")
    connection.execute(
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name VARCHAR, note VARCHAR,"
        " flag BOOLEAN, score DOUBLE, seen TIMESTAMP, ref UUID)"
    )
    rows = [
        _row(1, name="", note="plain"),
        _row(2, name="café 中文 \U0001f600", note="x" * 100_000),
        _row(3, name="line\nbreak\ttab", flag=None, score=None, seen=None),
        _row(4, name='it\'s "quoted"; DROP TABLE t; -- ? ?', ref=None),
        _row(5, flag=False, score=0.0),
        _row(6, score=-1e300),
    ]
    bulk.insert_rows(connection, _HEAD, rows)
    stored = connection.execute("SELECT * FROM t ORDER BY id").fetchall()
    assert len(stored) == 6
    for row, expected in zip(stored, rows):
        assert row[0] == expected[0]
        assert row[1:3] == tuple(expected[1:3])
        assert row[3] == expected[3] and row[4] == expected[4]
        assert row[5] == expected[5]
        assert (None if row[6] is None else str(row[6])) == expected[6]
    assert stored[0][1] == ""  # Empty text stays empty, not NULL.
    assert stored[2][1] == "line\nbreak\ttab"
    connection.close()


def test_a_column_that_is_all_null_is_stored_as_null(con):
    bulk.insert_rows(con, _HEAD, [_row(n, note=None, ref=None) for n in (1, 2)])
    assert con.execute(
        "SELECT count(*) FROM t WHERE note IS NULL AND ref IS NULL"
    ).fetchone() == (2,)


def test_one_row_and_no_rows(con):
    bulk.insert_rows(con, _HEAD, [])
    assert _all(con) == []
    bulk.insert_rows(con, _HEAD, [_row(1)])
    assert [r[0] for r in _all(con)] == [1]


def test_rows_keep_their_order_across_chunks(con, monkeypatch):
    monkeypatch.setattr(bulk, "_CHUNK_ROWS", 3)
    rows = [_row(n) for n in range(1, 11)]  # 3 + 3 + 3 + 1
    bulk.insert_rows(con, _HEAD, rows)
    assert [r[0] for r in _all(con)] == list(range(1, 11))
    assert [r[1] for r in _all(con)] == [f"name-{n}" for n in range(1, 11)]


def test_on_conflict_updates_across_a_chunk_boundary(con, monkeypatch):
    monkeypatch.setattr(bulk, "_CHUNK_ROWS", 2)
    bulk.insert_rows(con, _HEAD, [_row(n) for n in (1, 2, 3)])
    bulk.insert_rows(
        con,
        _HEAD,
        [_row(n, name="changed") for n in (2, 3, 4)],
        "ON CONFLICT (id) DO UPDATE SET name = excluded.name",
    )
    assert [(r[0], r[1]) for r in _all(con)] == [
        (1, "name-1"),
        (2, "changed"),
        (3, "changed"),
        (4, "changed"),
    ]


def test_a_duplicate_key_without_on_conflict_still_fails(con):
    with pytest.raises(duckdb.ConstraintException):
        bulk.insert_rows(con, _HEAD, [_row(1), _row(1)])
    assert _all(con) == []


def test_a_head_that_does_not_end_with_values_is_refused(con):
    with pytest.raises(ValueError, match="VALUES"):
        bulk.insert_rows(con, "INSERT INTO t (id) SELECT 1", [[1]])


class _Recorder:
    """Passes statements on and remembers what was bound."""

    def __init__(self, con):
        self.con = con
        self.calls = []

    def execute(self, statement, parameters=None):
        self.calls.append((statement, parameters))
        return self.con.execute(statement, parameters)


def test_each_column_is_one_parameter_not_each_value(con, monkeypatch):
    """The speed fix: the parameter count must not grow with rows."""
    monkeypatch.setattr(bulk, "_CHUNK_ROWS", 4)
    recorder = _Recorder(con)
    bulk.insert_rows(recorder, _HEAD, [_row(n) for n in range(1, 11)])
    assert len(recorder.calls) == 3  # 4 + 4 + 2 rows.
    for statement, parameters in recorder.calls:
        assert statement.count("?") == 7 == len(parameters)
        assert all(isinstance(column, list) for column in parameters)
    assert [len(c[1][0]) for c in recorder.calls] == [4, 4, 2]


def test_values_are_never_put_into_the_statement(con):
    recorder = _Recorder(con)
    nasty = "x'); DROP TABLE t; --"
    bulk.insert_rows(recorder, _HEAD, [_row(1, name=nasty)])
    statement = recorder.calls[0][0]
    assert nasty not in statement and "DROP" not in statement
    assert con.execute("SELECT name FROM t").fetchone() == (nasty,)


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        ([_row(1), _row(2)[:-1]], "row 1 has 6 values; row 0 has 7"),
        ([_row(1), _row(2) + ["extra"]], "row 1 has 8 values; row 0 has 7"),
        ([_row(1) + ["extra"], _row(2)], "row 1 has 7 values; row 0 has 8"),
    ],
    ids=["shorter", "longer", "first-longer"],
)
def test_rows_of_different_widths_are_refused(con, rows, message):
    with pytest.raises(ValueError) as caught:
        bulk.insert_rows(con, _HEAD, rows)
    assert str(caught.value) == message
    assert _all(con) == []


def test_a_width_mismatch_in_a_later_chunk_inserts_nothing(con, monkeypatch):
    monkeypatch.setattr(bulk, "_CHUNK_ROWS", 2)
    rows = [_row(n) for n in (1, 2, 3)] + [_row(4)[:-1]]
    with pytest.raises(ValueError) as caught:
        bulk.insert_rows(con, _HEAD, rows)
    assert str(caught.value) == "row 3 has 6 values; row 0 has 7"
    assert _all(con) == []  # Checked before the first chunk goes in.


@pytest.mark.parametrize(
    "zone", ["UTC", "Australia/Sydney", "America/New_York"]
)
def test_a_naive_timestamp_column_ignores_the_session_time_zone(con, zone):
    con.execute(f"SET TimeZone = '{zone}'")
    bulk.insert_rows(con, _HEAD, [_row(1), _row(2)])
    assert [r[5] for r in _all(con)] == [
        _NOW + datetime.timedelta(seconds=1),
        _NOW + datetime.timedelta(seconds=2),
    ]


@pytest.mark.parametrize("rows", [[[]], [[], []], [[], [1]]])
def test_rows_with_no_values_are_refused(con, rows):
    with pytest.raises(ValueError) as caught:
        bulk.insert_rows(con, _HEAD, rows)
    assert str(caught.value) == "row 0 has no values"
    assert _all(con) == []
