"""Fast parameterized bulk inserts."""

import duckdb

# Rows per statement. Measured on a 190,000-finding ingest: 5,000 is
# as fast as 50,000 and keeps peak memory where it was, while 20,000 adds 50 MB.
_CHUNK_ROWS = 5_000
_VALUES = " VALUES"


def insert_rows(
    con: duckdb.DuckDBPyConnection,
    head: str,
    rows: list[list[object]],
    tail: str = "",
) -> None:
    """Inserts rows, passing each column as one list parameter.

    Binding one parameter per value costs about 5 microseconds each, which is
    most of the time of a large ingest (measured: 190,000 findings of 15 columns
    took 16 s). Here the rows are turned into columns and the statement is
    `INSERT ... SELECT unnest(?), unnest(?), ...`: one parameter per column,
    about four times faster for a whole ingest, and still never builds SQL from
    data. Rows go in chunks, so memory stays bounded, in their given order.

    Args:
        con: An open connection.
        head: SQL up to and including `VALUES`, for example
            `INSERT INTO t (a, b) VALUES`.
        rows: Parameter lists, all the same width. A column of datetimes
            must be all naive or all time-zone aware: a mixed column is read
            as TIMESTAMPTZ, which shifts the naive values by the session time
            zone. Callers pass every timestamp through `timeutil.to_db`.
        tail: SQL after the values, for example an `ON CONFLICT` clause.

    Raises:
        ValueError: `head` does not end with `VALUES`, the rows have no
            values, or they are not all the same width. Nothing is inserted
            then.
    """
    if not head.endswith(_VALUES):
        raise ValueError("head must end with VALUES")
    if rows:
        width = len(rows[0])
        if width == 0:
            raise ValueError("row 0 has no values")
        for number, row in enumerate(rows):
            if len(row) != width:
                raise ValueError(
                    f"row {number} has {len(row)} values; row 0 has {width}"
                )
    insert = head[: -len(_VALUES)]
    for start in range(0, len(rows), _CHUNK_ROWS):
        chunk = rows[start : start + _CHUNK_ROWS]
        columns = [list(column) for column in zip(*chunk)]
        selects = ", ".join(["unnest(?)"] * len(columns))
        con.execute(f"{insert} SELECT {selects} {tail}", columns)
