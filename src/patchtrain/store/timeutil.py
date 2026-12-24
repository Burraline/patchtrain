"""Time conversion for the database.

The schema uses `TIMESTAMP` without a time zone, and DuckDB converts
time-zone-aware values using the machine's local zone. To keep results the
same everywhere, the store writes naive UTC and reads it back as UTC.
"""

import datetime


def to_db(value: datetime.datetime) -> datetime.datetime:
    """Returns `value` as naive UTC. `value` must be time-zone aware."""
    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(datetime.timezone.utc).replace(tzinfo=None)


def from_db(value: datetime.datetime) -> datetime.datetime:
    """Returns a naive database timestamp as an aware UTC datetime."""
    return value.replace(tzinfo=datetime.timezone.utc)
