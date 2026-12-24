"""Reads when a scan ran, from the host times a Nessus export carries.

Each `ReportHost` of a `.nessus` file has `HOST_START` and `HOST_END` tags in
its properties, written as `Tue Nov 25 10:21:40 2025` (the C time format, with
no time zone). The scan's time is its earliest `HOST_START`, taken as UTC: the
zone of the scanner is not in the file, so a few hours of error is possible,
which does not matter for ordering scans that are a day or more apart. A CSV
has no scan time, and a missing or unreadable value is not an error: the
caller falls back to the ingest time.
"""

import datetime

_MONTHS = {
    name: number
    for number, name in enumerate(
        (
            "Jan",
            "Feb",
            "Mar",
            "Apr",
            "May",
            "Jun",
            "Jul",
            "Aug",
            "Sep",
            "Oct",
            "Nov",
            "Dec",
        ),
        start=1,
    )
}
_MAX_TEXT = 40
_FUTURE_LIMIT = datetime.timedelta(hours=15)
"""How far after the ingest time a scan time may be. A time with no zone is
read as UTC, so a scanner ahead of UTC looks that many hours ahead: Sydney 11,
the largest offset (UTC+14) 14. 15 hours is that plus an hour of clock skew
(owner answer 2026-11-28: the shorter window): it keeps every real zone and
limits the time a bad file can block later scans to 15 hours, not a day."""


def parse_host_time(text: str | None) -> datetime.datetime | None:
    """Parses a `HOST_START` value such as `Tue Nov 25 10:21:40 2025`.

    The English day and month names are fixed here instead of read from the
    locale, so the result does not depend on the machine.

    Args:
        text: The tag's text, or None.

    Returns:
        The time as UTC, or None if the text is missing or not in that form.
    """
    if not text or len(text) > _MAX_TEXT or not text.isascii():
        return None
    parts = text.split()
    if len(parts) != 5:  # Day name, month, day, time, year.
        return None
    _, month, day, clock, year = parts
    numbers = [day, year, *clock.split(":")]
    if len(numbers) != 5 or not all(part.isdecimal() for part in numbers):
        return None  # int() alone also takes "+5" and "5_0"
    try:
        hour, minute, second = (int(part) for part in clock.split(":"))
        return datetime.datetime(
            int(year),
            _MONTHS[month],
            int(day),
            hour,
            minute,
            second,
            tzinfo=datetime.timezone.utc,
        )
    except (KeyError, ValueError):
        return None


def earliest(
    values: list[datetime.datetime], now: datetime.datetime
) -> datetime.datetime | None:
    """Picks the scan's time from its hosts' start times.

    Args:
        values: The readable `HOST_START` times.
        now: The ingest time. A time more than 15 hours after it cannot be
            right (a wrong clock, or an edited file), and would block later
            scans, so it is ignored.

    Returns:
        The earliest plausible time, or None when there is none.
    """
    plausible = [value for value in values if value <= now + _FUTURE_LIMIT]
    return min(plausible) if plausible else None
