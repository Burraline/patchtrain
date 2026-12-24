"""When a scan ran (V1B-D42), and when a CPE was last seen.

The CPE rule is V1B-D43.

A `.nessus` file carries each host's start time. The scan's time is the
earliest, taken as UTC. A file with none, or an unreadable one, falls back to
the ingest time without an error. An export older than a stored scan of the
same hosts is refused with counts only, because storing it would give those
hosts a wrong history. Hosts are synthetic (`example.test`).
"""

import datetime

import pytest
from typer import testing

from patchtrain import cli
from patchtrain.ingest import nessus_xml
from patchtrain.ingest import scan_time
from patchtrain.services import errors
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_UTC = datetime.timezone.utc
_T0 = datetime.datetime(2026, 11, 28, 8, 0, tzinfo=_UTC)
_NOV_25 = datetime.datetime(2025, 11, 25, 10, 21, 40, tzinfo=_UTC)


def _host(name, start, cpes=(), cve="CVE-2099-10001"):
    tag = f'<tag name="HOST_START">{start}</tag>' if start is not None else ""
    cpe_item = (
        '<ReportItem port="0" svc_name="general" protocol="tcp" severity="0"'
        ' pluginID="45590" pluginName="CPE" pluginFamily="General">'
        "<plugin_output>" + "\n".join(cpes) + "\n</plugin_output></ReportItem>"
        if cpes
        else ""
    )
    return (
        f'<ReportHost name="{name}"><HostProperties>'
        f'<tag name="host-fqdn">{name}</tag>{tag}</HostProperties>'
        '<ReportItem port="0" svc_name="general" protocol="tcp" severity="3"'
        ' pluginID="900001" pluginName="Example" pluginFamily="General">'
        f"<cve>{cve}</cve><cvss3_base_score>7.5</cvss3_base_score>"
        "</ReportItem>"
        f"{cpe_item}</ReportHost>"
    )


def _file(tmp_path, name, *hosts):
    path = tmp_path / name
    path.write_text(
        '<?xml version="1.0" ?><NessusClientData_v2><Policy><policyName>P'
        '</policyName></Policy><Report name="r">'
        + "".join(hosts)
        + "</Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    return path


def _ingest(con, path, now):
    return ingest_service.ingest_file(con, path, now=now)


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


# --- reading the time ---------------------------------------------------------


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Tue Nov 25 10:21:40 2025", _NOV_25),
        (
            "Thu Dec  1 00:00:00 2016",
            datetime.datetime(2016, 12, 1, tzinfo=_UTC),
        ),
        (
            "Sun Feb 29 23:59:59 2004",
            datetime.datetime(2004, 2, 29, 23, 59, 59, tzinfo=_UTC),
        ),
    ],
)
def test_a_host_start_is_read_as_utc(text, expected):
    assert scan_time.parse_host_time(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "   ",
        "2025-11-25T10:21:40Z",
        "Tue Nov 25 10:21 2025",
        "Tue Nov 25 10:21:40",
        "Tue Foo 25 10:21:40 2025",
        "Tue Nov 31 10:21:40 2025",
        "Tue Nov 25 25:21:40 2025",
        "Tue Nov 25 10:21:40 20255",
        "x" * 500,
    ],
)
def test_anything_else_is_not_a_time(text):
    assert scan_time.parse_host_time(text) is None


def test_the_scan_time_is_the_earliest_plausible_host_start():
    later = _NOV_25 + datetime.timedelta(hours=3)
    future = _T0 + datetime.timedelta(days=400)
    assert scan_time.earliest([later, _NOV_25], _T0) == _NOV_25
    assert scan_time.earliest([future, later], _T0) == later
    assert scan_time.earliest([future], _T0) is None
    assert scan_time.earliest([], _T0) is None
    # Up to 15 hours after the ingest time is allowed: the largest zone offset
    # (UTC+14) plus an hour of clock skew (owner answer 2026-11-28).
    edge = _T0 + datetime.timedelta(hours=15)
    assert scan_time.earliest([edge], _T0) == edge
    over = edge + datetime.timedelta(seconds=1)
    assert scan_time.earliest([over], _T0) is None
    assert scan_time.earliest([over, edge], _T0) == edge


def test_a_sydney_scan_is_plausible_and_a_day_ahead_is_not():
    now = datetime.datetime(2026, 11, 28, 9, 10, tzinfo=_UTC)
    sydney = scan_time.parse_host_time("Sat Nov 28 20:00:00 2026")  # +11 h
    assert sydney == datetime.datetime(2026, 11, 28, 20, 0, tzinfo=_UTC)
    assert scan_time.earliest([sydney], now) == sydney
    kiritimati = now + datetime.timedelta(hours=14)  # UTC+14
    assert scan_time.earliest([kiritimati], now) == kiritimati
    tomorrow = now + datetime.timedelta(hours=23)
    assert scan_time.earliest([tomorrow], now) is None


@pytest.mark.parametrize(
    "text",
    [
        "Tue Nov +5 10:21:40 2025",
        "Tue Nov 2_5 10:21:40 2025",
        "Tue Nov 25 10:2_1:40 2025",
        "Tue Nov 25 +10:21:40 2025",
        "Tue Nov 25 10:21:40 +2025",
        "Tue Nov 25 10:21:40 2\uff10\uff12\uff15",
        "Tue Nov 25 1\u066010:21:40 2025",
    ],
)
def test_only_plain_ascii_digits_are_a_time(text):
    assert scan_time.parse_host_time(text) is None


def test_the_xml_parser_takes_the_earliest_host_start(tmp_path):
    path = _file(
        tmp_path,
        "a.nessus",
        _host("host-001.example.test", "Wed Nov 26 09:00:00 2025"),
        _host("host-002.example.test", "Tue Nov 25 10:21:40 2025"),
        _host("host-003.example.test", "not a time"),
    )
    with path.open("rb") as stream:
        parsed = nessus_xml.parse(stream, observed_at=_T0)
    assert parsed.scan_time == _NOV_25


def test_a_file_with_no_readable_start_has_no_scan_time(tmp_path):
    path = _file(
        tmp_path,
        "b.nessus",
        _host("host-001.example.test", None),
        _host("host-002.example.test", "garbage"),
    )
    with path.open("rb") as stream:
        assert nessus_xml.parse(stream, observed_at=_T0).scan_time is None


# --- storing it, and refusing an older scan -----------------------------------


def _stored_times(con):
    return con.execute(
        "SELECT source_filename, scan_time FROM scans ORDER BY source_filename"
    ).fetchall()


def test_the_scan_time_is_stored_and_a_missing_one_is_null(con, tmp_path):
    _ingest(
        con,
        _file(
            tmp_path,
            "a.nessus",
            _host("host-001.example.test", "Tue Nov 25 10:21:40 2025"),
        ),
        _T0,
    )
    _ingest(
        con,
        _file(tmp_path, "b.nessus", _host("host-002.example.test", None)),
        _T0,
    )
    assert _stored_times(con) == [
        ("a.nessus", datetime.datetime(2025, 11, 25, 10, 21, 40)),
        ("b.nessus", None),
    ]


def _refused(con, path, now):
    with pytest.raises(errors.UserError) as caught:
        _ingest(con, path, now)
    return str(caught.value)


def test_an_older_scan_of_the_same_host_is_refused_with_counts_only(
    con, tmp_path
):
    newer = _file(
        tmp_path,
        "new.nessus",
        _host("host-001.example.test", "Wed Nov 26 09:00:00 2025"),
    )
    older = _file(
        tmp_path,
        "old.nessus",
        _host("host-001.example.test", "Tue Nov 25 10:21:40 2025"),
    )
    _ingest(con, newer, _T0)
    message = _refused(con, older, _T0)
    assert message == (
        "old.nessus: this scan ran at 2025-11-25 10:21Z, before the newest"
        " stored scan of 1 of its hosts (2025-11-26 09:00Z); ingest scans"
        " oldest first, because an older scan stored after a newer one would"
        " give those hosts a wrong history"
    )
    assert "host-001" not in message
    # Nothing was stored: one scan, and the same findings and history.
    assert con.execute("SELECT count(*) FROM scans").fetchone() == (1,)
    assert con.execute("SELECT count(*) FROM finding_history").fetchone() == (
        1,
    )


def test_the_message_counts_the_hosts_in_the_plural(con, tmp_path):
    _ingest(
        con,
        _file(
            tmp_path,
            "new.nessus",
            _host("host-001.example.test", "Wed Nov 26 09:00:00 2025"),
            _host("host-002.example.test", "Wed Nov 26 09:00:00 2025"),
        ),
        _T0,
    )
    message = _refused(
        con,
        _file(
            tmp_path,
            "old.nessus",
            _host("host-001.example.test", "Tue Nov 25 10:21:40 2025"),
            _host("host-002.example.test", "Tue Nov 25 10:21:40 2025"),
            _host("host-003.example.test", "Tue Nov 25 10:21:40 2025"),
        ),
        _T0,
    )
    assert "stored scan of 2 of its hosts" in message


def test_a_later_or_equal_scan_and_a_different_host_are_accepted(con, tmp_path):
    _ingest(
        con,
        _file(
            tmp_path,
            "a.nessus",
            _host("host-001.example.test", "Wed Nov 26 09:00:00 2025"),
        ),
        _T0,
    )
    # The same time.
    _ingest(
        con,
        _file(
            tmp_path,
            "b.nessus",
            _host(
                "host-001.example.test",
                "Wed Nov 26 09:00:00 2025",
                cve="CVE-2099-10002",
            ),
        ),
        _T0,
    )
    # Later.
    _ingest(
        con,
        _file(
            tmp_path,
            "c.nessus",
            _host(
                "host-001.example.test",
                "Thu Nov 27 09:00:00 2025",
                cve="CVE-2099-10003",
            ),
        ),
        _T0,
    )
    # Older, but a host no stored scan has.
    _ingest(
        con,
        _file(
            tmp_path,
            "d.nessus",
            _host("host-009.example.test", "Mon Nov 24 09:00:00 2025"),
        ),
        _T0,
    )
    assert con.execute("SELECT count(*) FROM scans").fetchone() == (4,)


def test_a_scan_stored_before_scan_times_do_not_block_anything(con, tmp_path):
    """Its only time is the ingest time, later than its real scan time."""
    _ingest(
        con,
        _file(tmp_path, "a.nessus", _host("host-001.example.test", None)),
        _T0,
    )
    older = _file(
        tmp_path,
        "b.nessus",
        _host(
            "host-001.example.test",
            "Tue Nov 25 10:21:40 2025",
            cve="CVE-2099-10002",
        ),
    )
    _ingest(con, older, _T0)  # The ingest time of the first (2026) is later.
    assert con.execute("SELECT count(*) FROM scans").fetchone() == (2,)


def test_a_file_without_a_time_falls_back_to_ingest_order(con, tmp_path):
    _ingest(
        con,
        _file(
            tmp_path,
            "a.nessus",
            _host("host-001.example.test", "Wed Nov 26 09:00:00 2025"),
        ),
        _T0,
    )
    # No time: it stands in as its ingest time (2026), after the 2025 scan.
    result = _ingest(
        con,
        _file(
            tmp_path,
            "b.nessus",
            _host("host-001.example.test", None, cve="CVE-2099-10002"),
        ),
        _T0,
    )
    assert result.findings == 1


_GENERIC = (
    "HostName,CveId,ProductVendor,ProductName,ProductVersion\n"
    "host-001.example.test,CVE-2099-10003,Example Corp,Widget,1.0\n"
)


def test_a_later_scan_with_no_time_of_its_own_is_never_refused(con, tmp_path):
    """A Sydney `.nessus` reads 11 hours ahead; a file with no scan time is
    dated by its ingest time and must not be compared with it."""
    sydney = datetime.datetime(2026, 11, 28, 9, 10, tzinfo=_UTC)
    _ingest(
        con,
        _file(
            tmp_path,
            "sydney.nessus",
            _host("host-001.example.test", "Sat Nov 28 20:00:00 2026"),
        ),
        sydney,
    )
    later = sydney + datetime.timedelta(minutes=30)
    no_time = _ingest(
        con,
        _file(
            tmp_path,
            "no_time.nessus",
            _host("host-001.example.test", None, cve="CVE-2099-10002"),
        ),
        later,
    )
    assert no_time.findings == 1
    csv_path = tmp_path / "report.csv"
    csv_path.write_text(_GENERIC, encoding="utf-8")
    csv_scan = _ingest(con, csv_path, later + datetime.timedelta(minutes=5))
    assert csv_scan.findings == 1
    assert con.execute("SELECT count(*) FROM scans").fetchone() == (3,)
    shared = con.execute(
        "SELECT count(DISTINCT asset_id) FROM scan_asset_coverage"
    ).fetchone()
    assert shared == (1,)  # the same host in all three scans


def test_a_file_time_still_refuses_an_older_file_time_in_the_same_zone(
    con, tmp_path
):
    now = datetime.datetime(2026, 11, 28, 9, 10, tzinfo=_UTC)
    _ingest(
        con,
        _file(
            tmp_path,
            "new.nessus",
            _host("host-001.example.test", "Sat Nov 28 20:00:00 2026"),
        ),
        now,
    )
    older = _file(
        tmp_path,
        "old.nessus",
        _host("host-001.example.test", "Sat Nov 28 19:59:59 2026"),
    )
    assert "before the newest stored scan" in _refused(con, older, now)


def test_the_cli_says_why_and_exits_1(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: _T0)
    runner = testing.CliRunner()
    path = tmp_path / "vr.duckdb"
    newer = _file(
        tmp_path,
        "new.nessus",
        _host("host-001.example.test", "Wed Nov 26 09:00:00 2025"),
    )
    older = _file(
        tmp_path,
        "old.nessus",
        _host(
            "host-001.example.test",
            "Tue Nov 25 10:21:40 2025",
            cve="CVE-2099-10002",
        ),
    )
    assert (
        runner.invoke(
            cli.app, ["--db", str(path), "ingest", str(newer)]
        ).exit_code
        == 0
    )
    result = runner.invoke(cli.app, ["--db", str(path), "ingest", str(older)])
    assert result.exit_code == 1
    assert result.stderr.startswith(
        "error: old.nessus: this scan ran at 2025-11-25 10:21Z"
    )
    assert "host-001" not in result.stderr


# --- the CPE's last_seen ------------------------------------------


def _cpe_rows(con):
    return con.execute(
        "SELECT cpe, last_seen FROM asset_cpes ORDER BY cpe"
    ).fetchall()


def test_a_cpe_is_stamped_with_the_scan_time(con, tmp_path):
    _ingest(
        con,
        _file(
            tmp_path,
            "a.nessus",
            _host(
                "host-001.example.test",
                "Tue Nov 25 10:21:40 2025",
                cpes=("cpe:/o:acme:fwos:9.1",),
            ),
        ),
        _T0,
    )
    assert _cpe_rows(con) == [
        ("cpe:/o:acme:fwos:9.1", datetime.datetime(2025, 11, 25, 10, 21, 40))
    ]


def test_a_cpe_without_a_scan_time_is_stamped_with_the_ingest_time(
    con, tmp_path
):
    _ingest(
        con,
        _file(
            tmp_path,
            "a.nessus",
            _host(
                "host-001.example.test", None, cpes=("cpe:/o:acme:fwos:9.1",)
            ),
        ),
        _T0,
    )
    assert _cpe_rows(con) == [
        ("cpe:/o:acme:fwos:9.1", datetime.datetime(2026, 11, 28, 8, 0))
    ]


def test_a_scan_with_cpes_replaces_them_and_a_scan_without_keeps_them(
    con, tmp_path
):
    first = "Tue Nov 25 10:21:40 2025"
    _ingest(
        con,
        _file(
            tmp_path,
            "a.nessus",
            _host(
                "host-001.example.test", first, cpes=("cpe:/o:acme:fwos:9.1",)
            ),
        ),
        _T0,
    )
    # A later scan with no CPE plugin output leaves the row, and its age.
    _ingest(
        con,
        _file(
            tmp_path,
            "b.nessus",
            _host(
                "host-001.example.test",
                "Wed Nov 26 09:00:00 2025",
                cve="CVE-2099-10002",
            ),
        ),
        _T0,
    )
    assert _cpe_rows(con) == [
        ("cpe:/o:acme:fwos:9.1", datetime.datetime(2025, 11, 25, 10, 21, 40))
    ]
    # A later scan that lists CPEs replaces the rows and stamps the new time.
    _ingest(
        con,
        _file(
            tmp_path,
            "c.nessus",
            _host(
                "host-001.example.test",
                "Thu Nov 27 09:00:00 2025",
                cve="CVE-2099-10003",
                cpes=("cpe:/o:acme:fwos:9.2",),
            ),
        ),
        _T0,
    )
    assert _cpe_rows(con) == [
        ("cpe:/o:acme:fwos:9.2", datetime.datetime(2025, 11, 27, 9, 0))
    ]


# --- databases written before the two migrations ---------------------------
