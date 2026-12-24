"""The fixture anonymizer (`tools/anonymize_scan.py`).

Every planted identifier below is invented for this test (`acme.corp`,
`10.20.30.0/24`, `jsmith`). The test proves they do not come out.
"""

import datetime
import importlib.util
import pathlib
import sys

import pytest

from patchtrain.ingest import nessus_xml

_ROOT = pathlib.Path(__file__).parent.parent
_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "nessus"
_NOW = datetime.datetime(2026, 12, 12, 8, 0, tzinfo=datetime.timezone.utc)


def _load():
    spec = importlib.util.spec_from_file_location(
        "anonymize_scan", _ROOT / "tools" / "anonymize_scan.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["anonymize_scan"] = module
    spec.loader.exec_module(module)
    return module


anonymize_scan = _load()

_PLANTED_XML = """<?xml version="1.0" ?>
<NessusClientData_v2>
<Report name="weekly">
<ReportHost name="srv-db01.acme.corp">
<HostProperties>
<tag name="host-ip">10.20.30.40</tag>
<tag name="host-fqdn">srv-db01.acme.corp</tag>
<tag name="netbios-name">SRV-DB01</tag>
<tag name="mac-address">3c:52:82:1a:2b:3c</tag>
<tag name="operating-system">Linux Kernel 4.18.0 on Red Hat Enterprise Linux \
release 8</tag>
</HostProperties>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="3" \
pluginID="900001" pluginName="Example OpenSSL update available" \
pluginFamily="Red Hat Local Security Checks">
<cve>CVE-2099-10001</cve>
<cvss_base_score>7.5</cvss_base_score>
<see_also>https://access.redhat.com/errata/RHSA-2099:0001</see_also>
<plugin_output>Remote package installed : openssl-libs-1.1.1k-5.el8_7
Path : /home/jsmith/app/lib/libssl.so
Logged in as ACME\\jsmith (jsmith@acme.com) from 10.20.30.41
Peer srv-db01 at fe80::1c2b:3cff:fe4d:5e6f, gateway 10.20.30.1, mask \
255.255.255.0
password=Hunter2! user: dbadmin
Also seen: srv-web02.acme.corp and C:\\Users\\jsmith\\Desktop\\notes.txt
Key: c3VwZXJzZWNyZXRrZXlkYXRhYWJjZGVmZ2hpamtsbW5v</plugin_output>
</ReportItem>
</ReportHost>
</Report>
</NessusClientData_v2>
"""

_EXPECTED_OUTPUT = """<plugin_output>Remote package installed : \
openssl-libs-1.1.1k-5.el8_7
Path : /path-002
Logged in as EXAMPLE\\user-001 (user-001@example.test) from 192.0.2.2
Peer host-001 at 2001:db8::1, gateway 192.0.2.3, mask 255.255.255.0
password=[REDACTED] user: user-002
Also seen: name-001.example.test and C:\\path-001
Key: c3VwZXJzZWNyZXRrZXlkYXRhYWJjZGVmZ2hpamtsbW5v</plugin_output>"""

_PLANTED = (
    "acme",
    "ACME",
    "srv-db01",
    "SRV-DB01",
    "srv-web02",
    "10.20.30",
    "3c:52:82",
    "jsmith",
    "Hunter2",
    "dbadmin",
    "/home",
    "Users",
    "fe80",
)


def _run(tmp_path, text, name="in.nessus"):
    source = tmp_path / name
    source.write_text(text, encoding="utf-8")
    target = tmp_path / f"out-{name}"
    report = anonymize_scan.anonymize_file(source, target)
    return target.read_text(encoding="utf-8"), report


def test_a_sample_with_planted_identifiers_comes_out_clean(tmp_path):
    output, _ = _run(tmp_path, _PLANTED_XML)
    for planted in _PLANTED:
        assert planted not in output, planted
    assert _EXPECTED_OUTPUT in output
    # The same host gets the same stand-in in every field.
    assert '<ReportHost name="host-001.example.test">' in output
    assert '<tag name="host-fqdn">host-001.example.test</tag>' in output
    assert '<tag name="netbios-name">host-001</tag>' in output
    assert '<tag name="host-ip">192.0.2.1</tag>' in output
    assert '<tag name="mac-address">00:00:5e:00:53:00</tag>' in output
    # What a fixture needs is kept.
    for kept in (
        "CVE-2099-10001",
        "Red Hat Enterprise Linux release 8",
        "https://access.redhat.com/errata/RHSA-2099:0001",
    ):
        assert kept in output


def test_the_output_still_parses_as_a_nessus_file(tmp_path):
    output, _ = _run(tmp_path, _PLANTED_XML)
    path = tmp_path / "parsed.nessus"
    path.write_text(output, encoding="utf-8")
    with path.open("rb") as stream:
        parsed = nessus_xml.parse(stream, observed_at=_NOW)
    (asset,) = parsed.assets
    assert asset.fqdn == "host-001.example.test"
    assert asset.ip_address == "192.0.2.1"
    assert [f.cve_id for f in parsed.findings] == ["CVE-2099-10001"]


def test_the_report_counts_each_category_and_names_no_value(tmp_path):
    _, report = _run(tmp_path, _PLANTED_XML)
    assert dict(report.replaced) == {
        "IPv4 addresses": 3,
        "IPv6 addresses": 1,
        "MAC addresses": 1,
        "credentials": 1,
        "e-mail addresses": 1,
        "file paths": 2,
        "host names": 4,
        "internal names": 1,
        "user names": 2,
    }
    assert report.warnings == [(22, "a long string that may be a key")]
    text = "\n".join(report.lines())
    assert "line 22: a long string that may be a key" in text
    assert text.endswith(
        "This is a helper, not a guarantee: review every line of the output"
        " before it is committed."
    )
    for planted in _PLANTED + ("c3VwZXJz",):
        assert planted not in text


def test_a_clean_fixture_comes_out_unchanged(tmp_path):
    text = (_FIXTURES / "minimal.nessus").read_text(encoding="utf-8")
    output, report = _run(tmp_path, text)
    assert output == text
    assert not report.replaced


_PLANTED_CSV = (
    "Plugin ID,CVE,Risk,Host,NetBIOS Name,IP Address,Name,Plugin Output\n"
    "900001,CVE-2099-10001,High,wkstn-0042.acme.local,WKSTN-0042,10.1.2.3,"
    'Example,"Host WKSTN-0042 (10.1.2.3) runs openssl-1.0.2.11 as SYSTEM"\n'
    "900002,CVE-2099-10002,Low,10.1.2.4,,10.1.2.4,Example,"
    "MAC 3C-52-82-1A-2B-3D owner=pat\n"
)


def test_a_csv_export_is_read_by_its_host_columns(tmp_path):
    output, report = _run(tmp_path, _PLANTED_CSV, name="in.csv")
    assert output == (
        "Plugin ID,CVE,Risk,Host,NetBIOS Name,IP Address,Name,Plugin Output\n"
        "900001,CVE-2099-10001,High,host-001.example.test,host-001,"
        '192.0.2.1,Example,"Host host-001 (192.0.2.1) runs openssl-1.0.2.11'
        ' as SYSTEM"\n'
        "900002,CVE-2099-10002,Low,192.0.2.2,,192.0.2.2,Example,"
        "MAC 00:00:5e:00:53:00 owner=user-001\n"
    )
    assert report.replaced["host names"] == 3
    assert report.replaced["user names"] == 1


@pytest.mark.parametrize(
    "line, kept",
    [
        ("Version : openssl-1.0.2.11", "openssl-1.0.2.11"),
        ("time 12:30:45 on 2026/11/20", "12:30:45 on 2026/11/20"),
        ("CVSS2#AV:N/AC:L/Au:N/C:P", "AV:N/AC:L/Au:N/C:P"),
        ("loopback 127.0.0.1 and ::1", "127.0.0.1 and ::1"),
        (
            "already 198.51.100.7 and 2001:db8::5",
            "198.51.100.7 and 2001:db8::5",
        ),
    ],
)
def test_values_that_name_no_one_are_kept(tmp_path, line, kept):
    output, _ = _run(tmp_path, line + "\n", name="plain.txt")
    assert kept in output


def test_a_short_host_name_is_left_with_a_warning(tmp_path):
    text = "Host,Plugin Output\ndb,the db service on db is up\n"
    output, report = _run(tmp_path, text, name="short.csv")
    assert output == text
    assert report.warnings == [
        (0, "a host name is too short to replace in free text")
    ]
    assert "host fields: a host name is too short" in "\n".join(report.lines())


def test_a_name_under_an_unknown_suffix_is_warned_by_line(tmp_path):
    text = "first line\nreach build01.eu-west.contoso.zone today\n"
    output, report = _run(tmp_path, text, name="names.txt")
    assert output == text
    assert report.warnings == [(2, "a name under an unknown suffix")]


def test_running_out_of_addresses_is_a_warning(tmp_path):
    lines = [f"10.9.{i // 250}.{i % 250 + 1}" for i in range(763)]
    output, report = _run(tmp_path, "\n".join(lines) + "\n", name="many.txt")
    assert output.splitlines()[761] == "203.0.113.254"
    assert output.splitlines()[762] == "192.0.2.255"
    assert report.warnings == [
        (763, "out of documentation addresses; 192.0.2.255 used")
    ]


def test_it_never_overwrites_and_refuses_text_it_cannot_read(tmp_path):
    source = tmp_path / "in.nessus"
    source.write_bytes(b"\xff\xfe not utf-8")
    with pytest.raises(anonymize_scan.InputError, match="not UTF-8"):
        anonymize_scan.anonymize_file(source, tmp_path / "out.nessus")
    source.write_text("ok\n", encoding="utf-8")
    existing = tmp_path / "exists.nessus"
    existing.write_text("keep me", encoding="utf-8")
    with pytest.raises(anonymize_scan.InputError, match="exists"):
        anonymize_scan.anonymize_file(source, existing)
    assert existing.read_text(encoding="utf-8") == "keep me"


def test_main_prints_the_report_and_refuses_with_status_one(tmp_path, capsys):
    source = tmp_path / "in.nessus"
    source.write_text(_PLANTED_XML, encoding="utf-8")
    assert anonymize_scan.main([str(source), str(tmp_path / "a.nessus")]) == 0
    err = capsys.readouterr().err
    assert err.startswith("Replaced:\n  IPv4 addresses: 3\n")
    assert anonymize_scan.main([str(source), str(tmp_path / "a.nessus")]) == 1
    assert "error: the output file exists" in capsys.readouterr().err


# --- values it used to miss without a warning ------------------


def _plain(tmp_path, text, name="plain.txt"):
    return _run(tmp_path, text, name=name)[0]


def test_a_lower_case_domain_user_is_replaced_like_an_upper_case_one(tmp_path):
    output = _plain(tmp_path, "as acme\\jdoe and ACME\\JDOE and Acme\\jdoe\n")
    assert output == (
        "as EXAMPLE\\user-001 and EXAMPLE\\user-001 and EXAMPLE\\user-001\n"
    )


def test_json_text_keeps_a_backslash_escape_that_looks_like_a_domain_user(
    tmp_path,
):
    # In JSON a backslash is an escape: `line1\nline2` is not DOMAIN\user.
    text = '{"msg": "line1\\nline2", "path": "a\\tb"}\n'
    assert _plain(tmp_path, text, name="in.json") == text


def test_json_text_replaces_an_escaped_domain_user_in_any_case(tmp_path):
    # In JSON a literal backslash is written `\\`; a one-backslash escape such
    # as `\n` can never match it.
    text = (
        '{"Detail": "user acme\\\\jdoe logged in; ACME\\\\psmith too;'
        ' Acme\\\\JDOE; line1\\nline2"}\n'
    )
    output = _plain(tmp_path, text, name="in.json")
    assert output == (
        '{"Detail": "user EXAMPLE\\\\user-001 logged in;'
        " EXAMPLE\\\\user-002 too; EXAMPLE\\\\user-001;"
        ' line1\\nline2"}\n'
    )


@pytest.mark.parametrize(
    "line, expected",
    [
        ('{"password": "hunter4"}', '{"password": "[REDACTED]"}'),
        ("{'token': 'abc123'}", "{'token': '[REDACTED]'}"),
        ('"api_key" : "k-9"', '"api_key" : "[REDACTED]"'),
        ("pass=hunter4", "pass=[REDACTED]"),
        ("db pass: hunter4 ok", "db pass: [REDACTED] ok"),
        ("password=hunter4", "password=[REDACTED]"),
        # Words that only start like a key are kept.
        ("bypass=1 and passes: 3", "bypass=1 and passes: 3"),
        ('"passwordPolicy": "strict"', '"passwordPolicy": "strict"'),
    ],
)
def test_a_quoted_or_short_credential_key_is_redacted(tmp_path, line, expected):
    assert _plain(tmp_path, line + "\n") == expected + "\n"


@pytest.mark.parametrize(
    "line, expected",
    [
        (
            "Authorization: Bearer eyJhbGciOi.abcd-1234",
            "Authorization: Bearer [REDACTED]",
        ),
        (
            "authorization = Basic dXNlcjpwYXNz",
            "authorization = Basic [REDACTED]",
        ),
        ("Authorization: abcdef", "Authorization: [REDACTED]"),
        (
            '"Authorization": "Bearer abc12345"',
            '"Authorization": "Bearer [REDACTED]"',
        ),
        ("curl -H 'Bearer abcd1234efgh'", "curl -H 'Bearer [REDACTED]'"),
        # A word, not a credential.
        ("the bearer of this note", "the bearer of this note"),
        ("an authorization failure", "an authorization failure"),
    ],
)
def test_an_authorization_value_is_redacted_whatever_its_length(
    tmp_path, line, expected
):
    assert _plain(tmp_path, line + "\n") == expected + "\n"


def test_a_cisco_style_mac_is_replaced_and_agrees_with_the_other_forms(
    tmp_path,
):
    text = "a 001a.2b3c.4d5e b 00:1a:2b:3c:4d:5e c 00-1A-2B-3C-4D-5E\n"
    output, report = _run(tmp_path, text, name="mac.txt")
    assert output == (
        "a 00:00:5e:00:53:00 b 00:00:5e:00:53:00 c 00:00:5e:00:53:00\n"
    )
    assert report.replaced["MAC addresses"] == 3


def test_a_documentation_mac_in_cisco_form_is_kept(tmp_path):
    text = "x 0000.5e00.5301 y\n"
    assert _plain(tmp_path, text) == text


@pytest.mark.parametrize(
    "text",
    ["1111.2222.33", "1234.5678.9abc.def0", "v1.2345.6789"],
)
def test_text_that_is_not_a_cisco_mac_is_kept(tmp_path, text):
    assert text in _plain(tmp_path, f"see {text} here\n")


def test_a_company_name_under_a_public_suffix_is_warned_by_line(tmp_path):
    text = (
        "Host,Plugin Output\n"
        "app01.acme.com.au,mail relay is mail.acme.com.au\n"
        "web2.acme-corp.com,vpn.acme-corp.com is up\n"
        "web2.acme-corp.com,docs at docs.python.org\n"
    )
    _, report = _run(tmp_path, text, name="org.csv")
    assert report.warnings == [
        (2, "a name that shares a label with a host's domain"),
        (3, "a name that shares a label with a host's domain"),
    ]
    assert "acme" not in "\n".join(report.lines()).lower()


def test_a_hyphenated_company_name_shares_a_label_with_a_host_domain(
    tmp_path,
):
    # The issue's own example: `vpn.acme-corp.com` beside a host under
    # `acme.com.au` shares the word `acme`.
    text = (
        "Host,Plugin Output\n"
        "web1.acme.com.au,ok\n"
        "web2.example.org,reach vpn.acme-corp.com now\n"
    )
    _, report = _run(tmp_path, text, name="hyphen.csv")
    assert report.warnings == [
        (3, "a name that shares a label with a host's domain")
    ]


def test_an_internal_suffix_word_in_a_domain_label_is_not_a_company_name(
    tmp_path,
):
    # `acme-corp.com`: `corp` is an internal suffix, so only `acme` counts.
    text = "Host,Plugin Output\nweb1.acme-corp.com,see corp.example.test\n"
    _, report = _run(tmp_path, text, name="suffix.csv")
    assert report.warnings == []


def test_a_clean_file_has_no_domain_warning(tmp_path):
    text = "Host,Plugin Output\nhost-001.example.test,see docs.python.org\n"
    _, report = _run(tmp_path, text, name="clean.csv")
    assert report.warnings == []
