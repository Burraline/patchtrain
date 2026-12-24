"""Tests for the Red Hat VEX and endoflife.date parsers (pure, no network)."""

import datetime
import gzip
import json
import urllib.error
import zlib

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.feeds import endoflife
from patchtrain.feeds import errors
from patchtrain.feeds import http
from patchtrain.feeds import redhat_csaf

_CVE = feed_fakes.VEX_CVE
_SHA = "a" * 64


def _sample():
    return json.loads(feed_fakes.vex_for(_CVE))


def _dump(document):
    return json.dumps(document).encode()


def _by_name(document):
    return {(s.stream, s.name, s.arch): s for s in document.statuses}


# --- VEX ---------------------------------------------------------------


def test_vex_parses_binary_nevra_source_component_and_skips_product_rows():
    document = redhat_csaf.parse(feed_fakes.vex_for(_CVE), _CVE)
    found = _by_name(document)
    stream = "BaseOS-8.7.0.Z.MAIN"
    fixed = found[(stream, "libfoo", "x86_64")]
    assert (fixed.epoch, fixed.version_release) == ("1", "1.1.1k-9.el8_7")
    assert fixed.status is enums.VexStatus.FIXED
    assert fixed.remediation is enums.VexRemediation.VENDOR_FIX
    assert found[(stream, "libfoo", "src")].version_release == "1.1.1k-9.el8_7"
    not_affected = found[(stream, "libbar", "noarch")]
    assert not_affected.status is enums.VexStatus.KNOWN_NOT_AFFECTED
    assert not_affected.code_not_present
    assert not fixed.code_not_present
    component = found[("example_linux_7", "OVMF", None)]
    assert component.status is enums.VexStatus.KNOWN_AFFECTED
    assert component.version_release is None
    assert component.remediation is enums.VexRemediation.NO_FIX_PLANNED
    assert found[("example_linux_7", "ovmf", "src")].remediation is None
    assert all("Example Product" not in s.name for s in document.statuses)
    assert document.cve_id == _CVE
    assert document.stream_cpes[stream] == (
        "cpe:/o:example:enterprise_linux:8::baseos"
    )


def test_vex_ignores_status_groups_it_does_not_use():
    document = redhat_csaf.parse(feed_fakes.vex_for(_CVE))
    assert all(s.name != "libqux" for s in document.statuses)


def _mutations():
    def two_vulns(d):
        d["vulnerabilities"].append(d["vulnerabilities"][0])

    def other_category(d):
        d["document"]["category"] = "csaf_security_advisory"

    def tracking_mismatch(d):
        d["document"]["tracking"]["id"] = "CVE-2099-0002"

    def bad_cve(d):
        d["vulnerabilities"][0]["cve"] = "../../etc/passwd"

    def status_not_list(d):
        d["vulnerabilities"][0]["product_status"] = {"fixed": "x"}

    def no_vulns(d):
        d["vulnerabilities"] = []

    return [
        two_vulns,
        other_category,
        tracking_mismatch,
        bad_cve,
        status_not_list,
        no_vulns,
    ]


@pytest.mark.parametrize("mutate", _mutations())
def test_vex_rejects_bad_documents(mutate):
    document = _sample()
    mutate(document)
    with pytest.raises(errors.FeedFormatError):
        redhat_csaf.parse(_dump(document))


@pytest.mark.parametrize(
    "data",
    [b"", b"not json", b"[]", b"null", b"\xff\xfe", b'{"a":'],
)
def test_vex_rejects_garbage(data):
    with pytest.raises(errors.FeedFormatError):
        redhat_csaf.parse(data)


def test_vex_for_another_cve_than_asked_is_rejected():
    with pytest.raises(errors.FeedFormatError, match="different CVE"):
        redhat_csaf.parse(feed_fakes.vex_for("CVE-2099-0002"), _CVE)


def test_vex_error_does_not_echo_content():
    secret = b'{"document": "secret-host-name"}'
    with pytest.raises(errors.FeedFormatError) as caught:
        redhat_csaf.parse(secret)
    assert "secret-host-name" not in str(caught.value)


def test_vex_deeply_nested_json_is_a_clean_error():
    with pytest.raises(errors.FeedFormatError):
        redhat_csaf.parse(b"[" * 100000)


def test_vex_url_is_built_from_a_validated_cve():
    assert redhat_csaf.vex_url("CVE-2023-0286") == (
        "https://security.access.redhat.com/data/csaf/v2/vex/2023/"
        "cve-2023-0286.json"
    )
    for bad in [
        "",
        "CVE-2023-1",
        "CVE-2023-0286/../x",
        "cve-2023-0286 ",
        "CVE-2023-0286\n",
    ]:
        with pytest.raises(errors.FeedFormatError):
            redhat_csaf.vex_url(bad)


# --- gzip ----------------------------------------------------------------


def test_compress_is_the_same_every_time_and_round_trips():
    data = feed_fakes.vex_for(_CVE)
    assert redhat_csaf.compress(data) == redhat_csaf.compress(data)
    assert redhat_csaf.decompress(redhat_csaf.compress(data)) == data


def test_compress_is_within_ten_percent_of_the_default_level_on_a_vex_file():
    """The claim in `compress`: level 3 costs little size."""
    data = feed_fakes.vex_for(_CVE)
    default = len(gzip.compress(data, mtime=0))  # Python's default, level 9.
    assert len(redhat_csaf.compress(data)) <= default * 1.10


def test_decompress_refuses_a_bomb(monkeypatch):
    monkeypatch.setattr(redhat_csaf, "MAX_BYTES", 1000)
    bomb = gzip.compress(b"\0" * 10_000_000, mtime=0)
    assert len(bomb) < 20_000
    with pytest.raises(errors.FeedFormatError, match="too large"):
        redhat_csaf.decompress(bomb)


@pytest.mark.parametrize(
    "data", [b"", b"plain text", gzip.compress(b"x" * 99)[:-8]]
)
def test_decompress_refuses_bad_or_truncated_gzip(data):
    with pytest.raises(errors.FeedFormatError):
        redhat_csaf.decompress(data)


def test_decompress_ignores_a_raw_zlib_stream():
    with pytest.raises(errors.FeedFormatError):
        redhat_csaf.decompress(zlib.compress(b"x"))


# --- changes.csv ---------------------------------------------------------


def test_changes_keeps_the_newest_time_per_cve():
    changed = redhat_csaf.parse_changes(
        (feed_fakes.FEEDS / "redhat_changes_sample.csv").read_bytes()
    )
    assert changed == {
        "CVE-2099-0001": datetime.datetime(
            2099, 1, 4, tzinfo=datetime.timezone.utc
        ),
        "CVE-2099-0002": datetime.datetime(
            2099, 1, 3, tzinfo=datetime.timezone.utc
        ),
    }


@pytest.mark.parametrize(
    "text",
    [
        '"2099/cve-2099-0001.json"\n',
        '"../x/cve-2099-0001.json","2099-01-01T00:00:00+00:00"\n',
        '"2099/cve-2099-0001.json","2099-01-01T00:00:00"\n',
        '"2099/cve-2099-0001.json","yesterday"\n',
        '"2099/cve-2099-0001.json","2099-01-01T00:00:00+00:00","x"\n',
    ],
)
def test_changes_rejects_bad_rows(text):
    with pytest.raises(errors.FeedFormatError):
        redhat_csaf.parse_changes(text.encode())


def test_changes_rejects_non_utf8_and_accepts_empty():
    with pytest.raises(errors.FeedFormatError):
        redhat_csaf.parse_changes(b"\xff\xfe")
    assert not redhat_csaf.parse_changes(b"")


# --- manifest ------------------------------------------------------------


def test_manifest_bytes_do_not_depend_on_insertion_order():
    day = datetime.date(2099, 1, 2)
    one = redhat_csaf.encode_manifest(
        redhat_csaf.Manifest(
            {"CVE-2099-0002": _SHA, _CVE: _SHA},
            {"CVE-2099-0004": day, "CVE-2099-0003": day},
        )
    )
    two = redhat_csaf.encode_manifest(
        redhat_csaf.Manifest(
            {_CVE: _SHA, "CVE-2099-0002": _SHA},
            {"CVE-2099-0003": day, "CVE-2099-0004": day},
        )
    )
    assert one == two
    parsed = redhat_csaf.parse_manifest(one)
    assert parsed.files == {_CVE: _SHA, "CVE-2099-0002": _SHA}
    assert parsed.no_record == {"CVE-2099-0003": day, "CVE-2099-0004": day}


def test_a_manifest_without_no_record_still_parses():
    """The form the first per-CVE lookup wrote, before it became opt-in."""
    old = b'{"cves":{"CVE-2099-0001":"' + _SHA.encode() + b'"}}'
    parsed = redhat_csaf.parse_manifest(old)
    assert parsed.files == {_CVE: _SHA}
    assert not parsed.no_record


def test_as_of_round_trips_and_is_left_out_when_absent():
    when = datetime.datetime(2099, 1, 2, 3, tzinfo=datetime.timezone.utc)
    manifest = redhat_csaf.Manifest({_CVE: _SHA}, {}, when)
    data = redhat_csaf.encode_manifest(manifest)
    assert b'"as_of":"2099-01-02T03:00:00+00:00"' in data
    assert redhat_csaf.parse_manifest(data) == manifest
    bare = redhat_csaf.encode_manifest(redhat_csaf.Manifest({_CVE: _SHA}))
    assert b"as_of" not in bare and b"no_record" not in bare


_DAY = b'"2099-01-02"'


@pytest.mark.parametrize(
    "data",
    [
        b"{}",
        b'{"cves":{"CVE-2099-0001":"short"},"no_record":{}}',
        b'{"cves":{"../x":"' + _SHA.encode() + b'"},"no_record":{}}',
        b'{"cves":{},"no_record":{"../x":' + _DAY + b"}}",
        b'{"cves":{},"no_record":{"CVE-2099-0001":"yesterday"}}',
        b'{"cves":{"CVE-2099-0001":"' + _SHA.encode() + b'"},'
        b'"no_record":{"CVE-2099-0001":' + _DAY + b"}}",
        b'{"cves":{},"no_record":{},"extra":1}',
        b'{"cves":{},"as_of":"2099-01-02T03:00:00"}',
        b'{"cves":{},"as_of":"soon"}',
        b'{"cves":{},"as_of":5}',
        b"nope",
    ],
)
def test_manifest_rejects_bad_files(data):
    with pytest.raises(errors.FeedFormatError):
        redhat_csaf.parse_manifest(data)


# --- endoflife.date ------------------------------------------------------


def _eol(cycles):
    return json.dumps(cycles).encode()


def test_endoflife_parses_the_sample_and_maps_false_to_no_date():
    parsed = endoflife.parse(
        (feed_fakes.FEEDS / "endoflife_sample.json").read_bytes()
    )
    assert set(parsed.releases) == {"7", "8", "9"}
    eight = parsed.releases["8"]
    assert eight.eol == datetime.date(2099, 5, 31)
    assert eight.support_end == datetime.date(2094, 5, 31)
    assert eight.extended_support_end is None


@pytest.mark.parametrize(
    "document",
    [
        [],
        {},
        [{"cycle": "8", "eol": True}],
        [{"cycle": "8", "eol": "31/05/2099"}],
        [{"cycle": "8", "eol": "2099-02-30"}],
        [{"cycle": "8", "eol": 20990531}],
        [{"cycle": ""}],
        [{"eol": "2099-05-31"}],
        [{"cycle": "8"}, {"cycle": "8"}],
    ],
)
def test_endoflife_rejects_bad_documents(document):
    with pytest.raises(errors.FeedFormatError):
        endoflife.parse(_eol(document))


def test_endoflife_rejects_non_json_and_ignores_new_fields():
    with pytest.raises(errors.FeedFormatError):
        endoflife.parse(b"<html>")
    ok = endoflife.parse(_eol([{"cycle": "9", "eol": "2099-01-01", "new": 1}]))
    assert ok.releases["9"].support_end is None


# --- http: 404 -----------------------------------------------------------


class _Opener:

    def __init__(self, error):
        self._error = error

    def open(self, request, timeout):
        raise self._error


@pytest.mark.parametrize(
    "code, expected",
    [
        (404, errors.NotFoundError),
        (500, errors.FetchError),
        (403, errors.FetchError),
    ],
)
def test_http_status_errors(monkeypatch, code, expected):
    error = urllib.error.HTTPError(
        "https://example.test/x", code, "m", {}, None
    )
    monkeypatch.setattr(
        http.urllib.request, "build_opener", lambda *a: _Opener(error)
    )
    with pytest.raises(expected) as caught:
        http.fetch("https://example.test/x", max_bytes=10)
    assert isinstance(caught.value, errors.FetchError)
    assert (code == 404) == isinstance(caught.value, errors.NotFoundError)
