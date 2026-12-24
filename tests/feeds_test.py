"""Tests for the feed parsers and the HTTP helper (no real network)."""

import gzip
import io
import json
import pathlib
import urllib.error
import urllib.request

import pytest

from patchtrain.feeds import cisa_kev
from patchtrain.feeds import errors
from patchtrain.feeds import first_epss
from patchtrain.feeds import http

_FEEDS = pathlib.Path(__file__).parent / "fixtures" / "feeds"


def _kev(**overrides):
    document = json.loads((_FEEDS / "kev_sample.json").read_text())
    document.update(overrides)
    return json.dumps(document).encode()


def _epss(text=None):
    if text is None:
        text = (_FEEDS / "epss_sample.csv").read_text()
    return gzip.compress(text.encode(), mtime=0)


# --- KEV -----------------------------------------------------------------


def test_kev_parses_the_sample():
    catalog = cisa_kev.parse(_kev())
    assert catalog.catalog_version == "2099.01.01"
    assert catalog.cve_ids == {
        "CVE-2099-10001",
        "CVE-2099-20001",
        "CVE-2099-20002",
    }


def test_kev_ignores_unknown_fields():
    # The sample already carries an unknown field on one entry.
    assert "CVE-2099-20001" in cisa_kev.parse(_kev()).cve_ids


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not json",
        b"[]",
        _kev(count=99),
        _kev(vulnerabilities=[{"cveID": "not-a-cve"}], count=1),
        # pydantic reads `$` as the end of the text, and digits as ASCII.
        _kev(vulnerabilities=[{"cveID": "CVE-2099-0001\n"}], count=1),
        _kev(
            vulnerabilities=[{"cveID": "CVE-2099-\u0661\u0662\u0663\u0664"}],
            count=1,
        ),
        _kev(vulnerabilities=[{"nope": 1}], count=1),
        _kev(catalogVersion=""),
        _kev(catalogVersion=5),
        _kev(count="3"),
    ],
)
def test_kev_rejects_bad_documents(data):
    with pytest.raises(errors.FeedFormatError):
        cisa_kev.parse(data)


def test_kev_error_does_not_echo_content():
    with pytest.raises(errors.FeedFormatError) as caught:
        cisa_kev.parse(
            _kev(vulnerabilities=[{"cveID": "SECRET-VALUE"}], count=1)
        )
    assert "SECRET-VALUE" not in str(caught.value)


def test_kev_empty_catalog_is_valid():
    assert cisa_kev.parse(_kev(vulnerabilities=[], count=0)).cve_ids == set()


# --- EPSS ----------------------------------------------------------------


def test_epss_parses_the_sample():
    scores = first_epss.parse(_epss())
    assert scores.model_version == "v2099.01.01"
    assert scores.score_date == "2099-01-01T12:00:00Z"
    assert scores.scores == {
        "CVE-2099-10001": 0.005,
        "CVE-2099-10002": 0.0499,
        "CVE-2099-10003": 0.1,
        "CVE-2099-10006": 0.05,
        "CVE-2099-20001": 0.7,
    }


@pytest.mark.parametrize(
    "text",
    [
        "cve,epss,percentile\nCVE-2099-1,0.1,0.1\n",
        "#model_version:v1,score_date:2099\nwrong,header\n",
        "#model_version:v1,score_date:2099\ncve,epss,percentile\nbad,0.1,0.1\n",
        "#model_version:v1,score_date:2099\ncve,epss,percentile\n"
        "CVE-2099-0001,1.5,0.1\n",
        "#model_version:v1,score_date:2099\ncve,epss,percentile\n"
        "CVE-2099-0001,-0.1,0.1\n",
        "#model_version:v1,score_date:2099\ncve,epss,percentile\n"
        "CVE-2099-0001,abc,0.1\n",
        "#model_version:v1,score_date:2099\ncve,epss,percentile\n"
        "CVE-2099-0001,0.1,2\n",
        "#model_version:v1,score_date:2099\ncve,epss,percentile\n"
        "CVE-2099-0001,0.1\n",
    ],
)
def test_epss_rejects_bad_files(text):
    with pytest.raises(errors.FeedFormatError):
        first_epss.parse(_epss(text))


def test_epss_one_bad_row_fails_the_whole_file():
    text = (
        "#model_version:v1,score_date:2099\ncve,epss,percentile\n"
        "CVE-2099-0001,0.1,0.1\nCVE-2099-0002,9,0.1\n"
    )
    with pytest.raises(errors.FeedFormatError):
        first_epss.parse(_epss(text))


def test_epss_rejects_non_gzip_and_truncated_gzip():
    with pytest.raises(errors.FeedFormatError):
        first_epss.parse(b"plain text, not gzip")
    with pytest.raises(errors.FeedFormatError):
        first_epss.parse(_epss()[:-10])


def test_epss_decompressed_size_limit(monkeypatch):
    monkeypatch.setattr(first_epss, "MAX_DECOMPRESSED_BYTES", 50)
    with pytest.raises(errors.FeedFormatError, match="too large"):
        first_epss.parse(_epss())


def test_epss_empty_body_is_valid():
    text = "#model_version:v1,score_date:2099\ncve,epss,percentile\n"
    assert not first_epss.parse(_epss(text)).scores


# --- HTTP ----------------------------------------------------------------


class _FakeResponse(io.BytesIO):

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeOpener:

    def __init__(self, body=b"", error=None):
        self._body = body
        self._error = error
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        if self._error:
            raise self._error
        return _FakeResponse(self._body)


def _use_opener(monkeypatch, opener):
    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *handlers: opener
    )


def test_fetch_returns_the_body_and_sends_a_user_agent(monkeypatch):
    opener = _FakeOpener(b"hello")
    _use_opener(monkeypatch, opener)
    assert http.fetch("https://example.test/x", max_bytes=100) == b"hello"
    request, timeout = opener.requests[0]
    assert request.get_header("User-agent") == http.USER_AGENT
    assert timeout == http.DEFAULT_TIMEOUT_SECONDS


@pytest.mark.parametrize(
    "url", ["http://example.test/x", "ftp://example.test/x", "file:///etc/x"]
)
def test_fetch_requires_https(url):
    with pytest.raises(errors.FetchError, match="HTTPS"):
        http.fetch(url, max_bytes=10)


def test_fetch_enforces_the_size_limit(monkeypatch):
    _use_opener(monkeypatch, _FakeOpener(b"x" * 1000))
    with pytest.raises(errors.FetchError, match="exceeds"):
        http.fetch("https://example.test/x", max_bytes=100)


@pytest.mark.parametrize(
    "failure",
    [urllib.error.URLError("boom"), TimeoutError("slow"), OSError("down")],
)
def test_fetch_wraps_network_errors(monkeypatch, failure):
    _use_opener(monkeypatch, _FakeOpener(error=failure))
    with pytest.raises(errors.FetchError, match="request failed"):
        http.fetch("https://example.test/x", max_bytes=100)


def test_redirects_to_plain_http_are_refused():
    handler = http._HttpsOnlyRedirects()  # pylint: disable=protected-access
    request = urllib.request.Request("https://example.test/a")
    with pytest.raises(errors.FetchError, match="non-HTTPS"):
        handler.redirect_request(
            request, None, 302, "Found", {}, "http://example.test/b"
        )
    # An HTTPS redirect is followed.
    follow = handler.redirect_request(
        request, io.BytesIO(), 302, "Found", {}, "https://example.test/b"
    )
    assert follow.full_url == "https://example.test/b"
