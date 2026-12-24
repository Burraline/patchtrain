"""TLS trust for feed requests: real loopback HTTPS, synthetic certs.

A throwaway self-signed certificate for `localhost` is made with the
`openssl` command. No real host, certificate, or feed data is involved.
"""

import shutil
import ssl
import subprocess
import threading
import urllib.error
from http import server as http_server

import pytest
import truststore

from patchtrain.feeds import errors, http

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="needs the openssl command"
)

_BODY = b"ok"


def _make_cert(directory, name):
    """Writes `<name>.pem` and `<name>.key` for localhost; returns the paths."""
    cert = directory / f"{name}.pem"
    key = directory / f"{name}.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            f"/CN=localhost-{name}",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class _Handler(http_server.BaseHTTPRequestHandler):

    def do_GET(self):  # pylint: disable=invalid-name
        self.send_response(200)
        self.send_header("Content-Length", str(len(_BODY)))
        self.end_headers()
        self.wfile.write(_BODY)

    def log_message(self, *args):
        """Keeps test output quiet."""


class _Server(http_server.ThreadingHTTPServer):

    def handle_error(self, request, client_address):
        """Refused handshakes are expected here; say nothing."""


@pytest.fixture(name="served")
def _served(tmp_path, monkeypatch):
    """A loopback HTTPS server; yields (url, server_cert, other_cert)."""
    monkeypatch.delenv(http.CA_BUNDLE_ENV, raising=False)
    cert, key = _make_cert(tmp_path, "server")
    other_cert, _ = _make_cert(tmp_path, "other")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd = _Server(("127.0.0.1", 0), _Handler)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    try:
        yield f"https://localhost:{port}/x", cert, other_cert
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()


def test_an_untrusted_certificate_is_refused_and_the_setting_is_named(served):
    url, _, _ = served
    with pytest.raises(errors.FetchError) as caught:
        http.fetch(url, max_bytes=100)
    assert str(caught.value) == (
        "request failed: the server certificate is not trusted; "
        "give a CA bundle file with --ca-bundle or PATCHTRAIN_CA_BUNDLE"
    )


def test_a_configured_bundle_trusts_that_certificate(served, monkeypatch):
    url, cert, _ = served
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(cert))
    assert http.fetch(url, max_bytes=100) == _BODY


def test_a_configured_bundle_trusts_only_that_bundle(served, monkeypatch):
    url, _, other_cert = served
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(other_cert))
    with pytest.raises(errors.FetchError, match="not trusted"):
        http.fetch(url, max_bytes=100)


def test_a_bundle_does_not_turn_off_the_host_name_check(served, monkeypatch):
    url, cert, _ = served
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(cert))
    by_address = url.replace("localhost", "127.0.0.1")
    with pytest.raises(errors.FetchError) as caught:
        http.fetch(by_address, max_bytes=100)
    # A host name mismatch has its own message: a CA bundle does not fix it,
    # so the setting is not named, and the host name is not repeated.
    assert str(caught.value) == (
        "request failed: the server certificate is not valid for this "
        "host name or address"
    )
    assert "127.0.0.1" not in str(caught.value)


def test_downloads_to_a_file_use_the_same_trust(served, monkeypatch, tmp_path):
    url, cert, _ = served
    destination = tmp_path / "feed.bin"
    with pytest.raises(errors.FetchError, match="not trusted"):
        http.fetch_to_file(url, destination, max_bytes=100)
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(cert))
    http.fetch_to_file(url, destination, max_bytes=100)
    assert destination.read_bytes() == _BODY


@pytest.mark.parametrize("kind", ["missing", "not_a_certificate"])
def test_an_unusable_bundle_is_a_clear_error(tmp_path, monkeypatch, kind):
    bundle = tmp_path / "bundle.pem"
    if kind == "not_a_certificate":
        bundle.write_text("this is not a certificate\n")
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(bundle))
    with pytest.raises(errors.FetchError) as caught:
        http.fetch("https://example.test/x", max_bytes=10)
    assert str(caught.value) == (
        "PATCHTRAIN_CA_BUNDLE is not a readable CA bundle file"
    )
    assert str(bundle) not in str(caught.value)


def test_every_context_verifies_certificates_and_host_names(
    tmp_path, monkeypatch
):
    cert, _ = _make_cert(tmp_path, "ctx")
    monkeypatch.delenv(http.CA_BUNDLE_ENV, raising=False)
    system = http._tls_context()  # pylint: disable=protected-access
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(cert))
    bundle = http._tls_context()  # pylint: disable=protected-access
    assert isinstance(system, truststore.SSLContext)
    assert not isinstance(bundle, truststore.SSLContext)
    for context in (system, bundle):
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname is True


def test_a_blank_setting_means_the_system_store(monkeypatch):
    monkeypatch.setenv(http.CA_BUNDLE_ENV, "   ")
    context = http._tls_context()  # pylint: disable=protected-access
    assert isinstance(context, truststore.SSLContext)


@pytest.mark.parametrize(
    "code, message",
    [
        (
            62,
            "request failed: the server certificate is not valid for this "
            "host name or address",
        ),
        (
            64,
            "request failed: the server certificate is not valid for this "
            "host name or address",
        ),
        (
            20,
            "request failed: the server certificate is not trusted; "
            "give a CA bundle file with --ca-bundle or PATCHTRAIN_CA_BUNDLE",
        ),
    ],
)
def test_each_certificate_error_gets_its_own_message(code, message):
    cause = ssl.SSLCertVerificationError(1, "private detail")
    cause.verify_code = code
    failed = http._request_failed(  # pylint: disable=protected-access
        urllib.error.URLError(cause)
    )
    assert str(failed) == message
    assert "private detail" not in str(failed)


# --- the explicit CA bundle (`sync-feeds --ca-bundle`) ----------------


def test_an_explicit_bundle_trusts_that_certificate(served, monkeypatch):
    url, cert, _ = served
    monkeypatch.delenv(http.CA_BUNDLE_ENV, raising=False)
    assert http.fetch(url, max_bytes=100, ca_bundle=cert) == _BODY


def test_an_explicit_bundle_wins_over_the_environment(served, monkeypatch):
    url, cert, other_cert = served
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(other_cert))
    assert http.fetch(url, max_bytes=100, ca_bundle=cert) == _BODY
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(cert))
    with pytest.raises(errors.FetchError, match="not trusted"):
        http.fetch(url, max_bytes=100, ca_bundle=other_cert)


def test_an_explicit_bundle_trusts_only_that_bundle(served, monkeypatch):
    url, _, other_cert = served
    monkeypatch.delenv(http.CA_BUNDLE_ENV, raising=False)
    with pytest.raises(errors.FetchError, match="not trusted"):
        http.fetch(url, max_bytes=100, ca_bundle=other_cert)


def test_an_unreadable_explicit_bundle_stops_without_its_path(tmp_path):
    missing = tmp_path / "private-name" / "nope.pem"
    with pytest.raises(errors.FetchError) as caught:
        http.fetch("https://localhost:1/x", max_bytes=100, ca_bundle=missing)
    assert str(caught.value) == (
        "--ca-bundle (or PATCHTRAIN_CA_BUNDLE) is not a readable CA bundle file"
    )
    assert "private-name" not in str(caught.value)
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate", encoding="utf-8")
    with pytest.raises(errors.FetchError, match="not a readable CA bundle"):
        http.fetch("https://localhost:1/x", max_bytes=100, ca_bundle=junk)


def test_a_blank_explicit_bundle_falls_back_to_the_environment(
    served, monkeypatch
):
    url, cert, _ = served
    monkeypatch.setenv(http.CA_BUNDLE_ENV, str(cert))
    assert http.fetch(url, max_bytes=100, ca_bundle="  ") == _BODY


def test_the_factories_carry_the_bundle(served, monkeypatch, tmp_path):
    url, cert, _ = served
    monkeypatch.delenv(http.CA_BUNDLE_ENV, raising=False)
    assert http.fetcher_for(cert)(url, 100) == _BODY
    destination = tmp_path / "feed.bin"
    http.downloader_for(cert)(url, destination, 100)
    assert destination.read_bytes() == _BODY
