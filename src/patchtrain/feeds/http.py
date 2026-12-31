"""The only code in the project that opens network connections for feeds.

HTTPS is required, including after redirects, and reads stop at a byte
limit, so a hostile or broken server cannot exhaust memory. Certificates
are always verified: the operating system trust store is used, or the CA
bundle file named by `PATCHTRAIN_CA_BUNDLE`. There is no way to turn
verification off.
"""

import dataclasses
import os
import pathlib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import IO, Any

import truststore

import patchtrain
from patchtrain.feeds import errors

CA_BUNDLE_ENV = "PATCHTRAIN_CA_BUNDLE"
PROJECT_URL = "https://github.com/Burraline/patchtrain"
# Names the tool and links its public repository, which crates.io and
# Sonatype ask tool makers for; no e-mail address is sent.
USER_AGENT = f"patchtrain/{patchtrain.__version__} (+{PROJECT_URL})"
DEFAULT_TIMEOUT_SECONDS = 60
DOWNLOAD_DEADLINE_SECONDS = 2 * 60 * 60  # Whole archive download.
_CHUNK = 64 * 1024
_NOT_FOUND = 404
# OpenSSL X509_V_ERR_HOSTNAME_MISMATCH (62) and X509_V_ERR_IP_ADDRESS_MISMATCH
# (64): the certificate is valid, but not for the name or address asked for.
_NAME_MISMATCH_CODES = frozenset({62, 64})

Fetcher = Callable[[str, int], bytes]
"""A function from (URL, byte limit) to response bytes. Tests pass a fake."""

AcceptingFetcher = Callable[[str, int, str], bytes]
"""A function from (URL, byte limit, `Accept` value) to response bytes, for the
registries that choose the format by `Accept`. Tests pass a fake."""


@dataclasses.dataclass(frozen=True)
class Validators:
    """The HTTP validators a server sent with a response.

    Attributes:
        etag: The `ETag` value, or None.
        last_modified: The `Last-Modified` value, or None.
    """

    etag: str | None = None
    last_modified: str | None = None


@dataclasses.dataclass(frozen=True)
class Conditional:
    """The answer to a conditional request.

    Attributes:
        body: The response body, or None when the server answered 304 Not
            Modified.
        validators: The validators sent with the answer (on 304, the ones
            asked with when the server sends none).
    """

    body: bytes | None
    validators: Validators


ConditionalFetcher = Callable[
    [str, int, Validators | None, pathlib.Path], Conditional
]
"""A function from (URL, byte limit, the stored validators or None, the file
a partial download is kept in) to a `Conditional`. Tests pass a fake."""

_NOT_MODIFIED = 304
_MAX_VALIDATOR = 200

FileDownloader = Callable[[str, pathlib.Path, int], None]
"""A function from (URL, file path, byte limit). Tests pass a fake."""

_FILE_MODE = 0o600
_RANGE_NOT_SATISFIABLE = 416
_PARTIAL_CONTENT = 206


def _host(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def _tls_context(
    ca_bundle: str | os.PathLike[str] | None = None,
) -> ssl.SSLContext:
    """Builds the TLS context every feed request uses.

    Args:
        ca_bundle: A CA bundle file given by the caller (`--ca-bundle`), or
            None to fall back to `PATCHTRAIN_CA_BUNDLE` and then the system
            store.

    Returns:
        A verifying context. With a CA bundle (the argument, else the
        environment variable) it trusts only that bundle file; otherwise it
        trusts the operating system store (which holds an enterprise root CA
        that Python's own paths do not).

    Raises:
        FetchError: The CA bundle is not a readable CA bundle file. The
            message does not print the path.
    """
    if ca_bundle is not None and str(ca_bundle).strip():
        bundle = str(ca_bundle)
        name = f"--ca-bundle (or {CA_BUNDLE_ENV})"
    else:
        bundle = os.environ.get(CA_BUNDLE_ENV, "").strip()
        name = CA_BUNDLE_ENV
    if not bundle:
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        return ssl.create_default_context(cafile=bundle)
    except (OSError, ssl.SSLError) as error:
        raise errors.FetchError(
            f"{name} is not a readable CA bundle file"
        ) from error


def _build_opener(
    ca_bundle: str | os.PathLike[str] | None = None,
) -> urllib.request.OpenerDirector:
    """Returns the opener for feed requests: verified TLS, HTTPS-only redirects.

    Args:
        ca_bundle: A CA bundle file, or None (see `_tls_context`).

    Returns:
        An opener built on `_tls_context(ca_bundle)`.
    """
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_tls_context(ca_bundle)),
        _HttpsOnlyRedirects,
    )


def _request_failed(error: Exception) -> errors.FetchError:
    """Turns a network error into a `FetchError` without echoing its text.

    Args:
        error: What the request raised.

    Returns:
        A distinct message for an untrusted server certificate, which names
        the setting that fixes it; a different one for a certificate that is
        valid for another host name, which that setting does not fix;
        otherwise the error type.
    """
    reason = getattr(error, "reason", error)
    if isinstance(reason, ssl.SSLCertVerificationError):
        if reason.verify_code in _NAME_MISMATCH_CODES:
            # A CA bundle does not fix this: the certificate is valid, but
            # for another name. The host name is not repeated.
            return errors.FetchError(
                "request failed: the server certificate is not valid for "
                "this host name or address"
            )
        return errors.FetchError(
            "request failed: the server certificate is not trusted; "
            f"give a CA bundle file with --ca-bundle or {CA_BUNDLE_ENV}"
        )
    return errors.FetchError(f"request failed: {type(error).__name__}")


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Refuses redirects that leave HTTPS or move to another host."""

    def redirect_request(  # type: ignore[no-untyped-def]
        self, req, fp, code, msg, headers, newurl
    ):
        if not newurl.lower().startswith("https://"):
            raise errors.FetchError("redirect to a non-HTTPS address refused")
        if _host(newurl) != _host(req.full_url):
            raise errors.FetchError("redirect to another host refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_limited(response: IO[bytes], max_bytes: int) -> bytes:
    """Reads a response, failing if it exceeds `max_bytes`."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(_CHUNK)
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > max_bytes:
            raise errors.FetchError(f"response exceeds {max_bytes} bytes")
        chunks.append(chunk)


def fetch(
    url: str,
    *,
    max_bytes: int,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ca_bundle: str | os.PathLike[str] | None = None,
    accept: str | None = None,
    gzip: bool = False,
) -> bytes:
    """Downloads `url` over HTTPS.

    Args:
        url: An `https://` address.
        max_bytes: Largest response accepted.
        timeout: Seconds to wait for the server.
        ca_bundle: A CA bundle file to trust instead of the system store, or
            None.
        accept: The `Accept` header to send, or None to send none. It is the
            only header a caller can set, and must be printable ASCII.
        gzip: Ask for the body gzipped (`Accept-Encoding: gzip`). The body
            is returned as sent, packed or not; the caller unpacks it within
            its own limit, and `max_bytes` caps the packed size.

    Returns:
        The response body.

    Raises:
        NotFoundError: The server answered 404.
        FetchError: The URL is not HTTPS, the request failed, or the
            response was too large.
    """
    if not url.lower().startswith("https://"):
        raise errors.FetchError("feed URLs must use HTTPS")
    headers = {"User-Agent": USER_AGENT}
    if accept is not None:
        if (
            not accept.isascii()
            or not accept.isprintable()
            or len(accept) > 200
        ):
            raise errors.FetchError("the Accept header is not usable")
        headers["Accept"] = accept
    if gzip:
        headers["Accept-Encoding"] = "gzip"
    request = urllib.request.Request(url, headers=headers)
    opener = _build_opener(ca_bundle)
    try:
        with opener.open(request, timeout=timeout) as response:
            return _read_limited(response, max_bytes)
    except urllib.error.HTTPError as error:
        if error.code == _NOT_FOUND:
            raise errors.NotFoundError("no file at that address") from error
        raise errors.FetchError(f"request failed: HTTP {error.code}") from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise _request_failed(error) from error


def _validator(value: object) -> str | None:
    """A header value fit to store and send back, else None."""
    if (
        isinstance(value, str)
        and value
        and value.isascii()
        and value.isprintable()
        and len(value) <= _MAX_VALIDATOR
    ):
        return value
    return None


def etag_path(partial: pathlib.Path) -> pathlib.Path:
    """Where the ETag of a partial download is kept, beside the file.

    Args:
        partial: The file the download is written to.

    Returns:
        `<name>.etag` in the same folder.
    """
    return partial.with_name(f"{partial.name}.etag")


def done_path(partial: pathlib.Path) -> pathlib.Path:
    """Where a finished download is marked, beside the file.

    The mark is written once every byte has arrived, and holds the
    response's `Last-Modified` (or nothing). Until the caller has checked
    and stored the file and calls `drop_partial`, the file, its ETag and
    the mark stay, so a stop in between loses nothing.

    Args:
        partial: The file the download is written to.

    Returns:
        `<name>.done` in the same folder.
    """
    return partial.with_name(f"{partial.name}.done")


def partial_names(name: str) -> tuple[str, str]:
    """The names kept beside a partial download called `name`.

    Args:
        name: The partial file's name.

    Returns:
        The names of its ETag and of its finished mark.
    """
    held = pathlib.Path(name)
    return etag_path(held).name, done_path(held).name


def drop_partial(partial: pathlib.Path) -> None:
    """Deletes a download, its ETag and its finished mark, if there.

    The caller deletes a finished download this way once it has stored the
    file, or found it bad, so a bad file is never offered again.

    Args:
        partial: The file the download is written to.
    """
    done_path(partial).unlink(missing_ok=True)
    partial.unlink(missing_ok=True)
    etag_path(partial).unlink(missing_ok=True)


def _completed(partial: pathlib.Path, max_bytes: int) -> Conditional | None:
    """A finished download that was not yet stored, read again.

    Args:
        partial: The file the download is written to.
        max_bytes: Largest file accepted.

    Returns:
        The file and its validators when it is marked finished, has a
        strong ETag and is within `max_bytes`; else None, after deleting a
        mark that does not hold.
    """
    mark = done_path(partial)
    if not mark.exists():
        return None
    try:
        modified = _validator(mark.read_text(encoding="ascii"))
        etag = _strong(etag_path(partial).read_text(encoding="ascii"))
        body = (
            partial.read_bytes()
            if partial.stat().st_size <= max_bytes
            else None
        )
    except (OSError, UnicodeError):
        etag = body = None
    if etag is None or body is None:
        drop_partial(partial)
        return None
    return Conditional(body, Validators(etag, modified))


def _strong(value: str | None) -> str | None:
    """A strong ETag fit to resume with (`If-Range`), else None."""
    etag = _validator(value)
    if etag is None or etag.startswith("W/"):
        return None
    return etag


def _resume_point(partial: pathlib.Path, max_bytes: int) -> tuple[int, str]:
    """What a partial download holds: its size and the ETag it was sent with.

    A partial file with no usable ETag beside it, or larger than
    `max_bytes`, cannot be continued safely, so it is deleted.

    Args:
        partial: The file the download is written to.
        max_bytes: Largest file accepted.

    Returns:
        The bytes already there and their ETag, or `(0, "")` to start over.
    """
    try:
        size = partial.stat().st_size
        held = etag_path(partial).read_text(encoding="ascii")
    except (OSError, UnicodeError):
        size, held = 0, ""
    etag = _strong(held)
    if size and size <= max_bytes and etag is not None:
        return size, etag
    drop_partial(partial)
    return 0, ""


def _keep_etag(partial: pathlib.Path, etag: str | None) -> None:
    """Records the ETag a new download was sent with, before its bytes.

    Without a strong ETag nothing is recorded, so an interrupted download
    of that file is started over.

    Args:
        partial: The file the download is written to.
        etag: The response's strong ETag, or None.
    """
    if etag is None:
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    descriptor = os.open(etag_path(partial), flags, _FILE_MODE)
    with os.fdopen(descriptor, "w", encoding="ascii") as handle:
        handle.write(etag)


def _expected_size(
    content_range: str | None, content_length: str | None, resumed: bool
) -> int | None:
    """The whole file's size a response promises, or None if it gives none.

    Args:
        content_range: The `Content-Range` header, or None.
        content_length: The `Content-Length` header, or None.
        resumed: True for a 206 that continues the held bytes.

    Returns:
        The total from `Content-Range` when resumed, else the
        `Content-Length`, or None when the header is missing or malformed.
    """
    if resumed:
        total = (content_range or "").rpartition("/")[2]
        return int(total) if total.isdigit() else None
    length = content_length or ""
    return int(length) if length.isdigit() else None


def _resume_headers(
    etag: str | None, modified: str | None, offset: int, held: str
) -> dict[str, str]:
    """The headers of a conditional request that may continue a download.

    Args:
        etag: The stored ETag to send as `If-None-Match`, or None.
        modified: The stored `Last-Modified` to send back, or None.
        offset: The bytes already held (0 for none).
        held: Their ETag, sent as `If-Range`.

    Returns:
        The request headers.
    """
    headers = {"User-Agent": USER_AGENT}
    if etag is not None:
        headers["If-None-Match"] = etag
    if modified is not None:
        headers["If-Modified-Since"] = modified
    if offset:
        headers["Range"] = f"bytes={offset}-"
        headers["If-Range"] = held
    return headers


def fetch_if_changed(
    url: str,
    partial: pathlib.Path,
    *,
    max_bytes: int,
    validators: Validators | None,
    ca_bundle: str | os.PathLike[str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    deadline_seconds: float = DOWNLOAD_DEADLINE_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> Conditional:
    """Downloads `url` unless it is unchanged, continuing a partial download.

    Sends `If-None-Match` and `If-Modified-Since` from the stored values,
    and returns no body on 304 Not Modified. A validator that is not
    printable ASCII of at most 200 characters is never sent or kept.

    The bytes are written to `partial` as they arrive, and the response's
    ETag to `etag_path(partial)` before them. An interrupted download
    (a dropped connection, a timeout, the deadline, Ctrl-C) leaves both, and
    the next call asks only for the rest, with `Range` and `If-Range`. RFC
    9110 has the server send the whole new file when the ETag no longer
    matches, but some (Google Cloud Storage, which serves OSV) ignore
    `If-Range` and send the asked-for range of the new file. So a 206 is
    kept only when its ETag is the held one; one with another ETag, like a
    416, drops the held bytes and asks once more from zero, in the same
    call. A file the server sent with no strong ETag is started over. The
    file is returned only once every byte the server announced has
    arrived, then kept and marked until `drop_partial` (see `done_path`):
    a marked file is returned again with no request. A 304 deletes it.

    Args:
        url: An `https://` address.
        partial: The file to write (mode 0600), in a private folder.
        max_bytes: Largest file accepted, counting what is already there.
        validators: The values stored with the last download, or None to
            ask unconditionally.
        ca_bundle: A CA bundle file to trust instead of the system store,
            or None.
        timeout: Seconds to wait for the server on each read.
        deadline_seconds: Seconds the whole download may take; the file stays.
        clock: Returns seconds; tests pass a fake.

    Returns:
        The body (None on 304) and the validators the server sent.

    Raises:
        NotFoundError: The server answered 404.
        FetchError: The URL is not HTTPS, the request failed or ended
            early, ran past the deadline, the server sent a range that does
            not continue the file, or the file is larger than `max_bytes`.
    """
    if not url.lower().startswith("https://"):
        raise errors.FetchError("feed URLs must use HTTPS")
    asked = validators or Validators()
    etag, modified = _validator(asked.etag), _validator(asked.last_modified)
    if (finished := _completed(partial, max_bytes)) is not None:
        return finished
    offset, held = _resume_point(partial, max_bytes)
    request = urllib.request.Request(
        url, headers=_resume_headers(etag, modified, offset, held)
    )
    opener = _build_opener(ca_bundle)
    ends_at = clock() + deadline_seconds
    restart = False
    try:
        with opener.open(request, timeout=timeout) as response:
            sent, expected = _receive(
                response,
                partial,
                (offset, held),
                max_bytes,
                lambda: clock() > ends_at,
            )
    except _StartOver:
        restart = True  # A 206 of a changed file; the held bytes are gone.
    except urllib.error.HTTPError as error:
        if error.code == _NOT_MODIFIED and (etag or modified):
            drop_partial(partial)
            return _not_modified(error, etag, modified)
        if error.code != _RANGE_NOT_SATISFIABLE or not offset:
            raise _http_failed(error) from error
        restart = True  # Nothing past the held bytes.
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise _request_failed(error) from error
    if restart:
        # Start over once, from zero: with no bytes held, neither happens.
        drop_partial(partial)
        return fetch_if_changed(
            url,
            partial,
            max_bytes=max_bytes,
            validators=validators,
            ca_bundle=ca_bundle,
            timeout=timeout,
            deadline_seconds=deadline_seconds,
            clock=clock,
        )
    return Conditional(_finished(partial, expected, max_bytes, sent), sent)


class _StartOver(errors.FetchError):
    """A 206 of a changed file: the held bytes cannot be continued."""


def _not_modified(
    error: urllib.error.HTTPError, etag: str | None, modified: str | None
) -> Conditional:
    """The answer to a 304: no body, and the validators to keep.

    Args:
        error: The 304 response.
        etag: The ETag asked with, or None.
        modified: The `Last-Modified` asked with, or None.

    Returns:
        No body, with the validators the server sent, else those asked with.
    """
    return Conditional(
        None,
        Validators(
            _validator(error.headers.get("ETag")) or etag,
            _validator(error.headers.get("Last-Modified")) or modified,
        ),
    )


def _http_failed(error: urllib.error.HTTPError) -> errors.FetchError:
    """The error for an HTTP status that ends a download.

    Args:
        error: The response.

    Returns:
        `NotFoundError` for 404, else a `FetchError` naming the status.
    """
    if error.code == _NOT_FOUND:
        return errors.NotFoundError("no file at that address")
    return errors.FetchError(f"request failed: HTTP {error.code}")


def _receive(
    response: Any,
    partial: pathlib.Path,
    holding: tuple[int, str],
    max_bytes: int,
    late: Callable[[], bool],
) -> tuple[Validators, int | None]:
    """Writes a response to the partial file, appending when it continues it.

    Args:
        response: The open response (status and headers).
        partial: The file the download is written to.
        holding: The bytes already held and the ETag they were sent with.
        max_bytes: Largest file accepted.
        late: True once the download is past its deadline.

    Returns:
        The validators the server sent, and the whole file's announced size
        (None when it gave none).

    Raises:
        FetchError: A 206 that does not continue the file (which is then
            deleted), a file over `max_bytes`, or the deadline passed.
    """
    offset, held = holding
    sent = Validators(
        _validator(response.headers.get("ETag")),
        _validator(response.headers.get("Last-Modified")),
    )
    content_range = response.headers.get("Content-Range")
    try:
        resumed = _continues(
            response.status, content_range, offset, held, sent.etag
        )
    except errors.FetchError:
        drop_partial(partial)
        raise
    if not resumed:
        drop_partial(partial)
        _keep_etag(partial, _strong(sent.etag))
    expected = _expected_size(
        content_range, response.headers.get("Content-Length"), resumed
    )
    _write_stream(response, partial, offset, resumed, max_bytes, late)
    return sent, expected


def _continues(
    status: int | None,
    content_range: str | None,
    offset: int,
    held: str,
    etag: str | None,
) -> bool:
    """Whether a response is the rest of the partial file.

    Args:
        status: The response's HTTP status.
        content_range: Its `Content-Range` header, or None.
        offset: The bytes already held (0 for none).
        held: The ETag they were sent with.
        etag: The ETag of this response.

    Returns:
        True for a 206 that starts at `offset` and has the held ETag; False
        for any other status, which sends the whole file.

    Raises:
        _StartOver: A 206 at `offset` with another ETag: the file changed,
            and the caller asks again from zero.
        FetchError: Any other 206 that does not continue the file; the
            caller deletes the partial file, so the next call starts over.
    """
    if status != _PARTIAL_CONTENT:
        return False
    start = _content_range_start(content_range)
    if offset and start == offset:
        if etag == held:
            return True
        # The asked-for range of a file that changed since: a server that
        # ignores If-Range (Google Cloud Storage) answers so.
        raise _StartOver("the file changed since the download began")
    raise errors.FetchError("server sent an unexpected range")


def _finished(
    partial: pathlib.Path,
    expected: int | None,
    max_bytes: int,
    sent: Validators,
) -> bytes:
    """Reads a completed download and marks it finished.

    The file and its ETag are kept, with the mark (`done_path`), until the
    caller calls `drop_partial`.

    Args:
        partial: The file the download was written to.
        expected: The size the server announced, or None.
        max_bytes: Largest file accepted.
        sent: The validators the server sent; `Last-Modified` goes in the
            mark.

    Returns:
        The file's bytes.

    Raises:
        FetchError: The file is shorter or longer than the server said. A
            short file is kept, so the next call continues it.
    """
    size = partial.stat().st_size
    if expected is not None and size != expected:
        if size > expected:
            drop_partial(partial)
        raise errors.FetchError(
            f"the download ended early ({size} of {expected} bytes); "
            "the next sync continues it"
            if size < expected
            else "the download is longer than the server said"
        )
    body = partial.read_bytes()
    if len(body) > max_bytes:
        drop_partial(partial)
        raise errors.FetchError(f"response exceeds {max_bytes} bytes")
    if sent.etag is not None and not sent.etag.startswith("W/"):
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
        descriptor = os.open(done_path(partial), flags, _FILE_MODE)
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(sent.last_modified or "")
    return body


def conditional_fetcher_for(
    ca_bundle: str | os.PathLike[str] | None = None,
) -> ConditionalFetcher:
    """Returns a `ConditionalFetcher`, optionally trusting only a CA bundle.

    Args:
        ca_bundle: A CA bundle file (`--ca-bundle`), or None for the
            operating system's store.

    Returns:
        A function from (URL, byte limit, stored validators, partial file)
        to the answer.
    """

    def fetcher(
        url: str,
        max_bytes: int,
        validators: Validators | None,
        partial: pathlib.Path,
    ) -> Conditional:
        """Fetches `url` unless it is unchanged, continuing `partial`."""
        return fetch_if_changed(
            url,
            partial,
            max_bytes=max_bytes,
            validators=validators,
            ca_bundle=ca_bundle,
        )

    return fetcher


def download(url: str, max_bytes: int) -> bytes:
    """Fetches `url` with the default timeout. This is the real `Fetcher`."""
    return fetch(url, max_bytes=max_bytes)


def gzip_download(url: str, max_bytes: int) -> bytes:
    """Fetches `url` asking for a gzipped body. A real `Fetcher`.

    Args:
        url: An `https://` address.
        max_bytes: Largest (packed) response accepted.

    Returns:
        The body, gzipped if the server chose to.
    """
    return fetch(url, max_bytes=max_bytes, gzip=True)


def gzip_fetcher_for(ca_bundle: str | os.PathLike[str]) -> Fetcher:
    """Returns a gzip-asking `Fetcher` that trusts only the given CA bundle.

    Args:
        ca_bundle: A CA bundle file (`--ca-bundle`).

    Returns:
        A function from (URL, byte limit) to the body, gzipped if the
        server chose to.
    """

    def fetcher(url: str, max_bytes: int) -> bytes:
        """Fetches `url` asking for gzip, with the given bundle."""
        return fetch(url, max_bytes=max_bytes, ca_bundle=ca_bundle, gzip=True)

    return fetcher


def _start_offset(destination: pathlib.Path, max_bytes: int) -> int:
    """Size of a partial download to continue, or 0 to start over."""
    try:
        size = destination.stat().st_size
    except FileNotFoundError:
        return 0
    if size > max_bytes:
        destination.unlink()
        return 0
    return size


def _content_range_start(header: str | None) -> int | None:
    """Reads N from `bytes N-M/total`, or None if it is not that form."""
    if not header or not header.startswith("bytes "):
        return None
    first = header[len("bytes ") :].split("-", 1)[0]
    return int(first) if first.isdigit() else None


def fetch_to_file(
    url: str,
    destination: pathlib.Path,
    *,
    max_bytes: int,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    deadline_seconds: float = DOWNLOAD_DEADLINE_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    ca_bundle: str | os.PathLike[str] | None = None,
) -> None:
    """Downloads `url` over HTTPS to a file, continuing a partial download.

    If `destination` exists, it is taken to be the start of the same file and
    the server is asked for the rest (HTTP Range). If the server sends the
    whole file again, the download starts over. An interrupted download
    leaves the partial file for the next call. The caller checks the hash.

    Args:
        url: An `https://` address.
        destination: The file to write (mode 0600).
        max_bytes: Largest file accepted, counting what is already there.
        timeout: Seconds to wait for the server on each read.
        deadline_seconds: Seconds the whole download may take. The partial
            file is kept, so the next call continues it.
        clock: Returns seconds; tests pass a fake.
        ca_bundle: A CA bundle file to trust instead of the system store, or
            None.

    Raises:
        NotFoundError: The server answered 404.
        FetchError: The URL is not HTTPS, the request failed, ran past the
            deadline, or the file is larger than `max_bytes` (the partial
            file is then removed).
    """
    if not url.lower().startswith("https://"):
        raise errors.FetchError("feed URLs must use HTTPS")
    offset = _start_offset(destination, max_bytes)
    ends_at = clock() + deadline_seconds
    headers = {"User-Agent": USER_AGENT}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    request = urllib.request.Request(url, headers=headers)
    opener = _build_opener(ca_bundle)
    try:
        with opener.open(request, timeout=timeout) as response:
            resumed = (
                offset > 0
                and response.status == _PARTIAL_CONTENT
                and _content_range_start(response.headers.get("Content-Range"))
                == offset
            )
            if response.status == _PARTIAL_CONTENT and not resumed:
                destination.unlink(missing_ok=True)
                raise errors.FetchError("server sent an unexpected range")
            _write_stream(
                response,
                destination,
                offset,
                resumed,
                max_bytes,
                lambda: clock() > ends_at,
            )
    except urllib.error.HTTPError as error:
        if error.code == _RANGE_NOT_SATISFIABLE and offset:
            return  # Nothing left to fetch; the hash check decides.
        if error.code == _NOT_FOUND:
            raise errors.NotFoundError("no file at that address") from error
        raise errors.FetchError(f"request failed: HTTP {error.code}") from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise _request_failed(error) from error


def _write_stream(
    response: IO[bytes],
    destination: pathlib.Path,
    offset: int,
    resumed: bool,
    max_bytes: int,
    late: Callable[[], bool],
) -> None:
    """Writes a response to `destination`, appending when `resumed`."""
    total = offset if resumed else 0
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_NOFOLLOW
        | (os.O_APPEND if resumed else os.O_TRUNC)
    )
    descriptor = os.open(destination, flags, _FILE_MODE)
    with os.fdopen(descriptor, "ab" if resumed else "wb") as handle:
        while chunk := response.read(_CHUNK):
            total += len(chunk)
            if total > max_bytes:
                handle.close()
                destination.unlink()
                raise errors.FetchError(f"response exceeds {max_bytes} bytes")
            handle.write(chunk)
            # Flushed at once, so the size on disk is what has arrived: the
            # mirror's "bytes so far" counter reads it.
            handle.flush()
            if late():
                raise errors.FetchError("download took too long")


def download_file(url: str, destination: pathlib.Path, max_bytes: int) -> None:
    """Downloads with the default timeout. This is the real `FileDownloader`."""
    fetch_to_file(url, destination, max_bytes=max_bytes)


def fetcher_for(ca_bundle: str | os.PathLike[str]) -> Fetcher:
    """Returns a `Fetcher` that trusts only the given CA bundle.

    Args:
        ca_bundle: A CA bundle file (`--ca-bundle`).

    Returns:
        A function from (URL, byte limit) to response bytes.
    """

    def fetcher(url: str, max_bytes: int) -> bytes:
        """Fetches `url` with the default timeout and the given bundle."""
        return fetch(url, max_bytes=max_bytes, ca_bundle=ca_bundle)

    return fetcher


def accepting_fetcher_for(
    ca_bundle: str | os.PathLike[str] | None = None,
) -> AcceptingFetcher:
    """Returns an `AcceptingFetcher`, optionally trusting only a CA bundle.

    Args:
        ca_bundle: A CA bundle file (`--ca-bundle`), or None for the
            operating system's store.

    Returns:
        A function from (URL, byte limit, `Accept` value) to response bytes.
        Certificates are always verified.
    """

    def fetcher(url: str, max_bytes: int, accept: str) -> bytes:
        """Fetches `url` asking for the format named by `accept`."""
        return fetch(
            url, max_bytes=max_bytes, ca_bundle=ca_bundle, accept=accept
        )

    return fetcher


def downloader_for(ca_bundle: str | os.PathLike[str]) -> FileDownloader:
    """Returns a `FileDownloader` that trusts only the given CA bundle.

    Args:
        ca_bundle: A CA bundle file (`--ca-bundle`).

    Returns:
        A function from (URL, file path, byte limit) that downloads to a file.
    """

    def downloader(url: str, destination: pathlib.Path, max_bytes: int) -> None:
        """Downloads `url` to `destination` with the given bundle."""
        fetch_to_file(
            url, destination, max_bytes=max_bytes, ca_bundle=ca_bundle
        )

    return downloader
