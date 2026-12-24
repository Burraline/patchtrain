"""Amazon Linux security advisories (ALAS), per release (V2B-D5).

Amazon publishes each release's advisories as `updateinfo.xml.gz`, the
repository metadata `dnf` reads. The public path, read on 2026-11-28 and
recorded in the spec (V2B-D12), has three steps, none of which sends anything
about the user's hosts, packages or CVEs:

1. `mirror.list` at a fixed address for the release names the repository's
   current base address (it changes with every release of the repository).
2. `<base>/repodata/repomd.xml` names the `updateinfo` file and its SHA-256.
3. `<base>/repodata/updateinfo.xml.gz` holds every advisory of the release:
   its ID, severity, issue date, the CVEs it fixes and, for each fixed
   package, name, epoch, version, release and architecture.

Every one of these is untrusted. The base address must be HTTPS on Amazon's
own host; the file must match the checksum `repomd.xml` gives; it is unpacked
in bounded pieces and parsed with `defusedxml` (no DTD, entity or external
reference); the number of advisories and packages is capped; and no message
repeats what a file says. The file must also be the release asked for, so a
swapped file is refused rather than stored under the wrong name.

Advisories are matched by CVE and package name, never by advisory ID: the
Security Center writes `ALAS-2024-581` where `dnf` writes `ALAS2023-2024-581`.
"""

import dataclasses
import datetime
import hashlib
import re
import urllib.parse
import zlib
from collections.abc import Iterator, Mapping
from typing import Final

# Types and ParseError only; parsing goes through defusedxml.
from xml.etree import ElementTree  # nosec B405

from defusedxml import ElementTree as safe_et
from defusedxml import common as safe_common

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.feeds import errors
from patchtrain.feeds import http

HOST: Final = "cdn.amazonlinux.com"
MIRROR_LISTS: Final = {
    enums.FeedName.AMAZON_AL2: (
        "https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list"
    ),
    enums.FeedName.AMAZON_AL2023: (
        "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/"
        "mirror.list"
    ),
}
"""Where each release's repository is named. One architecture is enough: the
file lists the packages of every architecture of the release."""
FEEDS: Final = tuple(MIRROR_LISTS)
COLLECTIONS: Final = {
    enums.FeedName.AMAZON_AL2: "amazon-linux-2",
    enums.FeedName.AMAZON_AL2023: "amazon-linux-2023",
}
"""The `collection short=` value a release's file must carry."""

MAX_MIRROR_LIST_BYTES: Final = 4 * 1024
MAX_REPOMD_BYTES: Final = 512 * 1024
MAX_COMPRESSED_BYTES: Final = 32 * 1024 * 1024
MAX_UNPACKED_BYTES: Final = 64 * 1024 * 1024
MAX_ELEMENTS: Final = 500_000
MAX_ADVISORIES: Final = 100_000
MAX_PACKAGES: Final = 3_000_000
"""Real files, read 2026-11-28: 1.7 and 2.5 MB packed, 16 and 22 MB unpacked,
about 2,600 advisories, 55,000 package entries and 140,000 elements each.
Re-read 2026-12-06: AL2 1.7 MB packed, 16.6 MB unpacked, 2,647
advisories, 57,230 packages, about 153,000 elements; AL2023 2.6 MB, 22.7 MB,
2,568, 56,989 and about 162,000. The caps stay about three times those,
because every element costs memory: a hostile file of empty elements is
refused at `MAX_ELEMENTS` (about 150 MB), not at the unpack cap. A refusal at
a cap names the cap and says to update the tool, since real data outgrowing
it needs a new release, not a retry."""

_REPOMD_NAMESPACE = "{http://linux.duke.edu/metadata/repo}"
_HREF = re.compile(r"repodata/[A-Za-z0-9._-]{1,120}\.xml\.gz")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ADVISORY_ID = re.compile(r"ALAS[0-9]{0,4}-[0-9]{4}-[0-9]{1,6}")
_FIELD = re.compile(r"[A-Za-z0-9._+~^:-]{1,128}")
_EPOCH = re.compile(r"[0-9]{1,9}")
_SEVERITIES = frozenset({"low", "medium", "important", "critical"})
_CHUNK = 64 * 1024
_GZIP_HEADER = 16  # zlib wbits flag: expect a gzip header


@dataclasses.dataclass(frozen=True)
class Package:
    """One fixed package build.

    Attributes:
        name: The package name (`kernel`).
        epoch: The epoch, `0` when none.
        version: The upstream version.
        release: The packaging release (`38.79.amzn2`).
        arch: `x86_64`, `aarch64`, `i686` or `noarch`.
    """

    name: str
    epoch: str
    version: str
    release: str
    arch: str

    @property
    def evr(self) -> str:
        """The `epoch:version-release` text `rpmvercmp` compares."""
        return f"{self.epoch}:{self.version}-{self.release}"


@dataclasses.dataclass(frozen=True)
class Fix:
    """What one advisory fixed for one CVE and one package name.

    Attributes:
        advisory_id: The ID as the file writes it (`ALAS2023-2024-581`).
        severity: `low`, `medium`, `important` or `critical`, or None.
        issued: The date the advisory was issued, or None.
        package: The fixed build.
    """

    advisory_id: str
    severity: str | None
    issued: datetime.date | None
    package: Package


@dataclasses.dataclass(frozen=True)
class AmazonAdvisories:
    """The advisories of one release, indexed by CVE and package name.

    Attributes:
        feed: The release (`amazon_al2` or `amazon_al2023`).
        advisories: Advisories read.
        without_cve: Advisories that name no CVE; they cannot be matched.
        cve_count: Distinct CVEs the file fixes.
    """

    feed: enums.FeedName
    advisories: int
    without_cve: int
    cve_count: int
    _index: Mapping[tuple[str, str], tuple[Fix, ...]] = dataclasses.field(
        repr=False, compare=False
    )

    def fixes(self, cve_id: str, package_name: str) -> tuple[Fix, ...]:
        """Returns the fixes for one CVE in one package.

        Args:
            cve_id: The CVE, upper case.
            package_name: The package name, as `rpm` writes it.

        Returns:
            Every fixed build of that package for that CVE, one per
            advisory and architecture, in file order. Empty when Amazon
            published none: that is not a statement that the package is
            unaffected.
        """
        return self._index.get((cve_id, package_name), ())


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"Amazon Linux: {message}")


def _over_limit(message: str, limit: int) -> errors.FeedFormatError:
    """Builds the error for a file past one of the caps.

    Args:
        message: What is past the cap, such as "more elements than".
        limit: The cap.

    Returns:
        An error that names the cap and the remedy. It never repeats the
        file's text.
    """
    return _error(
        f"{message} the limit ({limit:,}); if Amazon's data has grown past"
        " it, a newer Patchtrain raises the limit"
    )


def base_address(mirror_list: bytes) -> str:
    """Reads the repository's base address from a `mirror.list`.

    Args:
        mirror_list: The file's bytes.

    Returns:
        The first address, without a trailing slash.

    Raises:
        FeedFormatError: It is not UTF-8, is empty, or its first address is
            not a plain HTTPS address on Amazon's own host.
    """
    try:
        lines = mirror_list.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise _error("the mirror list is not text") from error
    first = next((line.strip() for line in lines if line.strip()), "")
    parts = urllib.parse.urlsplit(first)
    if (
        parts.scheme != "https"
        or parts.hostname != HOST
        or parts.port is not None
        or parts.username is not None
        or parts.query
        or parts.fragment
        or not re.fullmatch(r"(/[A-Za-z0-9._-]+)+/?", parts.path)
        or {".", ".."} & set(parts.path.split("/"))
    ):
        raise _error("the mirror list does not name Amazon's repository")
    path = parts.path.rstrip("/")
    return f"https://{HOST}{path}"


@dataclasses.dataclass(frozen=True)
class Location:
    """Where the advisories file is and what it must hash to.

    Attributes:
        href: Its path under the base address (`repodata/updateinfo.xml.gz`).
        sha256: The checksum `repomd.xml` gives for the packed file.
        size: The packed size `repomd.xml` gives, or None.
    """

    href: str
    sha256: str
    size: int | None


def updateinfo_location(repomd: bytes) -> Location:
    """Finds the advisories file in a `repomd.xml`.

    Args:
        repomd: The file's bytes.

    Returns:
        The file's path, SHA-256 and size.

    Raises:
        FeedFormatError: It is not safe XML, has no `updateinfo` entry, or
            the entry has an unusable path, checksum or size.
    """
    try:
        root = safe_et.fromstring(
            repomd, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except safe_common.DefusedXmlException as error:
        raise _error("repomd.xml has an unsafe XML construct") from error
    except ElementTree.ParseError as error:
        raise _error("repomd.xml is not well-formed XML") from error
    for data in root.findall(f"{_REPOMD_NAMESPACE}data"):
        if data.get("type") != "updateinfo":
            continue
        location = data.find(f"{_REPOMD_NAMESPACE}location")
        checksum = data.find(f"{_REPOMD_NAMESPACE}checksum")
        href = location.get("href") if location is not None else None
        digest = (checksum.text or "").strip() if checksum is not None else ""
        if (
            href is None
            or not _HREF.fullmatch(href)
            or checksum is None
            or checksum.get("type") != "sha256"
            or not _SHA256.fullmatch(digest)
        ):
            raise _error("repomd.xml has an unusable updateinfo entry")
        size_node = data.find(f"{_REPOMD_NAMESPACE}size")
        size_text = (
            (size_node.text or "").strip() if size_node is not None else ""
        )
        size = int(size_text) if size_text.isdecimal() else None
        if size is not None and size > MAX_COMPRESSED_BYTES:
            raise _over_limit(
                "the advisories file is larger than", MAX_COMPRESSED_BYTES
            )
        return Location(href, digest, size)
    raise _error("repomd.xml has no updateinfo entry")


def download(fetch: http.Fetcher, feed: enums.FeedName) -> bytes:
    """Downloads and checks one release's advisories file.

    Three requests, none naming anything of the user's: the mirror list, the
    `repomd.xml` it leads to, and the file that names.

    Args:
        fetch: Downloads a URL with a byte limit.
        feed: `amazon_al2` or `amazon_al2023`.

    Returns:
        The packed `updateinfo.xml.gz`, whose SHA-256 matches the one
        `repomd.xml` gives. It has not been parsed.

    Raises:
        FeedError: A request failed, an answer is not what is expected, or
            the checksum does not match.
    """
    base = base_address(fetch(MIRROR_LISTS[feed], MAX_MIRROR_LIST_BYTES))
    location = updateinfo_location(
        fetch(f"{base}/repodata/repomd.xml", MAX_REPOMD_BYTES)
    )
    content = fetch(f"{base}/{location.href}", MAX_COMPRESSED_BYTES)
    if hashlib.sha256(content).hexdigest() != location.sha256:
        raise _error("the advisories file does not match its checksum")
    return content


class _Unpacked:
    """A readable stream of a gzip file's bytes, failing past the limit."""

    def __init__(self, data: bytes) -> None:
        self._decompressor = zlib.decompressobj(zlib.MAX_WBITS | _GZIP_HEADER)
        self._pending = data
        self._total = 0

    def read(self, size: int = _CHUNK) -> bytes:
        """Returns up to `size` unpacked bytes, or b"" at the end.

        Args:
            size: The most to return.

        Returns:
            The next bytes.

        Raises:
            FeedFormatError: The file is too large when unpacked, or is
                truncated or not gzip.
        """
        decompressor = self._decompressor
        if decompressor.eof:
            return self._end()
        try:
            out = decompressor.decompress(
                self._pending or decompressor.unconsumed_tail, size
            )
        except zlib.error as error:
            raise _error("the advisories file is not valid gzip") from error
        self._pending = b""
        self._total += len(out)
        if self._total > MAX_UNPACKED_BYTES:
            raise _over_limit(
                "the advisories file is too large when unpacked, past",
                MAX_UNPACKED_BYTES,
            )
        if decompressor.eof and not out:
            return self._end()
        if (
            not out
            and not decompressor.eof
            and not decompressor.unconsumed_tail
        ):
            raise _error("the advisories file is truncated")
        return out

    def _end(self) -> bytes:
        """Ends the stream, refusing bytes after the gzip data."""
        if self._decompressor.unused_data:
            raise _error("the advisories file has data after the gzip stream")
        return b""


def _text(element: ElementTree.Element, name: str) -> str | None:
    found = element.find(name)
    if found is None or found.text is None:
        return None
    return found.text.strip() or None


def _issued(element: ElementTree.Element) -> datetime.date | None:
    found = element.find("issued")
    text = found.get("date") if found is not None else None
    try:
        return datetime.date.fromisoformat(text[:10]) if text else None
    except ValueError:
        return None


def _packages(update: ElementTree.Element) -> Iterator[Package]:
    for node in update.iterfind("pkglist/collection/package"):
        name = node.get("name", "")
        version = node.get("version", "")
        release = node.get("release", "")
        arch = node.get("arch", "")
        epoch = node.get("epoch") or "0"
        if not (
            _FIELD.fullmatch(name)
            and _FIELD.fullmatch(version)
            and _FIELD.fullmatch(release)
            and _FIELD.fullmatch(arch)
            and _EPOCH.fullmatch(epoch)
        ):
            raise _error("an advisory has an unusable package entry")
        yield Package(name, epoch, version, release, arch)


def _events(data: bytes) -> Iterator[tuple[str, ElementTree.Element]]:
    try:
        yield from safe_et.iterparse(
            _Unpacked(data),
            events=("start", "end"),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except errors.FeedError:
        raise
    except safe_common.DefusedXmlException as error:
        raise _error(
            "the advisories file has an unsafe XML construct"
        ) from error
    except ElementTree.ParseError as error:
        raise _error("the advisories file is not well-formed XML") from error


def parse(data: bytes, feed: enums.FeedName) -> AmazonAdvisories:
    """Parses one release's `updateinfo.xml.gz`.

    Args:
        data: The packed file.
        feed: The release it must be (`amazon_al2` or `amazon_al2023`).

    Returns:
        The advisories, indexed by CVE and package name.

    Raises:
        FeedFormatError: The file is not gzip or safe XML, has the wrong
            root or release, has an advisory with an unusable ID or package,
            or exceeds a limit. A reference that is not a CVE, an unknown
            severity word and an unreadable date are ignored, not refused.
    """
    expected = COLLECTIONS[feed]
    index: dict[tuple[str, str], list[Fix]] = {}
    cves: set[str] = set()
    advisories = without_cve = packages = elements = depth = 0
    root: ElementTree.Element | None = None
    for event, element in _events(data):
        if event == "start":
            elements += 1
            if elements > MAX_ELEMENTS:
                raise _over_limit(
                    "the file has more elements than", MAX_ELEMENTS
                )
            if root is None:
                root = element
            depth += 1
            continue
        depth -= 1
        if depth > 1:
            continue  # inside a top-level element: kept until it ends
        if depth == 0 or root is None:
            continue  # the root itself
        if element.tag != "update":
            element.clear()
            del root[-1]
            continue
        advisories += 1
        if advisories > MAX_ADVISORIES:
            raise _over_limit(
                "the file has more advisories than", MAX_ADVISORIES
            )
        advisory_id = _text(element, "id") or ""
        if not _ADVISORY_ID.fullmatch(advisory_id):
            raise _error("an advisory has an unusable ID")
        for collection in element.iterfind("pkglist/collection"):
            if collection.get("short") != expected:
                raise _error("the file is not for this release")
        severity = (_text(element, "severity") or "").lower()
        issued = _issued(element)
        advisory_cves = sorted(
            {
                ref.get("id", "").upper()
                for ref in element.iterfind("references/reference")
                if ref.get("type") == "cve"
                and identity.CVE_ID.fullmatch(ref.get("id", "").upper())
            }
        )
        built = list(_packages(element))
        packages += len(built)
        if packages > MAX_PACKAGES:
            raise _over_limit("the file has more packages than", MAX_PACKAGES)
        if not advisory_cves:
            without_cve += 1
        for cve in advisory_cves:
            cves.add(cve)
            for package in built:
                index.setdefault((cve, package.name), []).append(
                    Fix(
                        advisory_id,
                        severity if severity in _SEVERITIES else None,
                        issued,
                        package,
                    )
                )
        element.clear()
        del root[-1]
    if root is None or root.tag != "updates":
        raise _error("the file is not an advisories file")
    if not advisories:
        raise _error("the file holds no advisories")
    return AmazonAdvisories(
        feed,
        advisories,
        without_cve,
        len(cves),
        {key: tuple(value) for key, value in index.items()},
    )
