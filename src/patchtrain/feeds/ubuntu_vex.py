"""Canonical's Ubuntu VEX document of one CVE (V4-D22).

Canonical publishes, for every CVE it tracks, an OpenVEX document at
`vex/cve/<year>/CVE-<id>.json` inside one bulk file,
`https://security-metadata.canonical.com/vex/vex-all.tar.xz` (88.6 MB, read on
2026-12-17; CC BY-SA 4.0). The same file goes to every user, so the request
names nothing of the user's. Each statement gives one status to a list of
products, written `pkg:deb/ubuntu/<name>@<version>?arch=<arch>&distro=<where>`,
where `<where>` is the release (`jammy`) or, for Ubuntu Pro, the pocket and the
release (`esm-infra/focal`). The statuses are Canonical's own mapping of its
tracker: `needs-triage` and `deferred` are `under_investigation`, `needed` and
`ignored` are `affected`, `released` is `fixed`, and `not-affected` and `DNE`
are `not_affected`. The OVAL file words `needs-triage` and `needed` alike; this
is what tells them apart. Canonical writes `needs-triage` and `deferred` the
same status, but the note differs: on the real file of 2026-12-17 every
`needs-triage` statement says "classified this CVE as of <priority> priority"
(8,909) or "needs to be evaluated" (1), and every `deferred` one says it "is
currently deferred" (512). A statement whose note says "deferred" is read as
`DEFERRED`, so only the first kind is `under_investigation` here. A deferred
CVE is known to be vulnerable with no fix, which is what OVAL already says.

The document is untrusted. It must be JSON with no repeated key, OpenVEX, and
within a size and product cap. A product it cannot read, or a statement with a
status outside the four above, is skipped and counted, never guessed. A
statement about another CVE is left out. No message repeats the document.
"""

import dataclasses
import io
import json
import lzma
import re
import tarfile
from collections.abc import Collection, Iterator, Mapping
from typing import Any, Final

from patchtrain.domain import identity
from patchtrain.feeds import errors
from patchtrain.feeds import strict_json

UNDER_INVESTIGATION: Final = "under_investigation"
AFFECTED: Final = "affected"
FIXED: Final = "fixed"
NOT_AFFECTED: Final = "not_affected"
DEFERRED: Final = "deferred"
"""Not an OpenVEX status: `under_investigation` with a note that says the CVE
is deferred (see the module text)."""
STATUSES: Final = frozenset(
    {UNDER_INVESTIGATION, AFFECTED, FIXED, NOT_AFFECTED, DEFERRED}
)
MAX_DOCUMENT_BYTES: Final = 64 * 1024 * 1024
MAX_PRODUCTS: Final = 1_000_000
"""Real documents, read 2026-12-17: 570 products for a glibc CVE and 748 for
CVE-2018-5709; the largest of the 80,630 CVE documents is 17.4 MB. The caps are
several times those."""

_CONTEXT_PREFIX: Final = "https://openvex.dev/ns/"
_PRODUCT = re.compile(
    r"pkg:deb/ubuntu/(?P<name>[a-z0-9][a-z0-9+.-]{0,127})"
    r"@[!-~]{1,128}"
    r"\?(?:[a-z0-9_=&.-]*&)?distro="
    r"(?P<distro>[a-z0-9-]{3,40}(?:/[a-z0-9-]{3,40})?)"
    r"(?:&[a-z0-9_=&.-]*)?"
)
_RELEASE = re.compile(r"[a-z]{3,20}")
# The pocket is kept as the document writes it; the release's own pocket is "".
_OWN: Final = ""


@dataclasses.dataclass(frozen=True)
class UbuntuVex:
    """What one CVE's VEX document says about Ubuntu packages.

    Attributes:
        skipped: Products or statements that could not be read.
    """

    skipped: int
    _status: Mapping[tuple[str, str, str], str | None] = dataclasses.field(
        default_factory=dict, repr=False, compare=False
    )

    def status(
        self, release: str, package: str, *, pocket: str = _OWN
    ) -> str | None:
        """Returns the status the document gives a package in a release.

        Args:
            release: The codename (`jammy`).
            package: The binary or source package name, matched exactly.
            pocket: The Ubuntu Pro pocket (`esm-infra`), or empty for the
                release's own archive.

        Returns:
            One of `STATUSES`, or None when the document names the package
            in no statement, or in two statements that disagree.
        """
        return self._status.get((release, pocket, package))

    def entries(self) -> Iterator[tuple[tuple[str, str, str], str]]:
        """Yields ((release, pocket, package), status) for every clear one."""
        for key, status in self._status.items():
            if status is not None:
                yield key, status


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"Ubuntu VEX: {message}")


def _load(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_DOCUMENT_BYTES:
        raise _error("the document is larger than the limit")
    try:
        loaded = json.loads(data, object_pairs_hook=strict_json.unique_object)
    except (ValueError, RecursionError) as error:
        raise _error("the document is not JSON") from error
    if not isinstance(loaded, dict):
        raise _error("the document is not an object")
    return loaded


def parse(data: bytes, cve_id: str) -> UbuntuVex:
    """Reads one CVE's VEX document.

    Args:
        data: The document's bytes.
        cve_id: The CVE the document must be about, upper case.

    Returns:
        The statuses by release, pocket and package name.

    Raises:
        FeedFormatError: The CVE ID is not one, the document is not OpenVEX
            JSON, or it breaks a cap.
    """
    if not identity.CVE_ID.fullmatch(cve_id):
        raise _error("not a CVE ID")
    document = _load(data)
    context = document.get("@context")
    statements = document.get("statements")
    if not isinstance(context, str) or not context.startswith(_CONTEXT_PREFIX):
        raise _error("the document is not OpenVEX")
    if not isinstance(statements, list):
        raise _error("the document has no statement list")
    found: dict[tuple[str, str, str], str | None] = {}
    skipped = 0
    seen = 0
    for statement in statements:
        about = _about(statement)
        if about is None:
            skipped += 1
            continue
        if about != cve_id:
            continue
        status = _status(statement)
        products = statement.get("products")
        if not isinstance(products, list):
            skipped += 1
            continue
        seen += len(products)
        if seen > MAX_PRODUCTS:
            raise _error("the document names more products than the limit")
        for product in products:
            key = _key(product) if status in STATUSES else None
            if key is None:
                skipped += 1
            elif found.get(key, status) != status:
                found[key] = None
            else:
                found[key] = status
    return UbuntuVex(skipped, found)


def _status(statement: dict[str, Any]) -> str | None:
    """A statement's status; a deferred CVE is told from an unevaluated one."""
    status = statement.get("status")
    notes = statement.get("status_notes")
    if not isinstance(status, str):
        return None
    if (
        status == UNDER_INVESTIGATION
        and isinstance(notes, str)
        and "deferred" in notes.lower()
    ):
        return DEFERRED
    return status


def _about(statement: object) -> str | None:
    """The CVE a statement is about, or None when it does not say."""
    if not isinstance(statement, dict):
        return None
    vulnerability = statement.get("vulnerability")
    if not isinstance(vulnerability, dict):
        return None
    name = vulnerability.get("name")
    if isinstance(name, str) and identity.CVE_ID.fullmatch(name.upper()):
        return name.upper()
    return None


def _key(product: object) -> tuple[str, str, str] | None:
    """A product's (release, pocket, package), or None when unreadable."""
    if not isinstance(product, dict):
        return None
    text = product.get("@id")
    if not isinstance(text, str) or len(text) > 512:
        return None
    found = _PRODUCT.fullmatch(text)
    if found is None:
        return None
    place = _place(found.group("distro"))
    if place is None:
        return None
    return (place[0], place[1], found.group("name"))


def _place(distro: str) -> tuple[str, str] | None:
    """Splits a `distro` value into (release, pocket); None when unreadable.

    The release's own archive is the bare codename (`jammy`). Other archives
    are `<pocket>/<release>` (`esm-infra/focal`, `realtime/jammy`) and, for the
    oldest releases, `<release>/esm` (`trusty/esm`).
    """
    parts = distro.split("/")
    if len(parts) == 1:
        first, pocket = parts[0], _OWN
        release = first
    elif parts[1] == "esm":
        release, pocket = parts[0], "esm"
    else:
        pocket, release = parts
    return (release, pocket) if _RELEASE.fullmatch(release) else None


# --- the bulk archive and its extract ---------------------------------------

URL: Final = "https://security-metadata.canonical.com/vex/vex-all.tar.xz"
MAX_DOWNLOAD_BYTES: Final = 400 * 1024 * 1024
MAX_MEMBERS: Final = 400_000
MAX_UNPACKED_BYTES: Final = 64 * 1024 * 1024 * 1024
MIN_DOCUMENTS: Final = 40_000
MIN_REFUSED_ALLOWED: Final = 10
MAX_REFUSED_FRACTION: Final = 0.01
EXTRACT_FORMAT: Final = 2
"""Real file, read 2026-12-17: 88.6 MB packed, 89,822 members, of which 80,630
CVE documents and 9,164 notices, 31.6 GiB unpacked (a ratio of 380), none
unreadable. The caps are about twice those. Unpacking alone takes 3 minutes
and reading every document about 5, so the extract is built once, at
`sync-feeds`, in the same pass that checks the archive."""

_CVE_MEMBER = re.compile(
    r"vex/cve/[0-9]{4}/(?P<cve>CVE-[0-9]{4}-[0-9]{4,})\.json"
)
_PIECE = re.compile(r"\.\.|^/|\\")
_OPEN_MODE: Final = "r|xz"


@dataclasses.dataclass(frozen=True)
class UbuntuTriage:
    """The packages Canonical has not yet evaluated, by CVE (V4-D22).

    Attributes:
        documents: The CVE documents the extract was built from.
    """

    documents: int
    _index: Mapping[str, Mapping[str, frozenset[str]]] = dataclasses.field(
        default_factory=dict, repr=False, compare=False
    )

    def under_investigation(
        self, cve_id: str, release: str, package: str
    ) -> bool:
        """Says whether Canonical lists the package as under investigation.

        Args:
            cve_id: The CVE, upper case.
            release: The codename (`jammy`).
            package: The binary or source package name.

        Returns:
            True when the release's own archive has the package as
            `under_investigation` for the CVE and no statement disagrees.
            False for everything else, including a CVE or release the
            extract does not hold: that is not a statement.
        """
        return package in self._index.get(cve_id, {}).get(release, ())


def _members(archive: bytes) -> Iterator[tuple[tarfile.TarInfo, Any]]:
    """Walks the archive's members once, checking each before it is used.

    Yields:
        Each regular file's header and the tar, for `extractfile`.

    Raises:
        FeedFormatError: The data is not an xz tar, or a member is a link, a
            device, outside `vex/`, or the archive breaks a count or size cap.
    """
    members = 0
    unpacked = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode=_OPEN_MODE) as tar:
            for member in tar:
                members += 1
                unpacked += max(member.size, 0)
                if members > MAX_MEMBERS:
                    raise _error("the archive has more members than the limit")
                if unpacked > MAX_UNPACKED_BYTES:
                    raise _error("the archive unpacks to more than the limit")
                name = member.name
                if _PIECE.search(name) or not (
                    name == "vex" or name.startswith("vex/")
                ):
                    raise _error("the archive has a member outside vex/")
                if member.isdir():
                    continue
                if not member.isfile():
                    raise _error("the archive has a link or device member")
                yield member, tar
    except (tarfile.TarError, lzma.LZMAError, EOFError, OSError) as error:
        raise _error("the archive is not a readable xz tar") from error


def extract(archive: bytes, releases: Collection[str]) -> bytes:
    """Builds the compact extract `evaluate` reads: what is under investigation.

    Args:
        archive: The downloaded `vex-all.tar.xz`.
        releases: The codenames to keep (`jammy`, `noble`).

    Returns:
        JSON bytes, the same for the same archive: for each CVE with a package
        under investigation in a kept release's own archive, the sorted
        package names. A package two statements disagree on is left out.

    Raises:
        FeedFormatError: The archive is empty, unreadable, unsafe (a member
            outside `vex/`, a link or a device), over a size or count cap, holds
            fewer than `MIN_DOCUMENTS` CVE documents, or 10 or more documents
            and over 1% of them could not be read.
    """
    if not archive or len(archive) > MAX_DOWNLOAD_BYTES:
        raise _error("the archive is empty or larger than the limit")
    kept: dict[str, dict[str, set[str]]] = {}
    documents = 0
    refused = 0
    for member, tar in _members(archive):
        named = _CVE_MEMBER.fullmatch(member.name)
        if named is None:
            continue
        documents += 1
        if member.size > MAX_DOCUMENT_BYTES:
            refused += 1
            continue
        cve_id = named.group("cve")
        try:
            handle = tar.extractfile(member)
            vex = parse(handle.read() if handle else b"", cve_id)
        except errors.FeedFormatError:
            refused += 1
            continue
        for (release, pocket, package), status in vex.entries():
            if (
                status == UNDER_INVESTIGATION
                and pocket == _OWN
                and release in releases
            ):
                kept.setdefault(cve_id, {}).setdefault(release, set()).add(
                    package
                )
    if documents < MIN_DOCUMENTS:
        raise _error("the archive holds too few CVE documents")
    if (
        refused >= MIN_REFUSED_ALLOWED
        and refused > documents * MAX_REFUSED_FRACTION
    ):
        raise _error("too many documents could not be read")
    return json.dumps(
        {
            "format": EXTRACT_FORMAT,
            "documents": documents,
            "cves": {
                cve: {rel: sorted(pkgs) for rel, pkgs in sorted(by.items())}
                for cve, by in sorted(kept.items())
            },
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode()


def from_extract(content: bytes) -> UbuntuTriage:
    """Reads an extract built by `extract`.

    Args:
        content: The stored extract.

    Returns:
        The triage lookup.

    Raises:
        FeedFormatError: The content is not an extract of this format.
    """
    loaded = _load_extract(content)
    cves = loaded.get("cves")
    documents = loaded.get("documents")
    if (
        loaded.get("format") != EXTRACT_FORMAT
        or not isinstance(cves, dict)
        or not isinstance(documents, int)
        or isinstance(documents, bool)
    ):
        raise _error("the extract is not of this format")
    index: dict[str, dict[str, frozenset[str]]] = {}
    for cve_id, by_release in cves.items():
        if not identity.CVE_ID.fullmatch(cve_id) or not isinstance(
            by_release, dict
        ):
            raise _error("the extract names a bad CVE")
        index[cve_id] = {}
        for release, packages in by_release.items():
            if (
                not _RELEASE.fullmatch(release)
                or not isinstance(packages, list)
                or not all(isinstance(p, str) for p in packages)
            ):
                raise _error("the extract names a bad release or package")
            index[cve_id][release] = frozenset(packages)
    return UbuntuTriage(documents, index)


def _load_extract(content: bytes) -> dict[str, Any]:
    try:
        loaded = json.loads(
            content, object_pairs_hook=strict_json.unique_object
        )
    except (ValueError, RecursionError) as error:
        raise _error("the extract is not JSON") from error
    if not isinstance(loaded, dict):
        raise _error("the extract is not an object")
    return loaded
