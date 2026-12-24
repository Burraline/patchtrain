"""Red Hat Security Data: CSAF VEX files, `changes.csv`, and the manifest.

Decision 0011 makes the per-CVE VEX file the source of record. Everything
here is a pure function from bytes to a typed result. The JSON is untrusted:
strict models check the fields we rely on and ignore the rest.

A snapshot of this feed is a manifest (CVE ID to SHA-256 of that CVE's raw
VEX file). Files are stored gzipped, named by hash.
"""

import csv
import dataclasses
import datetime
import gzip
import io
import json
import re
import zlib
from collections.abc import Mapping

import pydantic

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.feeds import errors

_BASE = "https://security.access.redhat.com/data/csaf/v2/vex"
CHANGES_URL = f"{_BASE}/changes.csv"
MAX_CHANGES_BYTES = 16 * 1024 * 1024
# One VEX file, unpacked. The 2026-11 archive's largest file is 166 MB (a
# widely shipped CVE), so a lower cap would drop the CVEs that matter most.
MAX_BYTES = 256 * 1024 * 1024
MAX_SYNC_BYTES = 2 * 1024**3  # All VEX files in one sync.
REQUEST_DELAY_SECONDS = 0.2  # Pause between requests (V1B-D5).

_CHANGES_PATH = re.compile(r"^\d{4}/(cve-\d{4}-\d{4,})\.json$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_GZIP_LEVEL = 3
_GZIP_HEADER = 16  # zlib wbits flag: expect a gzip header
# `<name>-<epoch>:<version>-<release>.<arch>`, after the stream prefix.
_NEVRA = re.compile(
    r"^(?P<name>.+)-(?P<epoch>\d+):(?P<vr>[^:]+)\.(?P<arch>[A-Za-z0-9_]+)$"
)
_SRC_SUFFIX = ".src"


def vex_url(cve_id: str) -> str:
    """Returns the address of a CVE's VEX file.

    Args:
        cve_id: The CVE ID, for example `CVE-2026-1234`.

    Returns:
        The file's HTTPS URL.

    Raises:
        FeedFormatError: `cve_id` is not a well-formed CVE ID.
    """
    found = identity.CVE_ID.fullmatch(cve_id)
    if not found:
        raise errors.FeedFormatError("not a CVE ID")
    return f"{_BASE}/{found.group(1)}/{cve_id.lower()}.json"


@dataclasses.dataclass(frozen=True)
class VexDocument:
    """The parts of a VEX file the lifecycle engine needs.

    Attributes:
        cve_id: The CVE this file describes.
        statuses: One entry per package in `product_status`. Product-level
            entries with no package (no `:` in the ID) are left out.
        stream_cpes: Stream or product ID to its CPE, where published.
    """

    cve_id: str
    statuses: tuple[records.VexPackageStatus, ...]
    stream_cpes: Mapping[str, str]


class _Helper(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    cpe: str | None = None


class _Product(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    product_id: str
    product_identification_helper: _Helper | None = None


class _Branch(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    product: _Product | None = None
    branches: list["_Branch"] = []


class _Tree(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    branches: list[_Branch] = []


class _Group(pydantic.BaseModel):
    """A remediation or flag: a label and the products it applies to."""

    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    category: str | None = None
    label: str | None = None
    product_ids: list[str] = []


class _Vulnerability(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    cve: str = pydantic.Field(pattern=identity.CVE_ID.pattern)
    product_status: dict[str, list[str]] = {}
    remediations: list[_Group] = []
    flags: list[_Group] = []


class _Tracking(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    id: str


class _Header(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    category: str
    tracking: _Tracking


class _Vex(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="ignore")

    document: _Header
    product_tree: _Tree = _Tree()
    vulnerabilities: list[_Vulnerability]


def _cpes(branches: list[_Branch], found: dict[str, str]) -> dict[str, str]:
    """Collects product ID to CPE from the nested product tree."""
    for branch in branches:
        helper = branch.product and branch.product.product_identification_helper
        if branch.product and helper and helper.cpe:
            found[branch.product.product_id] = helper.cpe
        _cpes(branch.branches, found)
    return found


def _split_product_id(product_id: str) -> tuple[str, str] | None:
    """Splits `<stream>:<package>`; None for a product-level ID."""
    stream, separator, rest = product_id.partition(":")
    return (stream, rest) if separator and stream and rest else None


def _package(
    stream: str, rest: str, status: enums.VexStatus
) -> records.VexPackageStatus:
    """Builds an entry from the part after the stream prefix."""
    found = _NEVRA.match(rest)
    if found:
        return records.VexPackageStatus(
            stream,
            found["name"],
            status,
            found["epoch"],
            found["vr"],
            found["arch"],
            None,
            False,
        )
    if rest.endswith(_SRC_SUFFIX):
        return records.VexPackageStatus(
            stream,
            rest[: -len(_SRC_SUFFIX)],
            status,
            None,
            None,
            "src",
            None,
            False,
        )
    return records.VexPackageStatus(
        stream, rest, status, None, None, None, None, False
    )


def _remediations(groups: list[_Group]) -> dict[str, enums.VexRemediation]:
    """Maps product ID to its strongest known remediation category.

    Spec V1B-D7: when a product lists several, the strongest wins, in the
    order `VexRemediation` declares its members.
    """
    known = {member.value: member for member in enums.VexRemediation}
    strength = {member: n for n, member in enumerate(enums.VexRemediation)}
    mapped: dict[str, enums.VexRemediation] = {}
    for group in groups:
        category = known.get(group.category or "")
        if category is not None:
            for product_id in group.product_ids:
                current = mapped.get(product_id)
                if current is None or strength[category] < strength[current]:
                    mapped[product_id] = category
    return mapped


def parse(data: bytes, expected_cve: str | None = None) -> VexDocument:
    """Parses and validates a per-CVE VEX file.

    Args:
        data: The JSON document as downloaded.
        expected_cve: If given, the file must describe this CVE. A server
            that answers with another CVE's file is rejected.

    Returns:
        The package statuses and stream CPEs.

    Raises:
        FeedFormatError: The document is invalid, is not a VEX file, or
            describes a different CVE than expected.
    """
    try:
        vex = _Vex.model_validate_json(data)
    except pydantic.ValidationError as error:
        raise errors.FeedFormatError(
            f"VEX file failed validation ({error.error_count()} problems)"
        ) from error
    if vex.document.category != "csaf_vex" or len(vex.vulnerabilities) != 1:
        raise errors.FeedFormatError("not a single-CVE CSAF VEX file")
    vulnerability = vex.vulnerabilities[0]
    cve_id = vulnerability.cve.upper()
    if cve_id != vex.document.tracking.id.upper() or (
        expected_cve is not None and cve_id != expected_cve.upper()
    ):
        raise errors.FeedFormatError("VEX file is for a different CVE")
    remediations = _remediations(vulnerability.remediations)
    not_present = {
        product_id
        for flag in vulnerability.flags
        if flag.label == "vulnerable_code_not_present"
        for product_id in flag.product_ids
    }
    statuses = []
    for group, product_ids in vulnerability.product_status.items():
        try:
            status = enums.VexStatus(group)
        except ValueError:
            continue  # first_affected, recommended, and so on: not used.
        for product_id in product_ids:
            split = _split_product_id(product_id)
            if split is None:
                continue
            entry = _package(split[0], split[1], status)
            statuses.append(
                dataclasses.replace(
                    entry,
                    remediation=remediations.get(product_id),
                    code_not_present=product_id in not_present,
                )
            )
    return VexDocument(
        cve_id=cve_id,
        statuses=tuple(statuses),
        stream_cpes=_cpes(vex.product_tree.branches, {}),
    )


def compress(data: bytes) -> bytes:
    """Gzips a file the same way every time (no timestamp in the header).

    Level 3 is about three times faster than the default and, on the sample
    VEX file, within 10% of its size (tested), which matters for the 24 GB
    seed.

    Args:
        data: The bytes to compress.

    Returns:
        The gzip bytes.
    """
    return gzip.compress(data, compresslevel=_GZIP_LEVEL, mtime=0)


def decompress(data: bytes) -> bytes:
    """Unpacks a stored file, refusing output larger than `MAX_BYTES`.

    Args:
        data: The gzip bytes.

    Returns:
        The unpacked bytes.

    Raises:
        FeedFormatError: Not valid gzip, truncated, or too large unpacked.
    """
    decompressor = zlib.decompressobj(zlib.MAX_WBITS | _GZIP_HEADER)
    try:
        out = decompressor.decompress(data, MAX_BYTES + 1)
    except zlib.error as error:
        raise errors.FeedFormatError("stored file is not valid gzip") from error
    if len(out) > MAX_BYTES:
        raise errors.FeedFormatError("stored file is too large when unpacked")
    if not decompressor.eof:
        raise errors.FeedFormatError("stored file is truncated")
    return out


def parse_changes(data: bytes) -> dict[str, datetime.datetime]:
    """Parses `changes.csv`: `"<year>/<cve>.json","<ISO time>"` per line.

    Args:
        data: The file as downloaded.

    Returns:
        CVE ID (upper case) to its newest change time (time-zone aware).

    Raises:
        FeedFormatError: A row has the wrong shape, path, or time.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise errors.FeedFormatError("changes.csv is not UTF-8") from error
    changed: dict[str, datetime.datetime] = {}
    for number, row in enumerate(csv.reader(io.StringIO(text)), start=1):
        found = _CHANGES_PATH.match(row[0]) if len(row) == 2 else None
        try:
            when = datetime.datetime.fromisoformat(row[1]) if found else None
        except ValueError:
            when = None
        if found is None or when is None or when.tzinfo is None:
            raise errors.FeedFormatError(f"changes.csv row {number} is invalid")
        cve_id = found.group(1).upper()
        changed[cve_id] = max(when, changed.get(cve_id, when))
    return changed


@dataclasses.dataclass(frozen=True)
class Manifest:
    """What a Red Hat snapshot holds.

    Attributes:
        files: CVE ID to the SHA-256 of its raw VEX file.
        no_record: CVE ID to the date Red Hat answered 404. Only the
            first per-CVE lookup wrote these; they are still
            read, and kept.
        as_of: The time up to which the mirror has every change Red Hat
            listed in `changes.csv`. None until the first seed.
    """

    files: Mapping[str, str] = dataclasses.field(default_factory=dict)
    no_record: Mapping[str, datetime.date] = dataclasses.field(
        default_factory=dict
    )
    as_of: datetime.datetime | None = None


def encode_manifest(manifest: Manifest) -> bytes:
    """Serializes a manifest the same way every time (sorted, compact).

    `no_record` and `as_of` are left out when empty, so a manifest without
    them has the same bytes (and hash) as one written before they existed.

    Args:
        manifest: The manifest to write.

    Returns:
        The manifest's JSON bytes.
    """
    document: dict[str, object] = {"cves": dict(sorted(manifest.files.items()))}
    if manifest.no_record:
        document["no_record"] = {
            cve: day.isoformat()
            for cve, day in sorted(manifest.no_record.items())
        }
    if manifest.as_of is not None:
        document["as_of"] = manifest.as_of.isoformat()
    return json.dumps(document, separators=(",", ":")).encode()


class _Manifest(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(strict=True, extra="forbid")

    cves: dict[str, str]
    # Optional: manifests from the first per-CVE lookup have no `as_of`, and
    # those from its first version have no `no_record`.
    no_record: dict[str, str] = {}
    as_of: str | None = None


def parse_manifest(data: bytes) -> Manifest:
    """Parses a stored manifest, in any form an earlier version wrote.

    Args:
        data: The manifest JSON.

    Returns:
        The files, 404 records, and mirror time.

    Raises:
        FeedFormatError: The manifest is invalid.
    """
    try:
        raw = _Manifest.model_validate_json(data)
        no_record = {
            cve: datetime.date.fromisoformat(day)
            for cve, day in raw.no_record.items()
        }
        as_of = (
            datetime.datetime.fromisoformat(raw.as_of) if raw.as_of else None
        )
    except (pydantic.ValidationError, ValueError) as error:
        raise errors.FeedFormatError("Red Hat manifest is invalid") from error
    if (
        not all(
            identity.CVE_ID.fullmatch(cve) and _SHA256.fullmatch(digest)
            for cve, digest in raw.cves.items()
        )
        or not all(identity.CVE_ID.fullmatch(cve) for cve in no_record)
        or set(raw.cves) & set(no_record)
        or (as_of is not None and as_of.tzinfo is None)
    ):
        raise errors.FeedFormatError("Red Hat manifest has a bad entry")
    return Manifest(raw.cves, no_record, as_of)
