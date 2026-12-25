"""Adapter for generic vulnerability CSV reports (V2-D1 to V2-D3).

A report that is not a Nessus export is read through a YAML column mapping
(`mappings/generic_csv.yaml`, or a file the user passes). Each row names a
host, an advisory, and a component (vendor, product, version), so a finding's
identity always keeps the component: two products on one host and CVE stay
two findings. The component is never derived from the advisory.

The mapping file is untrusted input: it is read with the restricted YAML
loader, size-limited, and checked against a strict schema. Cells are text
only; a title that a spreadsheet would run as a formula is neutralized.
"""

import csv
import dataclasses
import datetime
import functools
import re
from collections.abc import Callable, Iterable
from importlib import resources
from typing import IO, Final, NamedTuple

import pydantic

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.domain import records
from patchtrain.domain import strict_yaml
from patchtrain.domain import text
from patchtrain.ingest import common
from patchtrain.ingest import drafts
from patchtrain.ingest import generic_evidence
from patchtrain.ingest import os_branch

MAX_MAPPING_BYTES = 1024 * 1024
_MAX_ALIAS = 100
_MAX_ERRORS = 5
_MAX_COMPONENT = 200
_MAX_SLA_DAYS = 3650
_TRUE = frozenset({"true", "yes", "y", "1"})
_FALSE = frozenset({"false", "no", "n", "0"})
_MAX_APPLICATION = 128
_CVE_SPLIT = re.compile(r"[\s,;]+")
_FINDING_ID = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_SUFFIX = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")
_FIELDS = (
    "host",
    "cve",
    "finding_id",
    "vendor",
    "product",
    "version",
    "title",
    "cvss",
    "application",
    "severity",
    "sla_days",
    "sla_breached",
    "fixed_versions",
    "cloud_instance_id",
    "cloud_account_id",
    "cloud_region",
    "agent_id",
    "container_image",
    "parent_vendor",
    "parent_product",
    "parent_fixed_version",
    "source_repository",
    "os",
    "os_release",
    "ecosystem",
)
_STRONG_FIELDS = ("cloud_instance_id", "agent_id")
"""Fields that identify a host on their own (ID-D5, ID-D7)."""
_MAX_FIXED = 512
_FIXED_SPLIT = re.compile(r"[,;|]")


class _Document(pydantic.BaseModel):
    """The mapping file: `columns`, and optional file-wide settings.

    `domain_suffix` completes short host names. `cloud_account_id` and
    `cloud_region` scope every instance ID of a one-account file, and a
    row's own columns win. `agent_source` names the source of `agent_id`
    (ID-D7).
    """

    model_config = pydantic.ConfigDict(extra="forbid", frozen=True)

    columns: dict[str, list[str]]
    domain_suffix: str | None = None
    cloud_account_id: str | None = None
    cloud_region: str | None = None
    agent_source: str | None = None

    @pydantic.field_validator("columns")
    @classmethod
    def _columns(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        if set(value) - set(_FIELDS):
            # The name is the file's own text, so it is not repeated here.
            raise ValueError("unknown field; accepted: " + ", ".join(_FIELDS))
        for field, names in value.items():
            if not names:
                raise ValueError(f"{field} lists no column names")
            for name in names:
                if (
                    not name.strip()
                    or len(name) > _MAX_ALIAS
                    or not name.isprintable()
                ):
                    raise ValueError(f"{field} has an unusable column name")
        given = set(value)
        if not given & {"host", *_STRONG_FIELDS}:
            raise ValueError("map host, cloud_instance_id or agent_id")
        if not given & {"cve", "finding_id"}:
            raise ValueError("map cve or finding_id")
        if not given & {"product", "finding_id"}:
            raise ValueError("map product or finding_id")
        return value

    @pydantic.field_validator("domain_suffix")
    @classmethod
    def _suffix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        suffix = value.strip().lstrip(".").lower()
        if len(suffix) > _MAX_COMPONENT or not _SUFFIX.match(suffix):
            raise ValueError("not a valid domain name")
        return suffix

    @pydantic.field_validator("cloud_account_id")
    @classmethod
    def _account(cls, value: str | None) -> str | None:
        return _checked(value, identity.AWS_ACCOUNT, "a 12-digit account ID")

    @pydantic.field_validator("cloud_region")
    @classmethod
    def _region(cls, value: str | None) -> str | None:
        return _checked(value, identity.AWS_REGION, "an AWS region")

    @pydantic.field_validator("agent_source")
    @classmethod
    def _source(cls, value: str | None) -> str | None:
        return _checked(
            value,
            identity.AGENT_SOURCE,
            "lowercase letters, digits and hyphens, at most 32",
        )

    @pydantic.model_validator(mode="after")
    def _together(self) -> "_Document":
        if (self.cloud_account_id is None) != (self.cloud_region is None):
            raise ValueError("set both cloud_account_id and cloud_region")
        if "agent_id" in self.columns and self.agent_source is None:
            raise ValueError("agent_id needs agent_source")
        if (
            self.columns.keys() & {"parent_vendor", "parent_fixed_version"}
            and "parent_product" not in self.columns
        ):
            raise ValueError(
                "parent_vendor and parent_fixed_version need parent_product"
            )
        return self


def _checked(
    value: str | None, pattern: re.Pattern[str], expected: str
) -> str | None:
    """Checks a file-wide setting against its pattern, never echoing it."""
    if value is None:
        return None
    cleaned = value.strip().lower()
    if len(cleaned) > 128 or not pattern.fullmatch(cleaned):
        raise ValueError(f"expected {expected}")
    return cleaned


class Mapping:
    """The parsed and validated mapping.

    Attributes:
        aliases: Normalized header name to the field it carries.
        domain_suffix: Suffix for short host names, or None.
        cloud_account_id: The account of every instance ID, or None.
        cloud_region: The region of every instance ID, or None.
        agent_source: The source name of `agent_id`, or None.
    """

    def __init__(self, document: _Document) -> None:
        self.aliases: dict[str, str] = {}
        for field, names in document.columns.items():
            for name in names:
                alias = common.normalize_header(name)
                if self.aliases.setdefault(alias, field) != field:
                    raise common.ScanParseError(
                        "mapping file: one column name is mapped to two fields"
                    )
        self.domain_suffix = document.domain_suffix
        self.cloud_account_id = document.cloud_account_id
        self.cloud_region = document.cloud_region
        self.agent_source = document.agent_source


_KNOWN_NAMES = frozenset(
    {
        *_FIELDS,
        "columns",
        "domain_suffix",
        "cloud_account_id",
        "cloud_region",
        "agent_source",
        "[key]",
    }
)  # "[key]" is added by pydantic to the location of a bad dict key.


def _where(location: tuple[int | str, ...]) -> str:
    """Names where a problem is, as `columns.host`, never echoing the file."""
    return strict_yaml.describe_location(location, _KNOWN_NAMES)


def parse_mapping(data: bytes) -> Mapping:
    """Validates the bytes of a mapping file.

    Args:
        data: The raw file content.

    Returns:
        The mapping.

    Raises:
        ScanParseError: The content is too large, not valid UTF-8 YAML, or
            fails the schema. Messages never include file content.
    """
    if len(data) > MAX_MAPPING_BYTES:
        raise common.ScanParseError(
            f"mapping file is larger than {MAX_MAPPING_BYTES} bytes"
        )
    try:
        document = strict_yaml.load(data.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise common.ScanParseError(
            "mapping file is not valid UTF-8"
        ) from error
    except strict_yaml.YamlError as error:
        if error.too_deep:
            raise common.ScanParseError(
                "mapping file is nested too deeply"
            ) from error
        raise common.ScanParseError(
            f"mapping file is not valid YAML{error.where}: {error.reason}"
        ) from error
    if not isinstance(document, dict):
        raise common.ScanParseError(
            "mapping file must be a mapping with a columns section"
        )
    try:
        return Mapping(_Document.model_validate(document))
    except pydantic.ValidationError as error:
        lines = [
            f"  {_where(problem["loc"])}: {problem["msg"]}"
            for problem in error.errors(include_input=False, include_url=False)[
                :_MAX_ERRORS
            ]
        ]
        raise common.ScanParseError(
            "mapping file is invalid:\n" + "\n".join(lines)
        ) from error


def default_mapping_bytes() -> bytes:
    """Returns the bytes of the packaged `generic_csv.yaml`.

    Returns:
        The file content.
    """
    return (
        resources.files("patchtrain.ingest")
        .joinpath("mappings", "generic_csv.yaml")
        .read_bytes()
    )


@functools.cache
def default_mapping() -> Mapping:
    """Loads the packaged `generic_csv.yaml` once.

    Returns:
        The packaged mapping.
    """
    return parse_mapping(default_mapping_bytes())


class _Row(NamedTuple):
    """One accepted row, before slots are decided."""

    asset_id: str
    advisory_id: str
    cve_id: str | None
    component: str | None
    product: str | None
    version: str
    finding_id: str | None
    title: str | None
    cvss: float | None
    facts: records.SourceFacts
    fixed: str | None = None
    parent: str | None = None
    parent_fixed: str | None = None
    name: str | None = None
    ecosystem: enums.PackageEcosystem | None = None


def _fixed_versions(value: str | None, number: int) -> str | None:
    """Reads the `fixed_versions` cell (V2B-D29).

    Args:
        value: The cell, stripped, or None.
        number: The row number, for the message.

    Returns:
        The entries, trimmed and joined by `, `, or None for an empty cell.
        Stage 1 reads each with the ecosystem's comparator.

    Raises:
        ScanParseError: The cell is over `_MAX_FIXED` characters or has a
            character that is not printable.
    """
    if value is None:
        return None
    if len(value) > _MAX_FIXED or not value.isprintable():
        raise common.ScanParseError(
            f"row {number} has an unusable fixed-version list"
        )
    entries = [e.strip() for e in _FIXED_SPLIT.split(value) if e.strip()]
    return ", ".join(entries) or None


def _is_blank(facts: records.SourceFacts) -> bool:
    return (
        facts.severity is None
        and facts.sla_days is None
        and facts.sla_breached is None
    )


def _with_every_rows_facts(
    finding: records.FindingRecord, rows: list[records.SourceFacts]
) -> records.FindingRecord:
    """Gives a finding the facts of every row that named it (V2-D18).

    The finding's other fields stay the first row's. A blank row (none of
    severity, SLA or breach given) beside a row with facts adds nothing and is
    dropped; if every row is blank, one blank row is kept, so the scan that
    said nothing still replaces what an older scan said.

    Args:
        finding: The finding built from the first row.
        rows: The facts of every row, in file order.

    Returns:
        The finding with `source_facts` and `more_source_facts` set.
    """
    kept = [facts for facts in rows if not _is_blank(facts)] or rows[:1]
    return dataclasses.replace(
        finding, source_facts=kept[0], more_source_facts=tuple(kept[1:])
    )


_SEVERITY_ALIASES: Final = {"info": enums.SourceSeverity.INFORMATIONAL.value}
"""Short severity words a source may use, and the word each one means."""


def _source_facts(
    severity: str | None, sla_days: str | None, breached: str | None
) -> records.SourceFacts:
    """Reads the source's own severity, SLA and breach cells (V2-D4).

    A cell that is absent or not understood gives None for that fact, never
    an error and never a guess. A record with all three None means the source
    said nothing usable about the finding in this scan; it is still stored,
    so the finding is judged by this scan and not by an older one.

    Args:
        severity: One of critical, high, medium, low, informational, or
            `info` for informational (any case), or something else.
        sla_days: Whole days, 0 to 3650, or something else.
        breached: true, yes, y or 1; false, no, n or 0 (any case); or
            something else.

    Returns:
        The facts, with None for each one the source did not give.
    """
    word = (severity or "").strip().lower()
    try:
        known_severity = (
            enums.SourceSeverity(_SEVERITY_ALIASES.get(word, word))
            if word
            else None
        )
    except ValueError:
        known_severity = None
    days = None
    digits = (sla_days or "").strip()
    if digits.isascii() and digits.isdigit():
        # Cut to the significant digits and check the length before int():
        # Python refuses to convert a very long digit string, and a cell in
        # an untrusted file must never stop the ingest.
        significant = digits.lstrip("0") or "0"
        if len(significant) <= len(str(_MAX_SLA_DAYS)):
            days = (
                int(significant) if int(significant) <= _MAX_SLA_DAYS else None
            )
    flag = (breached or "").strip().lower()
    return records.SourceFacts(
        known_severity,
        days,
        True if flag in _TRUE else False if flag in _FALSE else None,
    )


def _locate(header: list[str], mapping: Mapping) -> dict[str, int]:
    """Maps each known field to the index of its first matching column."""
    found: dict[str, int] = {}
    for index, name in enumerate(header):
        field = mapping.aliases.get(common.normalize_header(name))
        if field is not None:
            found.setdefault(field, index)
    needed = set() if found.keys() & set(_STRONG_FIELDS) else {"host"}
    if "cve" not in found and "finding_id" not in found:
        needed.add("cve")
    if "product" not in found and "finding_id" not in found:
        needed.add("product")
    missing = sorted(field for field in needed if field not in found)
    if missing:
        names = ", ".join(missing)
        raise common.ScanParseError(f"missing required column(s): {names}")
    return found


_IDENTITY_FIELDS = (
    "cloud_instance_id",
    "cloud_account_id",
    "cloud_region",
    "agent_id",
)


def _strong(
    cells: list[str | None], mapping: Mapping, number: int
) -> tuple[str | None, str | None]:
    """Reads a row's instance and agent IDs (ID-D2, ID-D7).

    Args:
        cells: The row's `_IDENTITY_FIELDS` cells, stripped, or None.
        mapping: The mapping, for the file-wide account, region and source.
        number: The row number, for the message.

    Returns:
        The cloud part (`identity.aws_instance`) and the agent part
        (`identity.agent`), each None when the row has none. A row's own
        account and region win over the mapping's; without either the
        instance is unscoped (ID-D8).

    Raises:
        ScanParseError: A value fails its pattern, or a row gives only one
            of the account and the region. The value is never repeated. An
            account or region with no instance ID is ignored.
    """
    instance, account, region, agent_id = cells
    cloud = agent = None
    try:
        if instance is not None:
            if account is None and region is None:
                account = mapping.cloud_account_id
                region = mapping.cloud_region
            cloud = identity.aws_instance(instance, account, region)
        if agent_id is not None:
            agent = identity.agent(mapping.agent_source or "", agent_id)
    except ValueError as error:
        raise common.ScanParseError(f"row {number}: {error}") from error
    return cloud, agent


def _with_identities(
    known: records.AssetRecord, more: records.AssetRecord
) -> records.AssetRecord:
    """Adds the identities of another row of the same asset."""
    return dataclasses.replace(
        known,
        identities=tuple(dict.fromkeys(known.identities + more.identities)),
    )


def _component_key(vendor: str | None, product: str) -> str:
    """Returns `vendor/product`, or `product` when there is no vendor."""
    product = product.lower()
    return f"{vendor.lower()}/{product}" if vendor else product


def _slots(rows: Iterable[_Row]) -> set[tuple[str, str]]:
    """Returns the (asset, component) pairs that have several versions.

    When one scan reports more than one version of a component on an asset,
    each version is its own finding, told apart by `package_slot` (spec
    V2-D2, option A). A component with one version keeps an empty slot, so
    its history survives an upgrade.

    Known limit (the owner accepted it): the slot depends on what one scan
    reports, so it can change between scans. When one of two versions is
    upgraded to the other, one version remains, its slot becomes empty and
    its natural key changes. The old findings keep their history but are no
    longer reported (they need review), and the survivor starts a new
    finding with an empty history. The same happens in reverse when a
    second version appears. `tests/component_identity_test.py` pins both.
    The survivor keeps the replaced finding's SLA clock (owner,
    2026-11-27; `store/clock_links.py`).
    """
    versions: dict[tuple[str, str], set[str]] = {}
    for row in rows:
        if row.component is not None:
            versions.setdefault((row.asset_id, row.component), set()).add(
                row.version
            )
    return {key for key, found in versions.items() if len(found) > 1}


def _image(
    reference: str | None,
    observed_at: datetime.datetime,
    number: int,
) -> records.AssetRecord | None:
    """Reads the `container_image` cell into an image asset (spec v0.2e).

    Args:
        reference: The cell, or None when it is empty or not mapped.
        observed_at: The scan time, as first and last seen.
        number: The row number, for the error.

    Returns:
        The image asset `image:NAME:TAG`, named as a Trivy report of the
        same image names it (V2B-D2, HI-D2), or None without a reference.

    Raises:
        ScanParseError: The reference is not a valid image reference. The
            value is never echoed (HI-D8).
    """
    if reference is None:
        return None
    try:
        artifact = identity.image_identity(reference)
    except ValueError as error:
        raise common.ScanParseError(
            f"row {number}: unusable container image"
        ) from error
    return records.AssetRecord(
        asset_id=artifact.asset_id,
        asset_type=artifact.asset_type,
        identity_confidence=enums.IdentityConfidence.HIGH,
        hostname=None,
        fqdn=None,
        ip_address=None,
        operating_system=None,
        first_seen=observed_at,
        last_seen=observed_at,
        cluster=artifact.cluster,
    )


def _note_repository(
    reading: "_Reading", host_id: str, cell: str | None
) -> None:
    """Reads the `source_repository` cell of a row (V4-D58).

    The cell is read as V4-D54 reads an image's source label. A usable one
    links the host to the repository; any other is counted and never kept
    or echoed.

    Args:
        reading: The file being read.
        host_id: The row's host asset.
        cell: The cell, or None when it is empty or not mapped.
    """
    if cell is None:
        return
    found = identity.source_repository_identity(cell)
    if found is None:
        reading.ignored += 1
    else:
        reading.deployed.add((host_id, found.asset_id))


def _parent(
    vendor: str | None,
    product: str | None,
    fixed: str | None,
    number: int,
) -> tuple[str | None, str | None]:
    """Reads the parent component of a row (HI-D5, HI-D8).

    Args:
        vendor: The `parent_vendor` cell, or None.
        product: The `parent_product` cell, or None.
        fixed: The `parent_fixed_version` cell, or None.
        number: The row number, for errors.

    Returns:
        The parent as `vendor/product` (or `product`), lower case, and its
        fixed versions; `(None, None)` when the row names no parent.

    Raises:
        ScanParseError: A vendor or fixed version without a product, or a
            value over the component length. No value is echoed.
    """
    if product is None:
        if vendor is not None or fixed is not None:
            raise common.ScanParseError(
                f"row {number} names a parent vendor or fixed version but no "
                "parent product"
            )
        return None, None
    if any(
        value is not None and len(value) > _MAX_COMPONENT
        for value in (vendor, product)
    ):
        raise common.ScanParseError(
            f"row {number} has a parent field over {_MAX_COMPONENT} characters"
        )
    return _component_key(vendor, product), _fixed_versions(fixed, number)


_Key = tuple[str, str, str, str, str]
"""A finding's natural key."""


@dataclasses.dataclass
class _Reading:
    """What the rows of one file have added up to so far (mutable).

    Attributes:
        assets: Every asset seen, by asset ID.
        by_host: The asset of each (name, cloud, agent) key, so a repeated
            host is built once.
        clusters: The application name of each asset.
        conflicting: The assets given two different application names.
        rows: One entry per finding row kept.
        suffix_hosts: The hosts given the mapping's domain suffix.
        unscoped: The cloud instance IDs that are not scoped to an account.
        links: `(host asset ID, image asset ID)` pairs.
        deployed: `(host asset ID, repository asset ID)` pairs from the
            `source_repository` column (V4-D58).
        ignored: `source_repository` cells that were not a usable URL.
        refused: How many rows could not be identified.
        systems: The OS text and branch the `os` and `os_release` columns
            gave each host (DI-D5).
        os_conflicts: The hosts given two different OS texts; they keep
            none.
    """

    assets: dict[str, records.AssetRecord] = dataclasses.field(
        default_factory=dict
    )
    by_host: dict[str, records.AssetRecord] = dataclasses.field(
        default_factory=dict
    )
    clusters: dict[str, str] = dataclasses.field(default_factory=dict)
    conflicting: set[str] = dataclasses.field(default_factory=set)
    rows: list[_Row] = dataclasses.field(default_factory=list)
    suffix_hosts: set[str] = dataclasses.field(default_factory=set)
    unscoped: set[str] = dataclasses.field(default_factory=set)
    links: set[tuple[str, str]] = dataclasses.field(default_factory=set)
    deployed: set[tuple[str, str]] = dataclasses.field(default_factory=set)
    ignored: int = 0
    refused: int = 0
    systems: dict[str, tuple[str, os_branch.OsBranch | None]] = (
        dataclasses.field(default_factory=dict)
    )
    os_conflicts: set[str] = dataclasses.field(default_factory=set)


def _cell(columns: dict[str, int], row: list[str], field: str) -> str | None:
    """Returns a row's value for a field, or None when it is empty or absent.

    Args:
        columns: The index of each mapped field (`_locate`).
        row: The row's cells.
        field: The field name.

    Returns:
        The stripped cell, or None.
    """
    index = columns.get(field)
    if index is None or index >= len(row):
        return None
    return row[index].strip() or None


def _host_name(
    reading: _Reading,
    host: str | None,
    cloud: str | None,
    agent: str | None,
    mapping: Mapping,
    number: int,
) -> str:
    """Checks a row's host and returns the name its asset is keyed by.

    Args:
        reading: The file so far; a host given the domain suffix is added
            to `suffix_hosts`.
        host: The row's host cell.
        cloud: The row's cloud instance ID, if any.
        agent: The row's agent ID, if any.
        mapping: The column mapping, with its `domain_suffix`.
        number: The row's line number, for messages.

    Returns:
        The host name, with the domain suffix added to a short name.

    Raises:
        ScanParseError: The host is unusable, or short with no suffix.
    """
    if host is not None and not common.HOST_NAME.match(host):
        raise common.ScanParseError(f"row {number} has an unusable host")
    if host is None and cloud is None and agent is None:
        raise common.ScanParseError(f"row {number} has an unusable host")
    name = host or ""
    short = host is not None and not common.is_ip(host)
    if short and "." not in name and cloud is None and agent is None:
        if mapping.domain_suffix is None:
            raise common.ScanParseError(
                f"row {number} has a host name with no domain and no "
                "IP; set domain_suffix in the mapping"
            )
        name = f"{host}.{mapping.domain_suffix}"
        reading.suffix_hosts.add(name.lower())
    return name


def _register_asset(
    reading: _Reading,
    name: str,
    cloud: str | None,
    agent: str | None,
    observed_at: datetime.datetime,
) -> records.AssetRecord:
    """Returns the asset of a host, building and storing it the first time.

    Args:
        reading: The file so far.
        name: The host name (`_host_name`).
        cloud: The row's cloud instance ID, if any.
        agent: The row's agent ID, if any.
        observed_at: The time recorded as first and last seen.

    Returns:
        The asset.
    """
    key = "\x00".join((name, cloud or "", agent or ""))
    asset = reading.by_host.get(key)
    if asset is None:
        asset = common.build_asset(
            name, {}, observed_at, cloud=cloud, agent=agent
        )
        reading.by_host[key] = asset
        known = reading.assets.get(asset.asset_id)
        if known is not None:
            asset = _with_identities(known, asset)
        reading.assets[asset.asset_id] = asset
    return asset


def _note_application(
    reading: _Reading,
    asset: records.AssetRecord,
    application: str,
    number: int,
) -> None:
    """Records an asset's application name and notes a conflicting one.

    Args:
        reading: The file so far.
        asset: The row's asset.
        application: The row's application cell.
        number: The row's line number, for messages.

    Raises:
        ScanParseError: The name is too long or has a character that does
            not print.
    """
    if len(application) > _MAX_APPLICATION or not application.isprintable():
        raise common.ScanParseError(
            f"row {number} has an unusable application name"
        )
    if reading.clusters.setdefault(asset.asset_id, application) != application:
        reading.conflicting.add(asset.asset_id)


def _note_os(
    reading: _Reading,
    asset_id: str,
    system: tuple[str, os_branch.OsBranch | None] | None,
) -> None:
    """Records a host's OS and notes a conflicting one (DI-D5).

    Args:
        reading: The file so far.
        asset_id: The row's host.
        system: The row's OS text and branch, or None when it gives none.
    """
    if system is None:
        return
    known = reading.systems.setdefault(asset_id, system)
    if known[0].casefold() != system[0].casefold():
        reading.os_conflicts.add(asset_id)


def _with_os(
    asset: records.AssetRecord, reading: _Reading
) -> records.AssetRecord:
    """Gives an asset the OS its rows named, unless they disagreed.

    Args:
        asset: The asset as read.
        reading: The whole file.

    Returns:
        The asset with its OS text, branch and derivative flag; unchanged
        when no row gave an OS or two rows gave different ones.
    """
    system = reading.systems.get(asset.asset_id)
    if system is None or asset.asset_id in reading.os_conflicts:
        return asset
    text_, branch = system
    return dataclasses.replace(
        asset,
        operating_system=text_,
        os_major_branch=branch.branch if branch else None,
        is_derivative_approx=branch.is_derivative_approx if branch else False,
    )


def _ecosystem(
    item: _Row, branch: os_branch.OsBranch | None
) -> enums.PackageEcosystem | None:
    """The package ecosystem of a row's finding, from evidence only (DI-D6).

    Args:
        item: The row.
        branch: The OS branch of the row's asset, or None.

    Returns:
        None for a row with no component; the `ecosystem` column when it
        names one; `rpm` for a dist tag that matches the host's release;
        else `product`.
    """
    if item.component is None:
        return None
    return (
        item.ecosystem
        or generic_evidence.from_dist_tag(item.version, branch)
        or enums.PackageEcosystem.PRODUCT
    )


def _component_fields(
    cell: Callable[[str], str | None], number: int
) -> tuple[str | None, str | None, str | None]:
    """Reads and checks a row's vendor, product and version.

    Args:
        cell: Returns a row's value for a field.
        number: The row's line number, for messages.

    Returns:
        The vendor, product and version cells.

    Raises:
        ScanParseError: One of them is over `_MAX_COMPONENT` characters.
    """
    vendor, product, version = (
        cell(field) for field in ("vendor", "product", "version")
    )
    if any(
        value is not None and len(value) > _MAX_COMPONENT
        for value in (vendor, product, version)
    ):
        raise common.ScanParseError(
            f"row {number} has a component field over "
            f"{_MAX_COMPONENT} characters"
        )
    return vendor, product, version


def _finding_rows(
    cell: Callable[[str], str | None],
    number: int,
    asset_id: str,
    cves: list[str],
    finding_id: str | None,
    component: tuple[str | None, str | None, str | None],
) -> list[_Row]:
    """Builds the finding rows of one line: one per CVE, or one by ID.

    Args:
        cell: Returns a row's value for a field.
        number: The row's line number, for messages.
        asset_id: The asset the finding is on.
        cves: The CVE IDs the row names; empty when it has a finding ID only.
        finding_id: The row's finding ID, if any.
        component: The row's vendor, product and version.

    Returns:
        The rows to add.

    Raises:
        ScanParseError: A fixed-version or parent field is unusable.
    """
    vendor, product, version = component
    title = cell("title")
    short_title = (
        text.neutralize_formula(title)[: drafts.TITLE_MAX] if title else None
    )
    key = _component_key(vendor, product) if product is not None else None
    cvss = drafts.parse_score(cell("cvss"))
    fixed = _fixed_versions(cell("fixed_versions"), number)
    parent, parent_fixed = _parent(
        cell("parent_vendor"),
        cell("parent_product"),
        cell("parent_fixed_version"),
        number,
    )
    facts = _source_facts(
        cell("severity"), cell("sla_days"), cell("sla_breached")
    )
    ecosystem = generic_evidence.ecosystem(cell("ecosystem"), number)
    return [
        _Row(
            asset_id,
            advisory,
            advisory if cves else None,
            key,
            product.lower() if product is not None else None,
            version or "",
            finding_id,
            short_title,
            cvss,
            facts,
            fixed,
            parent,
            parent_fixed,
            product,
            ecosystem,
        )
        for advisory in cves or [f"GENERIC-{finding_id}"]
    ]


def _read_row(
    reading: _Reading,
    row: list[str],
    number: int,
    columns: dict[str, int],
    mapping: Mapping,
    observed_at: datetime.datetime,
) -> None:
    """Adds one line of the file to what has been read.

    Args:
        reading: The file so far; this adds to it.
        row: The line's cells.
        number: The line number, for messages.
        columns: The index of each mapped field (`_locate`).
        mapping: The column mapping.
        observed_at: The time recorded as first and last seen.

    Raises:
        ScanParseError: The row has an unusable host, application name,
            finding ID, component or version field.
    """
    cell = functools.partial(_cell, columns, row)
    cloud, agent = _strong(
        [cell(field) for field in _IDENTITY_FIELDS], mapping, number
    )
    if cloud is not None and not identity.is_scoped(cloud):
        reading.unscoped.add(cloud)
    name = _host_name(reading, cell("host"), cloud, agent, mapping, number)
    asset = _register_asset(reading, name, cloud, agent, observed_at)
    _note_os(
        reading,
        asset.asset_id,
        generic_evidence.operating_system(
            cell("os"), cell("os_release"), number
        ),
    )
    _note_repository(reading, asset.asset_id, cell("source_repository"))
    image = _image(cell("container_image"), observed_at, number)
    if image is not None:
        # The finding is the image's; the host keeps the link and its
        # coverage (HI-D2, HI-D3). The image name is the image's
        # application (V2B-D2), so the row's application is not used.
        reading.links.add((asset.asset_id, image.asset_id))
        reading.assets.setdefault(image.asset_id, image)
        asset = image
    application = cell("application") if image is None else None
    if application is not None:
        _note_application(reading, asset, application, number)
    finding_id = cell("finding_id")
    if finding_id is not None and not _FINDING_ID.match(finding_id):
        raise common.ScanParseError(f"row {number} has an unusable finding ID")
    component = _component_fields(cell, number)
    cves = [
        cve
        for cve in _CVE_SPLIT.split(cell("cve") or "")
        if identity.CVE_ID.fullmatch(cve)
    ]
    if (component[1] is None and finding_id is None) or (
        not cves and finding_id is None
    ):
        reading.refused += 1
        return
    reading.rows.extend(
        _finding_rows(cell, number, asset.asset_id, cves, finding_id, component)
    )


def _findings(
    rows: list[_Row],
    branches: dict[str, os_branch.OsBranch | None] | None = None,
) -> dict[_Key, records.FindingRecord]:
    """Turns the accepted rows into findings, one per natural key.

    Args:
        rows: The rows, in file order.
        branches: The OS branch of each asset that has one.

    Returns:
        The findings by natural key. A finding's source facts are those of
        every row that gave it.
    """
    multi = _slots(rows)
    findings: dict[_Key, records.FindingRecord] = {}
    facts_by_key: dict[_Key, list[records.SourceFacts]] = {}
    for item in rows:
        ecosystem = _ecosystem(item, (branches or {}).get(item.asset_id))
        slot = (
            item.version
            if item.component is not None
            and (item.asset_id, item.component) in multi
            else ""
        )
        finding = records.FindingRecord(
            asset_id=item.asset_id,
            advisory_id=item.advisory_id,
            cve_id=item.cve_id,
            package_key=item.component or item.finding_id or "",
            raw_plugin_id=item.finding_id,
            title=item.title,
            cvss_score=item.cvss,
            package_slot=slot,
            # A product name is compared without case; a package keeps the
            # case its ecosystem gives it (a Go module path has case).
            package_name=(
                item.product
                if ecosystem in (None, enums.PackageEcosystem.PRODUCT)
                else item.name
            ),
            installed_version=item.version or None,
            package_ecosystem=ecosystem,
            scanner_fixed_ver=item.fixed,
            source_facts=item.facts,
            parent_component=item.parent,
            parent_fixed_ver=item.parent_fixed,
        )
        findings.setdefault(finding.natural_key, finding)
        facts_by_key.setdefault(finding.natural_key, []).append(item.facts)
    return {
        key: _with_every_rows_facts(finding, facts_by_key[key])
        for key, finding in findings.items()
    }


def parse(
    stream: IO[bytes],
    *,
    observed_at: datetime.datetime,
    max_bytes: int = common.DEFAULT_MAX_BYTES,
    mapping: Mapping | None = None,
) -> records.ParsedScan:
    """Parses a generic CSV report.

    Args:
        stream: Binary stream of the file (UTF-8, with or without a BOM).
        observed_at: Timestamp recorded as first and last seen for assets.
        max_bytes: Read limit; larger files raise `ScanTooLargeError`.
        mapping: Column mapping; the packaged default when None.

    Returns:
        The assets and findings. `scan_policy_name` is None, so findings
        never close by absence. `refused_rows` counts rows that could not
        be identified; `suffix_hosts` counts hosts given the domain suffix.

    Raises:
        ScanParseError: The file is empty, undecodable, malformed, lacks a
            required column, or has a row with an unusable host, finding ID,
            application name, or over-long component field, or a short host
            name when the mapping has no `domain_suffix`.
    """
    mapping = mapping or default_mapping()
    reading = _Reading()
    try:
        reader = common.csv_rows(stream, max_bytes)
        header = next(reader, None)
        if header is None:
            raise common.ScanParseError("file is empty")
        columns = _locate(header, mapping)
        for number, row in enumerate(reader, start=2):
            if any(value.strip() for value in row):
                _read_row(reading, row, number, columns, mapping, observed_at)
    except (UnicodeDecodeError, csv.Error) as error:
        raise common.ScanParseError("file is not valid CSV text") from error
    assets = tuple(
        # An image keeps its own name as its application (V2B-D2).
        _with_os(
            dataclasses.replace(
                a, cluster=reading.clusters.get(a.asset_id, a.cluster)
            ),
            reading,
        )
        for a in reading.assets.values()
    )
    branches = {
        asset_id: branch
        for asset_id, (_, branch) in reading.systems.items()
        if asset_id not in reading.os_conflicts
    }
    return records.ParsedScan(
        scan_policy_name=None,
        assets=assets,
        findings=tuple(_findings(reading.rows, branches).values()),
        refused_rows=reading.refused,
        suffix_hosts=len(reading.suffix_hosts),
        application_conflicts=len(reading.conflicting),
        os_conflicts=len(reading.os_conflicts),
        unscoped_instances=len(reading.unscoped),
        links=tuple(sorted(reading.links)),
        deployed=tuple(sorted(reading.deployed)),
        ignored_sources=reading.ignored,
    )


SettingsModel = _Document
"""The model that checks a CSV column mapping; its schema ships (OS-D31)."""
