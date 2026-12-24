"""Parser for Nessus CSV exports (design section 5.1).

A CSV export has no policy name and no credential-check results, so the scan
has `scan_policy_name = None` and its findings never close by absence (design
4.2). Column names come from `mappings/nessus_csv.yaml`. Cells are text only:
nothing is evaluated, and a title that a spreadsheet would run as a formula is
neutralized before it is stored.
"""

import csv
import dataclasses
import datetime
import functools
import re
from importlib import resources
from typing import IO, Any

import yaml

from patchtrain.domain import records
from patchtrain.domain import text
from patchtrain.ingest import common
from patchtrain.ingest import cpe
from patchtrain.ingest import drafts

REQUIRED_FIELDS = ("plugin_id", "host")
"""The fields a Nessus CSV header must have a column for."""
_CVE_SPLIT = re.compile(r"[\s,;]+")


class Mapping:
    """The parsed `nessus_csv.yaml`.

    Attributes:
        aliases: Normalized header name to the field it carries.
        risk_levels: Normalized risk text to severity.
    """

    def __init__(self, document: Any) -> None:
        try:
            columns = document["columns"]
            levels = document["risk_levels"]
            self.aliases: dict[str, str] = {}
            for field, names in columns.items():
                for name in names:
                    self.aliases.setdefault(
                        common.normalize_header(str(name)), str(field)
                    )
            self.risk_levels = {
                common.normalize_header(str(k)): int(v)
                for k, v in levels.items()
            }
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            raise ValueError("nessus_csv.yaml is malformed") from error
        missing = [f for f in REQUIRED_FIELDS if f not in self.aliases.values()]
        if missing:
            raise ValueError(f"nessus_csv.yaml does not map {missing}")


@functools.cache
def load_mapping() -> Mapping:
    """Loads the packaged mapping once."""
    source = resources.files("patchtrain.ingest").joinpath(
        "mappings", "nessus_csv.yaml"
    )
    return Mapping(yaml.safe_load(source.read_text(encoding="utf-8")))


def _locate(header: list[str], mapping: Mapping) -> dict[str, int]:
    """Maps each known field to the index of its first matching column."""
    found: dict[str, int] = {}
    for index, name in enumerate(header):
        field = mapping.aliases.get(common.normalize_header(name))
        if field is not None:
            found.setdefault(field, index)
    missing = [field for field in REQUIRED_FIELDS if field not in found]
    if missing:
        names = ", ".join(missing)
        raise common.ScanParseError(f"missing required column(s): {names}")
    return found


def parse(
    stream: IO[bytes],
    *,
    observed_at: datetime.datetime,
    max_bytes: int = common.DEFAULT_MAX_BYTES,
) -> records.ParsedScan:
    """Parses a Nessus CSV export.

    Args:
        stream: Binary stream of the file (UTF-8, with or without a BOM).
        observed_at: Timestamp recorded as first and last seen for assets.
        max_bytes: Read limit; larger files raise `ScanTooLargeError`.

    Returns:
        The assets and findings. `scan_policy_name` is None.

    Raises:
        ScanParseError: The file is empty, undecodable, malformed, lacks a
            required column, or has a row without a plugin ID or usable host.
    """
    mapping = load_mapping()
    assets: dict[str, records.AssetRecord] = {}
    findings: dict[tuple[str, str, str, str, str], records.FindingRecord] = {}
    by_host: dict[str, records.AssetRecord] = {}
    host_cpes: dict[str, set[str]] = {}
    skipped = 0
    try:
        rows = common.csv_rows(stream, max_bytes)
        header = next(rows, None)
        if header is None:
            raise common.ScanParseError("file is empty")
        columns = _locate(header, mapping)

        def cell(row: list[str], field: str) -> str | None:
            index = columns.get(field)
            if index is None or index >= len(row):
                return None
            return row[index].strip() or None

        for number, row in enumerate(rows, start=2):
            if not any(value.strip() for value in row):
                continue
            plugin_id = cell(row, "plugin_id")
            if plugin_id is None:
                raise common.ScanParseError(f"row {number} has no plugin ID")
            host = cell(row, "host")
            if host is None or not common.HOST_NAME.match(host):
                raise common.ScanParseError(
                    f"row {number} has an unusable host"
                )
            name = cell(row, "name")
            new, was_skipped = drafts.make_drafts(
                plugin_id=plugin_id,
                severity=mapping.risk_levels.get(
                    common.normalize_header(cell(row, "risk") or ""), 0
                ),
                cves=_CVE_SPLIT.split(cell(row, "cve") or ""),
                cvss_v3=drafts.parse_score(cell(row, "cvss_v3")),
                cvss_v2=drafts.parse_score(cell(row, "cvss_v2")),
                title=text.neutralize_formula(name) if name else None,
                plugin_output=cell(row, "plugin_output"),
            )
            skipped += int(was_skipped)
            asset = by_host.get(host)
            if asset is None:
                asset = common.build_asset(host, {}, observed_at)
                by_host[host] = asset
                assets.setdefault(asset.asset_id, asset)
            if plugin_id == cpe.PLUGIN_ID:
                cpe.merge(
                    host_cpes.setdefault(asset.asset_id, set()),
                    cpe.parse(cell(row, "plugin_output")),
                )
            for draft in new:
                bound = drafts.bind(asset.asset_id, draft)
                findings.setdefault(bound.natural_key, bound)
    except (UnicodeDecodeError, csv.Error) as error:
        raise common.ScanParseError("file is not valid CSV text") from error
    return records.ParsedScan(
        scan_policy_name=None,
        assets=tuple(
            dataclasses.replace(
                a, cpe_list=cpe.finalize(host_cpes.get(a.asset_id, ()))
            )
            for a in assets.values()
        ),
        findings=tuple(findings.values()),
        skipped_informational=skipped,
    )
