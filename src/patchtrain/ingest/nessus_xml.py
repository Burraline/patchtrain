"""Parser for Nessus v2 (`.nessus`) XML exports (design section 5.1).

A function from a byte stream to normalized records. It reads plugin
output only to extract RPM packages (`rpm_output`) and CPE names (`cpe`),
never stores it or plugin descriptions, rejects DTDs and entities, caps
the bytes read, and processes one host at a time so memory stays flat on
large files.
"""

import dataclasses
import datetime
from collections.abc import Iterator
from typing import IO

# Types and ParseError only; parsing goes through defusedxml.
from xml.etree import ElementTree  # nosec B405

from defusedxml import ElementTree as safe_et
from defusedxml import common as safe_common

from patchtrain.domain import records
from patchtrain.ingest import common
from patchtrain.ingest import cpe
from patchtrain.ingest import coverage
from patchtrain.ingest import drafts
from patchtrain.ingest import scan_time

_ROOT_TAG = "NessusClientData_v2"


def _text(element: ElementTree.Element | None) -> str | None:
    """Returns the stripped text of `element`, or None if empty."""
    if element is None or element.text is None:
        return None
    value = element.text.strip()
    return value or None


def _parse_item(
    item: ElementTree.Element,
) -> tuple[list[drafts.Draft], bool]:
    """Turns one `ReportItem` into drafts.

    Returns:
        The drafts, and whether the item was skipped as informational.
    """
    plugin_id = (item.get("pluginID") or "").strip()
    if not plugin_id:
        raise common.ScanParseError("a report item has no plugin ID")
    try:
        severity = int(item.get("severity", "0"))
    except ValueError:
        severity = 0
    return drafts.make_drafts(
        plugin_id=plugin_id,
        severity=severity,
        cves=[c for c in (_text(n) for n in item.findall("cve")) if c],
        cvss_v3=drafts.parse_score(_text(item.find("cvss3_base_score"))),
        cvss_v2=drafts.parse_score(_text(item.find("cvss_base_score"))),
        title=item.get("pluginName"),
        plugin_output=_text(item.find("plugin_output")),
    )


def _events(
    stream: IO[bytes], max_bytes: int
) -> Iterator[tuple[str, ElementTree.Element]]:
    """Yields parse events, translating library errors to ours."""
    try:
        yield from safe_et.iterparse(
            common.LimitedReader(stream, max_bytes),
            events=("start", "end"),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except common.ScanParseError:
        raise
    except safe_common.DefusedXmlException as error:
        raise common.ScanParseError("unsafe XML construct rejected") from error
    except ElementTree.ParseError as error:
        raise common.ScanParseError("file is not well-formed XML") from error


@dataclasses.dataclass
class _Reading:
    """What the events of one export have added up to so far (mutable).

    Attributes:
        observed_at: Timestamp recorded as first and last seen for assets.
        policy_name: The scan policy's name, once seen.
        assets: Every host's asset, by asset ID.
        findings: Every finding kept, by natural key.
        host_coverage: Each host's credentialed-check result.
        host_cpes: Each host's CPEs.
        host_starts: The start time of each host, for the scan time.
        skipped: How many report items were informational and dropped.
        saw_root: True once the root element was read.
        in_policy: True inside the `Policy` element.
        credentialed: The current host's credentialed-check result.
        host_name: The current host's name.
        props: The current host's properties.
        pending: The current host's drafts; the asset ID is not known until
            the host ends.
        cpes: The current host's CPEs.
    """

    observed_at: datetime.datetime
    policy_name: str | None = None
    assets: dict[str, records.AssetRecord] = dataclasses.field(
        default_factory=dict
    )
    findings: dict[tuple[str, str, str, str, str], records.FindingRecord] = (
        dataclasses.field(default_factory=dict)
    )
    host_coverage: dict[str, bool | None] = dataclasses.field(
        default_factory=dict
    )
    host_cpes: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    host_starts: list[datetime.datetime] = dataclasses.field(
        default_factory=list
    )
    skipped: int = 0
    saw_root: bool = False
    in_policy: bool = False
    credentialed: bool | None = None
    host_name: str = ""
    props: dict[str, str] = dataclasses.field(default_factory=dict)
    pending: list[drafts.Draft] = dataclasses.field(default_factory=list)
    cpes: set[str] = dataclasses.field(default_factory=set)

    def start(self, element: ElementTree.Element) -> None:
        """Handles the start of an element.

        Args:
            element: The element that began.

        Raises:
            ScanParseError: The root element is not a Nessus v2 export's.
        """
        tag = element.tag
        if not self.saw_root:
            if tag != _ROOT_TAG:
                raise common.ScanParseError("file is not a Nessus v2 export")
            self.saw_root = True
        elif tag == "Policy":
            self.in_policy = True
        elif tag == "ReportHost":
            self.host_name = (element.get("name") or "").strip()
            self.props = {}
            self.pending = []
            self.cpes = set()
            self.credentialed = None

    def end(self, element: ElementTree.Element) -> None:
        """Handles the end of an element.

        Args:
            element: The element that ended.
        """
        tag = element.tag
        if tag == "policyName" and self.in_policy:
            self.policy_name = self.policy_name or _text(element)
        elif tag == "Policy":
            self.in_policy = False
            element.clear()
        elif tag == "tag" and element.get("name"):
            value = _text(element)
            if value is not None:
                self.props[element.get("name", "")] = value
        elif tag == "ReportItem":
            self._end_item(element)
        elif tag == "ReportHost":
            self._end_host(element)

    def _end_item(self, element: ElementTree.Element) -> None:
        """Reads one report item into the current host's drafts."""
        # The asset ID is not known until the host ends, so keep drafts.
        if element.get("pluginID") == coverage.SCAN_INFO_PLUGIN_ID:
            self.credentialed = coverage.parse_credentialed(
                _text(element.find("plugin_output"))
            )
        if element.get("pluginID") == cpe.PLUGIN_ID:
            cpe.merge(
                self.cpes, cpe.parse(_text(element.find("plugin_output")))
            )
        new, was_skipped = _parse_item(element)
        self.pending.extend(new)
        self.skipped += int(was_skipped)
        element.clear()

    def _end_host(self, element: ElementTree.Element) -> None:
        """Stores the current host's asset, coverage, CPEs and findings."""
        started = scan_time.parse_host_time(self.props.get("HOST_START"))
        if started is not None:
            self.host_starts.append(started)
        asset = common.build_asset(self.host_name, self.props, self.observed_at)
        self.assets.setdefault(asset.asset_id, asset)
        if asset.asset_id in self.host_coverage:
            self.credentialed = coverage.combine(
                self.host_coverage[asset.asset_id], self.credentialed
            )
        self.host_coverage[asset.asset_id] = self.credentialed
        cpe.merge(self.host_cpes.setdefault(asset.asset_id, set()), self.cpes)
        for draft in self.pending:
            bound = drafts.bind(asset.asset_id, draft)
            self.findings.setdefault(bound.natural_key, bound)
        element.clear()

    def result(self) -> records.ParsedScan:
        """Returns the parsed scan once every event has been handled.

        Raises:
            ScanParseError: The file had no root element.
        """
        if not self.saw_root:
            raise common.ScanParseError("file is empty")
        return records.ParsedScan(
            scan_time=scan_time.earliest(self.host_starts, self.observed_at),
            scan_policy_name=self.policy_name,
            assets=tuple(
                dataclasses.replace(
                    a, cpe_list=cpe.finalize(self.host_cpes[a.asset_id])
                )
                for a in self.assets.values()
            ),
            findings=tuple(self.findings.values()),
            skipped_informational=self.skipped,
            coverage=tuple(
                records.AssetCoverage(asset_id, flag)
                for asset_id, flag in self.host_coverage.items()
            ),
        )


def parse(
    stream: IO[bytes],
    *,
    observed_at: datetime.datetime,
    max_bytes: int = common.DEFAULT_MAX_BYTES,
) -> records.ParsedScan:
    """Parses a Nessus v2 export.

    Args:
        stream: Binary stream of the file.
        observed_at: Timestamp recorded as first and last seen for assets.
        max_bytes: Read limit; larger files raise `common.ScanTooLargeError`.

    Returns:
        The assets, findings, policy name, and skipped item count.

    Raises:
        ScanParseError: The file is malformed, unsafe, too large, or has a
            host that cannot be identified.
    """
    reading = _Reading(observed_at)
    for event, element in _events(stream, max_bytes):
        if event == "start":
            reading.start(element)
        else:
            reading.end(element)
    return reading.result()
