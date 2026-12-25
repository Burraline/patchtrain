"""Which adapter reads a file (V2-D16, owner decisions 2026-11-27).

Six adapters exist: Nessus, which reads what a column mapping cannot express
(plugin output, the credentialed-checks plugin, CPEs, the OS tag), Trivy (a
JSON report of a container image, a repository or a filesystem, spec v0.2b),
Grype (a JSON report of an image or a folder) and OSV-Scanner (a JSON report
of a folder's lockfiles), both spec rows GO-D1 to GO-D7, SARIF (a code
scanner's log, V4-D46),
and the generic CSV adapter, which reads any report through a column mapping.
A file is read by the one the person named, or by the one its content shows,
and anything that looks like neither a Nessus export nor a Trivy report falls
back to generic.

Detection reads the content, never the extension, and reads very little of
it: the first 64 KiB. It does not parse XML (a pattern finds the Nessus root
element; the real parse still uses `defusedxml`), does not parse JSON (it looks
for the three keys a Trivy report starts with), and for a CSV it reads only the
header. Everything it reports about a file is a field name of ours, never
a cell and never a header the file chose, so a message cannot echo scanner
text.

A new scanner is a new `Adapter` in `ADAPTERS` with a detector, and a parser
in `services.ingest`. A scanner that differs only in column names needs no
code: it is a preset mapping for the generic adapter.
"""

import csv
import dataclasses
import io
import os
import re
from collections.abc import Callable
from typing import Final, NoReturn

from patchtrain.ingest import common
from patchtrain.ingest import nessus_csv

SNIFF_BYTES: Final = 64 * 1024
"""How much of a file detection reads."""

AUTO: Final = "auto"
NESSUS: Final = "nessus"
GENERIC: Final = "generic"
TRIVY: Final = "trivy"
GRYPE: Final = "grype"
OSV_SCANNER: Final = "osv-scanner"
SARIF: Final = "sarif"
CHOICES: Final = (AUTO, NESSUS, GENERIC, TRIVY, GRYPE, OSV_SCANNER, SARIF)
"""The values of `ingest --scanner`."""

DETECTED: Final = "detected"
SPECIFIED: Final = "specified"
FELL_BACK: Final = "fell back"
"""How an adapter was chosen."""

_ROOT_NAME: Final = b"<NessusClientData_v2"
_TRIVY_KEYS: Final = (b'"SchemaVersion"', b'"ArtifactName"', b'"ArtifactType"')
_XML_SPACE: Final = frozenset(b" \t\r\n")
# Grype writes `matches` first; the rest of the report can be far past the
# sniffed bytes.
_GRYPE_START: Final = re.compile(rb'\{\s*"matches"\s*:')
_OSV_SCANNER_START: Final = re.compile(rb'\{\s*"results"\s*:\s*\[')
# A SARIF log names its schema, or its version beside its runs; the key
# order differs between tools.
_SARIF_SCHEMA: Final = re.compile(rb'"\$schema"\s*:\s*"[^"]{0,300}sarif', re.I)
_SARIF_VERSION: Final = re.compile(rb'"version"\s*:\s*"2\.1\.0"')
_SARIF_RUNS: Final = re.compile(rb'"runs"\s*:\s*\[')
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")
_JSON_VALUE_STARTS: Final = frozenset(bytes([c]) for c in b'{[]"-0123456789')
_JSON_LITERALS: Final = (b"true", b"false", b"null")
_NESSUS_CSV_FIELDS = frozenset(nessus_csv.REQUIRED_FIELDS)


@dataclasses.dataclass(frozen=True)
class Sniff:
    """What the first bytes of a file show.

    Attributes:
        is_xml: True when the file starts like XML.
        nessus_root: True when it is XML with the Nessus v2 root element.
        fields: For a CSV, which Nessus CSV fields its header has columns
            for (our field names, such as `plugin_id` and `host`). Empty for
            XML.
        utf16: True when the file starts with a UTF-16 byte order mark. Only
            UTF-8 is read, so such a file is refused with a clear message.
        is_json: True when the file starts like a JSON object or a JSON
            list.
        trivy: True when it is JSON that has the keys a Trivy report starts
            with (`SchemaVersion`, `ArtifactName` and `ArtifactType`).
        grype: True when it is a JSON object whose first key is `matches`,
            as a Grype report's is.
        osv_scanner: True when it is a JSON object whose first key is a
            `results` list, as an OSV-Scanner report's is.
        sarif: True when it is a JSON object with a SARIF `$schema`, or
            with version `2.1.0` and a `runs` list.
    """

    is_xml: bool
    nessus_root: bool = False
    fields: frozenset[str] = frozenset()
    utf16: bool = False
    is_json: bool = False
    trivy: bool = False
    grype: bool = False
    osv_scanner: bool = False
    sarif: bool = False


@dataclasses.dataclass(frozen=True)
class Detection:
    """Whether a file looks like one scanner's export.

    Attributes:
        matched: True if it does.
        expected: What an export of that scanner looks like, in words.
        found: What the file showed, in words. Field names only.
    """

    matched: bool
    expected: str = ""
    found: str = ""


@dataclasses.dataclass(frozen=True)
class Adapter:
    """One way of reading a file.

    Attributes:
        name: The `--scanner` value.
        label: How the adapter is named in messages.
        detect: Whether a file looks like this scanner's export.
    """

    name: str
    label: str
    detect: Callable[[Sniff], Detection]


@dataclasses.dataclass(frozen=True)
class Choice:
    """The adapter a file is read by, and how it was chosen.

    Attributes:
        adapter: The adapter used.
        how: `detected`, `specified` or `fell back`.
        note: Why, when there is something to explain (a fall back); else
            None.
    """

    adapter: Adapter
    how: str
    note: str | None = None


def _skip_space(text: bytes, pos: int) -> int:
    """Skips XML white space.

    Args:
        text: The bytes being read.
        pos: Where to start.

    Returns:
        The position of the first byte that is not white space.
    """
    while pos < len(text) and text[pos] in _XML_SPACE:
        pos += 1
    return pos


def _skip_doctype(text: bytes, pos: int) -> int:
    """Skips a DOCTYPE, including an internal subset in square brackets.

    Args:
        text: The bytes being read.
        pos: The position of `<!DOCTYPE`.

    Returns:
        The position after its closing `>`, or -1 when there is none.
    """
    end = text.find(b">", pos)
    opened = text.find(b"[", pos)
    if opened != -1 and (end == -1 or opened < end):
        closed = text.find(b"]", opened)
        end = -1 if closed == -1 else text.find(b">", closed)
    return -1 if end == -1 else end + 1


def has_nessus_root(text: bytes) -> bool:
    """Says whether XML starts with the Nessus v2 root element.

    Only a declaration or processing instructions, comments and one DOCTYPE
    (which the real parse then refuses) may come first, so a mention of the
    name inside a comment or deeper in the file does not count. The scan
    moves forward with `find` and never goes back, so its time is linear in
    the bytes given, whatever they hold.

    Args:
        text: The start of the file, without a byte order mark or leading
            white space.

    Returns:
        True when the first element is `NessusClientData_v2`.
    """
    pos = _skip_space(text, 0)
    doctype_seen = False
    while text.startswith(b"<", pos):
        if text.startswith(b"<?", pos):
            end = text.find(b"?>", pos + 2)
            step = 2
        elif text.startswith(b"<!--", pos):
            end = text.find(b"-->", pos + 4)
            step = 3
        elif text.startswith(b"<!DOCTYPE", pos) and not doctype_seen:
            doctype_seen = True
            end = _skip_doctype(text, pos)
            step = 0
        else:
            break
        if end == -1:
            return False
        pos = _skip_space(text, end + step)
    if not text.startswith(_ROOT_NAME, pos):
        return False
    after = pos + len(_ROOT_NAME)
    return after < len(text) and (
        text[after] in _XML_SPACE or text[after] == ord(">")
    )


def _starts_json_value(text: bytes) -> bool:
    """Says whether bytes after a `[` start a JSON list's first value.

    A CSV header can start with `[` too (`[id],host`), so a bare word other
    than `true`, `false` or `null` is not taken as JSON.

    Args:
        text: The bytes after the opening `[`.

    Returns:
        True when, after white space, they start with `]`, an object, a
        list, a string, a number or one of the three JSON literals.
    """
    rest = text.lstrip(b" \t\r\n")
    if rest[:1] in _JSON_VALUE_STARTS:
        return True
    for literal in _JSON_LITERALS:
        if rest.startswith(literal):
            after = rest[len(literal) : len(literal) + 1]
            return not (after.isalnum() or after == b"_")
    return False


def sniff(path: str | os.PathLike[str]) -> Sniff:
    """Reads the first bytes of a file and says what they show.

    Args:
        path: The file to look at.

    Returns:
        What the content shows. Never raises for odd content: a file that is
        neither XML nor a readable CSV header gives an empty CSV sniff.

    Raises:
        OSError: The file cannot be read.
    """
    with open(path, "rb") as stream:
        head = stream.read(SNIFF_BYTES)
    if head.startswith(_UTF16_BOMS):
        return Sniff(False, utf16=True)
    text = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if text.startswith(b"<"):
        return Sniff(True, has_nessus_root(text))
    # A JSON list is JSON too: Trivy before v0.20.0 wrote its report as a
    # list of objects, and a list of anything else must not be
    # read as a CSV header either.
    if text.startswith(b"{") or (
        text.startswith(b"[") and _starts_json_value(text[1:])
    ):
        return Sniff(
            False,
            is_json=True,
            trivy=all(text.find(key) >= 0 for key in _TRIVY_KEYS),
            grype=_GRYPE_START.match(text) is not None,
            osv_scanner=_OSV_SCANNER_START.match(text) is not None,
            sarif=text.startswith(b"{")
            and (
                _SARIF_SCHEMA.search(text) is not None
                or (
                    _SARIF_VERSION.search(text) is not None
                    and _SARIF_RUNS.search(text) is not None
                )
            ),
        )
    decoded = head.decode("utf-8-sig", errors="replace")
    try:
        header = next(csv.reader(io.StringIO(decoded, newline="")), [])
    except csv.Error:
        header = []
    aliases = nessus_csv.load_mapping().aliases
    fields = {aliases.get(common.normalize_header(name)) for name in header}
    return Sniff(False, False, frozenset(f for f in fields if f))


def _detect_nessus(seen: Sniff) -> Detection:
    expected = (
        "a .nessus file (the NessusClientData_v2 element) or a CSV with "
        "columns for plugin_id and host"
    )
    if seen.is_json:
        return Detection(False, expected, "a JSON file")
    if seen.is_xml:
        found = (
            "a Nessus v2 file"
            if seen.nessus_root
            else "XML with another root element"
        )
        return Detection(seen.nessus_root, expected, found)
    if _NESSUS_CSV_FIELDS <= seen.fields:
        return Detection(True, expected, "the required columns")
    have = ", ".join(sorted(seen.fields & _NESSUS_CSV_FIELDS))
    lack = ", ".join(sorted(_NESSUS_CSV_FIELDS - seen.fields))
    found = (
        f"a CSV with a column for {have} but not for {lack}"
        if have
        else "a CSV with no column for plugin_id or host"
    )
    return Detection(False, expected, found)


def _detect_trivy(seen: Sniff) -> Detection:
    expected = (
        "a Trivy JSON report (with SchemaVersion, ArtifactName and "
        "ArtifactType)"
    )
    if seen.is_json:
        found = (
            "a Trivy report"
            if seen.trivy
            else "JSON that is not a Trivy report"
        )
    else:
        found = "XML" if seen.is_xml else "a CSV"
    return Detection(seen.trivy, expected, found)


def _detect_grype(seen: Sniff) -> Detection:
    expected = "a Grype JSON report (an object that starts with matches)"
    if seen.is_json:
        found = (
            "a Grype report"
            if seen.grype
            else "JSON that is not a Grype report"
        )
    else:
        found = "XML" if seen.is_xml else "a CSV"
    return Detection(seen.grype, expected, found)


def _detect_osv_scanner(seen: Sniff) -> Detection:
    expected = "an OSV-Scanner JSON report (an object that starts with results)"
    if seen.is_json:
        found = (
            "an OSV-Scanner report"
            if seen.osv_scanner
            else "JSON that is not an OSV-Scanner report"
        )
    else:
        found = "XML" if seen.is_xml else "a CSV"
    return Detection(seen.osv_scanner, expected, found)


def _detect_sarif(seen: Sniff) -> Detection:
    expected = "a SARIF 2.1.0 log (a $schema naming SARIF, or version 2.1.0)"
    if seen.is_json:
        found = "a SARIF log" if seen.sarif else "JSON that is not a SARIF log"
    else:
        found = "XML" if seen.is_xml else "a CSV"
    return Detection(seen.sarif, expected, found)


def _detect_generic(seen: Sniff) -> Detection:
    other = seen.is_xml or seen.is_json
    found = "XML" if seen.is_xml else "JSON" if seen.is_json else "a CSV"
    return Detection(not other, "a CSV file", found)


ADAPTERS: Final = {
    NESSUS: Adapter(NESSUS, "Nessus", _detect_nessus),
    TRIVY: Adapter(TRIVY, "Trivy", _detect_trivy),
    GRYPE: Adapter(GRYPE, "Grype", _detect_grype),
    OSV_SCANNER: Adapter(OSV_SCANNER, "OSV-Scanner", _detect_osv_scanner),
    SARIF: Adapter(SARIF, "SARIF", _detect_sarif),
    GENERIC: Adapter(GENERIC, "generic", _detect_generic),
}
"""Every adapter, by `--scanner` value. The generic adapter is the fallback."""


_NAMED: Final = (NESSUS, TRIVY, GRYPE, OSV_SCANNER, SARIF)
"""The `--scanner` values that name one format and never fall back."""


def _kind_text(scanner: str) -> str:
    """Names an adapter's format with its article, such as `a Trivy report`.

    Args:
        scanner: A `--scanner` value in `_NAMED`.

    Returns:
        The words.
    """
    if scanner == NESSUS:
        return "a Nessus export"
    article = "an" if scanner == OSV_SCANNER else "a"
    return f"{article} {ADAPTERS[scanner].label} report"


def _reads_it(seen: Sniff, scanner: str) -> str:
    """Says which other named adapter reads a file, for a refusal.

    Args:
        seen: What `sniff` showed.
        scanner: The `--scanner` value given, which does not read the file.

    Returns:
        `; this is ..., which --scanner X reads`, or nothing when no other
        named adapter knows the file.
    """
    for other in _NAMED:
        if other != scanner and ADAPTERS[other].detect(seen).matched:
            return (
                f"; this is {_kind_text(other)}, which --scanner {other}"
                " reads"
            )
    return ""


def _pick(seen: Sniff, scanner: str, mapping_given: bool) -> Choice:
    """Picks the adapter and says how (V2-D16), before the CSV check.

    Args:
        seen: What `sniff` showed.
        scanner: `auto`, `nessus`, `trivy`, `grype`, `osv-scanner`, `sarif` or
            `generic`.
        mapping_given: True when a column mapping file was passed.

    Returns:
        The adapter and how it was chosen.

    Raises:
        ScanParseError: A named scanner (not `auto` or `generic`) was asked
            for and the file does not look like its format (OS-D30).
    """
    nessus = ADAPTERS[NESSUS]
    trivy = ADAPTERS[TRIVY]
    grype = ADAPTERS[GRYPE]
    osv_scanner = ADAPTERS[OSV_SCANNER]
    generic = ADAPTERS[GENERIC]
    if mapping_given:
        choice = Choice(
            generic,
            SPECIFIED,
            "--mapping was given, so the generic adapter was used",
        )
    elif scanner == GENERIC:
        choice = Choice(generic, SPECIFIED)
    elif scanner in _NAMED:
        # A named scanner never falls back to the generic adapter (OS-D30):
        # a caller allowed one format must not get another stored.
        named = ADAPTERS[scanner]
        detection = named.detect(seen)
        if not detection.matched:
            raise common.ScanParseError(
                f"--scanner {scanner} was given, but this file does not look"
                f" like {_kind_text(scanner)} (expected {detection.expected};"
                f" found {detection.found}){_reads_it(seen, scanner)}"
            )
        choice = Choice(named, SPECIFIED)
    else:
        detection = nessus.detect(seen)
        if detection.matched:
            how = SPECIFIED if scanner == NESSUS else DETECTED
            choice = Choice(nessus, how)
        elif scanner == AUTO and trivy.detect(seen).matched:
            choice = Choice(trivy, DETECTED)
        elif scanner == AUTO and grype.detect(seen).matched:
            choice = Choice(grype, DETECTED)
        elif scanner == AUTO and osv_scanner.detect(seen).matched:
            choice = Choice(osv_scanner, DETECTED)
        elif scanner == AUTO and seen.sarif:
            choice = Choice(ADAPTERS[SARIF], DETECTED)
        else:
            looks = f"expected {detection.expected}; found {detection.found}"
            note = (
                "this file does not look like a Nessus export "
                f"({looks}), so it was read with the generic adapter"
            )
            choice = Choice(generic, FELL_BACK, note)
    return choice


def _refuse_generic(seen: Sniff) -> NoReturn:
    """Says why the generic adapter cannot read a file that is not CSV.

    Args:
        seen: What `sniff` showed.

    Raises:
        ScanParseError: Always, with the adapter that does read the file.
    """
    if seen.nessus_root:
        raise common.ScanParseError(
            "the generic adapter reads CSV files only; this is a Nessus "
            "export, which the Nessus adapter reads (leave out "
            "--scanner generic and --mapping)"
        )
    if seen.trivy:
        raise common.ScanParseError(
            "the generic adapter reads CSV files only; this is a Trivy "
            "report, which the Trivy adapter reads (use --scanner trivy, "
            "or leave out --scanner and --mapping)"
        )
    for flag, kind in (
        (seen.grype, GRYPE),
        (seen.osv_scanner, OSV_SCANNER),
        (seen.sarif, SARIF),
    ):
        if flag:
            label = ADAPTERS[kind].label
            article = "an" if kind == OSV_SCANNER else "a"
            raise common.ScanParseError(
                "the generic adapter reads CSV files only; this is"
                f" {article} {label} report, which the {label} adapter"
                f" reads (use --scanner {kind}, or leave out --scanner"
                " and --mapping)"
            )
    if seen.is_json:
        raise common.ScanParseError(
            "the generic adapter reads CSV files, and this file is JSON "
            "that is not a Trivy report"
        )
    raise common.ScanParseError(
        "the generic adapter reads CSV files, and this file is XML "
        "that is not a Nessus v2 export"
    )


def choose(seen: Sniff, scanner: str, mapping_given: bool) -> Choice:
    """Chooses the adapter for a file (V2-D16).

    Args:
        seen: What `sniff` showed.
        scanner: `auto`, `nessus`, `trivy`, `grype`, `osv-scanner`, `sarif` or
            `generic`.
        mapping_given: True when a column mapping file was passed. A mapping
            belongs to the generic adapter, so it chooses that one.

    Returns:
        The adapter and how it was chosen. A fall back is not an error: the
        note says what was expected and what was found.

    Raises:
        ScanParseError: The adapter that would read the file cannot read it
            (the generic adapter reads CSV, and the file is XML).
    """
    if seen.utf16:
        raise common.ScanParseError(
            "the file is encoded as UTF-16, which is not read; save it as "
            "UTF-8 and ingest it again"
        )
    choice = _pick(seen, scanner, mapping_given)
    generic = ADAPTERS[GENERIC]
    if choice.adapter is generic and not generic.detect(seen).matched:
        _refuse_generic(seen)
    return choice
