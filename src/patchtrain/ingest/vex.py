"""User-supplied VEX files: OpenVEX and CSAF VEX (spec v0.4 V4-D41 to D45).

A VEX file says whether a product is affected by an advisory. Both formats
are untrusted input: the file is size-capped by the caller, read as strict
JSON (no repeated keys, no `NaN`), refused rather than repaired, and never
echoed. Only what Stage 1 needs is kept: per advisory and package, the
status, the justification or impact statement, and when it was said.

Packages are named by package URL (V4-D43): the type, namespace and name
must match a finding's package, and a version, when the URL has one, its
installed version. CPEs are not read. Only the language package types
findings carry a package URL for are kept; any other product is counted
as unmatched.
"""

import dataclasses
import datetime
import json
import re
import urllib.parse
from collections.abc import Iterator, Mapping
from typing import Any, Final

from patchtrain.domain import records

MAX_BYTES: Final = 32 * 1024 * 1024
"""The largest VEX file read (spec v0.4 section 15, default 1)."""

MAX_STATEMENTS: Final = 200_000
"""The most (advisory, package) statements one file may hold."""

_STATUSES: Final = frozenset(
    {"not_affected", "affected", "fixed", "under_investigation"}
)
_CSAF_STATUSES: Final = {
    "known_not_affected": "not_affected",
    "known_affected": "affected",
    "fixed": "fixed",
    "under_investigation": "under_investigation",
}
_JUSTIFICATIONS: Final = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)
_TYPES: Final = frozenset({"npm", "maven", "pypi", "golang", "cargo", "gem"})
_ADVISORY: Final = re.compile(
    r"[A-Za-z][A-Za-z0-9]{1,15}(-[A-Za-z0-9.:_]{1,64}){1,4}"
)
_PART: Final = re.compile(r"[A-Za-z0-9@][A-Za-z0-9._~@-]{0,213}")
_VERSION: Final = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_!~-]{0,127}")
_GO_PATH: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/-]{0,383}")
_TEXT_LIMIT: Final = 500
_ID_LIMIT: Final = 500
_OPENVEX_CONTEXT: Final = "https://openvex.dev/ns"


class VexError(ValueError):
    """The VEX file cannot be read. The message never repeats its text."""


@dataclasses.dataclass
class _Counts:
    """What a parse left out."""

    refused: int = 0
    unmatched: int = 0


def kind(document: object) -> str | None:
    """Which VEX format a decoded JSON document is, if any.

    Args:
        document: The decoded JSON.

    Returns:
        `openvex` (its `@context` is on openvex.dev), `csaf_vex` (its
        `document.category` is `csaf_vex`), or None.
    """
    if not isinstance(document, dict):
        return None
    context = document.get("@context")
    if isinstance(context, str) and context.startswith(_OPENVEX_CONTEXT):
        return "openvex"
    header = document.get("document")
    if isinstance(header, dict) and header.get("category") == "csaf_vex":
        return "csaf_vex"
    return None


def load(data: bytes) -> Any:
    """Decodes a VEX file strictly.

    Args:
        data: The file, at most `MAX_BYTES`.

    Returns:
        The decoded JSON.

    Raises:
        VexError: Too large, not UTF-8, not JSON, nested too deeply, or an
            object names a key twice.
    """
    if len(data) > MAX_BYTES:
        raise VexError(f"the file is larger than {MAX_BYTES} bytes")
    try:
        return json.loads(
            data.decode("utf-8-sig"),
            parse_constant=_no_constant,
            object_pairs_hook=_unique,
        )
    except UnicodeDecodeError as error:
        raise VexError("the file is not valid UTF-8") from error
    except RecursionError as error:
        raise VexError("the file is nested too deeply") from error
    except ValueError as error:
        raise VexError(_message(error, "the file is not valid JSON")) from error


def parse(data: bytes) -> records.UserVexFile:
    """Reads an OpenVEX or CSAF VEX file.

    Args:
        data: The file, at most `MAX_BYTES`.

    Returns:
        The document's ID, author, time and usable statements, with counts
        of what was left out.

    Raises:
        VexError: The file is not a readable OpenVEX or CSAF VEX document,
            or holds more than `MAX_STATEMENTS` statements.
    """
    document = load(data)
    found = kind(document)
    if found == "openvex":
        return _openvex(document)
    if found == "csaf_vex":
        return _csaf(document)
    raise VexError("not an OpenVEX or CSAF VEX document")


def package(purl: object) -> tuple[str, str, str | None] | None:
    """Splits a package URL into what a finding is matched on (V4-D43).

    Args:
        purl: A package URL.

    Returns:
        The type, the name as findings store it, and the version or None;
        None for an unsupported type or an unusable URL.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    if len(purl) > _ID_LIMIT:
        return None
    body = purl[4:].partition("?")[0].partition("#")[0]
    path, at, version_text = body.rpartition("@")
    if not at or "/" in version_text:
        path, version_text = body, ""
    kind_text, _, rest = path.partition("/")
    purl_type = kind_text.lower()
    if purl_type not in _TYPES or not rest:
        return None
    version = urllib.parse.unquote(version_text) or None
    if version is not None and not _VERSION.fullmatch(version):
        return None
    parts = [urllib.parse.unquote(p) for p in rest.strip("/").split("/")]
    name = _name(purl_type, parts)
    return None if name is None else (purl_type, name, version)


def _name(purl_type: str, parts: list[str]) -> str | None:
    """The stored package name for a package URL's path parts."""
    if purl_type == "golang":
        joined = "/".join(parts)
        return joined if _GO_PATH.fullmatch(joined) else None
    if not all(_PART.fullmatch(p) for p in parts):
        return None
    if purl_type == "maven":
        return f"{parts[0]}:{parts[1]}" if len(parts) == 2 else None
    if purl_type == "npm":
        if len(parts) == 2 and parts[0].startswith("@"):
            return f"{parts[0]}/{parts[1]}"
        return parts[0] if len(parts) == 1 else None
    if len(parts) != 1:
        return None
    if purl_type == "pypi":
        return re.sub(r"[-_.]+", "-", parts[0]).lower()
    return parts[0]


def _openvex(document: Mapping[str, Any]) -> records.UserVexFile:
    """Reads an OpenVEX document (v0.0.1 to v0.2.0)."""
    document_id = _identifier(document.get("@id"), "@id")
    issued = _time(document.get("last_updated") or document.get("timestamp"))
    if issued is None:
        raise VexError("the document has no usable timestamp")
    author = _text(document.get("author")) or "unknown author"
    items = document.get("statements")
    if not isinstance(items, list):
        raise VexError("the document has no statement list")
    counts = _Counts()
    statements: list[records.UserVexStatement] = []
    for item in items:
        if not isinstance(item, dict):
            raise VexError("a statement is not an object")
        statements.extend(_openvex_statement(item, issued, counts))
        _check_size(statements)
    return records.UserVexFile(
        "openvex",
        document_id,
        author,
        issued,
        tuple(statements),
        counts.refused,
        counts.unmatched,
    )


def _openvex_statement(
    item: Mapping[str, Any], issued: datetime.datetime, counts: _Counts
) -> Iterator[records.UserVexStatement]:
    """The statements one OpenVEX statement makes, one per advisory and
    package."""
    status = item.get("status")
    if status not in _STATUSES:
        raise VexError("a statement has no known status")
    advisories = _openvex_advisories(item.get("vulnerability"))
    when = _time(item.get("timestamp")) or issued
    justification = item.get("justification")
    if justification is not None and justification not in _JUSTIFICATIONS:
        raise VexError("a statement has an unknown justification")
    impact = _text(item.get("impact_statement"))
    if status == "not_affected" and justification is None and impact is None:
        counts.refused += 1
        return
    products = item.get("products")
    if not isinstance(products, list) or not products:
        raise VexError("a statement names no product")
    for product in products:
        for purl in _openvex_purls(product):
            found = package(purl)
            if found is None:
                counts.unmatched += 1
                continue
            for advisory in advisories:
                yield records.UserVexStatement(
                    advisory, *found, status, justification, impact, when
                )


def _openvex_advisories(vulnerability: object) -> tuple[str, ...]:
    """An OpenVEX statement's advisory and its aliases, upper case."""
    if isinstance(vulnerability, str):  # v0.0.1 names it directly.
        names: list[object] = [vulnerability]
    elif isinstance(vulnerability, dict):
        aliases = vulnerability.get("aliases", [])
        if not isinstance(aliases, list):
            raise VexError("a vulnerability's aliases are not a list")
        names = [vulnerability.get("name"), *aliases]
    else:
        raise VexError("a statement names no vulnerability")
    found = tuple(dict.fromkeys(_advisory(n) for n in names))
    if not found:
        raise VexError("a statement names no vulnerability")
    return found


def _openvex_purls(product: object) -> Iterator[object]:
    """A product's package URLs: its own, its identifiers' and its
    subcomponents' (V4-D43: subcomponents count)."""
    if isinstance(product, str):  # v0.0.1 lists IDs directly.
        yield product
        return
    if not isinstance(product, dict):
        raise VexError("a product is not an object")
    yield product.get("@id")
    identifiers = product.get("identifiers")
    if isinstance(identifiers, dict) and "purl" in identifiers:
        yield identifiers["purl"]
    subcomponents = product.get("subcomponents", [])
    if not isinstance(subcomponents, list):
        raise VexError("a product's subcomponents are not a list")
    for sub in subcomponents:
        if isinstance(sub, dict):
            yield sub.get("@id")
            ids = sub.get("identifiers")
            if isinstance(ids, dict) and "purl" in ids:
                yield ids["purl"]
        else:
            yield sub


def _csaf(document: Mapping[str, Any]) -> records.UserVexFile:
    """Reads a CSAF 2.0 VEX document."""
    header = document["document"]
    tracking = header.get("tracking")
    if not isinstance(tracking, dict):
        raise VexError("the document has no tracking section")
    document_id = _identifier(tracking.get("id"), "tracking.id")
    issued = _time(tracking.get("current_release_date"))
    if issued is None:
        raise VexError("the document has no usable release date")
    publisher = header.get("publisher")
    author = (
        _text(publisher.get("name")) if isinstance(publisher, dict) else None
    ) or "unknown publisher"
    purls = _csaf_products(document.get("product_tree"))
    items = document.get("vulnerabilities")
    if not isinstance(items, list):
        raise VexError("the document has no vulnerability list")
    counts = _Counts()
    statements: list[records.UserVexStatement] = []
    for item in items:
        if not isinstance(item, dict):
            raise VexError("a vulnerability is not an object")
        statements.extend(_csaf_vulnerability(item, purls, issued, counts))
        _check_size(statements)
    return records.UserVexFile(
        "csaf_vex",
        document_id,
        author,
        issued,
        tuple(statements),
        counts.refused,
        counts.unmatched,
    )


def _csaf_products(tree: object) -> dict[str, object]:
    """Product ID to package URL, from branches, full product names and
    relationships (a relationship's product is its component)."""
    found: dict[str, object] = {}
    if not isinstance(tree, dict):
        return found
    stack: list[object] = [tree]
    seen = 0
    while stack:
        node = stack.pop()
        seen += 1
        if seen > MAX_STATEMENTS:
            raise VexError("the product tree is too large")
        if not isinstance(node, dict):
            continue
        for named in [node.get("product"), *_list(node, "full_product_names")]:
            if isinstance(named, dict):
                helper = named.get("product_identification_helper")
                pid = named.get("product_id")
                if isinstance(pid, str) and isinstance(helper, dict):
                    found[pid] = helper.get("purl")
        stack.extend(_list(node, "branches"))
    for relation in _list(tree, "relationships"):
        if not isinstance(relation, dict):
            continue
        named = relation.get("full_product_name")
        component = relation.get("product_reference")
        if isinstance(named, dict) and isinstance(component, str):
            pid = named.get("product_id")
            if isinstance(pid, str) and component in found:
                found[pid] = found[component]
    return found


def _csaf_vulnerability(
    item: Mapping[str, Any],
    purls: Mapping[str, object],
    issued: datetime.datetime,
    counts: _Counts,
) -> Iterator[records.UserVexStatement]:
    """The statements one CSAF vulnerability makes."""
    names: list[object] = [item.get("cve")]
    names.extend(
        entry.get("text")
        for entry in _list(item, "ids")
        if isinstance(entry, dict)
    )
    advisories = tuple(
        dict.fromkeys(_advisory(n) for n in names if n is not None)
    )
    if not advisories:
        raise VexError("a vulnerability names no advisory")
    flags = _labels(_list(item, "flags"), "label")
    impacts = _labels(
        [t for t in _list(item, "threats") if _is_impact(t)], "details"
    )
    status_lists = item.get("product_status", {})
    if not isinstance(status_lists, dict):
        raise VexError("a product status is not an object")
    for group, product_ids in status_lists.items():
        status = _CSAF_STATUSES.get(group)
        if status is None or not isinstance(product_ids, list):
            continue
        for pid in product_ids:
            justification = flags.get(pid) if status == "not_affected" else None
            if (
                justification is not None
                and justification not in _JUSTIFICATIONS
            ):
                justification = None
            impact = (
                _text(impacts.get(pid)) if status == "not_affected" else None
            )
            if status == "not_affected" and not (justification or impact):
                counts.refused += 1
                continue
            found = package(purls.get(pid)) if isinstance(pid, str) else None
            if found is None:
                counts.unmatched += 1
                continue
            for advisory in advisories:
                yield records.UserVexStatement(
                    advisory, *found, status, justification, impact, issued
                )


def _is_impact(threat: object) -> bool:
    """Whether a CSAF threat is an impact statement."""
    return isinstance(threat, dict) and threat.get("category") == "impact"


def _labels(groups: list[object], field: str) -> dict[object, object]:
    """Product ID to a CSAF flag's label or a threat's details."""
    found: dict[object, object] = {}
    for group in groups:
        if isinstance(group, dict):
            for pid in _list(group, "product_ids"):
                found.setdefault(pid, group.get(field))
    return found


def _list(node: Mapping[str, Any], key: str) -> list[object]:
    """A list member of an object; an absent one is empty."""
    value = node.get(key, [])
    if not isinstance(value, list):
        raise VexError(f"`{key}` is not a list")
    return value


def _advisory(value: object) -> str:
    """An advisory ID, upper case."""
    if not isinstance(value, str) or not _ADVISORY.fullmatch(value.strip()):
        raise VexError("an advisory ID is not usable")
    return value.strip().upper()


def _identifier(value: object, field: str) -> str:
    """A document ID: printable, at most 500 characters."""
    text = _text(value)
    if text is None or len(text) > _ID_LIMIT:
        raise VexError(f"the document has no usable `{field}`")
    return text


def _text(value: object) -> str | None:
    """Printable text, cut to 500 characters, or None."""
    if not isinstance(value, str):
        return None
    text = "".join(ch if ch.isprintable() else " " for ch in value).strip()
    return text[:_TEXT_LIMIT] or None


def _time(value: object) -> datetime.datetime | None:
    """An ISO 8601 time with a zone, as UTC; None when unusable."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(datetime.UTC)


def _check_size(statements: list[records.UserVexStatement]) -> None:
    """Refuses a file with too many statements."""
    if len(statements) > MAX_STATEMENTS:
        raise VexError(f"the file holds more than {MAX_STATEMENTS} statements")


def _no_constant(_: str) -> Any:
    """Refuses `NaN` and `Infinity`."""
    raise ValueError("not a JSON number")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """An object, unless it names a key twice."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("repeated key")
    return found


def _message(error: ValueError, default: str) -> str:
    """The safe message for a decode error."""
    if str(error) == "repeated key":
        return "an object in the file names a key twice"
    return default
