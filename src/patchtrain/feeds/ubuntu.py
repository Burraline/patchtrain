"""Ubuntu CVE OVAL data, one file per release (V2B-D24).

Canonical publishes, for each release, every CVE it tracks as OVAL
definitions at a fixed address, the same for every user, so the request
names nothing of the user's. Read on 2026-12-05 for 22.04 "jammy":
`com.ubuntu.jammy.cve.oval.xml.bz2`, 14.1 MB packed and 381 MB of XML,
44,154 CVE definitions and 2.45 million elements. The licence is CC BY-SA
4.0 (`https://security-metadata.canonical.com/oval/LICENSE`).

Each CVE definition lists criteria. A package criterion points at a
`dpkginfo_test`, whose object names the source package's **binary** names
through a `constant_variable` (`libssl3`, `openssl`), and whose optional
state says "the binary version is less than X": X is the fix. A test with no
state means "might be affected and may need fixing". The criterion's own
comment names the pocket: `jammy`, or `esm-apps/jammy` or `esm-infra/jammy`,
whose fixes come only with Ubuntu Pro. Kernel criteria check the running
kernel instead (`uname` and variable tests); they are counted and not read.
OVAL never says "not affected": a package it does not list has no
statement.

The file is untrusted. It is unpacked in bounded pieces and parsed with
`defusedxml` (no DTD, entity or external reference); the unpacked size, the
number of elements, the elements of one definition or variable, and the
definitions and criteria are capped; every ID must belong to the release
asked for, so a swapped file is refused rather than stored under the wrong
name; names, versions and CVE IDs must match strict patterns; and no message
repeats the file. A few unusable package criteria are counted and skipped;
10 or more and over 1% refuse the file, and so does a file with fewer than
`MIN_DEFINITIONS` CVE definitions.
"""

import bz2
import dataclasses
import gzip
import io
import json
import re
from collections.abc import Collection, Iterator, Mapping
from typing import Final

# Types and ParseError only; parsing goes through defusedxml.
from xml.etree import ElementTree  # nosec B405

from defusedxml import ElementTree as safe_et
from defusedxml import common as safe_common

from patchtrain.domain import enums
from patchtrain.domain import identity
from patchtrain.feeds import errors


@dataclasses.dataclass(frozen=True)
class Release:
    """One Ubuntu release the OVAL data is read for.

    Attributes:
        version: The release as `/etc/os-release` writes it (`22.04`).
        codename: Canonical's name for it (`jammy`).
    """

    version: str
    codename: str

    @property
    def url(self) -> str:
        """The address of the release's CVE OVAL file."""
        return (
            "https://security-metadata.canonical.com/oval/"
            f"com.ubuntu.{self.codename}.cve.oval.xml.bz2"
        )


RELEASES: Final = {
    enums.FeedName.UBUNTU_FOCAL: Release("20.04", "focal"),
    enums.FeedName.UBUNTU_JAMMY: Release("22.04", "jammy"),
    enums.FeedName.UBUNTU_NOBLE: Release("24.04", "noble"),
}
"""The releases read, one feed each (owner, 2026-12-05: each release is added
on its own). A release not listed is not covered. 20.04 was added for
V4-D71 (2026-12-23): its file was 9.7 MB packed on that day."""
FEEDS: Final = tuple(RELEASES)
BY_VERSION: Final = {
    release.version: feed for feed, release in RELEASES.items()
}

MAX_DOWNLOAD_BYTES: Final = 64 * 1024 * 1024
MAX_UNPACKED_BYTES: Final = 1536 * 1024 * 1024
MAX_ELEMENTS: Final = 10_000_000
MAX_ITEM_ELEMENTS: Final = 5_000
MAX_QUIET_BYTES: Final = 1024 * 1024
MAX_DEFINITIONS: Final = 200_000
MAX_PACKAGE_CRITERIA: Final = 400_000
MIN_DEFINITIONS: Final = 5_000
MIN_REFUSED_ALLOWED: Final = 10
MAX_REFUSED_FRACTION: Final = 0.01
"""The real jammy file of 2026-12-05: 14.1 MB packed, 381 MB unpacked,
2.45 million elements, 44,154 CVE definitions, 36,326 package criteria, at
most 170 elements in one definition and 545 values in one variable. The caps
are about four times those or more, and `MAX_ITEM_ELEMENTS` keeps one
hostile definition from holding millions of elements in memory. The floor
is about a ninth of the real count: a file below it is not the release's
whole data. `MAX_QUIET_BYTES` caps the bytes read between two XML events,
so one huge text node cannot be held whole (the real files' longest stretch
is 64 KiB; one text node of 300 MB reached a 388 MB peak before the cap)."""

_NS = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
_LINUX = "{http://oval.mitre.org/XMLSchema/oval-definitions-5#linux}"
_UNIX = "{http://oval.mitre.org/XMLSchema/oval-definitions-5#unix}"
_IND = "{http://oval.mitre.org/XMLSchema/oval-definitions-5#independent}"
_SECTIONS: Final = frozenset(
    {"definitions", "tests", "objects", "states", "variables"}
)
_BINARY = re.compile(r"[a-z0-9][a-z0-9+.-]{0,99}")
_VERSION = re.compile(r"[A-Za-z0-9.+~:-]{1,128}")
_ID_TAIL = re.compile(r":(?:def|tst|obj|ste|var):[0-9]{1,24}")
_CRITERION = re.compile(
    r"(?P<source>[a-z0-9][a-z0-9+.-]{0,99}) source package in"
    r" (?P<pocket>(?:esm-(?:apps|infra)/)?(?P<codename>[a-z]{3,20})),"
    r" (?:is affected and has been fixed \(note: '[^']{1,128}'\)"
    r"|might be affected and may need fixing)\."
)
_CHUNK = 1024 * 1024
_NEGATED: Final = frozenset({"true", "1"})
"""The values of `negate` that mean true: XML Schema reads `1` as a boolean."""
_RUNNING = re.compile(r"Is kernel '([a-z0-9][a-z0-9+.-]{0,99})' running\?")
_KERNEL_FIX = re.compile(
    r"'[a-z0-9][a-z0-9+.-]{0,99}' kernel in [a-z]{3,20} was vulnerable but"
    r" has been fixed \(note: '[^']{1,128}'\)\."
)
_UNAME = re.compile(
    r"(\d{1,3})\\\.(\d{1,3})\\\.(\d{1,3})\\-\\d\+\(([^()]{1,400})\)"
)
_UNAME_FLAVOUR = re.compile(r"\\-[a-z0-9]+(?:\\-[a-z0-9]+)*")
_ABI_FIX = re.compile(r"0:(\d{1,3}\.\d{1,3}\.\d{1,3}-\d{1,6})")
_ABI_CAPTURE = r"^([\d|\.]+-\d+)[-|\w]+$"
_KERNEL_PARTS: Final = (
    "image",
    "image-unsigned",
    "modules",
    "modules-extra",
    "modules-iwlwifi",
    "headers",
    "tools",
    "cloud-tools",
    "buildinfo",
)
"""The kernel binaries a name is read for (V2B-D24 (i)); any other prefix is
an unlisted package."""
_KERNEL_ALTERNATIVES: Final = "|".join(_KERNEL_PARTS)
_KERNEL_NAME = re.compile(
    rf"linux-(?:{_KERNEL_ALTERNATIVES})-"
    r"(\d{1,3}\.\d{1,3}\.\d{1,3})-(\d{1,6})-([a-z0-9]+(?:-[a-z0-9]+)*)"
)


RISCV: Final = "riscv64"
"""The one architecture whose kernels share a series and flavour with
another source's (`linux` and `linux-riscv` are both `5.15.0` `generic`), so
its statements are kept under their own key (V2B-D24 (i))."""


def kernel_key(binary: str, arch: str = "") -> tuple[str, str] | None:
    """Reads a kernel binary's name (V2B-D24 (i)).

    The data checks the running kernel's flavour and ABI, so an installed
    kernel package is judged by what its name says, not by its version.

    Args:
        binary: A binary package name, such as `linux-image-5.15.0-52-generic`.
        arch: The package's architecture; `riscv64` reads the RISC-V
            kernels' statements, any other the rest.

    Returns:
        The key the statements of that kernel are held under (`statements`)
        and the name's version, `5.15.0-52` (series and ABI), to compare
        with the fix; None when the name is not a kernel binary with a
        flavour (`linux-libc-dev`, `linux-headers-5.15.0-52`).
    """
    found = _KERNEL_NAME.fullmatch(binary)
    if found is None:
        return None
    series, abi, flavour = found.groups()
    suffix = f":{RISCV}" if arch == RISCV else ""
    return f"linux:{series}:{flavour}{suffix}", f"{series}-{abi}"


@dataclasses.dataclass(frozen=True)
class Statement:
    """What one package criterion says about one binary and CVE.

    Attributes:
        fixed_version: The fixed binary version, or None for "might be
            affected and may need fixing".
        pocket: `jammy`, or `esm-apps/jammy` / `esm-infra/jammy`, whose fix
            comes only with Ubuntu Pro.
    """

    fixed_version: str | None
    pocket: str

    @property
    def needs_pro(self) -> bool:
        """True when the fix is published only in an ESM pocket."""
        return self.pocket.startswith("esm-")


@dataclasses.dataclass(frozen=True)
class Summary:
    """What a check of a whole file found.

    Attributes:
        definitions: CVE definitions read.
        cves: Distinct CVEs with at least one package criterion.
        package_criteria: Package criteria read.
        refused: Package criteria that could not be read and were skipped.
        other_criteria: Criteria that are neither a package criterion nor
            a kernel branch, not read.
        kernel_criteria: Running-kernel and kernel-version criteria read as
            kernel branches (V2B-D24 (i)).
    """

    definitions: int
    cves: int
    package_criteria: int
    refused: int
    other_criteria: int
    kernel_criteria: int = 0


@dataclasses.dataclass(frozen=True)
class UbuntuOval:
    """One release's statements about the fleet's binaries, for Stage 1.

    Attributes:
        feed: The release's feed (`ubuntu_jammy`).
    """

    feed: enums.FeedName
    _index: Mapping[tuple[str, str], tuple[Statement, ...]] = dataclasses.field(
        default_factory=dict, repr=False, compare=False
    )

    def statements(self, binary: str, cve_id: str) -> tuple[Statement, ...]:
        """Returns what the release says about one binary and CVE.

        Args:
            binary: The binary package name, as `dpkg` writes it.
            cve_id: The CVE, upper case.

        Returns:
            Every statement, in file order. Empty when the file has none:
            that is not a statement that the package is unaffected.
        """
        return self._index.get((binary, cve_id), ())


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"Ubuntu OVAL: {message}")


class _Unpacked:
    """A readable stream of a bzip2 file's bytes, failing past the limit."""

    def __init__(self, data: bytes) -> None:
        self._decompressor = bz2.BZ2Decompressor()
        self._pending = data
        self._total = 0
        self._quiet = 0

    def event(self) -> None:
        """Notes that the parser produced an event (resets the quiet count)."""
        self._quiet = 0

    def read(self, size: int = _CHUNK) -> bytes:
        """Returns up to `size` unpacked bytes, or b"" at the end.

        Args:
            size: The most to return.

        Returns:
            The next bytes.

        Raises:
            FeedFormatError: The file is too large when unpacked, truncated,
                not bzip2, or has data after its stream.
        """
        decompressor = self._decompressor
        if decompressor.eof:
            return self._end()
        try:
            out = decompressor.decompress(self._pending, max(size, 1))
        except (OSError, ValueError) as error:
            raise _error("the file is not valid bzip2") from error
        self._pending = b""
        self._total += len(out)
        self._quiet += len(out)
        if self._total > MAX_UNPACKED_BYTES:
            raise _error("the file is too large when unpacked")
        if self._quiet > MAX_QUIET_BYTES:
            raise _error("the file has one element with too much text")
        if decompressor.eof and not out:
            return self._end()
        if not out and not decompressor.eof and decompressor.needs_input:
            raise _error("the file is truncated")
        return out

    def _end(self) -> bytes:
        """Ends the stream, refusing bytes after the bzip2 data."""
        if self._decompressor.unused_data:
            raise _error("the file has data after the bzip2 stream")
        return b""


def _events(data: bytes) -> Iterator[tuple[str, ElementTree.Element]]:
    source = _Unpacked(data)
    try:
        for found in safe_et.iterparse(
            source,
            events=("start", "end"),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        ):
            source.event()
            yield found
    except errors.FeedError:
        raise
    except safe_common.DefusedXmlException as error:
        raise _error("the file has an unsafe XML construct") from error
    except ElementTree.ParseError as error:
        raise _error("the file is not well-formed XML") from error


@dataclasses.dataclass
class _Parts:
    """What the sections hold, by ID, until every one has been read."""

    criteria: list[tuple[str, str, str]] = dataclasses.field(
        default_factory=list
    )  # (CVE, test ID, pocket)
    tests: dict[str, tuple[str, str | None]] = dataclasses.field(
        default_factory=dict
    )  # test -> (object, state or None)
    objects: dict[str, str] = dataclasses.field(default_factory=dict)
    states: dict[str, str] = dataclasses.field(default_factory=dict)
    variables: dict[str, tuple[str, ...]] = dataclasses.field(
        default_factory=dict
    )
    definition_ids: set[str] = dataclasses.field(default_factory=set)
    definitions: int = 0
    other_criteria: int = 0
    refused: int = 0
    kernel_criteria: int = 0
    kernel_sources: dict[str, str] = dataclasses.field(default_factory=dict)
    kernel_pairs: dict[tuple[str, str | None], int] = dataclasses.field(
        default_factory=dict
    )  # (running test, version test or None) -> number
    kernel_branches: list[tuple[tuple[str, ...], tuple[int, ...]]] = (
        dataclasses.field(default_factory=list)
    )  # (CVEs, pair numbers) per definition
    uname_tests: dict[str, str] = dataclasses.field(default_factory=dict)
    uname_states: dict[str, tuple[str, tuple[str, ...]] | None] = (
        dataclasses.field(default_factory=dict)
    )  # state -> (series, flavours), None when the pattern is unusable
    version_tests: dict[str, tuple[str, str]] = dataclasses.field(
        default_factory=dict
    )  # test -> (object, state)
    version_states: dict[str, str] = dataclasses.field(default_factory=dict)
    version_objects: dict[str, str] = dataclasses.field(default_factory=dict)
    abi_variables: dict[str, bool] = dataclasses.field(default_factory=dict)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _owned(element: ElementTree.Element, prefix: str) -> str:
    """Returns an element's ID, refusing none or another release's."""
    found = element.get("id", "")
    if not found:
        raise _error("an item has no ID")
    if not (
        found.startswith(prefix) and _ID_TAIL.fullmatch(found[len(prefix) :])
    ):
        raise _error("the file is not for this release")
    return found


def _definition(
    element: ElementTree.Element, prefix: str, codename: str, parts: _Parts
) -> None:
    """Keeps one vulnerability definition's package criteria."""
    identifier = _owned(element, prefix)
    if identifier in parts.definition_ids:
        raise _error("the file repeats an item ID")
    parts.definition_ids.add(identifier)
    if element.get("class") != "vulnerability":
        return
    parts.definitions += 1
    if parts.definitions > MAX_DEFINITIONS:
        raise _error("the file has more definitions than the limit")
    cves = [
        ref.get("ref_id", "")
        for ref in element.iterfind(f"{_NS}metadata/{_NS}reference")
        if ref.get("source") == "CVE"
    ]
    cves = [cve for cve in cves if identity.CVE_ID.fullmatch(cve)]
    used = _kernel_branches(element, cves, parts)
    for criterion in element.iter(f"{_NS}criterion"):
        if id(criterion) in used:
            continue
        found = _CRITERION.fullmatch(criterion.get("comment", ""))
        if found is None:
            parts.other_criteria += 1
            continue
        test = criterion.get("test_ref", "")
        if (
            not cves
            or found.group("codename") != codename
            or criterion.get("negate") in _NEGATED
        ):
            parts.refused += 1
            continue
        for cve in cves:
            parts.criteria.append((cve, test, found.group("pocket")))
        if len(parts.criteria) > MAX_PACKAGE_CRITERIA:
            raise _error("the file has more package criteria than the limit")


def _kernel_branches(
    element: ElementTree.Element, cves: list[str], parts: _Parts
) -> set[int]:
    """Keeps the running-kernel branches of one definition (V2B-D24 (i)).

    A kernel is written as an OR of one branch per flavour. A branch is a
    "Is kernel 'X' running?" criterion, alone (the flavour is affected, no
    fix is listed; alone in an OR, or the only criterion of its group) or
    ANDed with one "kernel in <release> was vulnerable but has been fixed"
    criterion. A branch of any other shape, or a negated criterion, is not
    read, and its criteria count as other criteria.

    Args:
        element: The definition.
        cves: Its usable CVE IDs; with none, nothing is kept.
        parts: Where the branches are kept.

    Returns:
        `id()` of each criterion element read as part of a branch.
    """
    used: set[int] = set()
    numbers: list[int] = []
    for group in element.iter(f"{_NS}criteria"):
        children = [c for c in group if c.tag == f"{_NS}criterion"]
        running = [c for c in children if _is(c, _RUNNING)]
        fixes = [c for c in children if _is(c, _KERNEL_FIX)]
        operator = group.get("operator", "AND")  # OVAL's default
        branches: list[tuple[ElementTree.Element, ...]] = []
        if operator == "AND":
            if len(running) == 1 and len(fixes) == 1 and len(children) == 2:
                branches.append((running[0], fixes[0]))
            elif len(running) == 1 and len(children) == 1:
                branches.append((running[0],))  # The only flavour listed.
        elif operator == "OR":
            branches.extend((c,) for c in running)
        for branch in branches:
            if not cves or any(c.get("negate") in _NEGATED for c in branch):
                continue
            pair = (
                branch[0].get("test_ref", ""),
                branch[1].get("test_ref", "") if len(branch) == 2 else None,
            )
            numbers.append(
                parts.kernel_pairs.setdefault(pair, len(parts.kernel_pairs))
            )
            named = _RUNNING.fullmatch(branch[0].get("comment", ""))
            if named is not None:
                parts.kernel_sources.setdefault(pair[0], named.group(1))
            used.update(id(c) for c in branch)
            parts.kernel_criteria += len(branch)
    if numbers:
        parts.kernel_branches.append((tuple(cves), tuple(numbers)))
    return used


def _is(criterion: ElementTree.Element, pattern: re.Pattern[str]) -> bool:
    """Says whether a criterion's comment is wholly of one kind."""
    return pattern.fullmatch(criterion.get("comment", "")) is not None


def _add[T](store: dict[str, T], item: str, value: T) -> None:
    """Stores one item by ID, refusing a second item with the same ID.

    Args:
        store: Where the items of one kind are kept, by ID.
        item: The item's ID.
        value: What to keep.

    Raises:
        FeedFormatError: The ID is already in `store`.
    """
    if item in store:
        raise _error("the file repeats an item ID")
    store[item] = value


def _keep(
    element: ElementTree.Element, prefix: str, codename: str, parts: _Parts
) -> None:
    """Reads one child of a section."""
    tag = element.tag
    if tag == f"{_NS}definition":
        _definition(element, prefix, codename, parts)
        return
    item = _owned(element, prefix)
    if tag == f"{_LINUX}dpkginfo_test":
        obj = element.find(f"{_LINUX}object")
        state = element.find(f"{_LINUX}state")
        _add(
            parts.tests,
            item,
            (
                obj.get("object_ref", "") if obj is not None else "",
                state.get("state_ref", "") if state is not None else None,
            ),
        )
    elif tag == f"{_LINUX}dpkginfo_object":
        name = element.find(f"{_LINUX}name")
        _add(
            parts.objects,
            item,
            name.get("var_ref", "") if name is not None else "",
        )
    elif tag == f"{_LINUX}dpkginfo_state":
        evr = element.find(f"{_LINUX}evr")
        text = (evr.text or "").strip() if evr is not None else ""
        usable = (
            evr is not None
            and evr.get("datatype") == "debian_evr_string"
            and evr.get("operation") == "less than"
            and _VERSION.fullmatch(text)
        )
        _add(parts.states, item, text if usable else "")
    elif tag == f"{_UNIX}uname_test":
        state = element.find(f"{_UNIX}state")
        _add(
            parts.uname_tests,
            item,
            state.get("state_ref", "") if state is not None else "",
        )
    elif tag == f"{_UNIX}uname_state":
        _add(parts.uname_states, item, _uname_pattern(element))
    elif tag == f"{_IND}variable_test":
        obj = element.find(f"{_IND}object")
        state = element.find(f"{_IND}state")
        _add(
            parts.version_tests,
            item,
            (
                obj.get("object_ref", "") if obj is not None else "",
                state.get("state_ref", "") if state is not None else "",
            ),
        )
    elif tag == f"{_IND}variable_state":
        value = element.find(f"{_IND}value")
        text = (value.text or "").strip() if value is not None else ""
        abi = _ABI_FIX.fullmatch(text)
        less_than = (
            value is not None
            and value.get("datatype") == "debian_evr_string"
            and value.get("operation") == "less than"
        )
        _add(
            parts.version_states,
            item,
            abi.group(1) if less_than and abi else "",
        )
    elif tag == f"{_IND}variable_object":
        ref = element.find(f"{_IND}var_ref")
        _add(
            parts.version_objects,
            item,
            (ref.text or "").strip() if ref is not None else "",
        )
    elif tag == f"{_NS}local_variable":
        _add(parts.abi_variables, item, _is_abi_variable(element))
    elif tag == f"{_NS}constant_variable":
        values = tuple(
            (value.text or "").strip()
            for value in element.iterfind(f"{_NS}value")
        )
        _add(parts.variables, item, values)


def _uname_pattern(
    element: ElementTree.Element,
) -> tuple[str, tuple[str, ...]] | None:
    """Reads a running-kernel state's pattern, `5\\.15\\.0\\-\\d+(\\-aws)`.

    Returns:
        The series (`5.15.0`) and the flavours (`aws`), or None when the
        state is not a pattern match of exactly that shape.
    """
    release = element.find(f"{_UNIX}os_release")
    if release is None or release.get("operation") != "pattern match":
        return None
    found = _UNAME.fullmatch((release.text or "").strip())
    if found is None:
        return None
    alternatives = found.group(4).split("|")
    if not all(_UNAME_FLAVOUR.fullmatch(a) for a in alternatives):
        return None
    flavours = tuple(a.replace("\\-", "-")[1:] for a in alternatives)
    return ".".join(found.groups()[:3]), flavours


def _is_abi_variable(element: ElementTree.Element) -> bool:
    """Says whether a variable is `0:` plus the ABI of the running kernel."""
    capture = element.find(f"{_NS}concat/{_NS}regex_capture")
    literal = element.find(f"{_NS}concat/{_NS}literal_component")
    return (
        element.get("datatype") == "debian_evr_string"
        and capture is not None
        and capture.get("pattern") == _ABI_CAPTURE
        and literal is not None
        and (literal.text or "") == "0:"
    )


def _parts(data: bytes, release: Release) -> _Parts:
    """Reads every section, one top-level item at a time."""
    prefix = f"oval:com.ubuntu.{release.codename}"
    parts = _Parts()
    stack: list[ElementTree.Element] = []
    elements = item_elements = 0
    for event, element in _events(data):
        if event == "start":
            elements += 1
            if elements > MAX_ELEMENTS:
                raise _error("the file has more elements than the limit")
            if len(stack) == 0 and _local(element.tag) != "oval_definitions":
                raise _error("the file is not OVAL definitions")
            if len(stack) >= 2:
                item_elements += 1
                if item_elements > MAX_ITEM_ELEMENTS:
                    raise _error("an item has more elements than the limit")
            stack.append(element)
            continue
        stack.pop()
        if len(stack) == 2 and _local(stack[1].tag) in _SECTIONS:
            _keep(element, prefix, release.codename, parts)
            item_elements = 0
            stack[1].remove(element)
        elif len(stack) == 1:
            item_elements = 0
            stack[0].remove(element)
    return parts


def _resolve(
    parts: _Parts, test: str
) -> tuple[tuple[str, ...], str | None] | None:
    """Follows a test to its binary names and fixed version.

    Returns:
        The binaries and the fix (None for no fix), or None when any link
        is missing or unusable.
    """
    found = parts.tests.get(test)
    if found is None:
        return None
    obj, state = found
    variable = parts.objects.get(obj)
    binaries = parts.variables.get(variable or "")
    if not binaries or not all(_BINARY.fullmatch(b) for b in binaries):
        return None
    if state is None:
        return binaries, None
    fix = parts.states.get(state)
    return (binaries, fix) if fix else None


def _statements(
    data: bytes, release: Release
) -> tuple[Iterator[tuple[str, str, Statement]], _Parts]:
    """Reads the file and yields (binary, CVE, statement) for each binary."""
    parts = _parts(data, release)
    resolved: dict[str, tuple[tuple[str, ...], str | None] | None] = {}

    def generate() -> Iterator[tuple[str, str, Statement]]:
        for cve, test, pocket in parts.criteria:
            if test not in resolved:
                resolved[test] = _resolve(parts, test)
            link = resolved[test]
            if link is None:
                parts.refused += 1
                continue
            binaries, fix = link
            statement = Statement(fix, pocket)
            for binary in binaries:
                yield binary, cve, statement

    return generate(), parts


@dataclasses.dataclass(frozen=True)
class _KernelFix:
    """The fix of one kernel branch.

    Attributes:
        abi: The ABI the running kernel must reach (`5.15.0-53`), or None
            for a branch with no version test (no fix is listed).
    """

    abi: str | None


def _kernel_fix(parts: _Parts, test: str | None) -> _KernelFix | None:
    """Follows a kernel version test to the ABI it compares against.

    Args:
        parts: What the sections held.
        test: The branch's version test, or None for a branch without one.

    Returns:
        The fix, or None when any link is missing or is not the running
        kernel's ABI, so the branch is not read.
    """
    if test is None:
        return _KernelFix(None)
    found = parts.version_tests.get(test)
    if found is None:
        return None
    obj, state = found
    if not parts.abi_variables.get(parts.version_objects.get(obj, ""), False):
        return None
    abi = parts.version_states.get(state)
    return _KernelFix(abi) if abi else None


def _kernel_statements(
    parts: _Parts, release: Release, wanted: Collection[str] | None
) -> Iterator[tuple[str, str, Statement]]:
    """Yields (kernel key, CVE, statement) of the wanted kernel keys.

    A branch whose running-kernel state, version test or variable cannot
    be read is skipped, so its flavour reads as not listed. With `wanted`
    None, every kernel key is yielded (for the extract).
    """
    hits: dict[int, list[tuple[str, str | None]]] = {}
    for (running, version), number in parts.kernel_pairs.items():
        state = parts.uname_states.get(parts.uname_tests.get(running, ""))
        fix = _kernel_fix(parts, version)
        if state is None or fix is None:
            continue
        series, flavours = state
        source = parts.kernel_sources.get(running, "")
        suffix = f":{RISCV}" if "riscv" in source.split("-") else ""
        keys = [f"linux:{series}:{flavour}{suffix}" for flavour in flavours]
        hits[number] = [
            (key, fix.abi) for key in keys if wanted is None or key in wanted
        ]
    for cves, numbers in parts.kernel_branches:
        for number in numbers:
            for key, abi in hits.get(number, ()):
                for cve in cves:
                    yield key, cve, Statement(abi, release.codename)


def _check(parts: _Parts, release: Release, cves: Collection[str]) -> Summary:
    """Applies the whole-file rules after every statement was read."""
    criteria = len(parts.criteria)
    if parts.definitions == 0:
        raise _error("the file holds no CVE definitions")
    if (
        parts.refused >= MIN_REFUSED_ALLOWED
        and parts.refused > (criteria + parts.refused) * MAX_REFUSED_FRACTION
    ):
        raise _error("too many package criteria in the file cannot be read")
    if parts.definitions < MIN_DEFINITIONS:
        raise _error(
            f"the file has too few definitions to be the whole of"
            f" {release.codename}"
        )
    return Summary(
        parts.definitions,
        len(cves),
        criteria,
        parts.refused,
        parts.other_criteria,
        parts.kernel_criteria,
    )


def validate(data: bytes, feed: enums.FeedName) -> Summary:
    """Checks a downloaded or stored file without keeping its statements.

    Args:
        data: The packed file.
        feed: The release it must be (`ubuntu_jammy`).

    Returns:
        What was found.

    Raises:
        FeedFormatError: The file is not bzip2 or safe XML, is not OVAL
            definitions, is for another release, breaks a limit, holds no
            CVE definition or fewer than `MIN_DEFINITIONS`, or too many
            package criteria cannot be read (at least 10 and over 1%).
    """
    release = RELEASES[feed]
    statements, parts = _statements(data, release)
    cves = {cve for _, cve, _ in statements}
    return _check(parts, release, cves)


def _wanted_kernels(binaries: Collection[str]) -> set[str]:
    """Returns the kernel keys of the kernel binaries among `binaries`."""
    return {
        found[0]
        for name in binaries
        for arch in ("", RISCV)
        if (found := kernel_key(name, arch)) is not None
    }


def _collect(
    data: bytes,
    release: Release,
    binaries: Collection[str] | None,
    kernels: Collection[str] | None,
) -> dict[tuple[str, str], list[Statement]]:
    """Reads the file and keeps the statements about the given names.

    Args:
        data: The stored file.
        release: Its release.
        binaries: The binary names to keep, or None for every binary.
        kernels: The kernel keys to keep, or None for every kernel key.

    Returns:
        The statements by (binary or kernel key, CVE), in file order and
        without repeats.

    Raises:
        FeedFormatError: The file breaks a rule (see `validate`).
    """
    kept: dict[tuple[str, str], list[Statement]] = {}
    cves: set[str] = set()
    statements, parts = _statements(data, release)
    for binary, cve, statement in statements:
        cves.add(cve)
        if binaries is None or binary in binaries:
            held = kept.setdefault((binary, cve), [])
            if statement not in held:
                held.append(statement)
    if kernels is None or kernels:
        for key, cve, statement in _kernel_statements(parts, release, kernels):
            held = kept.setdefault((key, cve), [])
            if statement not in held:
                held.append(statement)
    _check(parts, release, cves)
    return kept


def index(
    data: bytes, feed: enums.FeedName, binaries: Collection[str]
) -> UbuntuOval:
    """Keeps the statements about the named binaries, for Stage 1.

    Args:
        data: The stored file.
        feed: Its release.
        binaries: The binary package names to keep. The caller holds them;
            nothing is sent anywhere. A kernel binary (`kernel_key`) also
            keeps the kernel statements of its series and flavour.

    Returns:
        The statements about each named binary, by CVE, and about each
        kernel key (`kernel_key`).

    Raises:
        FeedFormatError: The file breaks a rule (see `validate`).
    """
    wanted = frozenset(binaries)
    kept = _collect(data, RELEASES[feed], wanted, _wanted_kernels(wanted))
    return UbuntuOval(feed, {key: tuple(value) for key, value in kept.items()})


# The extract: every statement of one stored file, so `evaluate`
# reads a small file instead of parsing the whole OVAL file each run. It is
# derived from a file that passed every check; the original is kept.
EXTRACT_FORMAT: Final = 2
"""2 (2026-12-22): one JSON line per name, read as a stream so
only the asked names are parsed; 1 was one JSON object, parsed whole."""
MAX_EXTRACT_BYTES: Final = 512 * 1024 * 1024  # Unpacked JSON.
_POCKET = re.compile(r"(?:esm-(?:apps|infra)/)?[a-z]{1,20}")
_KEY = re.compile(
    r"[a-z0-9][a-z0-9+.-]{0,99}"
    r"|linux:[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[a-z0-9-]{1,64}"
    rf"(?::{RISCV})?"
)


def extract(data: bytes, feed: enums.FeedName) -> bytes:
    """Builds the extract of a stored file: all its statements, packed.

    Args:
        data: The stored file, as `index` reads it.
        feed: Its release.

    Returns:
        Gzipped JSON lines: a first line with the format and the feed, then
        one `[key, entries]` line for each binary or kernel key, sorted by
        key, with its CVEs and their statements, so the same file always
        gives the same bytes. A reader parses only the lines of the names
        it needs.

    Raises:
        FeedFormatError: The file breaks a rule (see `validate`).
    """
    kept = _collect(data, RELEASES[feed], None, None)
    names: dict[str, list[object]] = {}
    for (key, cve), statements in sorted(kept.items()):
        names.setdefault(key, []).append(
            [cve, [[s.fixed_version, s.pocket] for s in statements]]
        )
    header = {"format": EXTRACT_FORMAT, "feed": feed.value}
    lines = [json.dumps(header, separators=(",", ":"), sort_keys=True)]
    lines.extend(
        json.dumps([key, names[key]], separators=(",", ":"))
        for key in sorted(names)
    )
    return gzip.compress(("\n".join(lines) + "\n").encode(), mtime=0)


def _extract_lines(
    data: bytes, feed: enums.FeedName, wanted: Collection[str]
) -> Iterator[tuple[str, object]]:
    """Unpacks an extract line by line and yields the wanted names' entries.

    Only a wanted line is parsed as JSON; every other line is checked for
    its key and order only, so memory stays near one line.

    Args:
        data: The extract.
        feed: Its release.
        wanted: The keys to yield.

    Yields:
        Each wanted key with its raw entries, in key order.

    Raises:
        FeedFormatError: It is not a bounded gzip of this format's lines
            for this feed, or its keys are not unique and sorted.
    """
    left = MAX_EXTRACT_BYTES
    previous = ""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as packed:
            header = packed.readline(left + 1)
            left -= len(header)
            if left < 0:
                raise _error("the extract is larger than the limit")
            try:
                head = json.loads(header)
            except ValueError as error:
                raise _error("the extract is not valid packed JSON") from error
            if (
                not isinstance(head, dict)
                or head.get("format") != EXTRACT_FORMAT
                or head.get("feed") != feed.value
            ):
                raise _error("the extract is not of this format and release")
            while line := packed.readline(left + 1):
                left -= len(line)
                if left < 0:
                    raise _error("the extract is larger than the limit")
                end = line.find(b'"', 2)
                if not line.startswith(b'["') or end < 0:
                    raise _error("an extract entry is malformed")
                key = line[2:end].decode("ascii", "replace")
                if not _KEY.fullmatch(key) or key <= previous:
                    raise _error("an extract entry is malformed")
                previous = key
                if key not in wanted:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError as error:
                    raise _error("an extract entry is malformed") from error
                if not isinstance(entry, list) or len(entry) != 2:
                    raise _error("an extract entry is malformed")
                yield key, entry[1]
    except (OSError, EOFError) as error:
        raise _error("the extract is not valid packed JSON") from error


def _extract_statements(raw: object) -> tuple[Statement, ...]:
    """Reads one entry's statements, refusing anything unexpected."""
    if not isinstance(raw, list) or not raw:
        raise _error("an extract entry has no statements")
    statements = []
    for item in raw:
        if not isinstance(item, list) or len(item) != 2:
            raise _error("an extract statement is malformed")
        fixed, pocket = item
        if fixed is not None and not (
            isinstance(fixed, str) and _VERSION.fullmatch(fixed)
        ):
            raise _error("an extract statement has an unusable version")
        if not isinstance(pocket, str) or not _POCKET.fullmatch(pocket):
            raise _error("an extract statement has an unusable pocket")
        statements.append(Statement(fixed, pocket))
    return tuple(statements)


def from_extract(
    data: bytes, feed: enums.FeedName, binaries: Collection[str]
) -> UbuntuOval:
    """Reads the statements about the named binaries from an extract.

    Gives exactly what `index` gives for the same file and names. The
    extract's own hash is checked by the caller against the stored row.

    Args:
        data: The extract, as `extract` built it.
        feed: Its release.
        binaries: The binary package names to keep, as for `index`.

    Returns:
        The statements about each named binary and its kernel keys.

    Raises:
        FeedFormatError: The extract is malformed.
    """
    wanted = set(binaries) | _wanted_kernels(binaries)
    kept: dict[tuple[str, str], tuple[Statement, ...]] = {}
    for key, entries in _extract_lines(data, feed, wanted):
        if not isinstance(entries, list):
            raise _error("an extract entry is malformed")
        for entry in entries:
            if not isinstance(entry, list) or len(entry) != 2:
                raise _error("an extract entry is malformed")
            cve, raw = entry
            if not isinstance(cve, str) or not identity.CVE_ID.fullmatch(cve):
                raise _error("an extract entry has an unusable CVE ID")
            kept[(key, cve)] = _extract_statements(raw)
    return UbuntuOval(feed, kept)
