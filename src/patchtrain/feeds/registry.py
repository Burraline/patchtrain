"""Published version lists from npm, PyPI, Maven Central and others.

Spec v0.2b T14. The crates.io index, the Go proxy and the RubyGems versions
API were added to read runtime floors only (V4-D18 to V4-D20).

The upgrade ceiling (design 5.6) needs each package's published versions.
That is the one place this project sends something about the user's findings
to a third party: the **name** of each package, in the URL path of a request
to the registry that publishes it. So it is opt-in (owner, V2B-D6), the
request carries nothing else (no host, image, repository, version, CVE or
scan detail), and decision 0023 records exactly what leaves the machine.

A package name comes from scanner data, so it is validated before it is put
in a URL, per ecosystem, and the host and path shape are fixed here. The
answers are untrusted too: capped in size, read strictly, and only the
version names, deprecation flags and runtime requirements (PyPI
`requires-python`, npm `engines.node`, Rust `rust_version`; upgrade
evidence UE-D1, V4-D18) are kept.

Requests go one at a time, and the caller waits between them (at least one
second per host: npm asks experimental clients for "1 request per second or
less"). Certificates are always verified.
"""

import dataclasses
import json
import re
import urllib.parse
from collections.abc import Callable
from collections.abc import Collection
from collections.abc import Mapping
from typing import Final

from defusedxml import ElementTree as safe_et
from defusedxml import common as safe_common
from packaging import requirements
from packaging import utils as packaging_utils

# Types and ParseError only; parsing goes through defusedxml.
from xml.etree import ElementTree  # nosec B405

from patchtrain.domain import enums
from patchtrain.feeds import errors

MIN_INTERVAL_SECONDS: Final = 1.0
"""The least time between two requests to one host."""
MAX_VERSIONS: Final = 100_000
MAX_PEERS: Final = 64
"""The most `peerDependencies` one npm version may name; a version with more
records none (V4-D14)."""
_MAX_PEER_RANGE: Final = 256
MAX_DEPENDENCIES: Final = 1_000
"""The most `dependencies` one npm version may name; a version with more
records none (ADR 0028)."""
MAX_VERSION_TEXT: Final = 128
MAX_RUNTIME_TEXT: Final = 256
"""The longest runtime requirement kept; a longer one is kept as unreadable."""
MAX_MOD_VERSIONS: Final = 60
"""The most `go.mod` files asked for per Go module: the newest versions
listed (V4-D19 b). Nothing says which version the fleet runs."""
MAX_LINES: Final = 20
"""How many Maven lines have their first release's Java level asked for by
default: the newest ones, whichever the fleet runs (V4-D26)."""
MAX_MAVEN_LINES: Final = 200
"""The most lines `sync-feeds --maven-lines` may ask for."""
MAX_MOD_BYTES: Final = 256 * 1024
MAX_BOM_BYTES: Final = 1024 * 1024
MAX_BOM_RELEASES: Final = 120
BOOT_BOM: Final = "org.springframework.boot:spring-boot-dependencies"
"""The largest `go.mod` read."""
MAX_PARENT_RELEASES: Final = 20
"""How many of a PyPI parent's newest releases have their requirements read
when no installed version of the parent is known (V4-D56)."""
MAX_LINE_RELEASES: Final = 40
"""How many of a PyPI parent's releases have their requirements read from
the start of the installed version's major.minor line (V4-D56, amended by
the owner 2026-12-24). The first release asked for names the line, such as
`3.2.0`, not the installed version; a version with only two parts, or a
date-style one, still shows nearly all of it."""
MAX_PYPI_RELEASE_BYTES: Final = 2 * 1024 * 1024
"""The largest PyPI release document read (it carries the description)."""
PARENT_DROPPED: Final = "~dropped"
"""The key a release read with no requirement on a finding's package is
stored under, so it is told apart from a release not read (V4-D56)."""
_PYPI_VERSION: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,63}")
_PYPI_RELEASE_ACCEPT: Final = "application/json"
MAX_PACKAGES_PER_SYNC: Final = 5_000
"""The most names sent to one registry in one sync."""
MAX_RELOCATIONS_PER_SYNC: Final = 200
"""The most Maven POMs asked for in one sync to read a `<relocation>`
(V4-D49, owner 2026-12-21)."""
MAX_EXCLUDE_BYTES: Final = 256 * 1024
"""The largest exclusion list read."""
MAX_EXCLUDE_RULES: Final = 10_000
"""The most rules in one exclusion list."""
MAX_EXCLUDE_RULE: Final = 256
"""The longest rule in an exclusion list."""

_NPM_NAME = re.compile(
    r"(?:@[A-Za-z0-9~][A-Za-z0-9._~-]{0,213}/)?"
    r"[A-Za-z0-9~][A-Za-z0-9._~-]{0,213}"
)
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?")
_MAVEN_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_CRATE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_GEM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_GO_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._~+-]{0,127}")
_GO_VERSION = re.compile(
    r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z.-]{1,100})?(?:\+[0-9A-Za-z.-]{1,100})?"
)
_GO_DIRECTIVE = re.compile(r"go\s+(\S+)")
_GO_FLOOR = re.compile(
    r"[0-9]{1,6}\.[0-9]{1,6}(?:\.[0-9]{1,6})?(?:(?:alpha|beta|rc)[0-9]{1,6})?"
)
_NPM_ACCEPT: Final = "application/vnd.npm.install-v1+json"
_PYPI_ACCEPT: Final = "application/vnd.pypi.simple.v1+json"
_MAVEN_ACCEPT: Final = "application/xml, text/xml;q=0.9"
_CRATES_ACCEPT: Final = "text/plain"
_GO_ACCEPT: Final = "text/plain"
_GEMS_ACCEPT: Final = "application/json"


@dataclasses.dataclass(frozen=True)
class Registry:
    """One registry and how to ask it.

    Attributes:
        ecosystem: The package ecosystem it publishes.
        feed: The snapshot name.
        host: The one host that is ever contacted.
        accept: The `Accept` header that selects the answer format.
        max_bytes: The largest answer read.
        url: Builds the address for a valid name.
        parse: Reads an answer into a `Published`.
        ceiling: True when the registry's version list feeds the upgrade
            ceiling (V2B-D22). False for a source read for runtime floors
            only (crates.io, the Go proxy; V4-D18 point 5).
        mod_url: For a registry that keeps each version's floor in a file of
            its own (the Go proxy): builds that file's address from a valid
            name and version. None for the others.
        parse_mod: Reads that file into the runtime text.
        fallback_url: Where to look when the version's file is not found
            (Maven: the POM, when there is no Gradle module file); None for
            no fallback.
        parse_fallback: Reads that file into the runtime text.
        mod_by_line: True when the version files are asked for the first
            release of each of the newest lines (Maven, V4-D26 (a)); False
            for the newest versions (Go, V4-D19 b). Either way, whichever
            version the fleet runs.
    """

    ecosystem: enums.PackageEcosystem
    feed: enums.FeedName
    host: str
    accept: str
    max_bytes: int
    url: Callable[[str], str]
    parse: Callable[[bytes], "Published"]
    ceiling: bool = True
    mod_url: Callable[[str, str], str] | None = None
    parse_mod: Callable[[bytes], str] | None = None
    fallback_url: Callable[[str, str], str] | None = None
    parse_fallback: Callable[[bytes], str] | None = None
    mod_by_line: bool = False


@dataclasses.dataclass(frozen=True)
class Published:
    """What a registry says is published for one package.

    Attributes:
        versions: Every published version, without repeats, in the
            registry's own order.
        withdrawn: The versions the registry marks deprecated (npm) or
            yanked (PyPI, when every file of the version is yanked); a
            subset of `versions`. Maven Central has no such mark.
        runtime: For each version that states one, its runtime requirement
            as the registry wrote it (PyPI `requires-python`, npm
            `engines.node`, Rust `rust_version`); an empty string when the
            stated text is not usable. A version without a key states
            none. None when the requirements were not recorded (Maven, or
            a snapshot written before UE-D1).
        peers: For each npm version that states any, its
            `peerDependencies` (package name to range), as the registry
            wrote them (V4-D14). None when they
            were not recorded (other registries, or an older snapshot).
        dependencies: For each npm version, the ranges it gives in
            `dependencies` and `optionalDependencies` (the optional range
            wins, as npm reads them). A snapshot keeps only the names of
            packages with findings (`keep_dependencies`, ADR 0028). None
            when they were not recorded (other registries, or a snapshot
            written before 2026-12-20).
        relocation: For a Maven package with a finding that has no fix,
            the newest release whose POM was read and where that POM says
            the artifact moved (`group:artifact` or `group:artifact@version`;
            an empty string when it says nothing usable); None when no POM
            was read (V4-D49).
    """

    versions: tuple[str, ...]
    withdrawn: frozenset[str]
    runtime: Mapping[str, str] | None = None
    peers: Mapping[str, Mapping[str, str]] | None = None
    dependencies: Mapping[str, Mapping[str, str]] | None = None
    relocation: tuple[str, str] | None = None


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"registry: {message}")


def _version(text: object) -> str | None:
    if (
        not isinstance(text, str)
        or not text
        or len(text) > MAX_VERSION_TEXT
        or not text.isascii()
        or not text.isprintable()
        or any(char.isspace() for char in text)
    ):
        return None
    return text


def _runtime_text(text: object) -> str:
    """Keeps a stated runtime requirement, or marks it unreadable.

    Args:
        text: The value the registry gave.

    Returns:
        The text when it is printable ASCII of at most `MAX_RUNTIME_TEXT`
        characters, else an empty string (stated, but not usable).
    """
    if (
        isinstance(text, str)
        and len(text) <= MAX_RUNTIME_TEXT
        and text.isascii()
        and text.isprintable()
    ):
        return text
    return ""


def _peers(value: object, limit: int = MAX_PEERS) -> dict[str, str] | None:
    """Reads one npm version's `peerDependencies`, strictly.

    Args:
        value: The version's `peerDependencies`.
        limit: The most names it may hold (`MAX_DEPENDENCIES` for
            `dependencies`).

    Returns:
        Package name to range, or None when it is absent, empty, or not an
        object of at most `limit` valid names to short printable
        ranges. Nothing here is refused: a version with unusable peers
        simply states none.
    """
    if not isinstance(value, dict) or not value or len(value) > limit:
        return None
    found = {}
    for name, text in value.items():
        if (
            not isinstance(name, str)
            or not _NPM_NAME.fullmatch(name)
            or not isinstance(text, str)
            or not 0 < len(text) <= _MAX_PEER_RANGE
            or not text.isprintable()
        ):
            return None
        found[name] = text
    return found


def _npm_url(name: str) -> str:
    return "https://registry.npmjs.org/" + name.replace("/", "%2F", 1)


def _parse_npm(data: bytes) -> Published:
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise _error("an npm answer is not JSON") from error
    versions = document.get("versions") if isinstance(document, dict) else None
    if not isinstance(versions, dict) or len(versions) > MAX_VERSIONS:
        raise _error("an npm answer has no usable version list")
    found: list[str] = []
    withdrawn = set()
    runtime: dict[str, str] = {}
    peers: dict[str, dict[str, str]] = {}
    dependencies: dict[str, dict[str, str]] = {}
    for key, value in versions.items():
        text = _version(key)
        if text is None or not isinstance(value, dict):
            raise _error("an npm version is not usable")
        found.append(text)
        if value.get("deprecated"):
            withdrawn.add(text)
        engines = value.get("engines")
        if isinstance(engines, dict) and "node" in engines:
            runtime[text] = _runtime_text(engines["node"])
        elif engines is not None and not isinstance(engines, dict):
            runtime[text] = ""  # An old list or string form: not read.
        stated = _peers(value.get("peerDependencies"))
        if stated is not None:
            peers[text] = stated
        ranges = _dependencies(value)
        if ranges:
            dependencies[text] = ranges
    return Published(
        tuple(found), frozenset(withdrawn), runtime, peers, dependencies
    )


def _dependencies(value: dict[str, object]) -> dict[str, str]:
    """One npm version's dependency ranges (ADR 0028).

    Args:
        value: The version's object in the registry document.

    Returns:
        Package name to range, `optionalDependencies` over `dependencies`;
        a part that `_peers` would not read adds nothing.
    """
    found: dict[str, str] = {}
    for key in ("dependencies", "optionalDependencies"):
        found |= _peers(value.get(key), MAX_DEPENDENCIES) or {}
    return found


def keep_dependencies(
    published: Published, names: Collection[str]
) -> Published:
    """Keeps only the dependency ranges on some names (ADR 0028).

    Args:
        published: A registry answer.
        names: The package names with findings.

    Returns:
        The answer with each version's `dependencies` cut to those names;
        a version left with none is dropped from the mapping.
    """
    if published.dependencies is None:
        return published
    kept = {
        version: {n: r for n, r in ranges.items() if n in names}
        for version, ranges in published.dependencies.items()
    }
    return dataclasses.replace(
        published, dependencies={v: r for v, r in kept.items() if r}
    )


def pypi_key(name: str) -> str:
    """Normalises a PyPI project name as PEP 503 does.

    Args:
        name: A project name.

    Returns:
        Lower case, with every run of `-`, `_` and `.` made one `-`.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def _pypi_url(name: str) -> str:
    return f"https://pypi.org/simple/{pypi_key(name)}/"


def pypi_release_url(name: str, version: str) -> str:
    """Builds the address of one PyPI release's document (V4-D56).

    Args:
        name: A name that passed `is_valid_name`.
        version: A version the registry listed.

    Returns:
        The address; the host is `pypi.org`.

    Raises:
        FeedFormatError: The name or the version is not usable.
    """
    if not is_valid_name(enums.PackageEcosystem.PYPI, name) or (
        _PYPI_VERSION.fullmatch(version) is None
    ):
        raise _error("a PyPI release address is not valid")
    return f"https://pypi.org/pypi/{pypi_key(name)}/{version}/json"


def parse_pypi_release(
    data: bytes, children: Collection[str]
) -> dict[str, str]:
    """Reads the requirements of one PyPI release on some packages (V4-D56).

    Args:
        data: The release document (`/pypi/NAME/VERSION/json`).
        children: The normalised names of the packages with findings.

    Returns:
        Each child the release requires, by normalised name, to its
        specifier text; the single key `PARENT_DROPPED` when it requires
        none of them. A requirement for an extra, or one that cannot be
        read, adds nothing.

    Raises:
        FeedFormatError: The document is not JSON, or has no `info`.
    """
    try:
        document = json.loads(data)
    except (ValueError, RecursionError) as error:
        raise _error("a PyPI release document is not JSON") from error
    info = document.get("info") if isinstance(document, dict) else None
    if not isinstance(info, dict):
        raise _error("a PyPI release document has no info")
    listed = info.get("requires_dist")
    found: dict[str, str] = {}
    for text in listed if isinstance(listed, list) else []:
        if not isinstance(text, str) or len(text) > 512:
            continue
        try:
            wanted = requirements.Requirement(text)
        except requirements.InvalidRequirement:
            continue
        key = pypi_key(wanted.name)
        spec = str(wanted.specifier)
        if (
            key in children
            and not (wanted.marker and "extra" in str(wanted.marker))
            and 0 < len(spec) <= _MAX_PEER_RANGE
            and spec.isprintable()
        ):
            found.setdefault(key, spec)
    return found or {PARENT_DROPPED: "-"}


def _file_version(filename: str) -> str | None:
    try:
        if filename.endswith(".whl"):
            return str(packaging_utils.parse_wheel_filename(filename)[1])
        return str(packaging_utils.parse_sdist_filename(filename)[1])
    except (
        packaging_utils.InvalidWheelFilename,
        packaging_utils.InvalidSdistFilename,
    ):
        return None


def _parse_pypi(data: bytes) -> Published:
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise _error("a PyPI answer is not JSON") from error
    if not isinstance(document, dict):
        raise _error("a PyPI answer is not an object")
    raw = document.get("versions")
    files = document.get("files", [])
    if not isinstance(files, list) or len(files) > 5 * MAX_VERSIONS:
        raise _error("a PyPI answer has no usable file list")
    live: dict[str, bool] = {}  # version -> has a file that is not yanked
    stated: dict[str, set[str | None]] = {}  # version -> requires-python
    for item in files:
        if not isinstance(item, dict) or not isinstance(
            item.get("filename"), str
        ):
            raise _error("a PyPI file entry is not usable")
        version = _file_version(item["filename"])
        if version is not None:
            live[version] = live.get(version, False) or not item.get("yanked")
            needs = item.get("requires-python")
            stated.setdefault(version, set()).add(
                None if needs is None else _runtime_text(needs)
            )
    if isinstance(raw, list):
        listed = [_version(v) for v in raw]
        if len(listed) > MAX_VERSIONS or any(v is None for v in listed):
            raise _error("a PyPI version is not usable")
        versions = list(dict.fromkeys(v for v in listed if v))
    else:
        versions = [v for v in live if _version(v)]
    # A version is withdrawn only if every one of its files is yanked.
    withdrawn = {v for v in versions if v in live and not live[v]}
    return Published(
        tuple(versions), frozenset(withdrawn), _pypi_runtime(versions, stated)
    )


def _pypi_runtime(
    versions: list[str], stated: Mapping[str, set[str | None]]
) -> dict[str, str]:
    """Gives each version the one `requires-python` its files state.

    Args:
        versions: The published versions.
        stated: Each version's set of stated texts, None for a file that
            states none.

    Returns:
        Version to requirement. Files that disagree make it unreadable (an
        empty string); a version whose files state none has no key.
    """
    runtime = {}
    for version in versions:
        texts = stated.get(version, {None})
        if len(texts) > 1:
            runtime[version] = ""
        elif (text := next(iter(texts))) is not None:
            runtime[version] = text
    return runtime


def _maven_parts(name: str) -> tuple[str, str]:
    group, _, artifact = name.partition(":")
    return group, artifact


def _maven_url(name: str) -> str:
    group, artifact = _maven_parts(name)
    path = "/".join(group.split("."))
    return (
        f"https://repo1.maven.org/maven2/{path}/{artifact}/maven-metadata.xml"
    )


def _parse_maven(data: bytes) -> Published:
    try:
        root = safe_et.fromstring(
            data, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except safe_common.DefusedXmlException as error:
        raise _error("a Maven answer has an unsafe XML construct") from error
    except ElementTree.ParseError as error:
        raise _error("a Maven answer is not XML") from error
    nodes = root.findall("./versioning/versions/version")
    if len(nodes) > MAX_VERSIONS:
        raise _error("a Maven answer has too many versions")
    found = [_version((node.text or "").strip() or None) for node in nodes]
    if any(v is None for v in found):
        raise _error("a Maven version is not usable")
    return Published(
        tuple(dict.fromkeys(v for v in found if v)), frozenset(), runtime={}
    )


def _maven_file(name: str, version: str, extension: str) -> str:
    group, artifact = _maven_parts(name)
    path = "/".join(group.split("."))
    quoted = urllib.parse.quote(version, safe="")
    return (
        f"https://repo1.maven.org/maven2/{path}/{artifact}/{quoted}/"
        f"{artifact}-{quoted}.{extension}"
    )


def maven_module_url(name: str, version: str) -> str:
    """The address of a Maven version's Gradle module file (V4-D26).

    Args:
        name: A valid `group:artifact` name.
        version: A published version.

    Returns:
        The `.module` file's URL on Maven Central.
    """
    return _maven_file(name, version, "module")


def maven_pom_url(name: str, version: str) -> str:
    """The address of a Maven version's POM (V4-D26).

    Args:
        name: A valid `group:artifact` name.
        version: A published version.

    Returns:
        The `.pom` file's URL on Maven Central.
    """
    return _maven_file(name, version, "pom")


_MAX_VARIANTS: Final = 64
_JAVA_LEVEL = re.compile(r"(?:1\.)?([1-9][0-9]?)")


def _java_level(levels: set[str]) -> str:
    """One clear Java level, or an empty string (unreadable) for none or
    several."""
    return levels.pop() if len(levels) == 1 else ""


def parse_gradle_module(data: bytes) -> str:
    """Reads the Java level a Gradle module file states (V4-D26).

    Args:
        data: The `.module` file's bytes.

    Returns:
        The level (`17`) when every variant that states
        `org.gradle.jvm.version` states the same one; an empty string
        (unreadable, counted) when none does or they differ.

    Raises:
        FeedFormatError: The file is not a JSON object with a `variants`
            list of at most `_MAX_VARIANTS` objects.
    """
    try:
        document = json.loads(data)
    except (ValueError, RecursionError) as error:
        raise _error("a Gradle module file is not JSON") from error
    variants = document.get("variants") if isinstance(document, dict) else None
    if (
        not isinstance(variants, list)
        or len(variants) > _MAX_VARIANTS
        or not all(isinstance(v, dict) for v in variants)
    ):
        raise _error("a Gradle module file has no usable variants")
    levels = set()
    for variant in variants:
        attributes = variant.get("attributes")
        stated = (
            attributes.get("org.gradle.jvm.version")
            if isinstance(attributes, dict)
            else None
        )
        if (
            isinstance(stated, int)
            and not isinstance(stated, bool)
            and 1 <= stated <= 99
        ):
            levels.add(str(stated))
    return _java_level(levels)


_POM: Final = "{http://maven.apache.org/POM/4.0.0}"
_BOM_VERSION: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_POM_PROPERTIES: Final = ("maven.compiler.release", "maven.compiler.target")
_POM_SETTINGS: Final = ("release", "target")


def parse_boot_bom(data: bytes) -> str:
    """Reads the Framework and Security versions a Spring Boot BOM manages.

    Args:
        data: The `spring-boot-dependencies` POM's bytes.

    Returns:
        `framework;security`: the `spring-framework.version` and
        `spring-security.version` (V4-D75) properties, each kept when it is
        a plain `major.minor.patch` and left empty otherwise (absent, a
        `${...}` reference or anything else). An empty string (unreadable,
        counted) when neither is usable. Text with no `;` is a BOM stored
        before V4-D75, which held the Framework version only.

    Raises:
        FeedFormatError: The POM is not XML, or has an unsafe construct.
    """
    try:
        root = safe_et.fromstring(
            data, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except safe_common.DefusedXmlException as error:
        raise _error("a BOM has an unsafe XML construct") from error
    except ElementTree.ParseError as error:
        raise _error("a BOM is not XML") from error
    found = []
    for name in ("spring-framework.version", "spring-security.version"):
        text = (root.findtext(f"{_POM}properties/{_POM}{name}") or "").strip()
        found.append(text if _BOM_VERSION.fullmatch(text) else "")
    return ";".join(found) if any(found) else ""


def bom_before_security(text: str) -> bool:
    """Says whether stored BOM text predates the Security part (V4-D75).

    Args:
        text: A stored `parse_boot_bom` result.

    Returns:
        True for a usable text with no `;`, which is read again.
    """
    return bool(text) and ";" not in text


def parse_pom_relocation(data: bytes, name: str) -> str:
    """Reads where a POM says its artifact moved (V4-D49).

    Maven Central keeps a relocation POM at the old coordinates, whose
    `<distributionManagement><relocation>` names the new group, artifact
    or version; a part it leaves out stays as it was.

    Args:
        data: The POM's bytes.
        name: The package the POM belongs to, `group:artifact`.

    Returns:
        `group:artifact`, or `group:artifact@version` when the relocation
        names a version; an empty string when the POM has no relocation,
        it names the same artifact, or a part is not usable.

    Raises:
        FeedFormatError: The POM is not XML, or has an unsafe construct.
    """
    try:
        root = safe_et.fromstring(
            data, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except safe_common.DefusedXmlException as error:
        raise _error("a POM has an unsafe XML construct") from error
    except ElementTree.ParseError as error:
        raise _error("a POM is not XML") from error
    moved = root.find(f"{_POM}distributionManagement/{_POM}relocation")
    if moved is None:
        return ""
    group, _, artifact = name.partition(":")
    new_group = (moved.findtext(f"{_POM}groupId") or group).strip()
    new_artifact = (moved.findtext(f"{_POM}artifactId") or artifact).strip()
    version = (moved.findtext(f"{_POM}version") or "").strip()
    target = f"{new_group}:{new_artifact}"
    if (
        target == name
        or not is_valid_name(enums.PackageEcosystem.MAVEN, target)
        or (version and _version(version) is None)
    ):
        return ""
    return f"{target}@{version}" if version else target


def parse_pom_java(data: bytes) -> str:
    """Reads the Java level a POM states for its own build (V4-D26).

    Only the POM's own `<properties>` (`maven.compiler.release`, then
    `.target`) and its compiler plugin's `<release>` or `<target>` are read,
    outside profiles. A parent POM is not fetched, and a `${...}` value is
    not resolved.

    Args:
        data: The POM's bytes.

    Returns:
        The level (`8` for `1.8`) when the places read state one level; an
        empty string (unreadable, counted) when they state none or several.

    Raises:
        FeedFormatError: The POM is not XML, or has an unsafe construct.
    """
    try:
        root = safe_et.fromstring(
            data, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except safe_common.DefusedXmlException as error:
        raise _error("a POM has an unsafe XML construct") from error
    except ElementTree.ParseError as error:
        raise _error("a POM is not XML") from error
    texts = [
        root.findtext(f"{_POM}properties/{_POM}{name}")
        for name in _POM_PROPERTIES
    ]
    for plugins in ("build/plugins", "build/pluginManagement/plugins"):
        path = "/".join(f"{_POM}{part}" for part in plugins.split("/"))
        for plugin in root.findall(f"{path}/{_POM}plugin"):
            if plugin.findtext(f"{_POM}artifactId") != "maven-compiler-plugin":
                continue
            texts.extend(
                plugin.findtext(f"{_POM}configuration/{_POM}{setting}")
                for setting in _POM_SETTINGS
            )
    levels = set()
    for text in texts:
        found = _JAVA_LEVEL.fullmatch((text or "").strip())
        if found is not None:
            levels.add(found.group(1))
    return _java_level(levels)


def _crates_url(name: str) -> str:
    """The sparse-index address of a crate: a path set by the name's length."""
    lower = name.lower()
    if len(lower) <= 2:
        path = f"{len(lower)}/{lower}"
    elif len(lower) == 3:
        path = f"3/{lower[0]}/{lower}"
    else:
        path = f"{lower[:2]}/{lower[2:4]}/{lower}"
    return f"https://index.crates.io/{path}"


def _parse_crates(data: bytes) -> Published:
    """Reads a crates.io index file: one JSON object per line, per version."""
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise _error("a crates.io answer is not text") from error
    found: list[str] = []
    withdrawn = set()
    runtime: dict[str, str] = {}
    for line in lines:
        if not line.strip():
            continue
        if len(found) >= MAX_VERSIONS:
            raise _error("a crates.io answer has too many versions")
        try:
            item = json.loads(line)
        except (ValueError, RecursionError) as error:
            raise _error("a crates.io line is not JSON") from error
        text = _version(item.get("vers")) if isinstance(item, dict) else None
        if text is None:
            raise _error("a crates.io version is not usable")
        found.append(text)
        if item.get("yanked") is True:
            withdrawn.add(text)
        if item.get("rust_version") is not None:
            runtime[text] = _runtime_text(item["rust_version"])
    if not found:
        raise _error("a crates.io answer has no versions")
    return Published(tuple(dict.fromkeys(found)), frozenset(withdrawn), runtime)


def _go_escape(text: str) -> str:
    """Escapes capitals the way the Go proxy does: `A` is `!a`."""
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), text)


def _go_valid(name: object) -> bool:
    if not isinstance(name, str) or not 0 < len(name) <= 255:
        return False
    parts = name.split("/")
    return len(parts) <= 16 and all(_GO_PART.fullmatch(p) for p in parts)


def _go_url(name: str) -> str:
    return f"https://proxy.golang.org/{_go_escape(name)}/@v/list"


def go_mod_url(name: str, version: str) -> str:
    """The address of one version's `go.mod` on the Go proxy.

    Args:
        name: A module path that passed `is_valid_name`.
        version: A module version such as `v1.2.3`.

    Returns:
        The address, with capitals escaped as the proxy expects.

    Raises:
        FeedFormatError: The name or the version is not valid.
    """
    if (
        not _go_valid(name)
        or len(version) > MAX_VERSION_TEXT
        or _GO_VERSION.fullmatch(version) is None
    ):
        raise _error("a Go module or version is not valid")
    return (
        f"https://proxy.golang.org/{_go_escape(name)}/@v/"
        f"{_go_escape(version)}.mod"
    )


def _parse_go_list(data: bytes) -> Published:
    """Reads `@v/list`: one version a line (never a pseudo-version)."""
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise _error("a Go answer is not text") from error
    found: list[str] = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if len(found) >= MAX_VERSIONS:
            raise _error("a Go answer has too many versions")
        if len(text) > MAX_VERSION_TEXT or _GO_VERSION.fullmatch(text) is None:
            raise _error("a Go version is not usable")
        found.append(text)
    return Published(tuple(dict.fromkeys(found)), frozenset(), {})


def parse_go_mod(data: bytes) -> str:
    """Reads the `go` line of a `go.mod`.

    Args:
        data: The file's bytes.

    Returns:
        The version the first `go` line names (`1.23.0`, `1.21rc1`), `none`
        when the file has no such line (the lowest floor; a missing line is
        not read as an old Go version, V4-D18 point 1), or an empty string
        when the line is there but is not a version (stated, not usable).

    Raises:
        FeedFormatError: The file is not text.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _error("a go.mod is not text") from error
    for line in text.splitlines():
        found = _GO_DIRECTIVE.fullmatch(line.split("//", 1)[0].strip())
        if found is not None:
            word = found.group(1)
            return word if _GO_FLOOR.fullmatch(word) else ""
    return "none"


def _gems_url(name: str) -> str:
    return f"https://rubygems.org/api/v1/versions/{name}.json"


def _parse_gems(data: bytes) -> Published:
    """Reads the RubyGems versions answer: a list, one object per build.

    A version may be listed once for each platform build. The `ruby` build
    is the gem's own, so its `ruby_version` is the one read; precompiled
    builds state narrower rubies. With no `ruby` build, the builds must
    agree, or the requirement is kept as unreadable.
    """
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise _error("a RubyGems answer is not JSON") from error
    if not isinstance(document, list) or len(document) > MAX_VERSIONS:
        raise _error("a RubyGems answer has no usable version list")
    found: list[str] = []
    stated: dict[str, set[str | None]] = {}
    source: dict[str, set[str | None]] = {}
    for item in document:
        if not isinstance(item, dict):
            raise _error("a RubyGems version is not usable")
        text = _version(item.get("number"))
        if text is None:
            raise _error("a RubyGems version is not usable")
        found.append(text)
        needs = item.get("ruby_version")
        value = None if needs is None else _runtime_text(needs)
        stated.setdefault(text, set()).add(value)
        if item.get("platform") == "ruby":
            source.setdefault(text, set()).add(value)
    versions = list(dict.fromkeys(found))
    # A version with a source build is read from that build alone.
    chosen = {v: source.get(v, stated[v]) for v in versions}
    return Published(
        tuple(versions), frozenset(), _pypi_runtime(versions, chosen)
    )


REGISTRIES: Final = {
    registry.ecosystem: registry
    for registry in (
        Registry(
            enums.PackageEcosystem.NPM,
            enums.FeedName.REGISTRY_NPM,
            "registry.npmjs.org",
            _NPM_ACCEPT,
            32 * 1024 * 1024,
            _npm_url,
            _parse_npm,
        ),
        Registry(
            enums.PackageEcosystem.PYPI,
            enums.FeedName.REGISTRY_PYPI,
            "pypi.org",
            _PYPI_ACCEPT,
            32 * 1024 * 1024,
            _pypi_url,
            _parse_pypi,
        ),
        Registry(
            enums.PackageEcosystem.MAVEN,
            enums.FeedName.REGISTRY_MAVEN,
            "repo1.maven.org",
            _MAVEN_ACCEPT,
            8 * 1024 * 1024,
            _maven_url,
            _parse_maven,
            mod_url=maven_module_url,
            parse_mod=parse_gradle_module,
            fallback_url=maven_pom_url,
            parse_fallback=parse_pom_java,
            mod_by_line=True,
        ),
        Registry(
            enums.PackageEcosystem.CARGO,
            enums.FeedName.REGISTRY_CRATES,
            "index.crates.io",
            _CRATES_ACCEPT,
            16 * 1024 * 1024,
            _crates_url,
            _parse_crates,
            ceiling=False,
        ),
        Registry(
            enums.PackageEcosystem.GO,
            enums.FeedName.REGISTRY_GO,
            "proxy.golang.org",
            _GO_ACCEPT,
            8 * 1024 * 1024,
            _go_url,
            _parse_go_list,
            ceiling=False,
            mod_url=go_mod_url,
            parse_mod=parse_go_mod,
        ),
        Registry(
            enums.PackageEcosystem.RUBYGEMS,
            enums.FeedName.REGISTRY_RUBYGEMS,
            "rubygems.org",
            _GEMS_ACCEPT,
            16 * 1024 * 1024,
            _gems_url,
            _parse_gems,
            ceiling=False,
        ),
    )
}
CEILING_ECOSYSTEMS: Final = frozenset(
    eco for eco, source in REGISTRIES.items() if source.ceiling
)
"""The ecosystems whose registry feeds the upgrade ceiling."""


def parse_exclusions(data: bytes) -> tuple[str, ...]:
    """Reads the list of package names that must never be sent.

    One rule per line; blank lines and lines starting with `#` are ignored.
    A rule matches a name that starts with it, ignoring case, so `@acme/`
    keeps every package of that npm scope off the wire and `com.acme.`
    every Maven group under it. A rule also matches a PyPI name after
    normalisation. Matching by prefix errs on the side of not sending.

    A package name has no space and no `#`, so a rule that has one is
    refused: `@acme/ # private` would otherwise be read as the single rule
    `@acme/ # private`, which matches no name and lets `@acme/billing` go
    out. A comment goes on its own line.

    Args:
        data: The file's bytes.

    Returns:
        The rules, lower case, in file order.

    Raises:
        FeedFormatError: The file is too large, is not printable ASCII text,
            has too many rules, a rule that is too long, or a rule with a
            space or a `#` inside it. The message gives a line number at
            most and never repeats the file's text.
    """
    if len(data) > MAX_EXCLUDE_BYTES:
        raise errors.FeedFormatError("registry exclusion list: file too large")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise errors.FeedFormatError(
            "registry exclusion list: not plain ASCII text"
        ) from None
    rules = []
    for number, line in enumerate(text.splitlines(), start=1):
        rule = line.strip()
        if not rule or rule.startswith("#"):
            continue
        if len(rule) > MAX_EXCLUDE_RULE or not rule.isprintable():
            raise errors.FeedFormatError(
                "registry exclusion list: a rule is too long or has a"
                " character that is not printable"
            )
        if "#" in rule or any(ch.isspace() for ch in rule):
            raise errors.FeedFormatError(
                f"registry exclusion list: line {number} has a space or a #"
                " inside a rule; put a comment on its own line, starting"
                " with #"
            )
        rules.append(rule.lower())
    if len(rules) > MAX_EXCLUDE_RULES:
        raise errors.FeedFormatError("registry exclusion list: too many rules")
    return tuple(rules)


def exclusion_matcher(rules: tuple[str, ...]) -> Callable[[str], bool]:
    """Prepares the exclusion rules for testing many names.

    Each rule is normalised once here, not once per name, and each name is
    tested against all rules in one `str.startswith` call.

    Args:
        rules: Rules from `parse_exclusions`.

    Returns:
        A function that says whether a package name is excluded: True if
        the lower-cased name, or its PyPI-normalised form, starts with any
        rule. With no rules it excludes nothing.
    """
    lowered_rules = tuple(rule.lower() for rule in rules)
    normalised_rules = tuple(pypi_key(rule) for rule in rules)

    def matches(name: str) -> bool:
        """Says whether `name` starts with a rule."""
        return name.lower().startswith(lowered_rules) or pypi_key(
            name
        ).startswith(normalised_rules)

    return matches


def is_excluded(name: str, rules: tuple[str, ...]) -> bool:
    """Says whether a package name is on the exclusion list.

    For many names, prepare the rules once with `exclusion_matcher`.

    Args:
        name: A package name.
        rules: Rules from `parse_exclusions`.

    Returns:
        True if the lower-cased name, or its PyPI-normalised form, starts
        with any rule.
    """
    return exclusion_matcher(rules)(name)


def is_valid_name(ecosystem: enums.PackageEcosystem, name: object) -> bool:
    """Says whether a package name may be sent to its registry.

    Args:
        ecosystem: `npm`, `pypi`, `maven`, `cargo`, `go` or `rubygems`.
        name: The name from a finding (`left-pad`, `@types/node`, `Django`,
            `org.apache.logging.log4j:log4j-core`).

    Returns:
        True when it is text in the ecosystem's own naming rules and cannot
        change the host or the shape of the path. Anything else (an empty
        name, a path or traversal part, a space, a control or non-ASCII
        character, an over-long name, a Maven name without exactly one
        colon) is False, and is never sent.
    """
    if (
        not isinstance(name, str)
        or not name.isascii()
        or not name.isprintable()
    ):
        return False
    if ecosystem == enums.PackageEcosystem.NPM:
        return _NPM_NAME.fullmatch(name) is not None
    if ecosystem == enums.PackageEcosystem.PYPI:
        return _PYPI_NAME.fullmatch(name) is not None
    if ecosystem == enums.PackageEcosystem.CARGO:
        return _CRATE_NAME.fullmatch(name) is not None
    if ecosystem == enums.PackageEcosystem.GO:
        return _go_valid(name)
    if ecosystem == enums.PackageEcosystem.RUBYGEMS:
        return _GEM_NAME.fullmatch(name) is not None
    if ecosystem == enums.PackageEcosystem.MAVEN:
        if name.count(":") != 1:
            return False
        group, artifact = _maven_parts(name)
        parts = group.split(".")
        return (
            all(_MAVEN_PART.fullmatch(part) for part in parts)
            and ".." not in group
            and _MAVEN_PART.fullmatch(artifact) is not None
            and artifact not in (".", "..")
        )
    return False


def request(
    ecosystem: enums.PackageEcosystem, name: str
) -> tuple[str, Registry]:
    """Builds the address to ask for one package.

    Args:
        ecosystem: `npm`, `pypi` or `maven`.
        name: A name that passed `is_valid_name`.

    Returns:
        The address and the registry. The host is always the registry's own.

    Raises:
        FeedFormatError: The name is not valid for the ecosystem.
    """
    if not is_valid_name(ecosystem, name):
        raise _error("a package name is not valid for its registry")
    registry = REGISTRIES[ecosystem]
    url = registry.url(name)
    if urllib.parse.urlsplit(url).hostname != registry.host:
        raise _error("a package name changed the host")  # unreachable guard
    return url, registry


STALE_AFTER_SECONDS: Final = 24 * 60 * 60
"""An entry fetched more recently than this is reused, not requested again."""
_SCHEMA: Final = 2
"""Schema 2 adds `runtime` (UE-D1). Schema 1 snapshots are still read, with
no runtime requirements recorded."""
_FETCHED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


@dataclasses.dataclass(frozen=True)
class Entry:
    """What was learned about one package.

    Attributes:
        fetched: When it was asked for (UTC, `YYYY-MM-DDTHH:MM:SSZ`).
        found: False when the registry has no such package (a private or
            internal name looks like this); it then has no versions.
        published: The versions, when found.
    """

    fetched: str
    found: bool
    published: Published


def encode_snapshot(
    ecosystem: enums.PackageEcosystem, packages: dict[str, Entry]
) -> bytes:
    """Writes a registry snapshot as stable JSON.

    Args:
        ecosystem: Which registry.
        packages: Package name to what was learned.

    Returns:
        UTF-8 JSON with sorted keys, so the same data gives the same bytes
        (and the same hash).
    """
    document = {
        "schema": _SCHEMA,
        "ecosystem": ecosystem.value,
        "packages": {
            name: {
                "fetched": entry.fetched,
                "found": entry.found,
                "versions": list(entry.published.versions),
                "withdrawn": sorted(entry.published.withdrawn),
            }
            | (
                {"runtime": dict(sorted(entry.published.runtime.items()))}
                if entry.published.runtime is not None
                else {}
            )
            | (
                {
                    "peers": {
                        version: dict(sorted(stated.items()))
                        for version, stated in sorted(
                            entry.published.peers.items()
                        )
                    }
                }
                if entry.published.peers is not None
                else {}
            )
            | (
                {
                    "dependencies": {
                        version: dict(sorted(ranges.items()))
                        for version, ranges in sorted(
                            entry.published.dependencies.items()
                        )
                    }
                }
                if entry.published.dependencies is not None
                else {}
            )
            | (
                {"relocation": list(entry.published.relocation)}
                if entry.published.relocation is not None
                else {}
            )
            for name, entry in sorted(packages.items())
        },
    }
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def decode_snapshot(
    data: bytes, ecosystem: enums.PackageEcosystem
) -> dict[str, Entry]:
    """Reads a registry snapshot, strictly.

    Args:
        data: The snapshot's bytes.
        ecosystem: Which registry it must be for.

    Returns:
        Package name to entry.

    Raises:
        FeedFormatError: It is not the JSON `encode_snapshot` writes, is for
            another ecosystem, has more than `MAX_PACKAGES_PER_SYNC` times
            ten packages, or has a name, date or version that is not usable.
    """
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise _error("a snapshot is not JSON") from error
    if (
        not isinstance(document, dict)
        or document.get("schema") not in (1, _SCHEMA)
        or document.get("ecosystem") != ecosystem.value
        or not isinstance(document.get("packages"), dict)
        or len(document["packages"]) > 10 * MAX_PACKAGES_PER_SYNC
    ):
        raise _error("a snapshot is not a registry snapshot for this ecosystem")
    found: dict[str, Entry] = {}
    for name, item in document["packages"].items():
        if not is_valid_name(ecosystem, name) or not isinstance(item, dict):
            raise _error("a snapshot has a name that is not usable")
        fetched = item.get("fetched")
        versions = item.get("versions")
        withdrawn = item.get("withdrawn")
        if (
            not isinstance(fetched, str)
            or _FETCHED.fullmatch(fetched) is None
            or not isinstance(item.get("found"), bool)
            or not isinstance(versions, list)
            or not isinstance(withdrawn, list)
            or len(versions) > MAX_VERSIONS
        ):
            raise _error("a snapshot entry is not usable")
        checked = [_version(v) for v in versions]
        flagged = [_version(v) for v in withdrawn]
        if any(v is None for v in checked + flagged) or not set(flagged) <= set(
            checked
        ):
            raise _error("a snapshot version is not usable")
        found[name] = Entry(
            fetched,
            item["found"],
            Published(
                tuple(v for v in checked if v),
                frozenset(v for v in flagged if v),
                _decoded_runtime(item.get("runtime"), set(checked)),
                _decoded_peers(item.get("peers"), set(checked)),
                _decoded_peers(
                    item.get("dependencies"), set(checked), MAX_DEPENDENCIES
                ),
                _decoded_relocation(item.get("relocation"), set(checked)),
            ),
        )
    return found


def _decoded_relocation(
    value: object, versions: set[str | None]
) -> tuple[str, str] | None:
    """Reads a snapshot entry's relocation, strictly (V4-D49).

    Args:
        value: The entry's `relocation`, or None when it has none.
        versions: The entry's versions.

    Returns:
        The release read and where it moved, or None when none was read.

    Raises:
        FeedFormatError: It is not a published version and a target that
            `parse_pom_relocation` could have given.
    """
    if value is None:
        return None
    if (
        not isinstance(value, list)
        or len(value) != 2
        or value[0] not in versions
        or not isinstance(value[1], str)
    ):
        raise _error("a snapshot relocation is not usable")
    target = value[1]
    name, at, version = target.partition("@")
    if target and (
        not is_valid_name(enums.PackageEcosystem.MAVEN, name)
        or (at and _version(version) is None)
    ):
        raise _error("a snapshot relocation is not usable")
    return value[0], target


def _decoded_peers(
    value: object, versions: set[str | None], limit: int = MAX_PEERS
) -> dict[str, dict[str, str]] | None:
    """Reads a snapshot entry's peer or dependency ranges, strictly.

    Args:
        value: The entry's `peers` or `dependencies`, or None when it has
            none.
        versions: The entry's versions.
        limit: The most names one version may give.

    Returns:
        Version to peer ranges, or None when none were recorded.

    Raises:
        FeedFormatError: It is not an object of published versions to the
            peer ranges `_peers` would keep.
    """
    if value is None:
        return None
    if not isinstance(value, dict) or not all(
        key in versions
        and isinstance(stated, dict)
        and _peers(stated, limit) == stated
        for key, stated in value.items()
    ):
        raise _error("a snapshot peer range is not usable")
    return {key: dict(stated) for key, stated in value.items()}


def _decoded_runtime(
    value: object, versions: set[str | None]
) -> dict[str, str] | None:
    """Reads a snapshot entry's runtime requirements, strictly.

    Args:
        value: The entry's `runtime`, or None when it has none (schema 1).
        versions: The entry's versions.

    Returns:
        Version to requirement, or None when none were recorded.

    Raises:
        FeedFormatError: It is not an object of published versions to text
            that `_runtime_text` would keep.
    """
    if value is None:
        return None
    if not isinstance(value, dict) or not all(
        key in versions
        and isinstance(text, str)
        and _runtime_text(text) == text
        for key, text in value.items()
    ):
        raise _error("a snapshot runtime requirement is not usable")
    return dict(value)
