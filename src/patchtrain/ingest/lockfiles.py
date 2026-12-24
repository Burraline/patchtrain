"""Dependency graphs from a project's own lockfiles (V4-D10).

`ingest report.json --lockfile package-lock.json` reads the lockfile
beside the scan (V4-D32, accepted by the owner 2026-12-20). The graph it
gives names each finding's direct parents and dependents, and wins over
the scan's own graph, because the lockfile records the tree that was
installed (V4-D33). This module reads npm's `package-lock.json` and
`npm-shrinkwrap.json`, versions 2 and 3, and hands `uv.lock`,
`poetry.lock` (with `pyproject.toml`) and `go.mod` to `lock_python_go`,
and a CycloneDX SBOM's graph to `lock_cyclonedx`.

A lockfile is untrusted input. It is read statically: npm is never run
and nothing is fetched. The file is capped in size, the JSON is read
strictly, the graph is capped in packages and edges, and an entry whose
name or version is not usable is skipped and counted, never echoed.
"""

import collections
import dataclasses
import io
import re
from collections.abc import Iterator, Mapping
from typing import Any, Final

from patchtrain.ingest import common
from patchtrain.ingest import lock_cyclonedx
from patchtrain.ingest import lock_python_go
from patchtrain.ingest import trivy_graph

MAX_BYTES: Final = 32 * 1024 * 1024
"""The largest lockfile read."""
NPM: Final = "package-lock"
"""The kind of an npm lockfile."""
UV: Final = "uv"
POETRY: Final = "poetry"
PYPROJECT: Final = "pyproject"
"""Not a lockfile: it names a Poetry project's own requirements."""
GO_MOD: Final = "go-mod"
CYCLONEDX: Final = "cyclonedx"
_NPM_FILES: Final = frozenset({"package-lock.json", "npm-shrinkwrap.json"})
_KINDS: Final = {
    "uv.lock": UV,
    "poetry.lock": POETRY,
    "pyproject.toml": PYPROJECT,
    "go.mod": GO_MOD,
}
_DEPENDENCY_KEYS: Final = (
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
)
"""Who an installed package needs. Trivy names peers in `DependsOn` too,
so the dependents' peer warning keeps working on a lockfile."""
_ROOT_KEYS: Final = (*_DEPENDENCY_KEYS, "devDependencies")
_NODE_MODULES: Final = "node_modules/"


class LockfileError(ValueError):
    """A lockfile cannot be read. The message never repeats its content."""


@dataclasses.dataclass(frozen=True)
class Lockfile:
    """One lockfile's graph.

    Attributes:
        kind: Which lockfile it is, such as `package-lock`.
        relationships: Package ID (`name@version`) to `root`,
            `workspace`, `direct` or `indirect`, as Trivy names them.
        pulled_by: Package ID to the IDs that depend on it.
        dev: The package IDs installed only for development.
        skipped: Entries left out because a name or version was not usable.
        project_names: For `pyproject.toml`, the project's own
            requirements by normalised name; `graph` marks them direct in
            a `poetry.lock` given with it.
        label: The module's name: the folder that held the file (V4-D51).
            Empty when the file was read from bytes.
    """

    kind: str
    relationships: Mapping[str, str]
    pulled_by: Mapping[str, frozenset[str]]
    dev: frozenset[str]
    skipped: int = 0
    project_names: frozenset[str] = frozenset()
    label: str = ""


def kind_of(filename: str) -> str:
    """Says which lockfile a file is, by its name.

    Args:
        filename: The file's name, without its folder.

    Returns:
        The kind.

    Raises:
        LockfileError: It is not a lockfile this version reads.
    """
    if filename in _NPM_FILES:
        return NPM
    if filename in _KINDS:
        return _KINDS[filename]
    if filename == "bom.json" or filename.endswith(".cdx.json"):
        return CYCLONEDX
    raise LockfileError(
        "not a lockfile Patchtrain reads (package-lock.json,"
        " npm-shrinkwrap.json, uv.lock, poetry.lock, pyproject.toml,"
        " go.mod, bom.json or a .cdx.json SBOM)"
    )


def parse(kind: str, data: bytes) -> Lockfile:
    """Reads a lockfile.

    Args:
        kind: From `kind_of`.
        data: The file's bytes, at most `MAX_BYTES`.

    Returns:
        Its graph.

    Raises:
        LockfileError: The file is too large, is not valid JSON, is not
            lockfile version 2 or 3, or lists more packages or edges than
            `trivy_graph` allows.
    """
    if kind in (UV, POETRY, PYPROJECT, GO_MOD):
        return _other(kind, data)
    if kind not in (NPM, CYCLONEDX):
        raise LockfileError("not a lockfile Patchtrain reads")
    try:
        document = common.load_json(
            io.BytesIO(data), MAX_BYTES, MAX_BYTES, "lockfiles"
        )
    except common.ScanParseError as error:
        raise LockfileError(str(error).replace("report", "lockfile")) from error
    if kind == CYCLONEDX:
        try:
            read = lock_cyclonedx.parse(document)
        except lock_cyclonedx.Error as error:
            raise LockfileError(str(error)) from error
        return _from_read(kind, read)
    if not isinstance(document, dict) or document.get(
        "lockfileVersion"
    ) not in (2, 3):
        raise LockfileError(
            "not an npm lockfile of version 2 or 3 (run npm 7 or later to"
            " write one)"
        )
    packages = document.get("packages")
    if not isinstance(packages, dict) or "" not in packages:
        raise LockfileError("the lockfile has no packages")
    if len(packages) > trivy_graph.MAX_PACKAGES:
        raise LockfileError(
            f"the lockfile has more than {trivy_graph.MAX_PACKAGES} packages"
        )
    return _graph(packages)


def _other(kind: str, data: bytes) -> Lockfile:
    """Reads a uv, Poetry, pyproject or go.mod file."""
    try:
        if kind == PYPROJECT:
            names = lock_python_go.pyproject_names(data)
            return Lockfile(kind, {}, {}, frozenset(), 0, names)
        parse_one = {
            UV: lock_python_go.parse_uv,
            POETRY: lock_python_go.parse_poetry,
            GO_MOD: lock_python_go.parse_go_mod,
        }[kind]
        read = parse_one(data)
    except lock_python_go.Error as error:
        raise LockfileError(str(error)) from error
    return _from_read(kind, read)


def _from_read(kind: str, read: lock_python_go.Read) -> Lockfile:
    """A `Lockfile` from a reader's graph, within the graph limits."""
    relationships, pulled_by, dev, skipped = read
    if (
        len(relationships) > trivy_graph.MAX_PACKAGES
        or sum(map(len, pulled_by.values())) > trivy_graph.MAX_EDGES
    ):
        raise LockfileError("the lockfile is larger than the graph limits")
    return Lockfile(
        kind,
        relationships,
        {child: frozenset(parents) for child, parents in pulled_by.items()},
        frozenset(dev),
        skipped,
    )


def _graph(packages: Mapping[str, Any]) -> Lockfile:
    """Builds the graph from a version 2 or 3 `packages` object."""
    ids: dict[str, str] = {}
    dev: set[str] = set()
    skipped = 0
    for key, entry in packages.items():
        package_id = _package_id(key, entry) or _folder_id(key, entry)
        if package_id is None:
            skipped += 1
            continue
        ids[key] = package_id
        if isinstance(entry, dict) and entry.get("dev") is True:
            dev.add(package_id)
    relationships: dict[str, str] = {}
    pulled_by: dict[str, set[str]] = collections.defaultdict(set)
    edges = 0
    for key, package_id in ids.items():
        top = key == "" or not key.startswith(_NODE_MODULES)
        if top:
            relationships[package_id] = "root" if key == "" else "workspace"
        else:
            relationships.setdefault(package_id, "indirect")
        for name in _names(
            packages[key], _ROOT_KEYS if top else _DEPENDENCY_KEYS
        ):
            edges += 1
            if edges > trivy_graph.MAX_EDGES:
                raise LockfileError(
                    f"the lockfile has more than {trivy_graph.MAX_EDGES}"
                    " dependency edges"
                )
            child = _resolve(key, name, ids)
            if child is None or child == package_id:
                continue
            pulled_by[child].add(package_id)
            if top and relationships.get(child) != "root":
                relationships[child] = "direct"
    return Lockfile(
        NPM,
        relationships,
        {child: frozenset(parents) for child, parents in pulled_by.items()},
        frozenset(dev),
        skipped,
    )


def _package_id(key: str, entry: object) -> str | None:
    """`name@version` for one entry, or None for a link or bad value."""
    if not isinstance(key, str) or not isinstance(entry, dict):
        return None
    if entry.get("link") is True:
        return None  # A workspace link: its target has an entry of its own.
    name = entry.get("name")
    if key.startswith(_NODE_MODULES):
        name = key.rpartition(_NODE_MODULES)[2]
    version = entry.get("version")
    if (
        not isinstance(name, str)
        or not trivy_graph.NPM_NAME.fullmatch(name)
        or not isinstance(version, str)
        or not trivy_graph.NPM_VERSION.fullmatch(version)
    ):
        return None
    return f"{name}@{version}"


_FOLDER = re.compile(r"[A-Za-z0-9._@][A-Za-z0-9._@/-]{0,255}")


def _folder_id(key: str, entry: object) -> str | None:
    """A stable ID for the project or a workspace folder with no usable name.

    npm writes no `name` or `version` for a private app's root, and a
    workspace may lack them too. Their dependencies are still the direct
    ones, so the folder is kept under an ID no package can have.

    Args:
        key: The entry's key in `packages`.
        entry: The entry.

    Returns:
        `(project)` for the root, `(workspace:path)` for a workspace
        folder with a usable path, else None.
    """
    if not isinstance(key, str) or not isinstance(entry, dict):
        return None
    if entry.get("link") is True or key.startswith(_NODE_MODULES):
        return None
    if key == "":
        return "(project)"
    if _FOLDER.fullmatch(key) and _NODE_MODULES not in key and ".." not in key:
        return f"(workspace:{key})"
    return None


def _names(entry: Mapping[str, Any], keys: tuple[str, ...]) -> Iterator[str]:
    """The package names an entry depends on, each once."""
    seen = set()
    for key in keys:
        value = entry.get(key)
        if not isinstance(value, dict):
            continue
        for name in value:
            if (
                isinstance(name, str)
                and name not in seen
                and trivy_graph.NPM_NAME.fullmatch(name)
            ):
                seen.add(name)
                yield name


def _resolve(key: str, name: str, ids: Mapping[str, str]) -> str | None:
    """Finds the installed copy of `name` that `key` uses, as Node does.

    Node looks in the package's own `node_modules`, then in each folder
    above it, up to the project's.
    """
    folder = key
    while True:
        found = ids.get(
            f"{folder}/{_NODE_MODULES}{name}"
            if folder
            else f"{_NODE_MODULES}{name}"
        )
        if found is not None:
            return found
        if not folder:
            return None
        cut = folder.rfind("/" + _NODE_MODULES)
        folder = folder[:cut] if cut >= 0 else ""


def graph(lockfiles: list[Lockfile]) -> trivy_graph.Graph:
    """Joins lockfiles into one graph that `trivy_graph` walks.

    Args:
        lockfiles: The asset's lockfiles.

    Returns:
        The graph; a package named in several takes the closest
        relationship (`direct` over `indirect`).
    """
    order = {
        "root": 0,
        "workspace": 1,
        "direct": 2,
        "indirect": 3,
        "unknown": 4,
    }
    relationships: dict[str, str] = {}
    pulled_by: dict[str, set[str]] = collections.defaultdict(set)
    names = frozenset().union(*(each.project_names for each in lockfiles))
    for each in lockfiles:
        if each.kind == POETRY and names:
            marked, joined, _, _ = lock_python_go.with_project(
                (
                    dict(each.relationships),
                    {c: set(p) for c, p in each.pulled_by.items()},
                    set(each.dev),
                    each.skipped,
                ),
                names,
            )
            each = dataclasses.replace(
                each,
                relationships=marked,
                pulled_by={c: frozenset(p) for c, p in joined.items()},
            )
        for package_id, relationship in each.relationships.items():
            held = relationships.get(package_id)
            if held is None or order[relationship] < order[held]:
                relationships[package_id] = relationship
        for child, parents in each.pulled_by.items():
            pulled_by[child] |= parents
    return trivy_graph.Graph(relationships, dict(pulled_by))
