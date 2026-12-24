"""`uv.lock`, `poetry.lock`, `pyproject.toml` and `go.mod` graphs.

Spec v0.4 V4-D10, V4-D32 and V4-D34, accepted by the owner on
2026-12-20. These lockfiles name each finding's parents. For PyPI and Go
there is no bump, because a bump would need each candidate version's
own requirements (ADR 0023 sends no version). `go.mod` lists the
module's requirements and marks the indirect ones, but not who needs
whom, so a Go package gets only `direct` or `indirect`.

The files are untrusted input. TOML is read by `tomllib` and `go.mod` by
a line reader. Both are size-capped by the caller, and a value that is
refused is skipped and counted, never echoed. PyPI names are normalised
(PEP 503) so they join to findings.
"""

import collections
import re
import tomllib
from collections.abc import Iterator, Mapping
from typing import Any, Final

_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,212}[A-Za-z0-9])?")
_PYPI_VERSION = re.compile(r"[0-9A-Za-z!][0-9A-Za-z.!+_-]{0,127}")
_GO_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/-]{0,383}")
_GO_VERSION = re.compile(r"v[0-9][0-9A-Za-z.+-]{0,127}")
_PEP508_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_ROOT: Final = "(project)"
"""The parent ID of a project's own requirements when the lockfile does
not name the project (poetry.lock with pyproject.toml, go.mod)."""


class Error(ValueError):
    """A file cannot be read. The message never repeats its content."""


Read = tuple[dict[str, str], dict[str, set[str]], set[str], int]
"""Relationships, who pulls in whom, dev-only IDs, and skipped entries."""


def pypi_name(name: str) -> str:
    """A PyPI name as PEP 503 normalises it.

    Args:
        name: The name.

    Returns:
        Lower case, with runs of `-`, `_` and `.` as one `-`.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def _toml(data: bytes) -> dict[str, Any]:
    try:
        return tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as e:
        raise Error("the file is not valid TOML") from e


def _pypi_id(name: object, version: object) -> str | None:
    if (
        isinstance(name, str)
        and _PYPI_NAME.fullmatch(name)
        and isinstance(version, str)
        and _PYPI_VERSION.fullmatch(version)
    ):
        return f"{pypi_name(name)}@{version}"
    return None


def parse_uv(data: bytes) -> Read:
    """Reads a `uv.lock`.

    The project is the package whose `source` is `editable` or `virtual`.
    Its `dependencies` are direct; its `optional-dependencies` and
    `dev-dependencies` are direct and development-only, as is anything
    reached only through them.

    Args:
        data: The file's bytes.

    Returns:
        The graph.

    Raises:
        Error: It is not TOML with a `package` list.
    """
    document = _toml(data)
    packages = document.get("package")
    if not isinstance(packages, list):
        raise Error("not a uv.lock (no package list)")
    by_name: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)
    entries = []
    skipped = 0
    for entry in packages:
        package_id = (
            _pypi_id(entry.get("name"), entry.get("version"))
            if isinstance(entry, dict)
            else None
        )
        if package_id is None:
            skipped += 1
            continue
        version = package_id.rpartition("@")[2]
        by_name[package_id.rpartition("@")[0]].append((version, package_id))
        entries.append((package_id, entry))
    relationships: dict[str, str] = {}
    pulled_by: dict[str, set[str]] = collections.defaultdict(set)
    main: set[str] = set()
    every: set[str] = set()
    roots = []
    for package_id, entry in entries:
        source = entry.get("source")
        root = isinstance(source, dict) and bool(
            {"editable", "virtual"} & set(source)
        )
        relationships.setdefault(package_id, "indirect")
        if root:
            relationships[package_id] = "root"
            roots.append(package_id)
        for dev, child in _uv_children(entry, by_name):
            pulled_by[child].add(package_id)
            if root:
                relationships[child] = (
                    "direct" if relationships.get(child) != "root" else "root"
                )
                (every if dev else main).add(child)
    reach = _reach(main, pulled_by)
    dev_only = _reach(every | main, pulled_by) - reach
    return relationships, dict(pulled_by), dev_only, skipped


def _uv_children(
    entry: Mapping[str, Any], by_name: Mapping[str, list[tuple[str, str]]]
) -> Iterator[tuple[bool, str]]:
    """Each dependency of a uv.lock package: (development only, its ID)."""
    groups: list[tuple[bool, object]] = [(False, entry.get("dependencies"))]
    for key in ("optional-dependencies", "dev-dependencies"):
        extra = entry.get(key)
        if isinstance(extra, dict):
            groups.extend((True, items) for items in extra.values())
    for dev, items in groups:
        for item in items if isinstance(items, list) else ():
            if not isinstance(item, dict) or not isinstance(
                item.get("name"), str
            ):
                continue
            found = by_name.get(pypi_name(item["name"]), [])
            wanted = item.get("version")
            match = [i for v, i in found if wanted is None or v == wanted]
            if len(match) == 1:
                yield dev, match[0]


def _reach(start: set[str], pulled_by: Mapping[str, set[str]]) -> set[str]:
    """Every package reached from `start` by following dependencies."""
    children: dict[str, set[str]] = collections.defaultdict(set)
    for child, parents in pulled_by.items():
        for parent in parents:
            children[parent].add(child)
    seen = set(start)
    todo = list(start)
    while todo:
        for child in children.get(todo.pop(), ()):
            if child not in seen:
                seen.add(child)
                todo.append(child)
    return seen


def parse_poetry(data: bytes) -> Read:
    """Reads a `poetry.lock`.

    It does not name the project's own requirements: give
    `pyproject.toml` too, or every package is `unknown` and only the
    dependents are named. A package is development-only when its
    `category` is `dev` (Poetry 1) or its `groups` leave out `main`
    (Poetry 2).

    Args:
        data: The file's bytes.

    Returns:
        The graph.

    Raises:
        Error: It is not TOML with a `package` list.
    """
    document = _toml(data)
    packages = document.get("package")
    if not isinstance(packages, list):
        raise Error("not a poetry.lock (no package list)")
    ids: dict[str, str] = {}
    entries = []
    skipped = 0
    dev = set()
    for entry in packages:
        package_id = (
            _pypi_id(entry.get("name"), entry.get("version"))
            if isinstance(entry, dict)
            else None
        )
        if package_id is None:
            skipped += 1
            continue
        ids[package_id.rpartition("@")[0]] = package_id
        entries.append((package_id, entry))
        groups = entry.get("groups")
        if entry.get("category") == "dev" or (
            isinstance(groups, list) and "main" not in groups
        ):
            dev.add(package_id)
    relationships = {package_id: "unknown" for package_id, _ in entries}
    pulled_by: dict[str, set[str]] = collections.defaultdict(set)
    for package_id, entry in entries:
        depends = entry.get("dependencies")
        for name in depends if isinstance(depends, dict) else ():
            child = ids.get(pypi_name(name)) if isinstance(name, str) else None
            if child is not None and child != package_id:
                pulled_by[child].add(package_id)
    return relationships, dict(pulled_by), dev, skipped


def pyproject_names(data: bytes) -> frozenset[str]:
    """The project's own requirements in `pyproject.toml`, by name.

    Args:
        data: The file's bytes.

    Returns:
        Normalised names from `[project]` dependencies and optional
        dependencies, and from Poetry's dependency tables and groups
        (`python` left out).

    Raises:
        Error: It is not TOML.
    """
    document = _toml(data)
    names: set[str] = set()
    project = document.get("project")
    if isinstance(project, dict):
        lists = [project.get("dependencies")]
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            lists.extend(optional.values())
        for items in lists:
            for text in items if isinstance(items, list) else ():
                found = (
                    _PEP508_NAME.match(text) if isinstance(text, str) else None
                )
                if found:
                    names.add(pypi_name(found.group(1)))
    tool = document.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
        groups = poetry.get("group")
        if isinstance(groups, dict):
            tables.extend(
                g.get("dependencies")
                for g in groups.values()
                if isinstance(g, dict)
            )
        for table in tables:
            for name in table if isinstance(table, dict) else ():
                if isinstance(name, str) and _PYPI_NAME.fullmatch(name):
                    names.add(pypi_name(name))
    names.discard("python")
    return frozenset(names)


def with_project(read: Read, names: frozenset[str]) -> Read:
    """Marks a poetry.lock's direct packages from `pyproject.toml`.

    Args:
        read: The poetry.lock graph.
        names: `pyproject_names`.

    Returns:
        The graph with the project as `root`, its requirements `direct`
        and pulled in by it, and every other package `indirect`.
    """
    relationships, pulled_by, dev, skipped = read
    marked = {_ROOT: "root"}
    joined = {child: set(parents) for child, parents in pulled_by.items()}
    for package_id in relationships:
        if package_id.rpartition("@")[0] in names:
            marked[package_id] = "direct"
            joined.setdefault(package_id, set()).add(_ROOT)
        else:
            marked[package_id] = "indirect"
    return marked, joined, dev, skipped


def parse_go_mod(data: bytes) -> Read:
    """Reads a `go.mod`: direct and indirect requirements only (V4-D34).

    Args:
        data: The file's bytes.

    Returns:
        The module as `root`, each requirement `direct` (pulled in by the
        module) or `indirect` (no parent named), as `path@version`.

    Raises:
        Error: It is not UTF-8 or names no module.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Error("the file is not valid UTF-8") from error
    module = None
    relationships: dict[str, str] = {}
    pulled_by: dict[str, set[str]] = {}
    skipped = 0
    block = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("module "):
            module = line.split(None, 1)[1].strip().strip('"')
            continue
        if line in ("require (",):
            block = True
            continue
        if block and line == ")":
            block = False
            continue
        if line.startswith("require ") and not line.endswith("("):
            line = line[len("require ") :]
        elif not block:
            continue
        indirect = "// indirect" in line
        parts = line.split("//", 1)[0].split()
        if (
            len(parts) != 2
            or not _GO_PATH.fullmatch(parts[0])
            or not (_GO_VERSION.fullmatch(parts[1]))
        ):
            skipped += bool(parts)
            continue
        package_id = f"{parts[0]}@{parts[1]}"
        relationships[package_id] = "indirect" if indirect else "direct"
        if not indirect:
            pulled_by[package_id] = {_ROOT}
    if module is None or not _GO_PATH.fullmatch(module):
        raise Error("not a go.mod (no module line)")
    relationships[_ROOT] = "root"
    return relationships, pulled_by, set(), skipped
