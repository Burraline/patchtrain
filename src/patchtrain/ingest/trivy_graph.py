"""Reads the dependency graph from a Trivy result (V4-D24).

Trivy run with `--list-all-pkgs` lists every package of a result in
`Packages`, each with an `ID`, a `Relationship` (`root`, `workspace`,
`direct`, `indirect` or `unknown`) and `DependsOn` (the IDs it pulls in).
From that, a transitive package's direct parents are the `direct` packages
that reach it.

The graph is untrusted input like the rest of the report (decision 0014):
the package and edge counts are capped, a `Relationship` this module does
not know drops the whole graph of that result rather than guess, an ID that
is not a short printable string is skipped, a cycle cannot loop the walk,
and nothing the file says is repeated in an error. A result without a graph
gives no parents; nothing is refused for it.
"""

import collections
import re
from collections.abc import Mapping
from typing import Any, Final

from patchtrain.ingest import common

MAX_PACKAGES: Final = 1_000_000
"""The most `Packages` entries one result may list."""
MAX_EDGES: Final = 5_000_000
"""The most `DependsOn` entries one result may list, over all packages."""
MAX_PARENTS: Final = 10
"""The most direct parents named for one package, in sorted order."""
MAX_DEPENDENTS: Final = 10
"""The most dependents kept for one package, in sorted order: each may cost
a registry request."""

_RELATIONSHIPS: Final = frozenset(
    {"root", "workspace", "direct", "indirect", "unknown"}
)
_ID = re.compile(r"[A-Za-z0-9@][\x21-\x7e]{0,383}")
_SUFFIX = re.compile(r"::[0-9a-f]{1,64}\Z")
"""Trivy's own suffix on some IDs, such as a Maven PkgID's `::1a2b3c4d`."""
_MAVEN_ID = re.compile(r"([^:@]+:[^:@]+):([^:@]+)")
"""A Maven `group:artifact:version`, once any suffix is cut."""
NPM_NAME = re.compile(
    r"(?:@[A-Za-z0-9~][A-Za-z0-9._~-]{0,213}/)?"
    r"[A-Za-z0-9~][A-Za-z0-9._~-]{0,213}"
)
NPM_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,127}")


class Graph:
    """One result's packages: each one's relationship and who pulls it in."""

    __slots__ = ("relationships", "pulled_by", "found")

    def __init__(
        self,
        relationships: dict[str, str],
        pulled_by: dict[str, set[str]],
    ) -> None:
        """Holds the graph.

        Args:
            relationships: Package ID to its relationship.
            pulled_by: Package ID to the IDs that list it in `DependsOn`.
        """
        self.relationships = relationships
        self.pulled_by = pulled_by
        self.found: dict[str, frozenset[str]] = {}


UNREADABLE: Final = Graph({}, {})
"""What `read` returns for a graph Trivy wrote that cannot be read: a
package's `Relationship` is not text or not one this module knows. It
names no parent, as no graph does, but is counted apart."""


def _id(value: object) -> str | None:
    """A package ID if it is a short printable string, else None.

    Args:
        value: An `ID` or a `DependsOn` entry.

    Returns:
        The ID, or None.
    """
    if isinstance(value, str) and _ID.fullmatch(value):
        return value
    return None


def read(result: Mapping[str, Any]) -> Graph | None:
    """Reads a result's dependency graph.

    Args:
        result: One result of the report.

    Returns:
        The graph; None when the result lists no packages or no package has
        a `Relationship`; `UNREADABLE` when one has a relationship that is
        not text or that this module does not know.

    Raises:
        ScanParseError: `Packages` or a `DependsOn` is not a list, or the
            result lists more packages or edges than the limits.
    """
    packages = result.get("Packages", [])
    if not isinstance(packages, list):
        raise common.ScanParseError("a result's Packages is not a list")
    if len(packages) > MAX_PACKAGES:
        raise common.ScanParseError(
            f"a result has more than {MAX_PACKAGES} packages"
        )
    relationships: dict[str, str] = {}
    pulled_by: dict[str, set[str]] = collections.defaultdict(set)
    edges = 0
    told = False
    for package in packages:
        if not isinstance(package, dict):
            continue
        relationship = package.get("Relationship", "unknown")
        if (
            not isinstance(relationship, str)
            or relationship not in _RELATIONSHIPS
        ):
            return UNREADABLE
        told = told or "Relationship" in package
        depends = package.get("DependsOn") or []
        if not isinstance(depends, list):
            raise common.ScanParseError("a package's DependsOn is not a list")
        edges += len(depends)
        if edges > MAX_EDGES:
            raise common.ScanParseError(
                f"a result has more than {MAX_EDGES} dependency edges"
            )
        package_id = _id(package.get("ID"))
        if package_id is None:
            continue
        relationships[package_id] = relationship
        for child in depends:
            child_id = _id(child)
            if child_id is not None and child_id != package_id:
                pulled_by[child_id].add(package_id)
    if not told:
        return None
    return Graph(relationships, dict(pulled_by))


def npm_packages(result: Mapping[str, Any]) -> set[tuple[str, str]]:
    """The npm packages a result lists as installed.

    Args:
        result: One `lang-pkgs` result of an npm type, whose `Packages`
            `read` has already checked.

    Returns:
        `(name, version)` of each entry with a valid npm name and a short
        version; other entries are skipped.
    """
    found = set()
    packages = result.get("Packages") or []
    for package in packages if isinstance(packages, list) else ():
        if not isinstance(package, dict):
            continue
        name, version = package.get("Name"), package.get("Version")
        if (
            isinstance(name, str)
            and NPM_NAME.fullmatch(name)
            and isinstance(version, str)
            and NPM_VERSION.fullmatch(version)
        ):
            found.add((name, version))
    return found


def direct_parents(graph: Graph | None, package_id: object) -> tuple[str, ...]:
    """Names the direct dependencies that pull in a transitive package.

    The walk goes up `DependsOn` from the package, stops at each `direct`
    package it meets (that is a parent) and at `root` and `workspace`
    packages, and passes through `indirect` and `unknown` ones. Each package
    is visited once, so a cycle ends the walk. Each answer (every parent,
    before the cap) is kept on the graph, and a later walk that reaches a
    package already answered takes that answer instead of walking on, so
    a long chain is walked once, not once per package on it.

    Args:
        graph: The result's graph from `read`, or None.
        package_id: The vulnerability's `PkgID`.

    Returns:
        Up to `MAX_PARENTS` parent IDs (written by `shown_id`), sorted.
        Empty when there is no
        graph, the package is not in it, or the package is not `indirect`
        (a direct package is its own parent and needs none named).
    """
    found = _id(package_id)
    if graph is None or found is None:
        return ()
    if graph.relationships.get(found) != "indirect":
        return ()
    if found not in graph.found:
        graph.found[found] = _walk(graph, found)
    shown = {shown_id(parent) for parent in graph.found[found]}
    return tuple(sorted(shown)[:MAX_PARENTS])


def shown_id(package_id: str) -> str:
    """A parent's ID written as `name@version` in every ecosystem.

    Trivy writes Maven IDs as `group:artifact:version`, often with its own
    `::hash` suffix. The suffix is cut and the version joined
    with `@`, as the lockfile reader and the npm, PyPI and Go IDs write
    it. Any other ID is returned as it is.

    Args:
        package_id: A package ID from the graph.

    Returns:
        The ID to store and show.
    """
    cut = _SUFFIX.sub("", package_id, count=1)
    if "::" in cut:
        return package_id
    maven = _MAVEN_ID.fullmatch(cut)
    return f"{maven[1]}@{maven[2]}" if maven else cut


def dependents(graph: Graph | None, package_id: object) -> tuple[str, ...]:
    """Names the packages that list one package in their `DependsOn`.

    Trivy lists peer dependencies there too, so these are the packages
    whose own peer range may rule out the fix (V4-D14). The
    project itself (`root`, `workspace`) is left out:
    it has no registry entry.

    Args:
        graph: The result's graph from `read`, or None.
        package_id: The vulnerability's `PkgID`.

    Returns:
        Up to `MAX_DEPENDENTS` package IDs, sorted; empty when there is no
        graph or the package is not in it.
    """
    found = _id(package_id)
    if graph is None or found is None:
        return ()
    return tuple(
        sorted(
            parent
            for parent in graph.pulled_by.get(found, ())
            if graph.relationships.get(parent) not in ("root", "workspace")
        )[:MAX_DEPENDENTS]
    )


def _walk(graph: Graph, start: str) -> frozenset[str]:
    """Every direct parent above one package, using earlier answers.

    Args:
        graph: The result's graph.
        start: An `indirect` package's ID.

    Returns:
        The IDs of every `direct` package that reaches it.
    """
    parents: set[str] = set()
    seen = {start}
    queue = collections.deque([start])
    while queue:
        for above in graph.pulled_by.get(queue.popleft(), ()):
            if above in seen:
                continue
            seen.add(above)
            relationship = graph.relationships.get(above, "unknown")
            if relationship == "direct":
                parents.add(above)
            elif above in graph.found:
                parents |= graph.found[above]
            elif relationship in ("indirect", "unknown"):
                queue.append(above)
    return frozenset(parents)
