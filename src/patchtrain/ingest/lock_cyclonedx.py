"""The dependency graph of a CycloneDX SBOM.

Spec v0.4 V4-D10 and V4-D35, accepted by the owner on 2026-12-20: the
graph only (`components` and `dependencies`, JSON 1.4 to 1.6, widened
to 1.7 by the owner on 2026-12-21 because Trivy writes 1.7), given
with `ingest --lockfile bom.cdx.json`. It is how Maven findings get
their parents. Findings from a `vulnerabilities` section come with VEX
ingest, so that section is not read here.

A component is joined to findings by its package URL, read into the ID
the scanners use (`group:artifact@version` for Maven, `name@version` for
npm, PyPI, normalised, and Go). A component with no usable package URL
is skipped and counted. The metadata component is the root; what it
depends on is direct and everything else indirect. Without one, every
package is `unknown` and only the dependents are named. A package that
an application component with no package URL depends on (Trivy writes
the `pom.xml` so, above the project's own module) is a project module:
`root`, and what it depends on is direct. The SBOM is
untrusted input: names and versions are checked by pattern, nested
components are read to a fixed depth, and nothing is echoed.
"""

import collections
import re
import urllib.parse
from collections.abc import Iterator, Mapping
from typing import Any, Final

from patchtrain.ingest import lock_python_go
from patchtrain.ingest import trivy_graph

SPEC_VERSIONS: Final = frozenset({"1.4", "1.5", "1.6", "1.7"})
_MAX_DEPTH: Final = 8
_ROOT: Final = "(project)"
_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,127}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_!~-]{0,127}")
_GO_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/-]{0,383}")


class Error(ValueError):
    """The SBOM cannot be read. The message never repeats its content."""


def package_id(purl: object) -> str | None:
    """The scanners' ID for a package URL.

    Args:
        purl: A component's `purl`.

    Returns:
        `group:artifact@version` (Maven), `name@version` (npm, with its
        scope; PyPI, normalised; Go, by module path), or None for another
        type or a URL that is not usable.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    body = purl[4:].partition("?")[0].partition("#")[0]
    path, _, version = body.rpartition("@")
    kind, _, rest = path.partition("/")
    version = urllib.parse.unquote(version)
    if not _VERSION.fullmatch(version):
        return None
    parts = [urllib.parse.unquote(p) for p in rest.split("/")]
    name = None
    if kind == "maven" and len(parts) == 2 and all(map(_PART.fullmatch, parts)):
        name = f"{parts[0]}:{parts[1]}"
    elif kind == "npm" and 1 <= len(parts) <= 2:
        candidate = "/".join(parts)
        if trivy_graph.NPM_NAME.fullmatch(candidate):
            name = candidate
    elif kind == "pypi" and len(parts) == 1 and _PART.fullmatch(parts[0]):
        name = lock_python_go.pypi_name(parts[0])
    elif kind == "golang" and _GO_PATH.fullmatch("/".join(parts)):
        name = "/".join(parts)
    return None if name is None else f"{name}@{version}"


def _components(items: object, depth: int = 0) -> Iterator[Mapping[str, Any]]:
    """Every component, nested ones too, to `_MAX_DEPTH`."""
    if depth > _MAX_DEPTH or not isinstance(items, list):
        return
    for item in items:
        if isinstance(item, dict):
            yield item
            yield from _components(item.get("components"), depth + 1)


def parse(document: object) -> lock_python_go.Read:
    """Reads a CycloneDX SBOM's graph.

    Args:
        document: The decoded JSON.

    Returns:
        Relationships, who pulls in whom, no development marks (CycloneDX
        has none), and how many components were skipped.

    Raises:
        Error: It is not a CycloneDX JSON SBOM of version 1.4 to 1.7, or
            it lists more than `trivy_graph.MAX_PACKAGES` components.
    """
    if (
        not isinstance(document, dict)
        or document.get("bomFormat") != "CycloneDX"
        or document.get("specVersion") not in SPEC_VERSIONS
    ):
        raise Error("not a CycloneDX JSON SBOM of version 1.4 to 1.7")
    refs, manifests, skipped = _refs(document)
    metadata = document.get("metadata")
    top = metadata.get("component") if isinstance(metadata, dict) else None
    top_ref = top.get("bom-ref") if isinstance(top, dict) else None
    if isinstance(top_ref, str):
        refs[top_ref] = _ROOT
        manifests.discard(top_ref)
    known = isinstance(top_ref, str)
    edges: list[tuple[str, str]] = []
    dependencies = document.get("dependencies")
    for entry in dependencies if isinstance(dependencies, list) else ():
        ref = entry.get("ref") if isinstance(entry, dict) else None
        if not isinstance(ref, str):
            continue
        children = entry.get("dependsOn")
        for child in children if isinstance(children, list) else ():
            if isinstance(child, str) and child in refs and child != ref:
                edges.append((ref, refs[child]))
            if len(edges) > trivy_graph.MAX_EDGES:
                raise Error("the SBOM is larger than the graph limits")
    # A package a manifest (Trivy's `pom.xml` component) depends on is a
    # project module, as Trivy's own JSON report calls it `root`.
    roots = {child for ref, child in edges if ref in manifests}
    relationships = {
        i: "indirect" if known else "unknown"
        for i in refs.values()
        if i != _ROOT
    }
    relationships.update(dict.fromkeys(roots, "root"))
    if known:
        relationships[_ROOT] = "root"
    pulled_by: dict[str, set[str]] = collections.defaultdict(set)
    for ref, child in edges:
        parent = refs.get(ref)
        if parent is None or child == _ROOT or child in roots:
            continue
        pulled_by[child].add(parent)
        if parent == _ROOT or parent in roots:
            relationships[child] = "direct"
    return relationships, dict(pulled_by), set(), skipped


def _refs(document: Mapping[str, Any]) -> tuple[dict[str, str], set[str], int]:
    """Each component's `bom-ref` and ID, the manifests, and the skipped.

    Args:
        document: The SBOM.

    Returns:
        The package IDs by `bom-ref`; the `bom-ref`s of application
        components with no package URL (manifests such as `pom.xml`);
        and how many components had no usable package URL.

    Raises:
        Error: More than `trivy_graph.MAX_PACKAGES` components.
    """
    refs: dict[str, str] = {}
    manifests: set[str] = set()
    skipped = 0
    for count, component in enumerate(_components(document.get("components"))):
        if count >= trivy_graph.MAX_PACKAGES:
            raise Error(
                f"the SBOM has more than {trivy_graph.MAX_PACKAGES} components"
            )
        found = package_id(component.get("purl"))
        ref = component.get("bom-ref")
        if found is None:
            skipped += 1
            if component.get("type") == "application" and isinstance(ref, str):
                manifests.add(ref)
        elif isinstance(ref, str):
            refs[ref] = found
    return refs, manifests, skipped
