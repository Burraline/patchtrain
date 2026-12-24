"""Applying user VEX statements to findings (spec v0.4 V4-D43 to V4-D45).

Pure functions: the service loads the stored statements once per run and
asks here, for each finding, whether one says it is not affected.
"""

import dataclasses
from collections.abc import Iterable, Mapping, Sequence
from typing import Final

from patchtrain.domain import enums
from patchtrain.domain import records

_TYPES: Final = {
    enums.PackageEcosystem.NPM: "npm",
    enums.PackageEcosystem.MAVEN: "maven",
    enums.PackageEcosystem.PYPI: "pypi",
    enums.PackageEcosystem.GO: "golang",
    enums.PackageEcosystem.CARGO: "cargo",
    enums.PackageEcosystem.RUBYGEMS: "gem",
}
"""A finding's ecosystem to the package URL type its statements use."""


@dataclasses.dataclass(frozen=True)
class Said:
    """One statement as evaluate reads it.

    Attributes:
        author: Who made it.
        file_sha256: The file it came from.
        statement: The statement.
    """

    author: str
    file_sha256: str
    statement: records.UserVexStatement


Index = Mapping[tuple[str, str, str], Sequence[Said]]
"""(advisory, package URL type, name) to the statements about it."""


def index(rows: Iterable[tuple[str, str, records.UserVexStatement]]) -> Index:
    """Groups stored statements for lookup.

    Args:
        rows: (author, file SHA-256, statement), as stored.

    Returns:
        The statements by advisory, type and name.
    """
    found: dict[tuple[str, str, str], list[Said]] = {}
    for author, sha, statement in rows:
        key = (statement.advisory_id, statement.purl_type, statement.name)
        found.setdefault(key, []).append(Said(author, sha, statement))
    return found


def _versions(installed: str, purl_type: str) -> set[str]:
    """The spellings of an installed version a statement may use."""
    found = {installed}
    if purl_type == "golang":
        found.add(
            installed[1:] if installed.startswith("v") else "v" + installed
        )
    return found


def _pypi(name: str) -> str:
    """A PyPI name as package URLs normalise it."""
    out = []
    for ch in name.lower():
        out.append("-" if ch in "-_." else ch)
    collapsed = "".join(out)
    while "--" in collapsed:
        collapsed = collapsed.replace("--", "-")
    return collapsed


def decide(
    statements: Index,
    ecosystem: enums.PackageEcosystem | None,
    name: str | None,
    installed: str | None,
    advisories: Iterable[str],
) -> Said | None:
    """The statement that decides a finding, if any (V4-D43, V4-D44).

    Statements about the finding's advisory (or an alias the finding
    names) and its package match when they name no version or the
    installed one. Of those, the newest decides; on a tie, `not_affected`
    loses, so a document never clears a finding another one of the same
    time calls affected.

    Args:
        statements: `index` of the stored statements.
        ecosystem: The finding's package ecosystem.
        name: Its package name as stored.
        installed: Its installed version.
        advisories: Its advisory ID and aliases.

    Returns:
        The deciding statement, or None when none applies.
    """
    purl_type = _TYPES.get(ecosystem) if ecosystem is not None else None
    if purl_type is None or not name or not installed:
        return None
    key_name = _pypi(name) if purl_type == "pypi" else name
    versions = _versions(installed, purl_type)
    matched = [
        said
        for advisory in dict.fromkeys(a.upper() for a in advisories if a)
        for said in statements.get((advisory, purl_type, key_name), ())
        if said.statement.version is None or said.statement.version in versions
    ]
    if not matched:
        return None
    return max(
        matched,
        key=lambda s: (
            s.statement.issued_at,
            s.statement.status != "not_affected",
        ),
    )


def evidence(said: Said) -> str:
    """The rationale text for a deciding statement.

    Args:
        said: The statement.

    Returns:
        `VEX <status> by <author>: <justification or impact>` with the
        file's short hash.
    """
    statement = said.statement
    why = statement.justification or statement.impact or "no reason given"
    return (
        f"VEX {statement.status} by {said.author}: {why}"
        f" (file {said.file_sha256[:12]})"
    )
