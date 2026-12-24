"""Alpine SecDB, every release branch (V2B-D5, V2B-D17).

Alpine publishes, per release branch, the security fixes of each package as
`https://secdb.alpinelinux.org/v3.N/main.json` and `community.json`, licensed
CC-BY-SA 4.0. The same files go to every user, so the requests name nothing
of the user's: the branch list is read from the site's own index, never from
the fleet. Read on 2026-12-04: branches `v3.2` to `v3.25`, about 80 to 150
KB per file, 3.1 MB for every branch.

Each file lists packages by their **origin** (source) name, each with
`secfixes`: a fixed version (`3.1.4-r1`) mapped to the CVEs it fixes, where
the version `0` means the branch was never affected. There is no "affected,
no fix yet" entry: SecDB lists fixes only.

The files are untrusted. The index is read with a strict pattern; each file
must be the branch and repository asked for, within a size cap, with strict
types and plain printable ASCII; a CVE entry may carry other IDs after a
space (`CVE-2026-1 GHSA-...`), which are dropped; a fixed version is kept as
text for the comparator to judge; and no message repeats a file. A package
entry that cannot be read (a bad name, CVE list, or an object that names a
key twice) is counted and skipped; 10 or more and over 1% of a file's
entries refuse that file, as for Debian. The branches are stored
together as one snapshot.
"""

import dataclasses
import json
import re
from collections.abc import Callable, Iterator, Mapping
from typing import Any, Final

from patchtrain.domain import identity
from patchtrain.feeds import errors
from patchtrain.feeds import http
from patchtrain.feeds import strict_json

BASE: Final = "https://secdb.alpinelinux.org"
REPOSITORIES: Final = ("main", "community")
MAX_INDEX_BYTES: Final = 64 * 1024
MAX_FILE_BYTES: Final = 8 * 1024 * 1024
MAX_BRANCHES: Final = 64
MAX_PACKAGES: Final = 20_000
MAX_FIXES: Final = 200_000
SPACING_SECONDS: Final = 0.2
MIN_REFUSED_ALLOWED: Final = 10
MAX_REFUSED_FRACTION: Final = 0.01
"""Real files, read 2026-12-04: 24 branches (`v3.2` to `v3.25`; `v3.2` has
no `community`), 3.1 MB in all, at most 151 KB and 400 packages per file.
The caps are many times those. Requests are made one at a
time, 0.2 s apart (Alpine states no limit)."""

_BRANCH = re.compile(r"v3\.[0-9]{1,3}")
_INDEX_LINK = re.compile(r'href="(v3\.[0-9]{1,3})/"')
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]{0,127}")
# A fixed version is kept as text: printable ASCII with no space. Stage 1
# reads it with the `apk` comparator, and one it cannot read makes only that
# CVE `UNKNOWN`. The real v3.25 `community` file of 2026-12-04 has one
# (`2.6.15:-r0`), so refusing the file for it would lose every branch.
_VERSION = re.compile(r"[!-~]{1,128}")
_MAX_ID_TEXT = 256
_FORMAT = 1


@dataclasses.dataclass(frozen=True)
class AlpineSecdb:
    """The fixes of every downloaded branch, for Stage 1.

    Attributes:
        branches: The branches held (`v3.20`).
        fix_count: Package, version and CVE triples read.
    """

    branches: frozenset[str]
    fix_count: int
    _index: Mapping[tuple[str, str, str], tuple[str, ...]] = dataclasses.field(
        default_factory=dict, repr=False, compare=False
    )

    def fixes(self, branch: str, package: str, cve_id: str) -> tuple[str, ...]:
        """Returns the versions that fix one CVE in one package and branch.

        Args:
            branch: The branch (`v3.20`).
            package: The package name, matched exactly against the origin
                names SecDB uses.
            cve_id: The CVE, upper case.

        Returns:
            The fixed versions, `0` meaning never affected, in file order
            (`main` first). Empty when SecDB lists none: that is not a
            statement that the package is unaffected.
        """
        return self._index.get((branch, package, cve_id), ())


def _error(message: str) -> errors.FeedFormatError:
    return errors.FeedFormatError(f"Alpine SecDB: {message}")


def _reject_constant(_: str) -> Any:
    raise ValueError("not a JSON number")


def branches(index_page: bytes) -> tuple[str, ...]:
    """Reads the release branches from SecDB's index page.

    Args:
        index_page: The page's bytes.

    Returns:
        The `v3.N` branches it links to, oldest first. `edge` and anything
        else are left out.

    Raises:
        FeedFormatError: The page is not ASCII text, links no branch, or
            links more than the limit.
    """
    try:
        text = index_page.decode("ascii")
    except UnicodeDecodeError as error:
        raise _error("the index is not ASCII text") from error
    found = sorted(
        set(_INDEX_LINK.findall(text)), key=lambda b: int(b.split(".")[1])
    )
    if not found:
        raise _error("the index lists no release branch")
    if len(found) > MAX_BRANCHES:
        raise _error("the index lists more branches than the limit")
    return tuple(found)


def _cves(raw: object) -> list[str] | None:
    """The CVE IDs of one fixed version; None when the list is unusable."""
    if not isinstance(raw, list):
        return None
    found = []
    for item in raw:
        if (
            not isinstance(item, str)
            or len(item) > _MAX_ID_TEXT
            or not item.isascii()
            or not item.isprintable()
        ):
            return None
        first = item.split(" ", 1)[0].upper()
        if identity.CVE_ID.fullmatch(first):
            found.append(first)
    return found


def _entry_name(item: object) -> str | None:
    """Reads the package name of one package entry, if it is usable.

    Args:
        item: One element of the file's `packages`.

    Returns:
        The package name, or None when the entry has none that matches the
        pattern.
    """
    pkg = item.get("pkg") if isinstance(item, dict) else None
    name = pkg.get("name") if isinstance(pkg, dict) else None
    if isinstance(name, str) and _PACKAGE.fullmatch(name):
        return name
    return None


def _package_entry(item: object) -> tuple[str, dict[str, list[str]]] | None:
    """Reads one package entry of a repository file.

    Args:
        item: One element of the file's `packages`.

    Returns:
        The package name and its fixed versions with their CVE IDs, or None
        when the name, a fixed version or a CVE list cannot be read, or an
        object in it names a key twice.
    """
    name = _entry_name(item)
    pkg = item.get("pkg") if isinstance(item, dict) else None
    secfixes = pkg.get("secfixes") if isinstance(pkg, dict) else None
    if name is None or not isinstance(secfixes, dict):
        return None
    found: dict[str, list[str]] = {}
    for version, raw_cves in secfixes.items():
        cves = _cves(raw_cves)
        if not _VERSION.fullmatch(version) or cves is None:
            return None
        found[version] = cves
    return name, found


def _repository(
    raw: object, branch: str, repository: str
) -> tuple[dict[str, dict[str, list[str]]], set[str] | None]:
    """Checks one repository file and keeps its fixes.

    Args:
        raw: The parsed file.
        branch: The branch it must be (`v3.20`).
        repository: The repository it must be (`main`).

    Returns:
        Package to fixed version to CVE IDs, without the entries that
        cannot be read, and the names of the packages with an entry that
        cannot be read, or None when an entry that cannot be read has no
        readable name. An entry that cannot be read but names a package
        drops every entry of that package in the file (counted once), so
        a newer fix in the lost entry cannot leave an older one standing
        as the only fix; `_branch` drops it from the branch's other file
        too. An entry with no readable name could be any package, so
        `_branch` keeps no fix for the whole branch (owner,
        2026-12-06 and 2026-12-07).

    Raises:
        FeedFormatError: The file is not the branch and repository asked
            for, has the wrong shape, or too many of its package entries
            cannot be read (10 or more and over 1%).
    """
    if (
        not isinstance(raw, dict)
        or raw.get("distroversion") != branch
        or raw.get("reponame") != repository
    ):
        raise _error("a file is not the branch and repository asked for")
    packages = raw.get("packages")
    if not isinstance(packages, list) or len(packages) > MAX_PACKAGES:
        raise _error("a file has an unusable package list")
    kept: dict[str, dict[str, list[str]]] = {}
    refused = 0
    lost: set[str] = set()
    unnamed = False
    for item in packages:
        entry = _package_entry(item)
        if entry is None:
            refused += 1
            name = _entry_name(item)
            if name is None:
                unnamed = True
            else:
                lost.add(name)
            continue
        name, secfixes = entry
        fixes = kept.setdefault(name, {})
        for version, cves in secfixes.items():
            fixes.setdefault(version, []).extend(cves)
    if (
        refused >= MIN_REFUSED_ALLOWED
        and refused > len(packages) * MAX_REFUSED_FRACTION
    ):
        raise _error("too many package entries in a file cannot be read")
    if unnamed:
        return {}, None
    for name in lost:
        kept.pop(name, None)
    return kept, lost


def _branch(
    files: Mapping[str, object], branch: str
) -> dict[str, dict[str, dict[str, list[str]]]]:
    """Checks the repository files of one branch and keeps their fixes.

    Args:
        files: Repository name to its parsed file, for the repositories the
            branch has.
        branch: The branch (`v3.20`).

    Returns:
        Repository to package to fixed version to CVE IDs. A package with
        an entry that cannot be read in any file of the branch is dropped
        from every file of the branch (owner 2026-12-06), so an
        older fix in `community` cannot stand when `main` lost a newer one.
        An entry with no readable name in any file empties every file of
        the branch, since it could be a package of either (owner
        2026-12-07).

    Raises:
        FeedFormatError: A file is not what was asked for (see
            `_repository`).
    """
    checked = {
        repository: _repository(files[repository], branch, repository)
        for repository in REPOSITORIES
        if repository in files
    }
    if any(names is None for _, names in checked.values()):
        return {repository: {} for repository in checked}
    lost = set().union(*(names or set() for _, names in checked.values()))
    return {
        repository: {
            name: versions
            for name, versions in fixes.items()
            if name not in lost
        }
        for repository, (fixes, _) in checked.items()
    }


def _load(raw: bytes) -> object:
    try:
        return json.loads(
            raw,
            parse_constant=_reject_constant,
            object_pairs_hook=strict_json.unique_object,
        )
    except (ValueError, RecursionError) as error:
        raise _error("a file is not valid JSON") from error


def _stored_form(
    branch: str, repository: str, fixes: dict[str, dict[str, list[str]]]
) -> dict[str, object]:
    """One repository as stored: the file's own shape, CVEs and fixes only."""
    return {
        "distroversion": branch,
        "reponame": repository,
        "packages": [
            {"pkg": {"name": name, "secfixes": fixes[name]}}
            for name in sorted(fixes)
        ],
    }


def download(fetch: http.Fetcher, sleep: Callable[[float], None]) -> bytes:
    """Downloads every branch's files and returns the snapshot to store.

    The requests are the index page and, for each branch it lists, its
    `main.json` and `community.json`; none names anything of the user's. A
    repository a branch does not have (404) is left out.

    Args:
        fetch: Downloads a URL with a byte limit.
        sleep: Pauses between requests.

    Returns:
        The snapshot: one JSON document holding each file in its own shape,
        with only the package names, fixed versions and CVE IDs, written the
        same way each time, so unchanged data gives identical bytes.

    Raises:
        FeedError: A request failed, or a file is not what was asked for.
    """
    bundle: dict[str, dict[str, dict[str, object]]] = {}
    for branch in branches(fetch(f"{BASE}/", MAX_INDEX_BYTES)):
        files: dict[str, object] = {}
        for repository in REPOSITORIES:
            sleep(SPACING_SECONDS)
            try:
                raw = fetch(
                    f"{BASE}/{branch}/{repository}.json", MAX_FILE_BYTES
                )
            except errors.NotFoundError:
                continue
            files[repository] = _load(raw)
        for repository, fixes in _branch(files, branch).items():
            bundle.setdefault(branch, {})[repository] = _stored_form(
                branch, repository, fixes
            )
    if not bundle:
        raise _error("no branch has a file")
    return json.dumps(
        {"format": _FORMAT, "branches": bundle},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def _bundle(data: bytes) -> Iterator[tuple[str, str, str, list[str]]]:
    """Yields (branch, package, version, CVEs) of a stored snapshot."""
    if len(data) > MAX_FILE_BYTES * len(REPOSITORIES) * MAX_BRANCHES:
        raise _error("the snapshot is larger than the limit")
    raw = _load(data)
    held = raw.get("branches") if isinstance(raw, dict) else None
    if (
        not isinstance(raw, dict)
        or raw.get("format") != _FORMAT
        or not isinstance(held, dict)
        or not held
        or len(held) > MAX_BRANCHES
    ):
        raise _error("the snapshot is not a SecDB snapshot")
    for branch, files in held.items():
        if (
            not _BRANCH.fullmatch(branch)
            or not isinstance(files, dict)
            or not set(files) <= set(REPOSITORIES)
        ):
            raise _error("the snapshot has an unusable branch")
        for fixes in _branch(files, branch).values():
            for package, versions in fixes.items():
                for version, cves in versions.items():
                    yield branch, package, version, cves


def parse(data: bytes) -> AlpineSecdb:
    """Reads a stored snapshot.

    Args:
        data: The snapshot `download` returned.

    Returns:
        The fixes, indexed by branch, package and CVE.

    Raises:
        FeedFormatError: The snapshot is not valid, or breaks a limit.
    """
    index: dict[tuple[str, str, str], list[str]] = {}
    held: set[str] = set()
    count = 0
    for branch, package, version, cves in _bundle(data):
        held.add(branch)
        for cve in cves:
            count += 1
            if count > MAX_FIXES:
                raise _error("the snapshot has more fixes than the limit")
            versions = index.setdefault((branch, package, cve), [])
            if version not in versions:
                versions.append(version)
    return AlpineSecdb(
        frozenset(held),
        count,
        {key: tuple(value) for key, value in index.items()},
    )
