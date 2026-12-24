#!/usr/bin/env python3
"""Checks that a release tag matches the package version and the changelog.

The release workflow (`.github/workflows/release.yml`) runs this first, so
a tag that disagrees with `pyproject.toml`, or a version with no dated entry
in `CHANGELOG.md`, stops before anything is built (RP-D2
and RP-D3).

Usage: `python tools/check_release.py v0.2.0`. Exits 0 when all agree, and
1 with one line naming the problem otherwise. With `--notes`, it then
prints the version's changelog entry, for the GitHub Release.
"""

import argparse
import pathlib
import re
import sys
import tomllib
from collections.abc import Sequence

ROOT = pathlib.Path(__file__).resolve().parent.parent

# SemVer core with an optional PEP 440 pre-release (a, b or rc), which is
# what PyPI accepts (RP-D2).
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:(?:a|b|rc)[0-9]+)?")
_DATED = r"## \[{v}\] - [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}$"
# A development version (`1.0.0.dev0`) sits on `main` between releases. Its tag
# would not look like a pre-release to the workflow, so it is never released.
_DEV = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:(?:a|b|rc)[0-9]+)?\.dev[0-9]+")


class ReleaseError(ValueError):
    """The tag, the package version and the changelog disagree."""


def check(tag: str, version: str, changelog: str) -> None:
    """Checks a release tag against the version and the changelog.

    A pre-release (`0.2.0rc1`) needs only its final version's entry, which
    may still say "unreleased"; a final release needs an entry with a date.

    Args:
        tag: The pushed tag, such as `v0.2.0`.
        version: The `version` in `pyproject.toml`.
        changelog: The text of `CHANGELOG.md`.

    Raises:
        ReleaseError: Naming the first problem found. The message never
            repeats a value that is not a valid version.
    """
    if _DEV.fullmatch(version):
        raise ReleaseError(
            "pyproject.toml has a development version, which is never released"
        )
    if not _VERSION.fullmatch(version):
        raise ReleaseError("pyproject.toml has no valid release version")
    if tag != f"v{version}":
        raise ReleaseError("the tag is not v<version of pyproject.toml>")
    final = re.split(r"(?:a|b|rc)", version)[0]
    if final != version:
        pattern = rf"## \[{re.escape(final)}\] - "
        if not re.search(pattern, changelog, re.MULTILINE):
            raise ReleaseError(f"CHANGELOG.md has no entry for {final}")
        return
    dated = _DATED.format(v=re.escape(version))
    if not re.search(dated, changelog, re.MULTILINE):
        raise ReleaseError(f"CHANGELOG.md has no dated entry for {version}")


def notes(version: str, changelog: str) -> str:
    """Returns the changelog entry of a version, without its heading.

    A pre-release takes its final version's entry.

    Args:
        version: A version that `check` accepted.
        changelog: The text of `CHANGELOG.md`.

    Returns:
        The entry's text, from below its heading to the next `## ` heading
        or link definitions, stripped.
    """
    final = re.split(r"(?:a|b|rc)", version)[0]
    lines = changelog.splitlines()
    start = next(
        i for i, line in enumerate(lines) if line.startswith(f"## [{final}] - ")
    )
    body: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith("## ") or re.match(r"\[[^]]+\]: ", line):
            break
        body.append(line)
    return "\n".join(body).strip()


def main(argv: Sequence[str] | None = None) -> int:
    """Runs the check on this repository's files.

    Args:
        argv: Command-line arguments; the tag.

    Returns:
        0 when the tag, version and changelog agree, else 1.
    """
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag")
    parser.add_argument("--notes", action="store_true")
    args = parser.parse_args(argv)
    tag = args.tag
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    changelog = (ROOT / "CHANGELOG.md").read_text("utf-8")
    try:
        check(tag, project["project"]["version"], changelog)
    except ReleaseError as error:
        print(f"release check failed: {error}", file=sys.stderr)
        return 1
    if args.notes:
        print(notes(project["project"]["version"], changelog))
    else:
        print("release check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
