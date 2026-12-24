#!/usr/bin/env python3
"""Folds the per-PR change notes in `changes.d/` into `CHANGELOG.md`.

Each pull request that changes what a user sees adds its note as a file of
its own, `changes.d/<topic>.md`, instead of editing `CHANGELOG.md`, so
parallel pull requests do not conflict. This tool moves the notes into the
newest changelog entry, under `### Change notes`, newest first, and deletes
the files. Whoever prepares a release then sorts them into the entry's
`Added`, `Changed` and `Fixed` sections (`docs/releasing.md`).

Run it with `nox -s changes` at a release, or whenever several notes have
built up, in a pull request of its own. `--check` only validates the notes.

Order: by the time git first added each file, newest first; files git does
not know yet come first, by name.
"""

import argparse
import pathlib
import re
import subprocess  # nosec B404
import sys
from collections.abc import Sequence

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"
NOTES = ROOT / "changes.d"
SECTION = "### Change notes\n\n"
_README = "README.md"
_ENTRY = re.compile(r"^## \[", re.MULTILINE)
_END = re.compile(r"^(?:## |\[[^]]+\]: )", re.MULTILINE)
_PART = re.compile(r"^### ", re.MULTILINE)


class NoteError(ValueError):
    """A note is empty or is not a Markdown bullet list."""


def check_note(name: str, text: str) -> None:
    """Checks that a note is one or more top-level bullets.

    Args:
        name: The file name, for the error message.
        text: The file's text.

    Raises:
        NoteError: The note is empty, does not start with `- `, or has a
            line that is neither a bullet nor indented continuation text.
    """
    lines = text.rstrip("\n").split("\n")
    if not text.strip() or not lines[0].startswith("- "):
        raise NoteError(f"{name}: a note starts with a '- ' bullet")
    for number, line in enumerate(lines, start=1):
        if line and not line.startswith(("- ", "  ")):
            raise NoteError(
                f"{name}, line {number}: bullets only; indent a"
                " continuation line by two spaces"
            )


def fold(changelog: str, notes: Sequence[str]) -> str:
    """Inserts notes at the top of the newest entry's change notes.

    The section is made, before the entry's first `###` section, when the
    entry has none.

    Args:
        changelog: The text of `CHANGELOG.md`.
        notes: The notes' texts, in the order they appear.

    Returns:
        The new text of `CHANGELOG.md`.

    Raises:
        NoteError: `CHANGELOG.md` has no `## [version]` entry.
    """
    entry = _ENTRY.search(changelog)
    if entry is None:
        raise NoteError("CHANGELOG.md has no '## [version]' entry")
    body = changelog.index("\n", entry.start()) + 1
    end = _END.search(changelog, body)
    stop = end.start() if end else len(changelog)
    added = "".join(note.rstrip("\n") + "\n" for note in notes)
    at = changelog.find(SECTION, body, stop)
    if at >= 0:
        at += len(SECTION)
        return changelog[:at] + added + changelog[at:]
    part = _PART.search(changelog, body, stop)
    at = part.start() if part else stop
    lead = "" if changelog[:at].endswith("\n\n") else "\n"
    return changelog[:at] + lead + SECTION + added + "\n" + changelog[at:]


def _added_at(path: pathlib.Path) -> int:
    """Returns when git first added a file (Unix time), or 0 if never."""
    done = subprocess.run(  # nosec B603 B607
        [
            "git",
            "log",
            "--diff-filter=A",
            "--format=%ct",
            "--",
            str(path.relative_to(ROOT)),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    times = done.stdout.split()
    return int(times[-1]) if times else 0


def _note_files() -> list[pathlib.Path]:
    """Returns the note files, newest first."""
    files = sorted(p for p in NOTES.glob("*.md") if p.name != _README)
    unknown = [p for p in files if not _added_at(p)]
    known = [p for p in files if p not in unknown]
    return unknown + sorted(known, key=_added_at, reverse=True)


def main(argv: Sequence[str] | None = None) -> int:
    """Runs the command line tool.

    Args:
        argv: The arguments, without the program name.

    Returns:
        The exit status.
    """
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n", maxsplit=1)[0]
    )
    parser.add_argument(
        "--check", action="store_true", help="only validate the notes"
    )
    args = parser.parse_args(argv)
    files = _note_files()
    try:
        texts = [p.read_text(encoding="utf-8") for p in files]
        for path, text in zip(files, texts):
            check_note(path.name, text)
        if args.check or not files:
            print(f"{len(files)} change note(s) to fold")
            return 0
        changelog = CHANGELOG.read_text(encoding="utf-8")
        CHANGELOG.write_text(fold(changelog, texts), encoding="utf-8")
    except NoteError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for path in files:
        path.unlink()
    print(f"folded {len(files)} change note(s) into {CHANGELOG.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
