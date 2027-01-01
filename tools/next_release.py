#!/usr/bin/env python3
"""Lists what has merged into `main` since the latest final release.

The `next-release` workflow (`.github/workflows/next-release.yml`) runs
this on every push to `main` and puts its output in one open issue,
"Next release", so the owner sees what the next release would hold. It
reads only the local git history: it makes no request, and it never tags,
releases or uploads anything (`docs/releasing.md`).

Usage: `python -I tools/next_release.py [--repo OWNER/NAME]`. Prints the
issue body as Markdown.
"""

import argparse
import re
import subprocess  # nosec B404 - runs git with fixed arguments only
import sys
from collections.abc import Sequence

# A final release tag, such as `v1.0.1`; pre-release tags are skipped.
_FINAL = re.compile(r"v([0-9]+)\.([0-9]+)\.([0-9]+)")
_PR = re.compile(r"\(#([0-9]+)\)$")


def latest_final(tags: Sequence[str]) -> str | None:
    """Picks the highest final release tag.

    Args:
        tags: Tag names, such as `v1.0.0`, `v1.0.1rc1` and `v1.0.1`.

    Returns:
        The highest tag of the form `v<major>.<minor>.<patch>`, or None
        when there is none.
    """
    finals = [
        (tuple(int(part) for part in match.groups()), tag)
        for tag in tags
        if (match := _FINAL.fullmatch(tag))
    ]
    return max(finals)[1] if finals else None


def _quiet(subject: str) -> str:
    """Keeps a commit subject from mentioning people or breaking the list."""
    return subject.replace("\r", " ").replace("\n", " ").replace("@", "&#64;")


def body(tag: str | None, commits: Sequence[tuple[str, str]], repo: str) -> str:
    """Writes the issue body.

    Args:
        tag: The latest final release tag, or None before the first one.
        commits: `(sha, subject)` pairs on `main` after `tag`, newest first.
        repo: The repository, `OWNER/NAME`, for the links.

    Returns:
        The Markdown body, ending with a newline.
    """
    since = f"[{tag}](https://github.com/{repo}/releases/tag/{tag})"
    lines = [
        f"Merged into `main` since {since if tag else "the start"}, "
        "and not yet in a release. The `next-release` workflow rewrites "
        "this list on every push to `main`, so edits here are lost. This "
        "issue is not a release: releasing follows `docs/releasing.md`.",
        "",
    ]
    if not commits:
        lines.append("Nothing has merged since the latest release.")
    for sha, subject in commits:
        short = sha[:7]
        link = f"[`{short}`](https://github.com/{repo}/commit/{sha})"
        pr = _PR.search(subject)
        number = f" #{pr.group(1)}" if pr else ""
        text = _quiet(_PR.sub("", subject).strip())
        lines.append(f"- {text}{number} ({link})")
    return "\n".join(lines) + "\n"


def _git(*args: str) -> str:
    # git from PATH, with this file's own arguments and no shell.
    return subprocess.run(  # nosec B603 B607
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def main(argv: Sequence[str] | None = None) -> int:
    """Prints the "Next release" issue body for the current checkout.

    Args:
        argv: Command-line arguments; `sys.argv[1:]` when None.

    Returns:
        The exit code: 0.
    """
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default="Burraline/patchtrain")
    args = parser.parse_args(argv)
    tag = latest_final(_git("tag", "--list", "v*", "--merged", "HEAD").split())
    span = f"{tag}..HEAD" if tag else "HEAD"
    log = _git("log", "--first-parent", "--format=%H%x00%s", span)
    commits = [
        (sha, subject)
        for line in log.splitlines()
        for sha, _, subject in [line.partition("\0")]
    ]
    sys.stdout.write(body(tag, commits, args.repo))
    return 0


if __name__ == "__main__":
    sys.exit(main())
