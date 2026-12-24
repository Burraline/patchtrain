"""Docs and source cite decisions and spec rows, not issue or PR numbers.

The public repository starts from one commit, so an issue or pull request
number from the earlier repository would point at nothing, or at the wrong
item. Decision records, spec rows and plain words say why instead.
"""

import pathlib
import re

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_SUFFIXES = {".md", ".py", ".json", ".yaml", ".yml", ".sql", ".toml"}
# `#123` and `#270` are the examples that docs use to show the convention.
_EXAMPLES = {"#123", "#270"}
_NUMBER = re.compile(
    r"(?<![\w/&])#\d{1,4}\b"
    r"|\b(?:PRs?|[Ii]ssues?|[Pp]ull requests?) \d+\b"
    r"|github\.com/(?:Burraline|Shisa-Works)/[\w.-]+/(?:issues|pull)/\d+"
)


def _files():
    for top in ("docs", "src"):
        for path in sorted((_ROOT / top).rglob("*")):
            if path.is_file() and path.suffix in _SUFFIXES:
                yield path


def _numbers(text):
    return [
        match.group()
        for match in _NUMBER.finditer(text)
        if match.group() not in _EXAMPLES
    ]


@pytest.mark.parametrize(
    "path", list(_files()), ids=lambda path: str(path.relative_to(_ROOT))
)
def test_no_issue_or_pr_number(path):
    assert _numbers(path.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    "text, found",
    [
        ("built in PR 29.", ["PR 29"]),
        ("(issue #22, part 1)", ["#22"]),
        ("issues #8, #10 and #11", ["#8", "#10", "#11"]),
        (
            "see https://github.com/Burraline/patchtrain/pull/12",
            ["github.com/Burraline/patchtrain/pull/12"],
        ),
        ("`#270 Count unmapped findings`", []),
        ("`Refs: #123`", []),
        ("https://github.com/microsoft/TypeScript/issues/14116", []),
        ("&#8212; and C#7 and step 7", []),
    ],
)
def test_the_check_finds_numbers_and_skips_examples(text, found):
    assert _numbers(text) == found


_WORKFLOW_WORDS = re.compile(r"(?i)\bcoordinator\b|\bproject chat\b")


@pytest.mark.parametrize(
    "path", list(_files()), ids=lambda path: str(path.relative_to(_ROOT))
)
def test_no_private_workflow_words(path):
    # An outside reader cannot tell who these are; a row says "the owner's
    # answer" or "a build detail, not put to the owner" instead.
    text = path.read_text(encoding="utf-8")
    assert _WORKFLOW_WORDS.findall(text) == []
