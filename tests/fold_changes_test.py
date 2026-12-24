"""The change-note fold tool (`tools/fold_changes.py`)."""

import importlib.util
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).parent.parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "fold_changes", _ROOT / "tools" / "fold_changes.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["fold_changes"] = module
    spec.loader.exec_module(module)
    return module


fold_changes = _load()

_HEAD = "# Changelog\n\nIntro.\n\n"
_OLD = "## [0.9.0] - 2026-01-01\n\n### Added\n\n- Old.\n"


def test_notes_open_a_section_before_the_entrys_first_section():
    changelog = _HEAD + "## [1.0.0] - unreleased\n\nText.\n\n### Added\n\n"
    folded = fold_changes.fold(
        changelog + "- a.\n\n" + _OLD, ["- **New:** n.\n", "- **Next:** b.\n"]
    )
    assert folded == (
        _HEAD + "## [1.0.0] - unreleased\n\nText.\n\n### Change notes\n\n"
        "- **New:** n.\n- **Next:** b.\n\n### Added\n\n- a.\n\n" + _OLD
    )


def test_notes_go_to_the_top_of_an_existing_section():
    changelog = (
        _HEAD + "## [1.0.0] - unreleased\n\n### Change notes\n\n- **Old:** o.\n"
    )
    folded = fold_changes.fold(changelog, ["- **New:** a.\n  more.\n\n"])
    assert folded == (
        _HEAD + "## [1.0.0] - unreleased\n\n### Change notes\n\n"
        "- **New:** a.\n  more.\n- **Old:** o.\n"
    )


def test_a_section_in_an_older_entry_is_not_used():
    changelog = (
        _HEAD + "## [1.1.0] - unreleased\n\nText.\n\n"
        "## [1.0.0] - 2027-01-15\n\n### Change notes\n\n- **Old:** o.\n"
    )
    folded = fold_changes.fold(changelog, ["- **New:** a.\n"])
    assert folded == (
        _HEAD + "## [1.1.0] - unreleased\n\nText.\n\n### Change notes\n\n"
        "- **New:** a.\n\n"
        "## [1.0.0] - 2027-01-15\n\n### Change notes\n\n- **Old:** o.\n"
    )


def test_an_entry_at_the_end_with_link_definitions_keeps_them_last():
    changelog = (
        _HEAD + "## [1.0.0] - unreleased\n\nText.\n\n[1.0.0]: https://x/1\n"
    )
    folded = fold_changes.fold(changelog, ["- a.\n"])
    assert folded == (
        _HEAD + "## [1.0.0] - unreleased\n\nText.\n\n### Change notes\n\n"
        "- a.\n\n[1.0.0]: https://x/1\n"
    )


def test_a_changelog_without_an_entry_is_refused():
    with pytest.raises(fold_changes.NoteError, match="no '## \\[version\\]'"):
        fold_changes.fold("# Changelog\n", ["- a\n"])


@pytest.mark.parametrize(
    "text, message",
    [
        ("", "starts with a '- ' bullet"),
        ("   \n", "starts with a '- ' bullet"),
        ("Plain text.\n", "starts with a '- ' bullet"),
        ("- a\nnot indented\n", "line 2: bullets only"),
        ("- a\n## Heading\n", "line 2: bullets only"),
    ],
)
def test_a_note_that_is_not_a_bullet_list_is_refused(text, message):
    with pytest.raises(fold_changes.NoteError, match=message):
        fold_changes.check_note("n.md", text)


@pytest.mark.parametrize(
    "text", ["- a\n", "- a\n  more\n- b\n", "- a\n\n- b\n", "- a"]
)
def test_bullet_lists_are_accepted(text):
    fold_changes.check_note("n.md", text)


def test_every_note_waiting_to_be_folded_is_a_bullet_list():
    for path in (_ROOT / "changes.d").glob("*.md"):
        if path.name != "README.md":
            fold_changes.check_note(path.name, path.read_text(encoding="utf-8"))


def test_the_real_changelog_has_an_entry_to_fold_into():
    changelog = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    folded = fold_changes.fold(changelog, ["- a new note\n"])
    entry = folded.index("\n## [")
    assert folded.index(fold_changes.SECTION + "- a new note\n") > entry
