"""The release check tool (`tools/check_release.py`)."""

import importlib.util
import pathlib
import re
import sys

import pytest

_ROOT = pathlib.Path(__file__).parent.parent

_LOG = """# Changelog

## [Unreleased]

## [0.3.0] - unreleased

### Added

- Something new.

## [0.2.0] - 2026-12-20

### Added

- First.

[0.2.0]: https://example.test/v0.2.0
"""


def _load():
    spec = importlib.util.spec_from_file_location(
        "check_release", _ROOT / "tools" / "check_release.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_release"] = module
    spec.loader.exec_module(module)
    return module


tool = _load()


@pytest.mark.parametrize(
    "tag, version",
    [("v0.2.0", "0.2.0"), ("v0.3.0rc1", "0.3.0rc1"), ("v0.3.0a2", "0.3.0a2")],
)
def test_a_matching_tag_with_an_entry_passes(tag, version):
    assert tool.check(tag, version, _LOG) is None


@pytest.mark.parametrize(
    "tag, version, message",
    [
        ("v0.2.1", "0.2.0", "the tag is not v<version of pyproject.toml>"),
        ("0.2.0", "0.2.0", "the tag is not v<version of pyproject.toml>"),
        ("v0.3.0", "0.3.0", "CHANGELOG.md has no dated entry for 0.3.0"),
        ("v0.4.0rc1", "0.4.0rc1", "CHANGELOG.md has no entry for 0.4.0"),
        (
            "v0.1.0a0x",
            "0.1.0a0x",
            "pyproject.toml has no valid release version",
        ),
        ("v1.0", "1.0", "pyproject.toml has no valid release version"),
        (
            "v1.0.0.dev0",
            "1.0.0.dev0",
            "pyproject.toml has a development version, which is never released",
        ),
    ],
)
def test_a_mismatch_names_the_problem(tag, version, message):
    with pytest.raises(tool.ReleaseError) as caught:
        tool.check(tag, version, _LOG)
    assert str(caught.value) == message


def test_a_bad_tag_is_never_echoed():
    with pytest.raises(tool.ReleaseError) as caught:
        tool.check("v0.2.0;$(id)", "0.2.0", _LOG)
    assert "$(id)" not in str(caught.value)


def test_notes_are_the_entry_without_heading_or_links():
    assert tool.notes("0.2.0", _LOG) == "### Added\n\n- First."
    assert tool.notes("0.3.0rc1", _LOG) == "### Added\n\n- Something new."


def test_this_repository_is_ready_for_its_own_pre_release(capsys):
    version = tool.tomllib.loads((_ROOT / "pyproject.toml").read_text("utf-8"))[
        "project"
    ]["version"]
    if ".dev" in version:
        # Between releases: the version is never tagged, and the changelog
        # already has the entry of the release it leads to.
        final = version.split(".dev")[0]
        changelog = (_ROOT / "CHANGELOG.md").read_text("utf-8")
        assert re.search(rf"^## \[{re.escape(final)}\] - ", changelog, re.M)
        assert tool.main([f"v{version}"]) == 1
        capsys.readouterr()
    else:
        assert tool.main([f"v{version}"]) == 0
        assert capsys.readouterr().out == "release check passed\n"
    assert tool.main(["v9.9.9"]) == 1
