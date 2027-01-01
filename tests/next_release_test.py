"""The "Next release" list (`tools/next_release.py`) and its workflow.

The workflow may write issues only: it must never tag, release, upload or
push (`docs/releasing.md`).
"""

import importlib.util
import pathlib
import subprocess
import sys

import yaml

_ROOT = pathlib.Path(__file__).parent.parent
_WORKFLOW = _ROOT / ".github" / "workflows" / "next-release.yml"
_SPEC = importlib.util.spec_from_file_location(
    "next_release", _ROOT / "tools" / "next_release.py"
)
assert _SPEC and _SPEC.loader
tool = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(tool)
_REPO = "example/repo"
_SHA = "0123456789abcdef0123456789abcdef01234567"
_HEAD = (
    "Merged into `main` since "
    "[v1.0.1](https://github.com/example/repo/releases/tag/v1.0.1), and not "
    "yet in a release. The `next-release` workflow rewrites this list on "
    "every push to `main`, so edits here are lost. This issue is not a "
    "release: releasing follows `docs/releasing.md`.\n\n"
)


def test_the_latest_final_tag_skips_pre_releases_and_sorts_by_number():
    tags = ["v1.0.0rc1", "v1.0.0", "v1.0.10", "v1.0.9", "v1.1.0rc1", "x"]

    assert tool.latest_final(tags) == "v1.0.10"
    assert tool.latest_final(["v1.0.0rc1"]) is None


def test_each_merge_is_listed_with_its_pull_request_and_commit():
    commits = [(_SHA, "#57: Set main to 1.1.0.dev0 (#58)"), (_SHA, "Plain")]

    assert tool.body("v1.0.1", commits, _REPO) == _HEAD + (
        "- #57: Set main to 1.1.0.dev0 #58 ([`0123456`]"
        f"(https://github.com/example/repo/commit/{_SHA}))\n"
        "- Plain ([`0123456`]"
        f"(https://github.com/example/repo/commit/{_SHA}))\n"
    )


def test_a_subject_cannot_mention_anyone_or_add_lines():
    text = tool.body("v1.0.1", [(_SHA, "Thanks @someone\n- fake")], _REPO)

    assert text.splitlines()[2] == (
        "- Thanks &#64;someone - fake ([`0123456`]"
        f"(https://github.com/example/repo/commit/{_SHA}))"
    )


def test_an_empty_list_says_so():
    assert tool.body("v1.0.1", [], _REPO) == (
        _HEAD + "Nothing has merged since the latest release.\n"
    )


def test_the_tool_reads_the_merges_after_the_latest_final_tag(tmp_path):
    def git(*args):
        subprocess.run(
            ["git", "-C", str(tmp_path), *args],
            check=True,
            capture_output=True,
        )

    git("init", "-q", "-b", "main")
    git("config", "user.email", "test@example.test")
    git("config", "user.name", "Test")
    git("commit", "-q", "--allow-empty", "-m", "Release (#1)")
    git("tag", "v1.0.1")
    git("commit", "-q", "--allow-empty", "-m", "Candidate only")
    git("tag", "v1.0.2rc1")
    git("commit", "-q", "--allow-empty", "-m", "Fix a thing (#3)")

    out = subprocess.run(
        [sys.executable, "-I", str(_ROOT / "tools" / "next_release.py")],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout

    items = [line.split(" ([")[0] for line in out.splitlines()[2:]]
    assert items == ["- Fix a thing #3", "- Candidate only"]


def test_the_workflow_can_write_issues_and_nothing_else():
    workflow = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))

    assert workflow["permissions"] == {"contents": "read", "issues": "write"}
    assert list(workflow["jobs"]) == ["list"]
    assert "permissions" not in workflow["jobs"]["list"]
    assert workflow["jobs"]["list"]["runs-on"] == "ubuntu-latest"


def test_the_workflow_never_tags_releases_uploads_or_pushes():
    text = _WORKFLOW.read_text(encoding="utf-8").lower()
    run = "\n".join(
        step.get("run", "")
        for step in yaml.safe_load(text)["jobs"]["list"]["steps"]
    )

    found = [
        word
        for word in (
            "gh release",
            "git tag",
            "git push",
            "gh api",
            "upload",
            "${{",
        )
        if word in run
    ]
    assert found == []
