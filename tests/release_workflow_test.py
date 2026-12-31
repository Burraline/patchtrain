"""The release workflow makes a draft GitHub release and uploads nowhere.

Spec rows RP-D1, RP-D4 and RP-D5: a release is a GitHub release only, made
as a draft in the `github-release` environment, and nothing is uploaded to
PyPI or another package index.
"""

import pathlib

import yaml

_WORKFLOW = (
    pathlib.Path(__file__).parent.parent
    / ".github"
    / "workflows"
    / "release.yml"
)


def _workflow() -> dict:
    return yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))


def test_the_workflow_names_no_package_index_upload():
    text = _WORKFLOW.read_text(encoding="utf-8").lower()

    found = [
        word
        for word in (
            "pypi.org",
            "gh-action-pypi-publish",
            "twine",
            "uv publish",
            "repository-url",
        )
        if word in text
    ]

    assert found == []


def test_the_workflow_has_only_the_build_and_release_jobs():
    assert list(_workflow()["jobs"]) == ["build", "release"]


def test_the_release_job_waits_for_its_environment_and_makes_a_draft():
    job = _workflow()["jobs"]["release"]
    run = job["steps"][-1]["run"]

    assert job["needs"] == "build"
    assert job["environment"]["name"] == "github-release"
    assert job["permissions"] == {
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }
    assert "gh release create" in run
    assert "--draft" in run
    assert "--verify-tag" in run


def test_only_the_release_job_can_write():
    workflow = _workflow()

    assert workflow["permissions"] == {"contents": "read"}
    assert "permissions" not in workflow["jobs"]["build"]
