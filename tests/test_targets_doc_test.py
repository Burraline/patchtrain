"""docs/test-targets.md and tools/trials/scan-targets.sh name the same targets.

The script is the one place a trial's targets are pinned; the doc lists them
for people. Both are read as text; nothing is scanned.
"""

import pathlib
import re

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_SCRIPT = (_ROOT / "tools/trials/scan-targets.sh").read_text(encoding="utf-8")
_DOC = (_ROOT / "docs/test-targets.md").read_text(encoding="utf-8")


def _array(name):
    found = re.search(rf"^{name}=\(\n(.*?)^\)", _SCRIPT, re.MULTILINE | re.S)
    assert found, name
    return dict(
        line.strip().split("=", 1)
        for line in found[1].splitlines()
        if line.strip()
    )


def test_each_image_in_the_script_is_in_the_doc_with_its_digest():
    images = _array("images")

    assert len(images) == 15
    for name, ref in images.items():
        repository, digest = ref.split("@")
        assert f"`{name}`" in _DOC or f"(`{name}`)" in _DOC, name
        assert digest in _DOC, name
        assert repository in _DOC, name


def test_each_source_in_the_script_is_in_the_doc_with_its_commit():
    sources = _array("sources") | _array("vulhub_sources")

    assert sorted(sources) == [
        "src-fastjson",
        "src-jsc",
        "src-messaging",
        "src-oauth2",
        "src-petclinic",
        "src-shiro",
    ]
    for name, rest in sources.items():
        assert f"(`{name}`)" in _DOC, name
        pinned = rest.split("@")[1].split("=")[0] if "@" in rest else None
        folder = rest.split("=")[0]
        assert (pinned or folder) in _DOC, name
    vulhub = re.search(r"^VULHUB_COMMIT=([0-9a-f]{40})$", _SCRIPT, re.M)
    assert vulhub and vulhub[1] in _DOC


def test_the_doc_names_no_target_the_script_lacks():
    names = set(re.findall(r"`((?:deb|ubu|alp)[0-9]+-[a-z]+)`", _DOC))
    names |= set(re.findall(r"\(`([a-z0-9-]+)`\)", _DOC))

    assert names == set(_array("images")) | set(_array("sources")) | set(
        _array("vulhub_sources")
    )


def test_the_script_reads_images_remotely_and_builds_nothing():
    assert "--image-src remote" in _SCRIPT
    assert '"registry:$ref"' in _SCRIPT
    for command in ("docker run", "docker compose", "docker pull", "mvn "):
        assert command not in _SCRIPT
