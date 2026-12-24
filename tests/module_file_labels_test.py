"""Tests for module labels from the file name (V4-D53)."""

# pylint: disable=missing-function-docstring,protected-access

import json

import pytest

from patchtrain.services import errors
from patchtrain.services import ingest as ingest_service

_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {
            "bom-ref": "core",
            "type": "library",
            "group": "org.example",
            "name": "core",
            "version": "1.0",
            "purl": "pkg:maven/org.example/core@1.0",
        }
    ],
    "dependencies": [{"ref": "core", "dependsOn": []}],
}


def _sbom(folder, name):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(json.dumps(_SBOM))
    return path


def _label(spec):
    return ingest_service.read_lockfiles([spec])[0][0].label


def test_a_cyclonedx_file_with_a_free_name_is_named_by_its_file(tmp_path):
    path = _sbom(tmp_path / "sboms", "billing.cdx.json")

    assert _label(path) == "billing"


def test_bom_json_and_bom_cdx_json_are_named_by_their_folder(tmp_path):
    one = _sbom(tmp_path / "billing", "bom.json")
    two = _sbom(tmp_path / "reports", "bom.cdx.json")

    assert (_label(one), _label(two)) == ("billing", "reports")


def test_a_fixed_name_lockfile_is_named_by_its_folder(tmp_path):
    folder = tmp_path / "service"
    folder.mkdir()
    gomod = folder / "go.mod"
    gomod.write_text("module example.test/service\n\ngo 1.21\n")

    assert _label(gomod) == "service"


def test_name_equals_file_sets_the_label_by_hand(tmp_path):
    path = _sbom(tmp_path / "sboms", "billing.cdx.json")

    assert _label(f"ledger={path}") == "ledger"


def test_a_name_that_is_empty_or_not_ascii_is_refused_by_option(tmp_path):
    path = _sbom(tmp_path / "sboms", "billing.cdx.json")

    for bad in (f"={path}", f"caf\u00e9={path}", f"a\x1b[2J={path}"):
        with pytest.raises(errors.UserError, match="--lockfile NAME=FILE"):
            _label(bad)


def test_a_long_name_is_cut_to_64_characters(tmp_path):
    path = _sbom(tmp_path / "sboms", "billing.cdx.json")

    long = "m" * 80

    assert _label(f"{long}={path}") == "m" * 64


def test_a_path_before_the_equals_sign_is_not_a_name(tmp_path):
    folder = tmp_path / "a=b"
    path = _sbom(folder, "billing.cdx.json")

    assert _label(path) == "billing"
    assert ingest_service._split_label(str(path))[0] is None


def test_the_folder_name_is_kept_for_a_file_that_is_not_cyclonedx_free_named(
    tmp_path,
):
    path = _sbom(tmp_path / "sboms", "bom.json")

    assert _label(path) == "sboms"
