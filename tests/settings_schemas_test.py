"""The settings files' JSON Schemas (OS-D31). Synthetic files only."""

import json
import pathlib

import jsonschema
import pytest
import yaml

from patchtrain.services import output
from patchtrain.services import settings_schemas

_ROOT = pathlib.Path(__file__).parent.parent
_SCHEMAS = _ROOT / "src" / "patchtrain" / "schemas"
_EXAMPLES = {
    "settings-fleet-rules-1": _ROOT / "examples" / "fleet_rules.example.yaml",
    "settings-teams-1": _ROOT / "examples" / "teams.example.yaml",
    "settings-domains-1": _ROOT / "examples" / "domains.example.yaml",
    "settings-csv-mapping-1": (
        _ROOT / "tests" / "fixtures" / "generic" / "mapping_suffix.yaml"
    ),
}


def _shipped(name):
    return json.loads(
        (_SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8")
    )


def test_the_names_are_the_four_settings_files():
    assert settings_schemas.NAMES == (
        "settings-fleet-rules-1",
        "settings-teams-1",
        "settings-domains-1",
        "settings-csv-mapping-1",
    )


@pytest.mark.parametrize("name", settings_schemas.NAMES)
def test_each_shipped_schema_matches_its_model(name):
    # Fails after a model changes: run tools/gen_settings_schemas.py.
    shipped = (_SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8")
    assert shipped == settings_schemas.text(name)


@pytest.mark.parametrize("name", settings_schemas.NAMES)
def test_each_schema_is_a_valid_2020_12_schema_with_its_id(name):
    schema = _shipped(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["$id"] == f"{output.SCHEMA_ID_BASE}{name}.schema.json"
    assert schema["additionalProperties"] is False
    assert "final check" in schema["description"]
    assert not any(key.startswith("_") for key in schema.get("$defs", {}))


@pytest.mark.parametrize("name", settings_schemas.NAMES)
def test_each_example_file_meets_its_schema(name):
    document = yaml.safe_load(_EXAMPLES[name].read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(_shipped(name)).validate(document)


def test_the_packaged_csv_mapping_meets_its_schema():
    mapping = (
        _ROOT
        / "src"
        / "patchtrain"
        / "ingest"
        / "mappings"
        / "generic_csv.yaml"
    )
    document = yaml.safe_load(mapping.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(
        _shipped("settings-csv-mapping-1")
    ).validate(document)


@pytest.mark.parametrize("name", settings_schemas.NAMES)
def test_an_unknown_key_is_refused_as_the_model_refuses_it(name):
    document = yaml.safe_load(_EXAMPLES[name].read_text(encoding="utf-8"))
    document["not_a_setting"] = 1
    assert not jsonschema.Draft202012Validator(_shipped(name)).is_valid(
        document
    )


def test_a_team_without_accepts_is_refused():
    schema = _shipped("settings-teams-1")
    validator = jsonschema.Draft202012Validator(schema)
    assert not validator.is_valid({"teams": [{"name": "ops"}]})
    assert validator.is_valid({"teams": [{"name": "ops", "accepts": ["x"]}]})


def test_the_writer_puts_each_file_in_the_folder(tmp_path):
    written = settings_schemas.write(tmp_path)
    assert [path.name for path in written] == [
        f"{name}.schema.json" for name in settings_schemas.NAMES
    ]
    assert written[1].read_text(encoding="utf-8") == settings_schemas.text(
        "settings-teams-1"
    )


def test_the_epss_hysteresis_limits_are_in_the_schema():
    validator = jsonschema.Draft202012Validator(
        _shipped("settings-fleet-rules-1")
    )
    assert validator.is_valid({"policy": {"epss_hysteresis": 0.05}})
    assert not validator.is_valid({"policy": {"epss_hysteresis": 0.5}})
    assert not validator.is_valid({"policy": {"epss_hysteresis": -0.01}})
