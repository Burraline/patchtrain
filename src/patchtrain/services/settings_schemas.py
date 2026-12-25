"""JSON Schemas for the settings files, made from their models (OS-D31).

The package ships one schema for each settings file a person writes: the
fleet rules, the teams registry, the remediation domains and a generic CSV
column mapping. Each is generated from the pydantic model that checks the
file, so the two cannot drift apart unnoticed: a test compares each shipped
file with a fresh one, and `tools/gen_settings_schemas.py` writes them.

A schema cannot say everything the model checks, such as a regular
expression's syntax, a CIDR block, or that a rule has exactly one matcher.
Core's own reading of the file stays the final check, and each schema's
description says so.
"""

import json
import pathlib
from typing import Any, Final

import pydantic

from patchtrain.ingest import generic_csv
from patchtrain.services import domains
from patchtrain.services import fleet_rules
from patchtrain.services import output
from patchtrain.services import teams

_MODELS: Final[dict[str, tuple[type[pydantic.BaseModel], str]]] = {
    "settings-fleet-rules-1": (
        fleet_rules.SettingsModel,
        "fleet_rules.yaml, read by evaluate, run and context-coverage"
        " (--fleet-rules)",
    ),
    "settings-teams-1": (
        teams.SettingsModel,
        "teams.yaml, read by evaluate, run and teams (--teams)",
    ),
    "settings-domains-1": (
        domains.SettingsModel,
        "domains.yaml, read by evaluate, run, teams and context-coverage"
        " (--domains)",
    ),
    "settings-csv-mapping-1": (
        generic_csv.SettingsModel,
        "a generic CSV column mapping, read by ingest (--mapping)",
    ),
}
NAMES: Final = tuple(_MODELS)
"""Each shipped settings schema, by file name without `.schema.json`."""

_LIMIT: Final = (
    " Some checks cannot be written in a schema, such as a regular"
    " expression's syntax, a CIDR block, a domain name a domains file adds,"
    " or that a rule has exactly one matcher: Patchtrain's own reading of"
    " the file is the final check."
)


def _plain(name: str) -> str:
    """A model's name without the leading underscore of a private class."""
    return name.lstrip("_")


def _rename(node: Any) -> Any:
    """Drops the leading underscore from definition names and references."""
    if isinstance(node, dict):
        renamed: dict[str, Any] = {}
        for key, value in node.items():
            if key == "$defs":
                renamed[key] = {
                    _plain(name): _rename(item) for name, item in value.items()
                }
            elif key == "$ref" and isinstance(value, str):
                head, _, tail = value.rpartition("/")
                renamed[key] = f"{head}/{_plain(tail)}"
            elif key == "title" and isinstance(value, str):
                renamed[key] = _plain(value)
            else:
                renamed[key] = _rename(value)
        return renamed
    if isinstance(node, list):
        return [_rename(item) for item in node]
    return node


def build(name: str) -> dict[str, Any]:
    """Generates one settings schema from its model.

    Args:
        name: One of `NAMES`.

    Returns:
        The schema, a JSON Schema 2020-12 document with its `$id`.

    Raises:
        KeyError: The name is not a settings schema.
    """
    model, what = _MODELS[name]
    generated = _rename(model.model_json_schema())
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"{output.SCHEMA_ID_BASE}{name}.schema.json",
        **generated,
        "title": f"Patchtrain settings: {what.partition(",")[0]}",
        "description": f"The shape of {what}." + _LIMIT,
    }


def text(name: str) -> str:
    """Writes one settings schema as the shipped file holds it.

    Args:
        name: One of `NAMES`.

    Returns:
        The JSON text, indented by two spaces, ending in a newline.
    """
    return json.dumps(build(name), indent=2, ensure_ascii=False) + "\n"


def write(directory: pathlib.Path) -> list[pathlib.Path]:
    """Writes every settings schema into a folder.

    Args:
        directory: The folder, normally `src/patchtrain/schemas`.

    Returns:
        The files written.
    """
    written = []
    for name in NAMES:
        path = directory / f"{name}.schema.json"
        path.write_text(text(name), encoding="utf-8")
        written.append(path)
    return written
