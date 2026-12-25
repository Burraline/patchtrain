"""Builds and checks `upgrade-plan/3` documents for the plan tests."""

import datetime
import json
import pathlib

import jsonschema
import referencing

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.policy import upgrade_plan
from patchtrain.services import output
from patchtrain.services import plan as plan_service

NOW = datetime.datetime(2099, 2, 1, 9, 0, tzinfo=datetime.UTC)
CREDITS = (
    "Exploit probabilities: EPSS from FIRST.",
    "Application package fixes: OSV (https://osv.dev);\nline two.",
)
"""Credits for the built documents; the second holds a line break."""
_SCHEMAS = (
    pathlib.Path(__file__).resolve().parents[1]
    / "src"
    / "patchtrain"
    / "schemas"
)


def _load(name):
    return json.loads((_SCHEMAS / name).read_text(encoding="utf-8"))


SCHEMA = _load("upgrade-plan-3.schema.json")
_REGISTRY = referencing.Registry().with_resources(
    (schema["$id"], referencing.Resource.from_contents(schema))
    for schema in (_load("patchtrain-output-1.schema.json"), SCHEMA)
)


def asset(asset_id, name):
    """An asset object of a repository with no context."""
    return output.asset_object(
        asset_id,
        name,
        enums.AssetType.REPO,
        enums.Exposure.UNKNOWN,
        enums.Environment.UNKNOWN,
        fleet.UNKNOWN_OWNER,
    )


def asset_plan(asset_id, name, rows, *args, **kwargs):
    """`upgrade_plan.asset_plan` for an asset given by ID and name."""
    return upgrade_plan.asset_plan(asset(asset_id, name), rows, *args, **kwargs)


def document(run, assets):
    """The plan document, generated at `NOW`."""
    return plan_service.document(run, assets, CREDITS, NOW)


def validate(plan):
    """Checks a plan against `upgrade-plan-3.schema.json`."""
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    jsonschema.Draft202012Validator(SCHEMA, registry=_REGISTRY).validate(plan)


def brief_body(plan):
    """The brief without its closing credits section (OS-D23)."""
    text = upgrade_plan.brief(plan).text
    return text[: text.index(upgrade_plan.CREDITS_HEADING)]
