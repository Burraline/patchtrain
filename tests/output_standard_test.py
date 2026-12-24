"""Tests for the output standard patchtrain-output/1 (decision 0030)."""

import datetime
import json
import pathlib

import jsonschema
import pytest
import referencing

import patchtrain
from patchtrain.domain import enums
from patchtrain.services import output

_DIR = pathlib.Path(__file__).resolve().parents[1] / "src/patchtrain/schemas"


def _load(name):
    return json.loads((_DIR / name).read_text(encoding="utf-8"))


_SCHEMA = _load("patchtrain-output-1.schema.json")
_ERROR = _load("error-1.schema.json")
_REGISTRY = referencing.Registry().with_resource(
    _SCHEMA["$id"], referencing.Resource.from_contents(_SCHEMA)
)
_VALIDATOR = jsonschema.Draft202012Validator(_SCHEMA)
_NOW = datetime.datetime(2026, 12, 24, 8, 15, tzinfo=datetime.UTC)
_RUN = output.run_object(
    "run-1a2b3c4d",
    "0.1b",
    datetime.datetime(2026, 12, 24, 8, 14, 51, tzinfo=datetime.UTC),
)


def _defs(name):
    return _SCHEMA["$defs"][name]["enum"]


def test_the_schema_is_a_valid_2020_12_schema():
    jsonschema.Draft202012Validator.check_schema(_SCHEMA)


@pytest.mark.parametrize(
    ("name", "enum"),
    [
        ("tier", enums.PriorityTier),
        ("queue", enums.PrimaryQueue),
        ("lifecycle", enums.LifecycleState),
        ("asset_type", enums.AssetType),
        ("exposure", enums.Exposure),
        ("environment", enums.Environment),
    ],
)
def test_each_shared_word_matches_the_enum_in_the_code(name, enum):
    assert _defs(name) == [member.value for member in enum]


def test_exposure_and_environment_keep_unknown():
    assert "unknown" in _defs("exposure")
    assert "unknown" in _defs("environment")


def test_a_start_that_worked_follows_the_schema():
    document = output.start(
        "evaluation/1",
        _RUN,
        [output.Notice("FEED_STALE", "osv_npm is 9 days old")],
        now=_NOW,
    )
    _VALIDATOR.validate(document)
    assert document == {
        "schema": "evaluation/1",
        "standard": "patchtrain-output/1",
        "core_version": patchtrain.__version__,
        "generated_at": "2026-12-24T08:15:00Z",
        "status": "ok",
        "warnings": [
            {"code": "FEED_STALE", "message": "osv_npm is 9 days old"}
        ],
        "error": None,
        "run": {
            "run_id": "run-1a2b3c4d",
            "rule_version": "0.1b",
            "started_at": "2026-12-24T08:14:51Z",
        },
    }
    assert list(document) == [
        "schema",
        "standard",
        "core_version",
        "generated_at",
        "status",
        "warnings",
        "error",
        "run",
    ]


def test_a_document_with_no_run_has_run_null():
    document = output.start("exceptions/1", None, now=_NOW)
    _VALIDATOR.validate(document)
    assert document["run"] is None
    assert not document["warnings"]


def test_a_dry_run_has_a_run_object_with_run_id_null():
    run = output.run_object("x", "r1", _NOW) | {"run_id": None}
    document = output.start("evaluation/1", run, now=_NOW)
    _VALIDATOR.validate(document)
    assert document["run"]["run_id"] is None


def test_an_error_document_follows_the_schema():
    document = output.error_document(
        "report/1",
        output.Notice("NO_RUN", "no evaluation run yet"),
        "run evaluate first",
        now=_NOW,
    )
    _VALIDATOR.validate(document)
    assert document["status"] == "error"
    assert document["error"] == {
        "code": "NO_RUN",
        "message": "no evaluation run yet",
        "hint": "run evaluate first",
    }
    assert document["run"] is None


def test_an_error_document_may_have_no_hint():
    document = output.error_document(
        "report/1", output.Notice("INTERNAL_ERROR", "unexpected"), None
    )
    _VALIDATOR.validate(document)
    assert document["error"] == {
        "code": "INTERNAL_ERROR",
        "message": "unexpected",
        "hint": None,
    }


def _broken(**changes):
    document = output.start("report/1", _RUN, now=_NOW)
    document.update(changes)
    return document


@pytest.mark.parametrize(
    "document",
    [
        _broken(status="error"),
        _broken(error={"code": "NO_RUN", "message": "m", "hint": None}),
        _broken(standard="patchtrain-output/2"),
        _broken(schema="Report/1"),
        _broken(schema="report"),
        _broken(schema="report/0"),
        _broken(generated_at="2026-12-24T08:15:00"),
        _broken(generated_at="2026-12-24T09:15:00+01:00"),
        _broken(generated_at=""),
        _broken(warnings=[{"code": "feed-stale", "message": "m"}]),
        _broken(warnings=[{"code": "FEED_STALE"}]),
        _broken(run={"run_id": "r"}),
        _broken(core_version=""),
    ],
)
def test_the_schema_refuses_a_wrong_start(document):
    with pytest.raises(jsonschema.ValidationError):
        _VALIDATOR.validate(document)


@pytest.mark.parametrize(
    "missing",
    [
        "schema",
        "standard",
        "core_version",
        "generated_at",
        "status",
        "warnings",
        "error",
        "run",
    ],
)
def test_the_schema_needs_every_field_of_the_start(missing):
    document = output.start("report/1", _RUN, now=_NOW)
    del document[missing]
    with pytest.raises(jsonschema.ValidationError):
        _VALIDATOR.validate(document)


def test_readers_accept_the_older_plus_zero_form():
    document = output.start("upgrade-plan/2", None, now=_NOW)
    document["generated_at"] = "2026-12-24T08:15:00+00:00"
    _VALIDATOR.validate(document)


def test_an_unknown_field_is_allowed():
    document = output.start("report/1", _RUN, now=_NOW) | {"findings": []}
    _VALIDATOR.validate(document)


def test_utc_writes_z_in_whole_seconds_and_converts_other_zones():
    sydney = datetime.timezone(datetime.timedelta(hours=11))
    later = datetime.datetime(2026, 12, 24, 19, 15, tzinfo=sydney)
    assert output.utc(later) == "2026-12-24T08:15:00Z"
    micro = _NOW.replace(microsecond=999_999)
    assert output.utc(micro) == "2026-12-24T08:15:00Z"


def test_utc_refuses_a_time_with_no_zone():
    with pytest.raises(ValueError, match="time zone"):
        output.utc(datetime.datetime(2026, 12, 24, 8, 15))


def _asset_schema():
    return {"$ref": "#/$defs/asset", "$defs": _SCHEMA["$defs"]}


def test_the_asset_object_follows_the_schema():
    asset = output.asset_object(
        "asset-1",
        "web01.example.test",
        enums.AssetType.HOST,
        enums.Exposure.UNKNOWN,
        enums.Environment.PRODUCTION,
        "unassigned",
    )
    jsonschema.Draft202012Validator(_asset_schema()).validate(asset)
    assert asset == {
        "asset_id": "asset-1",
        "name": "web01.example.test",
        "type": "host",
        "exposure": "unknown",
        "environment": "production",
        "owner": "unassigned",
    }


def test_an_asset_with_no_name_shows_its_id():
    asset = output.asset_object(
        "asset-2",
        None,
        enums.AssetType.REPO,
        enums.Exposure.INTERNAL,
        enums.Environment.UNKNOWN,
        "platform",
    )
    assert asset["name"] == "asset-2"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("type", "vm"),
        ("exposure", "public"),
        ("environment", "prod"),
        ("owner", ""),
        ("asset_id", ""),
    ],
)
def test_the_schema_refuses_a_wrong_asset(field, value):
    asset = output.asset_object(
        "a",
        "a",
        enums.AssetType.HOST,
        enums.Exposure.INTERNET,
        enums.Environment.PRODUCTION,
        "t",
    )
    asset[field] = value
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(_asset_schema()).validate(asset)


def test_the_shared_schema_ships_in_the_package():
    shipped = (
        pathlib.Path(patchtrain.__file__).parent
        / "schemas"
        / "patchtrain-output-1.schema.json"
    )
    assert json.loads(shipped.read_text(encoding="utf-8")) == _SCHEMA


def _usage_error():
    return jsonschema.Draft202012Validator(_ERROR, registry=_REGISTRY)


def test_the_error_1_schema_is_valid():
    jsonschema.Draft202012Validator.check_schema(_ERROR)


def test_a_usage_error_document_follows_error_1():
    document = output.error_document(
        "error/1",
        output.Notice("USAGE_ERROR", "no such option: --fromat"),
        "see patchtrain --help",
    )
    _usage_error().validate(document)
    _VALIDATOR.validate(document)


@pytest.mark.parametrize(
    "change",
    [
        {"schema": "report/1"},
        {"status": "ok", "error": None},
        {"run": {"run_id": "r", "rule_version": "v", "started_at": "x"}},
    ],
)
def test_error_1_refuses_anything_but_a_usage_error(change):
    document = output.error_document(
        "error/1", output.Notice("USAGE_ERROR", "m"), None
    )
    document.update(change)
    with pytest.raises(jsonschema.ValidationError):
        _usage_error().validate(document)


def test_error_1_needs_the_common_start():
    document = output.error_document(
        "error/1", output.Notice("USAGE_ERROR", "m"), None
    )
    del document["core_version"]
    with pytest.raises(jsonschema.ValidationError):
        _usage_error().validate(document)


def test_a_document_says_the_patchtrain_standard():
    assert output.start("report/1", _RUN, now=_NOW)["standard"] == (
        "patchtrain-output/1"
    )


def test_a_document_written_before_the_rename_still_validates():
    _VALIDATOR.validate(_broken(standard="shisagate-output/1"))
    assert output.EARLIER_STANDARDS == ("shisagate-output/1",)


def test_the_standards_the_schema_accepts_are_the_current_and_earlier():
    accepted = _SCHEMA["$defs"]["start"]["properties"]["standard"]["enum"]
    assert accepted == [output.STANDARD, *output.EARLIER_STANDARDS]


@pytest.mark.parametrize(
    "path", sorted(_DIR.glob("*.schema.json")), ids=lambda path: path.name
)
def test_every_schema_id_is_the_repository_address(path):
    schema = json.loads(path.read_text(encoding="utf-8"))
    assert schema["$id"] == output.SCHEMA_ID_BASE + path.name


def test_the_schema_address_is_on_the_public_repository():
    assert output.SCHEMA_ID_BASE == (
        "https://github.com/Burraline/patchtrain/schemas/"
    )
