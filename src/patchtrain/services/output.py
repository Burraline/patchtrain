"""The common parts of every JSON document core prints (decision 0030).

`patchtrain-output/1` (spec rows OS-D1 to OS-D9) sets the common start,
the asset object, warnings, errors and times. The shared schema is
`schemas/patchtrain-output-1.schema.json`; each document's own schema
refers to it.
"""

import dataclasses
import datetime
from collections.abc import Mapping, Sequence
from typing import Any, Final

import patchtrain
from patchtrain.domain import enums

STANDARD: Final = "patchtrain-output/1"
# The same standard under the project's earlier name, which readers accept
# for files written before the rename (RN-D2). Core never writes it.
EARLIER_STANDARDS: Final = ("shisagate-output/1",)
# Every shipped schema's `$id` is this address plus its file name (RN-D1).
SCHEMA_ID_BASE: Final = "https://github.com/Burraline/patchtrain/schemas/"


@dataclasses.dataclass(frozen=True)
class Notice:
    """A warning or an error a document carries (OS-D5, OS-D6, OS-D8).

    Attributes:
        code: Upper-case words joined by `_`, such as `FEED_STALE`. A code
            never changes meaning and is never reused.
        message: Safe to print: it never repeats text from an untrusted
            file.
    """

    code: str
    message: str


def utc(value: datetime.datetime) -> str:
    """Writes a time as RFC 3339 in UTC with `Z`, in whole seconds (OS-D9).

    Args:
        value: An aware time.

    Returns:
        The time, such as `2026-12-24T08:15:00Z`. A fraction of a second
        is cut, so every time in every document has the same precision.

    Raises:
        ValueError: The time has no time zone.
    """
    if value.tzinfo is None:
        raise ValueError("a time in a document needs a time zone")
    text = value.astimezone(datetime.UTC).replace(microsecond=0).isoformat()
    return text.removesuffix("+00:00") + "Z"


def run_object(
    run_id: str | None,
    rule_version: str,
    started_at: datetime.datetime,
) -> dict[str, Any]:
    """The `run` object of the common start (OS-D1).

    Args:
        run_id: The stored run, or None for a dry run.
        rule_version: The rule version the run used.
        started_at: When the run started.

    Returns:
        `run_id`, `rule_version` and `started_at`. A document may add
        more fields.
    """
    return {
        "run_id": run_id,
        "rule_version": rule_version,
        "started_at": utc(started_at),
    }


def asset_object(
    asset_id: str,
    name: str | None,
    asset_type: enums.AssetType,
    exposure: enums.Exposure,
    environment: enums.Environment,
    owner: str,
) -> dict[str, Any]:
    """One asset, the same object in every document (OS-D4).

    Args:
        asset_id: The asset's ID, the same between runs.
        name: The name shown for it, or None to show the ID.
        asset_type: Host, appliance, container or repo.
        exposure: Internet, internal, or unknown when no rule gave one.
        environment: Production, non-production, or unknown.
        owner: A team name, `unassigned` or `unknown`.

    Returns:
        `asset_id`, `name`, `type`, `exposure`, `environment` and `owner`.
    """
    return {
        "asset_id": asset_id,
        "name": name or asset_id,
        "type": asset_type.value,
        "exposure": exposure.value,
        "environment": environment.value,
        "owner": owner,
    }


def start(
    schema: str,
    run: Mapping[str, Any] | None,
    warnings: Sequence[Notice] = (),
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """The common start of a document that worked (OS-D1).

    Args:
        schema: The document's name and number, such as `report/1`.
        run: From `run_object`, or None for a document with no run.
        warnings: The warnings to carry, in order.
        now: The generation time; the current time to the second when
            None.

    Returns:
        The eight fields of the common start, with `status` `ok`. The
        document's body is added after them.
    """
    return {
        "schema": schema,
        "standard": STANDARD,
        "core_version": patchtrain.__version__,
        "generated_at": utc(
            now or datetime.datetime.now(datetime.UTC).replace(microsecond=0)
        ),
        "status": "ok",
        "warnings": [dataclasses.asdict(w) for w in warnings],
        "error": None,
        "run": None if run is None else dict(run),
    }


def error_document(
    schema: str,
    error: Notice,
    hint: str | None,
    run: Mapping[str, Any] | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """The document a failure prints with `--format json` (OS-D5).

    Args:
        schema: The document the command would have given.
        error: The error's code and message.
        hint: What to do next, or None.
        run: The run, when the failure came after one was known.
        now: The generation time; the current time when None.

    Returns:
        The common start with `status` `error` and `error` holding
        `code`, `message` and `hint`.
    """
    document = start(schema, run, now=now)
    document["status"] = "error"
    document["error"] = {
        "code": error.code,
        "message": error.message,
        "hint": hint,
    }
    return document
