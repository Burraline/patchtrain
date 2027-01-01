"""The stored form of where a package was found (V4-D81)."""

import json
from collections.abc import Sequence

from patchtrain.domain import records


def to_json(locations: Sequence[records.PackageLocation]) -> str | None:
    """The stored form of a finding's locations.

    Args:
        locations: The locations.

    Returns:
        JSON text, a list of `[target, path, kind]`, or None for none.
    """
    if not locations:
        return None
    return json.dumps(
        [[item.target, item.path, item.kind] for item in locations]
    )


def from_json(text: str | None) -> tuple[records.PackageLocation, ...]:
    """Reads locations written by `to_json`.

    Args:
        text: The stored JSON, or None (a finding stored before V4-D81).

    Returns:
        The locations, or empty.
    """
    if not text:
        return ()
    return tuple(
        records.PackageLocation(*map(str, item)) for item in json.loads(text)
    )
