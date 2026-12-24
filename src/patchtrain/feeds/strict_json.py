"""JSON objects that name a key twice, for the feed readers.

Python's `json` keeps the last of two equal keys, so a file could say `open`
and then `resolved` for one entry and only the second would be read. The
readers pass `unique_object` as `object_pairs_hook`: an object with a repeated
key becomes `DUPLICATED`, which is not a `dict`, so every check that wants an
object finds it unusable. The reader decides what that costs (one entry, or
the whole file).
"""

from typing import Any, Final


class Duplicated:
    """Stands in for a JSON object that names a key twice. Never usable."""


DUPLICATED: Final = Duplicated()


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any] | Duplicated:
    """Builds one JSON object, unless it names a key twice.

    Args:
        pairs: The object's members in file order, as `json` gives them.

    Returns:
        The object as a `dict`, or `DUPLICATED` when a key is repeated.
    """
    found = dict(pairs)
    return found if len(found) == len(pairs) else DUPLICATED
