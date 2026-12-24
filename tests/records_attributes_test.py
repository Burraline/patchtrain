"""Every field of a record is documented.

A record's docstring has an `Attributes:` section. A field added without a
line there is a documentation gap, so this test compares the two for each
dataclass in `domain/records.py` that has such a section, and requires one
for the records named below.
"""

import dataclasses
import inspect
import re

import pytest

from patchtrain.domain import records

_NAMED = (records.AssetRecord, records.HistorySummary)
_CLASSES = [
    cls
    for _, cls in inspect.getmembers(records, inspect.isclass)
    if dataclasses.is_dataclass(cls) and cls.__module__ == records.__name__
]


def _documented(cls):
    """Returns the names under `Attributes:` in the class docstring."""
    doc = inspect.getdoc(cls) or ""
    if "Attributes:" not in doc:
        return None
    section = doc.split("Attributes:", 1)[1]
    names = set()
    for line in section.splitlines()[1:]:
        if line and not line.startswith(" "):
            break  # The next section header (`Returns:`, `Raises:`).
        # A field starts at the field indent, four spaces after `getdoc`
        # strips the docstring's own indent; a wrapped description line
        # sits deeper and can never be taken for a name.
        found = re.match(r"^ {4}(\w+):", line)
        if found:
            names.add(found.group(1))
    return names


@pytest.mark.parametrize("cls", _NAMED, ids=lambda c: c.__name__)
def test_the_named_records_have_an_attributes_section(cls):
    assert _documented(cls) is not None


@pytest.mark.parametrize("cls", _CLASSES, ids=lambda c: c.__name__)
def test_every_field_is_in_the_attributes_section(cls):
    documented = _documented(cls)
    if documented is None:
        pytest.skip("no Attributes section")
    fields = {f.name for f in dataclasses.fields(cls)}
    assert fields - documented == set(), "fields with no line"
    assert documented - fields == set(), "lines for fields that do not exist"


class _Wrapped:
    """A record whose description wraps onto a line that looks like a field.

    Attributes:
        real: A long description that wraps, and whose second line begins
            with a word and a colon:
            note: this is part of the description, not a field.
        other: Another field.

    Returns:
        not_a_field: a section after Attributes is not read.
    """


def test_a_wrapped_line_and_a_later_section_are_not_read_as_fields():
    assert _documented(_Wrapped) == {"real", "other"}
