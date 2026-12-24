"""Tests for the restricted YAML loader (decision 0014), used by two loaders."""

import pytest

from patchtrain.domain import strict_yaml


def test_plain_documents_load_as_plain_data():
    assert strict_yaml.load("a: [1, two, {b: null}]\n") == {
        "a": [1, "two", {"b": None}]
    }


@pytest.mark.parametrize(
    "text, where, reason",
    [
        ("a: &x 1\nb: *x\n", " at line 2", "aliases are not allowed"),
        ("a: 1\na: 2\n", " at line 2", "duplicate key"),
        (
            "a: !!python/object:os.system {}\n",
            " at line 1",
            "a tag is not allowed",
        ),
        ("a: [\n", " at line 2", "syntax error"),
        ("[a]: 1\n", " at line 1", "a mapping key must be plain text"),
    ],
)
def test_failures_carry_a_fixed_reason_and_never_the_file_text(
    text, where, reason
):
    with pytest.raises(strict_yaml.YamlError) as caught:
        strict_yaml.load(text)
    assert (caught.value.where, caught.value.reason) == (where, reason)
    assert not caught.value.too_deep
    assert "os.system" not in str(caught.value)


def test_deep_nesting_is_reported_not_crashed():
    with pytest.raises(strict_yaml.YamlError) as caught:
        strict_yaml.load("[" * 20000 + "]" * 20000)
    assert caught.value.too_deep
    assert caught.value.reason == "nested too deeply"
