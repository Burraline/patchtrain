"""Tests for CSV text safety helpers."""

import pytest

from patchtrain.domain import text


@pytest.mark.parametrize(
    "value", ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"]
)
def test_formula_starts_are_prefixed(value):
    assert text.neutralize_formula(value) == "'" + value


@pytest.mark.parametrize("value", ["", "plain", "a=b", "'=x"])
def test_other_text_is_unchanged(value):
    assert text.neutralize_formula(value) == value
