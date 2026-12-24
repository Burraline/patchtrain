"""Tests for the warning prefix of sync-feeds."""

# pylint: disable=missing-function-docstring,protected-access

from patchtrain import cli


def test_a_warning_that_has_the_prefix_keeps_one():
    line = cli._warning_line("warning: osv_npm: no file at that address")

    assert line == "warning: osv_npm: no file at that address"


def test_a_warning_without_the_prefix_gets_one():
    assert (
        cli._warning_line("3 packages skipped") == "warning: 3 packages skipped"
    )
