"""Tests for reading credential coverage from plugin 19506 output."""

import pytest

from patchtrain.ingest import coverage


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Credentialed checks : yes", True),
        ("Credentialed checks : no", False),
        ("Credentialed checks : yes, as 'scanner' via SSH", True),
        ("Credentialed checks : no (login failed)", False),
        ("  credentialed CHECKS:YES", True),
        ("Scan type : Normal\nCredentialed checks : yes\nOther : no", True),
        ("Credentialed checks : maybe", None),
        ("Credentialed checks :", None),
        ("Patch management checks : yes", None),
        ("", None),
        (None, None),
    ],
)
def test_parse_credentialed(text, expected):
    assert coverage.parse_credentialed(text) is expected


@pytest.mark.parametrize(
    "first, second, expected",
    [
        (True, True, True),
        (True, False, False),
        (False, None, False),
        (None, False, False),
        (True, None, None),
        (None, None, None),
    ],
)
def test_combine(first, second, expected):
    assert coverage.combine(first, second) is expected
    # The order of the two answers does not matter.
    swapped = coverage.combine(*reversed((first, second)))
    assert swapped is expected


# The wordings Tenable's own documentation gives for the line (the Nessus
# credentialed-checks pages and the "useful plugins" white paper), which are
# the only public source: the plugin page itself shows no sample output.
# They stay unconfirmed until a real export confirms them, and for the Agent and
# Windows wording the docs do not give.
@pytest.mark.parametrize(
    "text, expected",
    [
        ("Credentialed checks : yes as root via ssh", True),
        ("Credentialed checks : yes as svc_scan, via HTTPS", True),
        ("Credentialed Checks: yes", True),
        ("Credentialed checks : no", False),
        ("Credentialed checks : no, in the policy", False),
        (
            "Information about this scan :\n\nScan type : Normal\n"
            "Credentialed checks : yes as root via ssh\n"
            "Attempt Least Privilege : no\n"
            "Patch management checks : None\n",
            True,
        ),
    ],
)
def test_the_wordings_in_tenables_documentation(text, expected):
    assert coverage.parse_credentialed(text) is expected


def test_a_line_that_only_looks_like_the_answer_is_not_read():
    # `Attempt Least Privilege : no` and a "no" elsewhere must not leak in.
    text = "Attempt Least Privilege : no\nCredentialed checks : yes\n"
    assert coverage.parse_credentialed(text) is True
    only = "Attempt Least Privilege : no\n"
    assert coverage.parse_credentialed(only) is None
