"""Reads credential coverage from Nessus Scan Information (design 4.2).

Plugin 19506, "Nessus Scan Information", prints one report item per host.
Its output includes a line such as `Credentialed checks : yes` or
`Credentialed checks : no`. Only the first word after the colon is read, so
trailing detail (`yes, as 'user' via SSH`) is ignored. Anything else means
the answer is unknown.
"""

import re

SCAN_INFO_PLUGIN_ID = "19506"

_CREDENTIALED = re.compile(
    r"^\s*Credentialed checks\s*:\s*(\w+)", re.IGNORECASE | re.MULTILINE
)


def parse_credentialed(plugin_output: str | None) -> bool | None:
    """Returns True or False if the output says, else None (unknown)."""
    if not plugin_output:
        return None
    match = _CREDENTIALED.search(plugin_output)
    if match is None:
        return None
    answer = match.group(1).lower()
    if answer == "yes":
        return True
    if answer == "no":
        return False
    return None


def combine(first: bool | None, second: bool | None) -> bool | None:
    """Combines two answers for one asset: False wins, then unknown."""
    if first is False or second is False:
        return False
    if first is None or second is None:
        return None
    return True
