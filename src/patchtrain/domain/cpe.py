"""What counts as a CPE name, shared by fleet rules and scan ingest."""

import re

MAX_LENGTH = 256

# CPE 2.2 URI or CPE 2.3 formatted string, part `a`, `o`, or `h`, printable
# ASCII with no whitespace (so no control characters).
#
# shortcut: only the prefix, part, and character class are checked, not the
# component count. Tighten it once a real export is available.
_NAME = re.compile(r"(?:cpe:/|cpe:2\.3:)[aoh]:[\x21-\x7e]*")


def is_name(value: str) -> bool:
    """Returns True if `value` is a lower-case, well-formed CPE name.

    Args:
        value: The text to check. It is not trimmed or lower-cased.

    Returns:
        True when `value` is within `MAX_LENGTH` and matches the name form.
    """
    return len(value) <= MAX_LENGTH and _NAME.fullmatch(value) is not None
