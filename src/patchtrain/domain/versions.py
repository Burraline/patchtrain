"""What every version comparator shares (spec v0.2b T10, design 5.2).

Version text comes from a scanner or a feed, so it is untrusted: a comparator
reads plain ASCII only, caps the length, and refuses what it cannot read with
an error that never repeats the text.
"""

MAX_VERSION_LENGTH = 256
"""The longest version text any comparator reads, in characters."""


class InvalidVersionError(ValueError):
    """A version string is not valid for the ecosystem that compares it.

    The message names the ecosystem and the rule, never the text.
    """


def check_text(text: object, ecosystem: str) -> str:
    """Checks that version text is safe to parse.

    Args:
        text: The value given as a version.
        ecosystem: The ecosystem's name, for the message (`dpkg`, `apk`).

    Returns:
        The text, unchanged, when it is a string of 1 to
        `MAX_VERSION_LENGTH` printable ASCII characters.

    Raises:
        InvalidVersionError: It is not a string, is empty, is too long, or has
            a character that is not printable ASCII (a control character, a
            line break, or any non-ASCII character).
    """
    if not isinstance(text, str):
        raise InvalidVersionError(f"{ecosystem}: a version is text")
    if not text:
        raise InvalidVersionError(f"{ecosystem}: the version is empty")
    if len(text) > MAX_VERSION_LENGTH:
        raise InvalidVersionError(
            f"{ecosystem}: the version is longer than "
            f"{MAX_VERSION_LENGTH} characters"
        )
    if not text.isascii() or not text.isprintable():
        raise InvalidVersionError(
            f"{ecosystem}: the version has a character that is not "
            "printable ASCII"
        )
    return text
