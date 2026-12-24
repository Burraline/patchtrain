"""Text helpers: CSV safety, and counts written in words."""

# A spreadsheet runs a cell as a formula when it starts with one of these.
FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def neutralize_formula(text: str) -> str:
    """Prefixes `text` with a single quote if a spreadsheet would run it."""
    return f"'{text}" if text.startswith(FORMULA_TRIGGERS) else text


def plural(count: int, noun: str) -> str:
    """Writes a count with its noun, singular for exactly one.

    Args:
        count: The number.
        noun: The singular noun; the plural adds `s`.

    Returns:
        For example `0 findings`, `1 finding` or `2 findings`.
    """
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"
