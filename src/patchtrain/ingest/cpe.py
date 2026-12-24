"""Reads CPE names from Nessus "Common Platform Enumeration (CPE)" output.

Plugin 45590 lists the CPE names Nessus matched on a host (Tenable plugin
page and the "Determining Software Authorization and Support" guide). The
guide shows CPE 2.2 names such as `cpe:/o:linux:linux_kernel:4.4`, plus
`p-cpe:/` (Linux package checks) and `x-cpe:/` (no NIST name), which are
not CPE names and are ignored. The `.nessus` `HostProperties` tags that
Tenable documents have no CPE tag, and the Nessus CSV has no CPE column,
so this plugin's output is the only source, in both formats.

shortcut: Tenable does not publish the exact line layout of the plugin
output. Only a line whose first word is a well-formed CPE name is
used, and everything else in the output is ignored. Confirm the layout
against a real export, as the other parsers' layouts are to be.

CPE text is untrusted scanner data: it is never logged, and names that are
malformed, too long, or too many are dropped.
"""

from collections.abc import Iterable

from patchtrain.domain import cpe as cpe_name

PLUGIN_ID = "45590"

MAX_PER_ASSET = 64


def _trim(kept: set[str]) -> None:
    """Drops all but the first `MAX_PER_ASSET` names once `kept` is double."""
    if len(kept) > 2 * MAX_PER_ASSET:
        first = sorted(kept)[:MAX_PER_ASSET]
        kept.clear()
        kept.update(first)


def merge(kept: set[str], names: Iterable[str]) -> None:
    """Adds names to `kept`, holding memory to a few times the cap.

    Args:
        kept: The names of one asset so far; changed in place.
        names: Names to add.
    """
    for name in names:
        kept.add(name)
        _trim(kept)


def parse(plugin_output: str | None) -> list[str]:
    """Reads CPE names from the text of one plugin 45590 report item.

    Args:
        plugin_output: The plugin output text, or None.

    Returns:
        Sorted, de-duplicated lower-case names. At most `MAX_PER_ASSET`, the
        alphabetically first, are kept.
    """
    kept: set[str] = set()
    for line in (plugin_output or "").splitlines():
        words = line.split(maxsplit=1)
        if words and cpe_name.is_name(words[0].lower()):
            kept.add(words[0].lower())
            _trim(kept)
    return sorted(kept)[:MAX_PER_ASSET]


def finalize(names: Iterable[str]) -> tuple[str, ...] | None:
    """Sorts, de-duplicates, and caps the names of one asset.

    Args:
        names: Names collected for the asset.

    Returns:
        The alphabetically first `MAX_PER_ASSET` names, or None when there
        are none (never an empty tuple).
    """
    return tuple(sorted(set(names))[:MAX_PER_ASSET]) or None
