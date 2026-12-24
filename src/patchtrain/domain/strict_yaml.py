"""A restricted YAML loader for files that are untrusted input (decision 0014).

It builds only plain data (no tags that make objects), refuses aliases (how a
small file expands into a huge one) and refuses duplicate mapping keys (one
would silently drop the earlier entry). Failures carry a fixed reason, because
PyYAML's own messages can quote the file.
"""

import collections.abc
from typing import Any

import yaml

# Fixed reasons. Only these texts are ever shown (decision 0014).
_ALIASES = "aliases are not allowed"
_DUPLICATE = "duplicate key"
_PLAIN_KEY = "a mapping key must be plain text"
_OWN_REASONS = {_ALIASES, _DUPLICATE, _PLAIN_KEY}
_TAG_PROBLEM = "could not determine a constructor for the tag"


UNKNOWN_KEY = "(unknown key)"


def describe_location(
    location: tuple[int | str, ...], known: collections.abc.Container[str]
) -> str:
    """Names where a validation problem is, without echoing the file.

    List positions and schema names are safe to show. Any other part is a key
    the file chose (a typo, a secret, or a terminal escape sequence) and is
    replaced, so an error message never carries file-chosen text.

    Args:
        location: The location pydantic reports for one problem.
        known: The schema's own field names (and pydantic's `[key]` marker).

    Returns:
        The parts joined with dots, or `(file)` for the whole document.
    """
    parts = [
        str(part) if isinstance(part, int) or part in known else UNKNOWN_KEY
        for part in location
    ]
    return ".".join(parts) or "(file)"


class YamlError(ValueError):
    """YAML text that cannot be loaded.

    Attributes:
        where: `" at line N"`, or an empty string when the line is unknown.
        reason: A fixed reason, never text from the file.
        too_deep: True when the document nests too deeply to read.
    """

    def __init__(self, where: str, reason: str, too_deep: bool = False) -> None:
        super().__init__(f"not valid YAML{where}: {reason}")
        self.where = where
        self.reason = reason
        self.too_deep = too_deep


class _SafeLoader(yaml.SafeLoader):
    """SafeLoader that also refuses aliases and duplicate mapping keys."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            event = self.peek_event()  # type: ignore[no-untyped-call]
            raise yaml.constructor.ConstructorError(
                None, None, _ALIASES, event.start_mark
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        if isinstance(node, yaml.MappingNode):
            seen: set[Any] = set()
            for key_node, _ in node.value:
                key = self.construct_object(key_node, deep=True)
                if not isinstance(key, collections.abc.Hashable):
                    raise yaml.constructor.ConstructorError(
                        None, None, _PLAIN_KEY, key_node.start_mark
                    )
                if key in seen:
                    raise yaml.constructor.ConstructorError(
                        None, None, _DUPLICATE, key_node.start_mark
                    )
                seen.add(key)
        return super().construct_mapping(node, deep)


def load(text: str) -> Any:
    """Loads YAML text with the restrictions above.

    Args:
        text: The document.

    Returns:
        The plain data (dicts, lists, strings, numbers, booleans, None).

    Raises:
        YamlError: The text is not valid YAML, uses a tag, an alias or a
            duplicate key, or nests too deeply.
    """
    try:
        # SafeLoader subclass: it builds only plain data, never objects.
        return yaml.load(text, _SafeLoader)  # nosec B506
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        problem = getattr(error, "problem", None) or ""
        if problem in _OWN_REASONS:
            reason = problem
        elif problem.startswith(_TAG_PROBLEM):
            reason = "a tag is not allowed"
        else:
            reason = "syntax error"
        raise YamlError(where, reason) from error
    except RecursionError as error:
        raise YamlError("", "nested too deeply", too_deep=True) from error
