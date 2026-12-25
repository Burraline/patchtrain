"""A function in `src/` may not be longer than 100 lines.

The Google Python Style Guide asks for small, focused functions and marks
about 40 lines as the point to think about splitting. 100 lines is this
project's firm limit (owner, 2026-12-17: 100 lines for the ratchet):
`engineering_standards.md` section 3. A function over it is allowed only while
it is on `_ALLOWED` below, at no more than the length recorded there. The list
only shrinks. Splitting a function removes its entry; a new function over 100
lines, or an allowed one that grows, fails this test.
"""

import ast
import pathlib

_SRC = pathlib.Path(__file__).parent.parent / "src"
_LIMIT = 100
_ALLOWED = {
    "src/patchtrain/cli.py::sync_feeds": 288,
    "src/patchtrain/services/feeds.py::sync_feeds": 231,
}


def long_functions(source, path, limit=_LIMIT):
    """Finds the functions in `source` longer than `limit` lines.

    Args:
        source: Python source text.
        path: The file's path as written in `_ALLOWED`.
        limit: The longest length that is allowed.

    Returns:
        A dict from `path::qualified.name` to the function's length in lines
        (from its `def` line to its last line), for each one over the limit.
    """
    found = {}

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + child.name
                length = child.end_lineno - child.lineno + 1
                if length > limit:
                    found[f"{path}::{name}"] = length
                walk(child, name + ".")
            elif isinstance(child, ast.ClassDef):
                walk(child, prefix + child.name + ".")

    walk(ast.parse(source), "")
    return found


def _measured():
    found = {}
    for path in sorted(_SRC.rglob("*.py")):
        relative = path.relative_to(_SRC.parent).as_posix()
        found.update(long_functions(path.read_text(), relative))
    return found


def _body(lines):
    return "def f():\n" + "    x = 1\n" * (lines - 1)


def test_the_scanner_counts_from_def_to_the_last_line():
    assert not long_functions(_body(100), "a.py")
    assert long_functions(_body(101), "a.py") == {"a.py::f": 101}


def test_the_scanner_names_methods_and_inner_functions():
    source = (
        "class C:\n"
        + "    def m(self):\n"
        + "        pass\n"
        + "".join(f"        y{n} = {n}\n" for n in range(5))
    )
    assert long_functions(source, "a.py", limit=3) == {"a.py::C.m": 7}
    nested = "def outer():\n    def inner():\n" + "        x = 1\n" * 4
    assert long_functions(nested, "a.py", limit=3) == {
        "a.py::outer": 6,
        "a.py::outer.inner": 5,
    }


def test_no_new_function_is_over_the_limit():
    new = {
        name: length
        for name, length in _measured().items()
        if name not in _ALLOWED
    }
    assert new == {}, (
        f"a function is over {_LIMIT} lines: split it (the Google guide asks"
        " for small, focused functions), do not add it to _ALLOWED"
    )


def test_an_allowed_function_does_not_grow():
    measured = _measured()
    grown = {
        name: (length, measured[name])
        for name, length in _ALLOWED.items()
        if name in measured and measured[name] > length
    }
    assert grown == {}, "an allowed long function got longer: (allowed, now)"


def test_a_function_that_was_split_is_removed_from_the_list():
    measured = _measured()
    stale = sorted(name for name in _ALLOWED if name not in measured)
    assert stale == [], "now within the limit (or gone): delete from _ALLOWED"
