"""Text users read carries no spec or decision ID.

Briefs, reports, reasons and messages are built from string literals in
`src/`. IDs such as `V4-D86` belong in the code's comments and docstrings
and in the spec, not in what a user reads.
"""

import ast
import pathlib
import re

_SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "patchtrain"
_ID = re.compile(r"\b[A-Z][A-Z0-9]{0,3}-D[0-9]+\b|\bdecision 00[0-9]{2}\b")


def _docstrings(tree: ast.AST) -> set[int]:
    """The ids of the nodes that are docstrings, of modules, classes,
    functions or attributes."""
    found: set[int] = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if not isinstance(body, list):
            continue
        for before, after in zip([None, *body], body):
            if not (
                isinstance(after, ast.Expr)
                and isinstance(after.value, ast.Constant)
                and isinstance(after.value.value, str)
            ):
                continue
            first = before is None and isinstance(
                node,
                (
                    ast.Module,
                    ast.ClassDef,
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                ),
            )
            if first or isinstance(before, (ast.Assign, ast.AnnAssign)):
                found.add(id(after.value))
    return found


def _ids_in_literals(path: pathlib.Path, root: pathlib.Path) -> list[str]:
    tree = ast.parse(path.read_text())
    skipped = _docstrings(tree)
    hits = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in skipped
        ):
            for line in node.value.splitlines():
                # An SQL comment is not shown to anyone.
                if _ID.search(line.split("--", 1)[0]):
                    hits.append(f"{path.relative_to(root)}:{node.lineno}")
    return hits


def test_no_string_a_user_can_read_names_a_spec_id():
    hits = [
        hit
        for path in sorted(_SRC.rglob("*.py"))
        for hit in _ids_in_literals(path, _SRC)
    ]

    assert hits == []


def test_the_check_finds_an_id_in_a_message(tmp_path):
    source = tmp_path / "m.py"
    source.write_text(
        '"""Module (V4-D1)."""\n'
        'X = "fine"\n'
        '"""Attribute doc (V4-D2)."""\n'
        'def f():\n    """Doc (V4-D3)."""\n    return "bad (V4-D86)."\n'
        'Q = "SELECT 1 -- V4-D9"\n'
    )

    assert _ids_in_literals(source, tmp_path) == ["m.py:6"]
