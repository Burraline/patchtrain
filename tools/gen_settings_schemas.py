#!/usr/bin/env python3
"""Writes the settings files' JSON Schemas into the package (OS-D31).

Each schema is generated from the model that checks its file
(`services/settings_schemas`). Run it after changing one of those models;
`tests/settings_schemas_test.py` fails until the shipped files match.

Usage: uv run python tools/gen_settings_schemas.py
"""

import pathlib

from patchtrain.services import settings_schemas

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "src" / "patchtrain" / "schemas"


def main() -> None:
    """Writes every settings schema and names each file written."""
    for path in settings_schemas.write(SCHEMAS):
        print(path.relative_to(ROOT))


if __name__ == "__main__":
    main()
