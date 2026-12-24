"""Patchtrain: context-driven vulnerability triage and routing engine."""

from importlib import metadata

# One source for the version: `pyproject.toml`, read from the installed
# package's metadata, so `patchtrain version` matches the wheel.
__version__ = metadata.version("patchtrain")
