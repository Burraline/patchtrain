"""Parity checks: code enums, live schema, and the design document agree.

These tests enforce the DRY rule that each fact has one source of truth. If one
fails, update whichever side is stale.
"""

import pathlib
import re

import pytest

from patchtrain.domain import enums
from patchtrain.store import db

_DESIGN_DOC = pathlib.Path(__file__).resolve().parents[1] / "docs" / "design.md"

# (table, column, enum) triples whose allowed values appear in the design doc
# DDL comments.
_DOC_ENUM_COLUMNS = [
    ("decisions", "priority_tier", enums.PriorityTier),
    ("decisions", "lifecycle_state", enums.LifecycleState),
    ("decisions", "primary_queue", enums.PrimaryQueue),
    ("assets", "environment", enums.Environment),
    ("assets", "exposure", enums.Exposure),
    ("exceptions", "exception_type", enums.ExceptionType),
    ("exceptions", "scope_type", enums.ScopeType),
    ("assets", "asset_type", enums.AssetType),
    ("assets", "identity_confidence", enums.IdentityConfidence),
    ("scans", "source_format", enums.SourceFormat),
    ("finding_history", "status", enums.FindingStatus),
    ("finding_source_facts", "severity", enums.SourceSeverity),
    ("decisions", "remediation_domain", enums.RemediationDomain),
    ("feed_snapshots", "feed_name", enums.FeedName),
]

# (column, enum) pairs enforced by CHECK constraints in the live schema.
_CHECK_ENUM_COLUMNS = [
    ("exception_type", enums.ExceptionType),
    ("scope_type", enums.ScopeType),
]

_SKIPPED_LINE_PREFIXES = ("--", "PRIMARY", "UNIQUE", "CHECK")


def _doc_tables() -> dict[str, list[str]]:
    """Returns {table: [column lines]} parsed from the design doc DDL."""
    text = _DESIGN_DOC.read_text(encoding="utf-8")
    tables = {}
    for match in re.finditer(r"CREATE TABLE (\w+) \((.*?)\n\);", text, re.S):
        lines = [line.strip() for line in match.group(2).splitlines()]
        tables[match.group(1)] = [
            line
            for line in lines
            if line and not line.startswith(_SKIPPED_LINE_PREFIXES)
        ]
    return tables


def _quoted_values(comment: str) -> set[str]:
    return set(re.findall(r"'([^']+)'", comment))


@pytest.fixture(name="live_columns")
def _live_columns(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    rows = con.execute(
        "SELECT c.table_name, c.column_name"
        " FROM information_schema.columns c"
        " JOIN information_schema.tables t USING (table_name)"
        " WHERE t.table_type = 'BASE TABLE'"
    ).fetchall()
    columns = {}
    for table, column in rows:
        columns.setdefault(table, set()).add(column)
    yield columns, con
    con.close()


def test_design_doc_tables_match_live_schema(live_columns):
    columns, _ = live_columns
    doc = {
        table: {line.split()[0] for line in lines}
        for table, lines in _doc_tables().items()
    }
    assert doc == columns


@pytest.mark.parametrize("table, column, enum_type", _DOC_ENUM_COLUMNS)
def test_enum_values_match_design_doc(table, column, enum_type):
    lines = _doc_tables()[table]
    line = next(line for line in lines if line.split()[0] == column)
    _, _, comment = line.partition("--")
    assert _quoted_values(comment) == {member.value for member in enum_type}


@pytest.mark.parametrize("column, enum_type", _CHECK_ENUM_COLUMNS)
def test_enum_values_match_schema_check_constraints(
    live_columns, column, enum_type
):
    _, con = live_columns
    rows = con.execute(
        "SELECT expression FROM duckdb_constraints()"
        " WHERE table_name = 'exceptions' AND constraint_type = 'CHECK'"
    ).fetchall()
    check = next(row[0] for row in rows if re.match(rf"\(?{column} IN", row[0]))
    assert _quoted_values(check) == {member.value for member in enum_type}
