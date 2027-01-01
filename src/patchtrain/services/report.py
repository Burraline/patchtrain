"""Building and rendering the prioritized report."""

import dataclasses
import datetime
import enum
import json
import pathlib
import re
import unicodedata
from typing import Any, Final
from collections.abc import Iterable, Mapping, Sequence

import duckdb

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import ranking
from patchtrain.domain import records
from patchtrain.domain import text as text_util
from patchtrain.policy import changes
from patchtrain.policy import decision_steps
from patchtrain.policy import osv
from patchtrain.policy import upgrade_plan
from patchtrain.services import errors
from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import output
from patchtrain.services import run_documents
from patchtrain.store import actions
from patchtrain.store import repository
from patchtrain.store import runs
from patchtrain.store import source_facts

ADVISORY_WIDTH = 24  # Shared with the coverage review table.
PACKAGE_WIDTH = 24
_TITLE_WIDTH = 44
_REASON_WIDTH = 52
_ASSET_WIDTH = 36
_OWNER_WIDTH = 24
# Characters that print as nothing or change how text reads, which can
# disguise it: control characters (category Cc), every Unicode format
# character (category Cf, such as direction marks and zero-width characters),
# and invisible characters outside Cf: the line and paragraph separators
# U+2028 and U+2029, the combining grapheme joiner U+034F and the Hangul
# filler U+3164; the other Hangul fillers U+115F, U+1160 and U+FFA0,
# the braille blank U+2800, the Khmer inherent vowels U+17B4 and U+17B5, and
# the Mongolian free variation selectors U+180B to U+180D and U+180F;
# the Khitan filler U+16FE4, the Egyptian hieroglyph blanks
# U+13441 and U+13442 and the musical null notehead U+1D159 (owner,
# 2026-12-06). Variation selectors (U+FE00 to U+FE0F, U+E0100 onwards) are
# kept: they occur in genuine emoji and CJK text (owner, 2026-12-04). The
# class is built from `unicodedata` at import, so a
# newer Python is covered without editing a list. Cc and Cf exist only in
# planes 0, 1 and 14, which are the planes scanned; a test scans every plane
# and fails if a newer Unicode puts one elsewhere.
_SCANNED_PLANES = (0x0, 0x10000, 0xE0000)
_EXTRA_INVISIBLE = (
    0x2028,
    0x2029,
    0x034F,
    0x3164,
    0x115F,
    0x1160,
    0xFFA0,
    0x2800,
    0x17B4,
    0x17B5,
    0x180B,
    0x180C,
    0x180D,
    0x180F,
    0x16FE4,
    0x13441,
    0x13442,
    0x1D159,
)


def likely_not_affected(row: records.ReportRow) -> dict[str, str] | None:
    """The advisory and known end of a likely-not-affected finding.

    A finding past GitHub's last known affected version stays visible
    (V4-D80), and a reader such as the server shows it from this field
    without reading the reason's text.

    Args:
        row: A report row.

    Returns:
        `advisory` and `last_known_affected` (such as `< 1.3.0`) when the
        finding is `UNKNOWN` for that reason, else None; so None too when
        the scanner's fix became its target.
    """
    reason = enums.LifecycleReason.OSV_PAST_KNOWN_END.value
    if row.lifecycle_state != enums.LifecycleState.UNKNOWN:
        return None
    if reason not in row.rationale:
        return None
    found = osv.past_known_end(row.rationale)
    if found is None:
        return None
    return {"advisory": found[0], "last_known_affected": found[1]}


_FIX_NOTE = re.compile(r" \(fix ([^()\s]{1,128})\)")
_SYSTEM_ECOSYSTEMS: Final = frozenset(
    {
        enums.PackageEcosystem.RPM,
        enums.PackageEcosystem.DEB,
        enums.PackageEcosystem.APK,
    }
)
"""The system packages that have a `fixed_version`. Every other package,
including one kept as `product` (Composer, NuGet) or of no ecosystem,
has its target in `package_target`."""
_REASONS_LONGEST_FIRST: Final = sorted(
    (reason.value for reason in enums.LifecycleReason), key=len, reverse=True
)


def fixed_version(row: records.ReportRow) -> str | None:
    """The vendor's fixed version of a system package, if core knows one.

    The lifecycle result stores it as ` (fix X)` right after its reason,
    such as a Red Hat or Debian fix; it is read from that note, so a run
    stored before the field existed has it too. For `UBUNTU_FIX_IN_PRO`
    it is a version only Ubuntu Pro publishes.

    Args:
        row: A report row.

    Returns:
        The fixed version, such as `0:1.2.3-4.el9`, or None, always for
        a package that is not an rpm, deb or apk one (its target is
        `package_target`).
    """
    if row.package_ecosystem not in _SYSTEM_ECOSYSTEMS:
        return None
    reason = lifecycle_reason(row)
    for known in _REASONS_LONGEST_FIRST:
        if reason.startswith(known):
            found = _FIX_NOTE.match(reason, len(known))
            return found.group(1) if found else None
    return None


def _control_pattern() -> re.Pattern[str]:
    """Builds the pattern of characters that `clean_text` replaces.

    Returns:
        A compiled character class holding every `Cc` and `Cf` character of
        the running Python's Unicode database and the extra invisible
        characters, as ranges.
    """
    points = {
        code
        for plane in _SCANNED_PLANES
        for code in range(plane, plane + 0x10000)
        if unicodedata.category(chr(code)) in ("Cc", "Cf")
    }
    points.update(_EXTRA_INVISIBLE)
    ordered = sorted(points)
    ranges: list[tuple[int, int]] = []
    for code in ordered:
        if ranges and code == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], code)
        else:
            ranges.append((code, code))
    body = "".join(
        f"\\U{low:08x}" if low == high else f"\\U{low:08x}-\\U{high:08x}"
        for low, high in ranges
    )
    return re.compile(f"[{body}]")


CONTROL = _control_pattern()
_NO_RULES_NOTE = (
    "No fleet rules were given (evaluate --fleet-rules), so assets with "
    "unknown exposure and environment are treated as internet-facing "
    "production."
)
_SOURCES_NOTE = (
    "Exploit probabilities: EPSS from FIRST (https://www.first.org/epss), "
    "generated by Empirical Security. "
    "Known exploited: CISA KEV catalog."
)
_LIFECYCLE_REASON = re.compile(r"lifecycle [A-Z_]+: (.*)$")
_HELD_RULE = re.compile(r"held: today's EPSS gives rule ([0-9]{1,2})\b")
_NO_RULES_HASH = "none"  # `evaluation_runs.fleet_rules_hash` without a file.


_F = enums.FeedName
_OSV_CREDIT = (
    "Application package fixes: OSV (https://osv.dev); each advisory keeps"
    " its source's licence: GitHub Advisory Database, PyPA Advisory Database"
    " and Go Vulnerability Database (CC BY 4.0), RustSec (CC0 1.0)."
)
_OSV_DEBIAN_CREDIT = (
    "Debian 9 to 11 fixes: OSV (https://osv.dev), Debian's security"
    " advisories, Debian Security Team, as converted by OSV, CC BY 4.0."
)
_UBUNTU_CREDIT = (
    "Ubuntu fixes: Ubuntu OVAL data, Canonical Ltd."
    " (https://security-metadata.canonical.com/oval), CC BY-SA 4.0."
)
_AMAZON_CREDIT = (
    "Amazon Linux fixes: Amazon Linux security advisories, Amazon Web"
    " Services, Inc."
)
# The lifecycle data each feed gives, and how it is credited (spec v0.2b
# V2B-D21, THIRD_PARTY_FEEDS.md). Feeds that share a credit share the text,
# which is listed once. The text is fixed: nothing in it comes from a feed.
_CREDITS: dict[enums.FeedName, str] = {
    _F.ENDOFLIFE: "Support dates: endoflife.date (MIT licence).",
    _F.ENDOFLIFE_NODEJS: "Support dates: endoflife.date (MIT licence).",
    _F.ENDOFLIFE_JAVA_TEMURIN: "Support dates: endoflife.date (MIT licence).",
    _F.ENDOFLIFE_JAVA_CORRETTO: "Support dates: endoflife.date (MIT licence).",
    _F.ENDOFLIFE_JAVA_REDHAT: "Support dates: endoflife.date (MIT licence).",
    _F.ENDOFLIFE_JAVA_ORACLE: "Support dates: endoflife.date (MIT licence).",
    _F.REDHAT_CSAF: (
        "Red Hat fix status: Red Hat Security Data, Red Hat Product Security"
        " (https://access.redhat.com/security/data), CC BY 4.0."
    ),
    _F.AMAZON_AL2: _AMAZON_CREDIT,
    _F.AMAZON_AL2023: _AMAZON_CREDIT,
    _F.DEBIAN_TRACKER: (
        "Debian fix status: Debian Security Tracker, Debian Security Team"
        " (https://security-tracker.debian.org)."
    ),
    _F.ALPINE_SECDB: (
        "Alpine fixes: Alpine SecDB, Alpine Linux"
        " (https://secdb.alpinelinux.org), CC BY-SA 4.0."
    ),
    _F.UBUNTU_FOCAL: _UBUNTU_CREDIT,
    _F.UBUNTU_JAMMY: _UBUNTU_CREDIT,
    _F.UBUNTU_NOBLE: _UBUNTU_CREDIT,
    _F.UBUNTU_VEX: (
        "Ubuntu triage status: Ubuntu VEX data, Canonical Ltd."
        " (https://security-metadata.canonical.com/vex), CC BY-SA 4.0."
    ),
    _F.OSV_PYPI: _OSV_CREDIT,
    _F.OSV_NPM: _OSV_CREDIT,
    _F.OSV_MAVEN: _OSV_CREDIT,
    _F.OSV_GO: _OSV_CREDIT,
    _F.OSV_CRATES: _OSV_CREDIT,
    _F.OSV_RUBYGEMS: _OSV_CREDIT,
    _F.OSV_DEBIAN: _OSV_DEBIAN_CREDIT,
    # No licence is stated for the tracker's data (V4-D76).
    _F.DEBIAN_CVE_LIST: (
        "Debian 9 to 11 fix status: Debian Security Tracker CVE list, Debian"
        " Security Team (https://security-tracker.debian.org)."
    ),
}


_R = enums.LifecycleReason
_REDHAT_ENTRY_REASONS: Final = frozenset(
    reason.value
    for reason in (
        _R.NOT_AFFECTED,
        _R.FIXED_INSTALLED,
        _R.FIX_AVAILABLE,
        _R.UPGRADE_FIXED,
        _R.UPGRADE_NOT_AFFECTED,
        _R.TARGET_UNPATCHED,
        _R.NO_FIX_YET,
        _R.NOT_LISTED,
        _R.SOURCE_AMBIGUOUS,
        _R.NO_SOURCE_MATCH,
        _R.NO_MINOR,
        _R.STREAM_BELOW_MINOR,
        _R.UNUSABLE_STATUS,
        _R.NO_TARGET,
        _R.NO_TARGET_RECORD,
    )
)
"""The lifecycle reasons that come from reading a Red Hat entry for the
finding's CVE. Red Hat is credited only when a row has one (V2B-D21 b)."""


def feed_credits(
    snapshot_ids: Sequence[str], redhat_read: bool = True
) -> tuple[str, ...]:
    """Credits the lifecycle feeds whose snapshots a run used (V2B-D21).

    Args:
        snapshot_ids: The run's snapshot IDs, `<feed name>-<fetch time>`,
            with `-2`, `-3` added on a same-second clash. Feed names
            contain no `-`, so the name is the text before the first one.
        redhat_read: False when no finding of the run was judged from a Red
            Hat entry; Red Hat's snapshot is recorded by every run, so it
            is credited only when this is True.

    Returns:
        One credit per feed in `_CREDITS` that the run used, in the order
        of that table, each text once. EPSS and KEV are credited by
        `_SOURCES_NOTE`; an ID of a feed not in the table, or with no
        `-`, adds nothing.
    """
    used = {
        name
        for name, separator, _ in (sid.partition("-") for sid in snapshot_ids)
        if separator
    }
    found: list[str] = []
    if not redhat_read:
        used.discard(_F.REDHAT_CSAF.value)
    for feed, text in _CREDITS.items():
        if feed.value in used and text not in found:
            found.append(text)
    return tuple(found)


def _notes(data: ReportData) -> tuple[str, ...]:
    """The report's footer notes.

    Args:
        data: The run reported and all its rows.

    Returns:
        The fleet rules note (only for a run without them), the OS families
        note (only for a run that read some of them), the
        EPSS and KEV credit, then the credits of the lifecycle feeds the
        run used.
    """
    run = data.run
    sources = _credits(data)
    if run.operating_systems is not None:
        sources = (_families_note(run.operating_systems), *sources)
    if run.fleet_rules_hash == _NO_RULES_HASH:
        return (_NO_RULES_NOTE, *sources)
    return sources


def _credits(data: ReportData) -> tuple[str, ...]:
    """The EPSS and KEV credit, then the credits of the feeds the run used."""
    return run_credits(data.run, data.rows)


def run_credits(
    run: records.EvaluationRun, rows: Iterable[records.ReportRow]
) -> tuple[str, ...]:
    """The credits any output made from a run must show (V2B-D21, OS-D23).

    `report` and `plan` give the same list for the same run.

    Args:
        run: The stored run.
        rows: The run's report rows; Red Hat is credited only when one of
            them was judged from a Red Hat entry.

    Returns:
        The EPSS and KEV credit, then one credit per lifecycle feed the run
        used, each once.
    """
    redhat_read = any(
        lifecycle_reason(row) in _REDHAT_ENTRY_REASONS for row in rows
    )
    return (_SOURCES_NOTE, *feed_credits(run.feed_snapshot_ids, redhat_read))


def _families_note(families: tuple[str, ...]) -> str:
    """Says which OS families a run read (`--operating-system`).

    Args:
        families: The families read, sorted; may be empty.

    Returns:
        The note: the families, and that OS-package findings of the others
        are `UNKNOWN`.
    """
    read = ", ".join(families) if families else "none"
    return (
        f"OS families read: {read} (--operating-system). OS-package"
        ' findings of other families are UNKNOWN, "OS family not enabled".'
    )


class ReportFormat(str, enum.Enum):
    """Output formats for the report."""

    TABLE = "table"
    JSON = "json"


@dataclasses.dataclass(frozen=True)
class ReportData:
    """A run and its sorted report rows.

    Attributes:
        run: The evaluation run.
        rows: Rows sorted for display.
        stored: False when the data came from a dry run.
        runtimes: Each asset's own Java line (V4-D31), as (asset ID, line,
            ended).
        assets: The asset object (OS-D4) of each asset the rows and
            runtimes name, by asset ID.
    """

    run: records.EvaluationRun
    rows: list[records.ReportRow]
    stored: bool
    runtimes: tuple[tuple[str, str, bool], ...] = ()
    assets: Mapping[str, dict[str, Any]] = dataclasses.field(
        default_factory=dict
    )


def _named(
    data_rows: Sequence[records.ReportRow], runtimes: Sequence[Any]
) -> set[str]:
    """The asset IDs the rows and the runtime lines name."""
    return {r.asset_id for r in data_rows} | {line[0] for line in runtimes}


def stored_report(con: duckdb.DuckDBPyConnection) -> ReportData:
    """Returns the report for the most recent stored run.

    Args:
        con: An open connection.

    Returns:
        The run and its rows, sorted for the report.

    Raises:
        UserError: No run has been stored yet.
    """
    run = runs.latest_run(con)
    if run is None:
        raise errors.UserError(
            "no evaluation run yet; run evaluate first", code="NO_RUN"
        )
    rows = sorted(
        runs.report_rows(con, run.run_id), key=ranking.report_sort_key
    )
    runtimes = repository.runtime_lines(con, run.run_id)
    return ReportData(
        run,
        rows,
        stored=True,
        runtimes=runtimes,
        assets=run_documents.asset_objects(
            con, _named(rows, runtimes), run.run_id
        ),
    )


def dry_run_report(
    con: duckdb.DuckDBPyConnection,
    snapshot_dir: pathlib.Path,
    *,
    now: datetime.datetime,
) -> ReportData:
    """Evaluates in memory and returns the report without writing anything."""
    result = evaluate_service.evaluate(con, snapshot_dir, now=now, dry_run=True)
    named = _named(result.rows, result.runtimes)
    return ReportData(
        result.run,
        result.rows,
        stored=False,
        runtimes=result.runtimes,
        assets=run_documents.with_contexts(
            run_documents.asset_objects(con, named), result.assets
        ),
    )


def tier_counts(rows: list[records.ReportRow]) -> dict[enums.PriorityTier, int]:
    """Counts rows per tier, in display order, omitting empty tiers."""
    counts = {
        tier: 0
        for tier in sorted(enums.PriorityTier, key=ranking.tier_sort_key)
    }
    for row in rows:
        counts[row.priority_tier] += 1
    return {tier: count for tier, count in counts.items() if count}


def clean_text(value: str | None, width: int) -> str:
    """Makes scanner-derived text safe to print and fits it to `width`.

    Control characters (including terminal escape sequences) become `?`.

    Args:
        value: The text, or None.
        width: The most characters to keep; a longer text ends in `…`.

    Returns:
        The cleaned text, at most `width` characters.
    """
    text = CONTROL.sub("?", value or "")
    return text if len(text) <= width else text[: width - 1] + "…"


def clean_middle(value: str | None, width: int) -> str:
    """Makes scanner-derived text safe to print and fits it to `width`.

    Like `clean_text`, but a value that is too long is cut in the middle, so
    its end stays visible: the end of `image:NAME:TAG` is the part that tells
    two tags apart. One third of the width keeps the start.

    Args:
        value: The text to print; `None` prints as empty.
        width: The most characters to print, including the `…`.

    Returns:
        The cleaned text, cut in the middle if it is longer than `width`.
    """
    text = CONTROL.sub("?", value or "")
    if len(text) <= width:
        return text
    head = (width - 1) // 3
    tail = width - 1 - head
    return text[:head] + "…" + text[len(text) - tail :]


def lifecycle_reason(row: records.ReportRow) -> str:
    """Reads the lifecycle reason out of a row's rationale.

    Args:
        row: A report row.

    Returns:
        The reason text, or an empty string when the rationale has none.
    """
    found = _LIFECYCLE_REASON.search(row.rationale)
    return found.group(1) if found else ""


def held_rule(row: records.ReportRow) -> int | None:
    """Reads the rule today's EPSS would give a finding that is held.

    A held decision stores the prior tier and the prior rule number, so that
    the two agree (V1B-D27); the rule today's score gives is only in its
    rationale, as `held: today's EPSS gives rule N`.

    Args:
        row: A report row.

    Returns:
        The rule number of today's score, or None when the row is not held or
        its rationale has no such note.
    """
    if not row.hysteresis_held:
        return None
    found = _HELD_RULE.search(row.rationale)
    return int(found.group(1)) if found else None


def _owner(row: records.ReportRow) -> str:
    """Names the owner frozen on a row's decision.

    Args:
        row: A report row.

    Returns:
        A team name, `unassigned` or `unknown`; `unknown` when the row holds
        none (an older database, or a row built without one).
    """
    return row.owner or fleet.UNKNOWN_OWNER


_BREAKING = (
    enums.UpgradeClass.MAJOR_BREAKING,
    enums.UpgradeClass.POTENTIALLY_BREAKING,
)
CEILING_NOT_COMPUTED = "ceiling not computed"
STILL_VULNERABLE = "still vulnerable"


def ceiling_note(row: records.ReportRow) -> str | None:
    """Says what the report shows about a finding's ceiling (V2B-D7).

    Args:
        row: A report row.

    Returns:
        `still vulnerable` when there is a ceiling and the fix is past it
        (a move off the installed branch), `ceiling not computed` when the
        finding has a fix but no ceiling, and None otherwise (no fix to
        move to, or a decision made before ceilings existed).
    """
    if row.upgrade_class is None:
        return None
    if row.upgrade_ceiling is None:
        return CEILING_NOT_COMPUTED
    if row.upgrade_class in _BREAKING:
        return STILL_VULNERABLE
    return None


def _format_number(value: float | None, places: int) -> str:
    return "-" if value is None else f"{value:.{places}f}"


def _format_due(due: datetime.datetime | None) -> str:
    """Formats an SLA due time as `YYYY-MM-DD HH:MMZ` (UTC), or `-`."""
    return "-" if due is None else due.strftime("%Y-%m-%d %H:%MZ")


def _rule_cell(row: records.ReportRow) -> str:
    """Writes the RULE cell: the stored rule, and today's rule when held.

    Args:
        row: A report row.

    Returns:
        For example `9`, or `9 (now 11)` for a held finding.
    """
    today = held_rule(row)
    if today is None:
        return str(row.priority_rule)
    return f"{row.priority_rule} (now {today})"


def _table(data: ReportData, rows: list[records.ReportRow]) -> str:
    header = (
        "TIER",
        "RULE",
        "ADVISORY",
        "PACKAGE",
        "LIFECYCLE",
        "QUEUE",
        "OWNER",
        "SLA DUE",
        "EXCEPTION",
        "REASON",
        "KEV",
        "EPSS",
        "CVSS",
        "ASSET",
        "TITLE",
    )
    body = [
        (
            row.priority_tier.value + (" HELD" if row.hysteresis_held else ""),
            _rule_cell(row),
            clean_text(row.advisory_id, ADVISORY_WIDTH),
            clean_text(row.package_key, PACKAGE_WIDTH),
            row.lifecycle_state.value
            + (" WARN" if row.upgrade_warnings else ""),
            row.primary_queue.value,
            clean_text(_owner(row), _OWNER_WIDTH),
            _format_due(row.sla_due_at),
            row.exception_id or "-",
            clean_text(_crosses(row) + lifecycle_reason(row), _REASON_WIDTH),
            "yes" if row.kev else "no",
            _format_number(row.epss, 4),
            _format_number(row.cvss, 1),
            clean_middle(row.asset_name or row.asset_id, _ASSET_WIDTH),
            clean_text(row.title, _TITLE_WIDTH),
        )
        for row in rows
    ]
    widths = [
        max(len(header[i]), *(len(line[i]) for line in body), 0)
        for i in range(len(header))
    ]
    lines = [
        "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(line)).rstrip()
        for line in [header, *body]
    ]
    run = data.run
    lines += [
        "",
        f"{len(rows)} findings. Run {run.run_id}, "
        f"priority rules {run.rule_version}"
        + ("" if data.stored else " (dry run, nothing written)"),
        "Snapshots: " + ", ".join(run.feed_snapshot_ids),
        *_notes(data),
        *_runtime_lines(data),
    ]
    return "\n".join(lines)


def _crosses(row: records.ReportRow) -> str:
    """The table's count of the lines a target crosses (V4-D6), and each
    parent bump (V4-D11)."""
    text = "".join(
        f"bump {bump.parent} to {bump.version}; "
        for bump in row.parent_bumps
        if bump.version
    )
    if not row.upgrade_path:
        return text
    return f"target crosses {len(row.upgrade_path)} lines; " + text


def _runtime_lines(data: ReportData) -> list[str]:
    """The table's lines for each asset's own Java (V4-D31)."""
    if not data.runtimes:
        return []
    return [
        "Runtimes (from the build files):",
        *(
            f"  {clean_middle(asset, _ASSET_WIDTH)}: {clean_text(text, 200)}"
            + (" ENDED" if ended else "")
            for asset, text, ended in data.runtimes
        ),
    ]


def _asset(data: ReportData, asset_id: str) -> dict[str, Any]:
    """The asset object of one asset, or one of unknowns if not stored."""
    return run_documents.asset_or_unknown(data.assets, asset_id)


def _time(value: datetime.datetime | None) -> str | None:
    return output.utc(value) if value else None


def _run_json(data: ReportData) -> dict[str, Any]:
    """The `run` object of `report/1`: the common fields, then the run's."""
    run = data.run
    return output.run_object(
        run.run_id if data.stored else None,
        run.rule_version,
        run.started_at,
    ) | {
        "fleet_rules_hash": run.fleet_rules_hash,
        "operating_systems": (
            None
            if run.operating_systems is None
            else list(run.operating_systems)
        ),
        "scan_ids": list(run.included_scan_ids),
        "feed_snapshot_ids": list(run.feed_snapshot_ids),
        "vex_sha256s": list(run.vex_sha256s),
    }


def _warnings(data: ReportData) -> list[output.Notice]:
    """`NO_FLEET_RULES` for a run that had none."""
    if data.run.fleet_rules_hash == _NO_RULES_HASH:
        return [output.Notice("NO_FLEET_RULES", _NO_RULES_NOTE)]
    return []


def _path_json(path: Sequence[records.PathStep]) -> list[dict[str, str]]:
    """A finding's upgrade path as `report/1` gives it (V4-D6)."""
    return [
        {
            "line": step.line,
            "newest": step.newest,
            "still_vulnerable": step.still_vulnerable,
        }
        for step in path
    ]


def _json(
    data: ReportData,
    rows: list[records.ReportRow],
    now: datetime.datetime | None = None,
    page: dict[str, Any] | None = None,
) -> str:
    document = output.start(
        "report/1", _run_json(data), _warnings(data), now
    ) | {
        "dry_run": not data.stored,
        "findings": [
            {
                "tier": row.priority_tier.value,
                "hysteresis_held": row.hysteresis_held,
                "rule": row.priority_rule,
                "rule_today": held_rule(row),
                "advisory": row.advisory_id,
                "package": row.package_key,
                "ecosystem": (
                    row.package_ecosystem.value
                    if row.package_ecosystem
                    else None
                ),
                "finding_id": str(row.finding_id),
                "lifecycle": row.lifecycle_state.value,
                "lifecycle_reason": lifecycle_reason(row),
                "lifecycle_hint_code": upgrade_plan.lifecycle_hint(
                    lifecycle_reason(row)
                ),
                "queue": row.primary_queue.value,
                "owner": _owner(row),
                "exception_id": row.exception_id,
                "sla_due_at": _time(row.sla_due_at),
                "first_seen_at": _time(row.first_seen_at),
                "compensating_control_required": (
                    row.requires_compensating_control
                ),
                "steps": decision_steps.steps(
                    row, _owner(row), lifecycle_reason(row), held_rule(row)
                ),
                "title": row.title,
                "asset": _asset(data, row.asset_id),
                "runs_on_hosts": row.runs_on_hosts,
                "built_into_images": row.built_into_images,
                "built_from_repos": row.built_from_repos,
                "deployed_to_hosts": row.deployed_to_hosts,
                "deployed_from_repos": row.deployed_from_repos,
                "reaches_images": row.reaches_images,
                "reaches_hosts": row.reaches_hosts,
                "other_version_images": row.other_version_images,
                "other_version_hosts": row.other_version_hosts,
                "kev": row.kev,
                "epss": row.epss,
                "cvss": row.cvss,
                "installed_version": row.installed_version,
                "min_safe_version": row.min_safe_version,
                "upgrade_ceiling": row.upgrade_ceiling,
                "upgrade_class": row.upgrade_class.value
                if row.upgrade_class
                else None,
                "ceiling_note": ceiling_note(row),
                "upgrade_warnings": list(row.upgrade_warnings),
                "package_target": row.package_target,
                "package_target_reason": row.package_target_reason,
                "package_target_hint_code": upgrade_plan.target_hint(
                    row.package_target_reason
                ),
                "parent_bumps": [
                    upgrade_plan.bump_json(bump) for bump in row.parent_bumps
                ],
                "upgrade_path": _path_json(row.upgrade_path),
                "direct_parents": list(row.direct_parents),
                "dependency": row.dependency,
                "dev_only": row.dev_only,
                "dev_parents": list(row.dev_parents),
                "likely_not_affected": likely_not_affected(row),
                "fixed_version": fixed_version(row),
                "locations": list(
                    map(upgrade_plan.location_json, row.locations)
                ),
            }
            for row in rows
        ],
        "credits": list(_credits(data)),
        "runtimes": [
            {
                "asset": _asset(data, asset),
                "runtime": "java",
                "line": text,
                "ended": ended,
            }
            for asset, text, ended in data.runtimes
        ],
        "page": page,
    }
    return json.dumps(document, indent=2)


def run_document(
    schema: str,
    run: records.EvaluationRun | None,
    body: Mapping[str, Any],
    warnings: Sequence[output.Notice] = (),
    now: datetime.datetime | None = None,
) -> str:
    """Writes a stored run's document: the common start, then the body.

    Args:
        schema: The document's name and number, such as `actions/1`.
        run: The stored run, or None for a document with no run.
        body: The document's own fields.
        warnings: Its warnings.
        now: The generation time, cut to the second; the current time when
            None.

    Returns:
        The JSON text.
    """
    run_json = (
        output.run_object(run.run_id, run.rule_version, run.started_at)
        if run
        else None
    )
    when = now.replace(microsecond=0) if now else None
    return json.dumps(
        output.start(schema, run_json, warnings, when) | dict(body), indent=2
    )


MAX_PAGE_LIMIT: Final = 20_000
"""The most findings one part of `report/1` holds (OS-D37), under the 64 MB
a reader such as the server takes: a finding prints as about 2.2 KB, so a
full part is about 44 MB. A reader may ask for fewer."""


@dataclasses.dataclass(frozen=True)
class Page:
    """One part of the report (OS-D37).

    Attributes:
        limit: The most findings the part holds, 1 to `MAX_PAGE_LIMIT`.
        after: The finding ID the part starts after, or None for the first
            part.
    """

    limit: int
    after: str | None = None


def render(
    data: ReportData,
    report_format: ReportFormat,
    tier: enums.PriorityTier | None = None,
    now: datetime.datetime | None = None,
    page: Page | None = None,
) -> str:
    """Renders the report as text.

    Args:
        data: The run and rows.
        report_format: Table or JSON.
        tier: If set, only rows of this tier are shown.
        now: When `report/1` is generated, cut to the second; the current
            time when None.
        page: If set, only that part of the findings, in the report's
            order, with a `page` object saying where the next part starts
            (JSON only, OS-D37).

    Returns:
        The report text.

    Raises:
        UserError: The page's `after` names no finding of the report
            (`PAGE_START_NOT_FOUND`).
    """
    rows = [r for r in data.rows if tier is None or r.priority_tier == tier]
    if report_format == ReportFormat.JSON:
        part, page_json = _page(rows, page)
        return _json(
            data,
            part,
            now.replace(microsecond=0) if now else None,
            page_json,
        )
    return _table(data, rows)


def _page(
    rows: list[records.ReportRow], page: Page | None
) -> tuple[list[records.ReportRow], dict[str, Any] | None]:
    """The rows of one part, and its `page` object (OS-D37)."""
    if page is None:
        return rows, None
    start = 0
    if page.after is not None:
        ids = [str(row.finding_id) for row in rows]
        if page.after not in ids:
            raise errors.UserError(
                f"--after {clean_text(page.after, 64)} names no finding of"
                " this report; the run may have changed since the last"
                " part",
                code="PAGE_START_NOT_FOUND",
                hint="read the parts again from the first, without --after",
            )
        start = ids.index(page.after) + 1
    part = rows[start : start + page.limit]
    more = start + page.limit < len(rows)
    return part, {
        "limit": page.limit,
        "after": page.after,
        "next_after": str(part[-1].finding_id) if more else None,
        "total_findings": len(rows),
    }


DEFAULT_LONG_SLA_DAYS = source_facts.LONG_SLA_DAYS
MAX_LONG_SLA_DAYS = source_facts.MAX_LONG_SLA_DAYS


@dataclasses.dataclass(frozen=True)
class SourceComparison:
    """The latest run's priority set against the source's own urgency.

    Attributes:
        run: The evaluation run compared.
        tiers: Counts for ACT_NOW, ACT_SOON, TRACK and DEFER, in that order.
        long_sla_days: The source SLA, in days, that counts as long.
    """

    run: records.EvaluationRun
    tiers: dict[enums.PriorityTier, source_facts.TierCounts]
    long_sla_days: int = source_facts.LONG_SLA_DAYS


def source_comparison(
    con: duckdb.DuckDBPyConnection,
    *,
    long_sla_days: int = source_facts.LONG_SLA_DAYS,
) -> SourceComparison:
    """Compares the latest stored run with what the source reports said.

    Args:
        con: An open connection.
        long_sla_days: A source SLA of this many days or more counts as long
            (V2-D4; the default is 60).

    Returns:
        Counts per tier. Counts only: no host name, address or finding ID.

    Raises:
        UserError: No run has been stored yet, or `long_sla_days` is not
            between 1 and 3650.
    """
    if not 1 <= long_sla_days <= source_facts.MAX_LONG_SLA_DAYS:
        raise errors.UsageError(
            "the long-SLA line must be between 1 and"
            f" {source_facts.MAX_LONG_SLA_DAYS} days"
        )
    run = runs.latest_run(con)
    if run is None:
        raise errors.UserError(
            "no evaluation run yet; run evaluate first", code="NO_RUN"
        )
    return SourceComparison(
        run,
        source_facts.comparison(con, run.run_id, long_sla_days=long_sla_days),
        long_sla_days,
    )


def _comparison_rows(long_sla_days: int) -> tuple[tuple[str, str], ...]:
    """Returns the label and field of each row of the comparison."""
    long_sla = text_util.plural(long_sla_days, "day")
    return (
        ("Findings", "findings"),
        ("CVEs", "cves"),
        ("Assets", "assets"),
        ("Medium or Low at the source", "medium_or_low"),
        ("Not yet past the source SLA", "not_breached"),
        (f"Source SLA of {long_sla} or more", "long_sla"),
        ("No source data", "no_source_data"),
        ("Status: not affected", "status_not_affected"),
        ("Status: will not fix", "status_no_fix"),
        ("Critical or High at source", "urgent_at_source"),
        ("Past the source SLA", "sla_breached"),
        ("As urgent as the source", "as_urgent"),
        ("Less urgent than the source", "less_urgent"),
    )


_COMPARISON_NOTE = (
    "A finding the source gave no severity, SLA or breached flag is counted "
    "under 'No source data', not in the three rows above it. The two Status "
    "rows are a Trivy report's own status: 'not affected', and 'will not "
    "fix' (which also counts deferred and end of life). They are counted "
    "separately and do not change the other counts. 'As urgent' and 'Less "
    "urgent' use two bands: a source Critical or High matches ACT_NOW and "
    "ACT_SOON, and a source Medium or Low matches TRACK and DEFER. A source "
    "Critical or High in TRACK or DEFER, or a source SLA already past in "
    "DEFER, is less urgent, and only less urgent; in ACT_NOW and ACT_SOON, "
    "'Medium or Low at the source' is the more urgent count."
)


def render_source_comparison(
    data: SourceComparison,
    report_format: ReportFormat,
    now: datetime.datetime | None = None,
) -> str:
    """Renders the comparison as text.

    Args:
        data: The comparison from `source_comparison`.
        report_format: Table or JSON.
        now: When `priority-vs-source/1` is generated; the current time
            when None.

    Returns:
        The report text.
    """
    if report_format == ReportFormat.JSON:
        return run_document(
            "priority-vs-source/1",
            data.run,
            {
                "long_sla_days": data.long_sla_days,
                "tiers": {
                    tier.value: counts._asdict()
                    for tier, counts in data.tiers.items()
                },
            },
            now=now,
        )
    tiers = list(data.tiers)
    rows = _comparison_rows(data.long_sla_days)
    width = max(len(label) for label, _ in rows)
    lines = [
        f"Priority against the source's own urgency (run {data.run.run_id})",
        "",
        " " * width + "".join(f"{t.value:>12}" for t in tiers),
    ]
    for label, name in rows:
        lines.append(
            f"{label:<{width}}"
            + "".join(f"{getattr(data.tiers[t], name):>12}" for t in tiers)
        )
    return "\n".join([*lines, "", _COMPARISON_NOTE])


@dataclasses.dataclass(frozen=True)
class ActionsReport:
    """The actions the latest run asks for.

    Attributes:
        run: The evaluation run counted.
        rows: Counts per queue and domain.
        changes: For each queue and domain, the finding IDs of each change
            (V2-D24 (b)). Only the JSON shows them.
    """

    run: records.EvaluationRun
    rows: list[actions.ActionCounts]
    changes: dict[tuple[str, str], list[list[str]]] = dataclasses.field(
        default_factory=dict
    )


_ACTIONS_NOTE = (
    "An action is one remediation key: findings that one fix resolves. "
    "A finding with no known fix in an installed-software or unknown "
    "domain counts as its own action. Keys stored before v0.2a have no "
    "domain and count that way. A change is what one person does: the "
    "binaries of one source package, or a kernel family, are one OS package "
    "change; every dependency of one image is one rebuild; one package in "
    "one repository is one bump. Other domains count a change per action."
)
_ACTIONS_HEADER = (
    "QUEUE",
    "DOMAIN",
    "ACTIONS",
    "CHANGES",
    "FINDINGS",
    "ACT_NOW",
)
_CEILING_HEADER = ("CEILING", "STILL_VULNERABLE")


def actions_report(con: duckdb.DuckDBPyConnection) -> ActionsReport:
    """Counts the actions of the latest stored run.

    Args:
        con: An open connection.

    Returns:
        Counts per queue and domain, and the finding IDs of each change for
        the JSON. No host name, address or key.

    Raises:
        UserError: No run has been stored yet.
    """
    run = runs.latest_run(con)
    if run is None:
        raise errors.UserError(
            "no evaluation run yet; run evaluate first", code="NO_RUN"
        )
    by_group: dict[tuple[str, str], list[changes.Decided]] = {}
    for row in actions.change_rows(con, run.run_id):
        queue, domain, finding_id, asset_id, key, own, *names = row
        decided = changes.Decided(
            finding_id, asset_id, domain, key, own, names[0], names[1], names[2]
        )
        by_group.setdefault((queue, domain), []).append(decided)
    groups = {key: changes.group(found) for key, found in by_group.items()}
    return ActionsReport(
        run,
        [
            row._replace(changes=len(groups.get((row.queue, row.domain), ())))
            for row in actions.counts(con, run.run_id)
        ],
        groups,
    )


def render_actions(
    data: ActionsReport,
    report_format: ReportFormat,
    now: datetime.datetime | None = None,
) -> str:
    """Renders the actions report as text.

    Args:
        data: The report from `actions_report`.
        report_format: Table or JSON.
        now: When `actions/1` is generated; the current time when None.

    Returns:
        The report text.
    """
    if report_format == ReportFormat.JSON:
        return run_document(
            "actions/1",
            data.run,
            {
                "groups": [row._asdict() for row in data.rows],
                "changes": [
                    {"queue": queue, "domain": domain, "finding_ids": ids}
                    for (queue, domain), found in sorted(data.changes.items())
                    for ids in found
                ],
            },
            now=now,
        )
    # The ceiling columns show only when some finding has a ceiling.
    ceilings = any(r.with_ceiling for r in data.rows)
    header = _ACTIONS_HEADER + (_CEILING_HEADER if ceilings else ())
    body = [
        (
            r.queue,
            r.domain,
            str(r.actions),
            str(r.changes),
            str(r.findings),
            str(r.act_now),
        )
        + ((str(r.with_ceiling), str(r.still_vulnerable)) if ceilings else ())
        for r in data.rows
    ]
    widths = [
        max(len(header[i]), *(len(line[i]) for line in body), 0)
        for i in range(len(header))
    ]
    lines = [
        "  ".join(
            cell.ljust(widths[i]) if i < 2 else cell.rjust(widths[i])
            for i, cell in enumerate(line)
        )
        for line in [header, *body]
    ]
    return "\n".join(
        [f"Actions (run {data.run.run_id})", "", *lines, "", _ACTIONS_NOTE]
    )
