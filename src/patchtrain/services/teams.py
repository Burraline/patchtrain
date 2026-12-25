"""Loads and validates `teams.yaml` (V2-D10).

Read with the same strict rules as `fleet_rules.yaml` (decision 0014): a
restricted safe loader, a size limit, a strict schema, and errors that name
the problem and its location but never echo the file's own text.
"""

import dataclasses
import datetime
import hashlib
import json
import os
import pathlib
from typing import Self

import duckdb

import pydantic

from patchtrain.domain import domains
from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import records
from patchtrain.domain import strict_yaml
from patchtrain.domain import teams as team_types
from patchtrain.services import errors
from patchtrain.services import output
from patchtrain.store import actions
from patchtrain.store import runs

MAX_FILE_BYTES = 256 * 1024
MAX_TEAMS = 500
_MAX_DIRECTORY = 512
_MAX_ERRORS = 10
_EXAMPLE = "examples/teams.example.yaml"
NO_TEAMS = "none"
"""The hash stored on a run evaluated without a `teams.yaml`."""


class TeamsError(errors.UserError):
    """`teams.yaml` is missing, unreadable, invalid, or disagrees with the
    fleet rules."""

    default_code = "SETTINGS_INVALID"


@dataclasses.dataclass(frozen=True)
class LoadedTeams:
    """Validated teams and the hash of the file they came from.

    Attributes:
        teams: The registered teams.
        file_hash: SHA-256 (hex) of the file bytes, stored on the run.
        domain_names: The domains of the table the file was read with.
    """

    teams: team_types.Teams
    file_hash: str
    domain_names: frozenset[str] = frozenset(
        str(name) for name in domains.DEFAULT.names
    )


class _Model(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(extra="forbid", frozen=True)


class _Team(_Model):
    """One `teams` entry."""

    name: pydantic.StrictStr
    accepts: list[pydantic.StrictStr] = pydantic.Field(min_length=1)
    destination: pydantic.StrictStr = team_types.CSV_EXPORT
    output_dir: pydantic.StrictStr | None = None

    @pydantic.field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        return team_types.check_name(value)

    @pydantic.field_validator("accepts")
    @classmethod
    def _check_accepts(
        cls, value: list[str], info: pydantic.ValidationInfo
    ) -> list[str]:
        context = info.context
        keys = (
            context["keys"]
            if context and "keys" in context
            else fleet.DOMAIN_KEYS
        )
        # The message never names the entry: it is the file's own text.
        if set(value) - set(keys) or len(value) > len(keys):
            raise ValueError("each entry must be a domain: " + ", ".join(keys))
        return value

    @pydantic.field_validator("destination")
    @classmethod
    def _check_destination(cls, value: str) -> str:
        if value not in team_types.DESTINATIONS:
            raise ValueError(
                "must be one of: " + ", ".join(sorted(team_types.DESTINATIONS))
            )
        return value

    @pydantic.field_validator("output_dir")
    @classmethod
    def _check_directory(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or len(value) > _MAX_DIRECTORY or not value.isprintable():
            raise ValueError(
                f"must be 1 to {_MAX_DIRECTORY} printable characters"
            )
        return value

    def to_team(
        self, keys: dict[str, enums.RemediationDomain]
    ) -> team_types.Team:
        """Builds the domain team. The fields were validated above.

        Args:
            keys: Lower-case key to domain.

        Returns:
            The team.
        """
        return team_types.Team(
            name=self.name,
            accepts=frozenset(keys[key] for key in self.accepts),
            destination=self.destination,
            output_dir=self.output_dir,
        )


class _Document(_Model):
    """The whole file."""

    teams: list[_Team] = pydantic.Field(min_length=1, max_length=MAX_TEAMS)

    @pydantic.model_validator(mode="after")
    def _check_duplicates(self) -> Self:
        names = [t.name.lower() for t in self.teams]
        if len(set(names)) != len(names):
            raise ValueError("teams: two teams have the same name")
        return self


def _field_names() -> frozenset[str]:
    return frozenset(
        set(_Team.model_fields) | set(_Document.model_fields) | {"[key]"}
    )


def _where(location: tuple[int | str, ...]) -> str:
    return strict_yaml.describe_location(location, _field_names())


def _describe(error: pydantic.ValidationError) -> str:
    lines = []
    for item in error.errors(include_input=False, include_url=False)[
        :_MAX_ERRORS
    ]:
        where = _where(item["loc"])
        lines.append(f"  {where}: {item["msg"]}")
    extra = len(error.errors()) - _MAX_ERRORS
    if extra > 0:
        lines.append(f"  ...and {extra} more")
    return "\n".join(lines)


def parse(
    data: bytes, table: domains.DomainTable = domains.DEFAULT
) -> LoadedTeams:
    """Validates the bytes of a `teams.yaml`.

    Args:
        data: The raw file content.
        table: The remediation domains in use; `accepts` must name them. The
            shipped table by default (a `domains.yaml` adds to it).

    Returns:
        The teams and the SHA-256 of `data`.

    Raises:
        TeamsError: The content is too large, not valid UTF-8 YAML, or fails
            the schema.
    """
    if len(data) > MAX_FILE_BYTES:
        raise TeamsError(f"teams file is larger than {MAX_FILE_BYTES} bytes")
    try:
        document = strict_yaml.load(data.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise TeamsError("teams file is not valid UTF-8") from error
    except strict_yaml.YamlError as error:
        if error.too_deep:
            raise TeamsError("teams file is nested too deeply") from error
        raise TeamsError(
            f"teams file is not valid YAML{error.where}: {error.reason}"
        ) from error
    if not isinstance(document, dict):
        raise TeamsError("teams file must be a mapping with a teams list")
    keys = table.keys
    try:
        parsed = _Document.model_validate(document, context={"keys": keys})
    except pydantic.ValidationError as error:
        raise TeamsError(
            f"teams file is invalid (accepted keys: {_EXAMPLE}):\n"
            + _describe(error)
        ) from error
    teams = team_types.Teams(tuple(t.to_team(keys) for t in parsed.teams))
    return LoadedTeams(
        teams,
        hashlib.sha256(data).hexdigest(),
        frozenset(str(name) for name in table.names),
    )


def load(
    path: pathlib.Path, table: domains.DomainTable = domains.DEFAULT
) -> LoadedTeams:
    """Reads and validates a teams file.

    Args:
        path: The file to read (at most `MAX_FILE_BYTES` are read).
        table: The remediation domains in use (see `parse`).

    Returns:
        The teams and the SHA-256 of the file.

    Raises:
        TeamsError: The file cannot be read, or `parse` rejects it.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise TeamsError(f"cannot read teams file {os.fspath(path)}") from error
    return parse(data, table)


def _short(owner: str) -> str:
    """Shortens an owner string for a message.

    The loader already limited it to printable characters, so no control or
    invisible character can be in it.
    """
    return owner if len(owner) <= 40 else owner[:39] + "~"


def _owner_locations(rules: fleet.FleetRules) -> list[tuple[str, str]]:
    """Lists each owner string in the rules with where it is written."""
    found = [
        (f"asset_overrides.{i}.owner", o.owner)
        for i, o in enumerate(rules.asset_overrides)
        if o.owner
    ]
    found += [
        (f"asset_ownership_rules.{i}.owner", r.owner)
        for i, r in enumerate(rules.asset_ownership_rules)
    ]
    found += [
        (f"domain_owners.{domain.value.lower()}", owner)
        for domain, owner in rules.domain_owners.items()
    ]
    found += [
        (f"ecosystem_owners.{ecosystem.value}", owner)
        for ecosystem, owner in rules.ecosystem_owners.items()
    ]
    return found


def check_owners(rules: fleet.FleetRules, registered: team_types.Teams) -> None:
    """Checks that every owner in the fleet rules names a registered team.

    `unknown` and `unassigned` are allowed: they are not teams.

    Args:
        rules: The loaded fleet rules.
        registered: The registered teams.

    Raises:
        TeamsError: An owner names no registered team. The message gives each
            location (a section, a zero-based entry number and a field,
            never a host name) and the owner string, shortened.
    """
    allowed = team_types.RESERVED_NAMES
    unknown = [
        (where, owner)
        for where, owner in _owner_locations(rules)
        if registered.get(owner) is None and owner.lower() not in allowed
    ]
    if not unknown:
        return
    lines = [
        f"  {where}: owner '{_short(owner)}' is not a" " registered team"
        for where, owner in unknown[:_MAX_ERRORS]
    ]
    if len(unknown) > _MAX_ERRORS:
        lines.append(f"  ...and {len(unknown) - _MAX_ERRORS} more")
    raise TeamsError(
        "the fleet rules name owners that teams.yaml does not register:\n"
        + "\n".join(lines)
    )


def domain_names(
    team: team_types.Team, table: domains.DomainTable = domains.DEFAULT
) -> list[str]:
    """Lists a team's accepted domains in a fixed order, as in the file.

    Args:
        team: A registered team.
        table: The domains in use, which give the order.

    Returns:
        The domain keys (lower case), in the order of the table.
    """
    return [key for key, domain in table.keys.items() if domain in team.accepts]


@dataclasses.dataclass(frozen=True)
class TeamRow:
    """The actions of one team in one domain, from the latest run.

    Attributes:
        team: A registered team, `unassigned`, `unknown`, or `(other
            owners)` for an owner the registry does not know.
        domain: The remediation domain, or `-` for a team with no finding.
        actions: Distinct actions (see `store.actions`).
        findings: Findings in the group.
        act_now: Findings in the group at tier ACT_NOW.
    """

    team: str
    domain: str
    actions: int
    findings: int
    act_now: int


@dataclasses.dataclass(frozen=True)
class TeamsReport:
    """Registered teams and the work the latest run gave each.

    Attributes:
        run: The run counted.
        current: True when the run used this teams file (same hash).
        rows: One row per team and domain that has a finding, a row of zeros
            for a team with none, then the reserved owners and the rest.
        unknown_domains: Stored domains the table in use does not have (a
            `domains.yaml` that is gone or changed, or a corrupt value),
            sorted, so they are visible rather than read silently.
    """

    run: records.EvaluationRun
    current: bool
    rows: list[TeamRow]
    unknown_domains: tuple[str, ...] = ()


OTHER_OWNERS = "(other owners)"
UNREADABLE_DOMAIN = "(unreadable domain name)"
_RESERVED_ORDER = (fleet.UNASSIGNED_OWNER, fleet.UNKNOWN_OWNER)


def report_teams(
    con: duckdb.DuckDBPyConnection, loaded: LoadedTeams
) -> TeamsReport:
    """Counts the latest run's actions per team and domain.

    Args:
        con: An open connection (read-only is enough).
        loaded: The registered teams.

    Returns:
        Counts only: no host name, address, finding ID or key. An owner the
        registry does not know is counted under `(other owners)`, not named.

    Raises:
        UserError: No run has been stored yet.
    """
    run = runs.latest_run(con)
    if run is None:
        raise errors.UserError(
            "no evaluation run yet; run evaluate first", code="NO_RUN"
        )
    by_owner: dict[str, list[actions.ActionCounts]] = {}
    for row in actions.counts_by_owner(con, run.run_id):
        by_owner.setdefault(row.queue, []).append(row)
    rows: list[TeamRow] = []

    def add(label: str, owner_rows: list[actions.ActionCounts]) -> None:
        if not owner_rows:
            rows.append(TeamRow(label, "-", 0, 0, 0))
        rows.extend(
            TeamRow(
                label, _shown_domain(r.domain), r.actions, r.findings, r.act_now
            )
            for r in owner_rows
        )

    for team in loaded.teams.teams:
        add(team.name, by_owner.pop(team.name, []))
    for reserved in _RESERVED_ORDER:
        if reserved in by_owner:
            add(reserved, by_owner.pop(reserved))
    others = [r for owner_rows in by_owner.values() for r in owner_rows]
    if others:
        merged: dict[str, TeamRow] = {}
        for r in others:
            shown = _shown_domain(r.domain)
            empty = TeamRow(OTHER_OWNERS, shown, 0, 0, 0)
            old = merged.get(shown, empty)
            merged[shown] = TeamRow(
                OTHER_OWNERS,
                shown,
                old.actions + r.actions,
                old.findings + r.findings,
                old.act_now + r.act_now,
            )
        rows.extend(merged[d] for d in sorted(merged))
    unknown = {
        r.domain
        for r in rows
        if r.domain != "-" and r.domain not in loaded.domain_names
    }
    return TeamsReport(
        run,
        run.teams_hash == loaded.file_hash,
        rows,
        tuple(sorted(unknown)),
    )


def _shown_domain(name: str) -> str:
    """Returns a stored domain name, or a stand-in when it is not valid.

    A corrupt stored value is never printed: it could hold any text.
    """
    return name if domains.NAME_PATTERN.fullmatch(name) else UNREADABLE_DOMAIN


_NOTE = (
    "Counts only. An action is one remediation key; a finding with no known "
    "fix in an installed-software or unknown domain counts as its own action."
)
_STALE = (
    "The latest run did not use this teams file: run evaluate with --teams "
    "to apply it."
)
_UNKNOWN_DOMAINS = (
    "Domains in the run that the domain table in use does not have (give "
    "the same --domains the run used): "
)
_HEADER = ("TEAM", "DOMAIN", "ACTIONS", "FINDINGS", "ACT_NOW")


def render(
    data: TeamsReport, as_json: bool, now: datetime.datetime | None = None
) -> str:
    """Renders the teams report as text.

    Args:
        data: The report from `report_teams`.
        as_json: JSON when True, else a table.
        now: When `teams/1` is generated; the current time when None.

    Returns:
        The report text.
    """
    if as_json:
        warnings = []
        if not data.current:
            warnings.append(output.Notice("TEAMS_FILE_NOT_USED", _STALE))
        if data.unknown_domains:
            warnings.append(
                output.Notice(
                    "UNKNOWN_DOMAINS",
                    "Domains in the run that the domain table in use does"
                    f" not have: {len(data.unknown_domains)}; give the same"
                    " --domains the run used",
                )
            )
        when = now.replace(microsecond=0) if now else None
        run = data.run
        return json.dumps(
            output.start(
                "teams/1",
                output.run_object(run.run_id, run.rule_version, run.started_at),
                warnings,
                when,
            )
            | {
                "groups": [dataclasses.asdict(r) for r in data.rows],
                "unknown_domains": list(data.unknown_domains),
            },
            indent=2,
        )
    body = [
        (r.team, r.domain, str(r.actions), str(r.findings), str(r.act_now))
        for r in data.rows
    ]
    widths = [
        max(len(_HEADER[i]), *(len(line[i]) for line in body), 0)
        for i in range(len(_HEADER))
    ]
    lines = [
        "  ".join(
            cell.ljust(widths[i]) if i < 2 else cell.rjust(widths[i])
            for i, cell in enumerate(line)
        )
        for line in [_HEADER, *body]
    ]
    out = [f"Teams (run {data.run.run_id})", "", *lines, "", _NOTE]
    if data.unknown_domains:
        out += [
            "",
            _UNKNOWN_DOMAINS + ", ".join(data.unknown_domains),
        ]
    if not data.current:
        out += ["", _STALE]
    return "\n".join(out)


SettingsModel = _Document
"""The model that checks `teams.yaml`; its JSON Schema ships (OS-D31)."""
