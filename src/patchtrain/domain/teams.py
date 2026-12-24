"""Registered teams (V2-D10).

A team is the owner string the fleet rules use, plus the remediation domains
it can execute and where its work goes. Pure data: reading `teams.yaml` is
`services.teams`.
"""

import dataclasses
import re

from patchtrain.domain import enums
from patchtrain.domain import fleet

NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
"""A team name: 1 to 64 letters, digits, `.`, `_` or `-`, starting with a
letter or digit. A name can reach a file path, so it can never hold `/`, a
control character, or a leading dot or dash."""

RESERVED_NAMES = frozenset({fleet.UNKNOWN_OWNER, fleet.UNASSIGNED_OWNER})
"""Owner strings with a meaning of their own, so no team may take them."""

CSV_EXPORT = "csv_export"
"""The only destination in v0.2a: the sanitized queue export (V1B-D29)."""
DESTINATIONS = frozenset({CSV_EXPORT})


def check_name(name: str) -> str:
    """Checks a team name.

    Args:
        name: The text from `teams.yaml`.

    Returns:
        The name, unchanged.

    Raises:
        ValueError: The name does not match `NAME_PATTERN`, holds `..`, ends
            with `.` (awkward on Windows; owner 2026-12-06), or is
            a reserved owner (`unknown`, `unassigned`). The message does not
            repeat the name.
    """
    if not NAME_PATTERN.fullmatch(name) or ".." in name or name[-1] == ".":
        raise ValueError(
            "a team name is 1 to 64 letters, digits, '.', '_' or '-', starting"
            " with a letter or digit, not ending with '.', with no '..'"
        )
    if name.lower() in RESERVED_NAMES:
        raise ValueError("this name is reserved and cannot be a team")
    return name


@dataclasses.dataclass(frozen=True)
class Team:
    """One registered team.

    Attributes:
        name: The owner string the fleet rules use. Checked by `check_name`.
        accepts: The domains the team can execute.
        destination: Where its work goes; only `csv_export` in v0.2a.
        output_dir: Folder for the team's export, or None to give `--output`.
    """

    name: str
    accepts: frozenset[enums.RemediationDomain]
    destination: str = CSV_EXPORT
    output_dir: str | None = None


@dataclasses.dataclass(frozen=True)
class Teams:
    """Every registered team, in file order.

    Attributes:
        teams: The teams.
    """

    teams: tuple[Team, ...] = ()

    def get(self, name: str) -> Team | None:
        """Finds a team by its exact name.

        Args:
            name: An owner string.

        Returns:
            The team, or None when no team has that name.
        """
        for team in self.teams:
            if team.name == name:
                return team
        return None
