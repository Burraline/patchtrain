"""Fleet rule types and the regex safety check (design section 5.4).

These are plain values. `services/fleet_rules.py` builds them from
`fleet_rules.yaml`, and `policy/fleet_context.py` evaluates them. Nothing
here reads a file or a clock.
"""

import dataclasses
import ipaddress
import re
from collections.abc import Mapping

from patchtrain.domain import domains
from patchtrain.domain import enums

UNKNOWN_OWNER = "unknown"
UNASSIGNED_OWNER = "unassigned"
"""The reserved owner of a finding whose team does not accept its domain
(V2-D10). Not a registered team, and not unknown."""

# The keys of `domain_owners` and of a team's `accepts` when no `domains.yaml`
# is given: each shipped remediation domain but UNKNOWN, which has no owner of
# its own, in lower case. A run with a `domains.yaml` uses `DomainTable.keys`.
DOMAIN_KEYS = domains.DEFAULT.keys
DEFAULT_EPSS_HYSTERESIS = 0.02
"""Margin for EPSS hysteresis when the rules give none (design 5.5)."""
MAX_EPSS_HYSTERESIS = 0.05
"""Largest margin `fleet_rules.yaml` may set (V1B-D14)."""

# Limits for a user-supplied regex. Python's `re` can backtrack without
# bound, so a pattern is accepted only if it stays small and simple.
MAX_PATTERN_LENGTH = 200
MAX_GROUPS = 10
# Two unbounded repeats cost about 14 ms on a 253-character name that does not
# match; three cost about 900 ms (decision 0014).
# shortcut: even two repeats cost up to about 23 ms per hostname per rule
# (`[a-z]*[a-z]*!`), so thousands of rules and hosts can still add up. Move to
# a linear-time engine (RE2) if that matters; decision 0014 says how.
MAX_UNBOUNDED_REPEATS = 2
MAX_REPEAT_COUNT = 100

# Hostnames are at most 253 characters (RFC 1035). Longer input never matches.
MAX_HOSTNAME_LENGTH = 253

_BOUNDED_REPEAT = re.compile(r"\{(\d+)(?:(,)(\d*))?\}")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class UnsafePatternError(ValueError):
    """A regex is invalid, too large, or too complex to run safely."""


@dataclasses.dataclass
class _Group:
    """What the scanner has seen inside one open parenthesis."""

    unbounded: bool = False
    alternation: bool = False


def _skip_class(pattern: str, start: int) -> int:
    """Returns the index after the character class that opens at `start`."""
    index = start + 1
    if pattern[index : index + 1] == "^":
        index += 1
    if pattern[index : index + 1] == "]":
        index += 1
    while index < len(pattern) and pattern[index] != "]":
        index += 2 if pattern[index] == "\\" else 1
    if index >= len(pattern):
        raise UnsafePatternError("unterminated character class")
    return index + 1


def _check_repeat(pattern: str, index: int) -> tuple[int, bool]:
    """Checks the `{...}` repeat at `index`.

    Returns:
        The index after the repeat, and whether it is unbounded. A `{` that
        does not form a repeat is a literal: (index + 1, False).
    """
    found = _BOUNDED_REPEAT.match(pattern, index)
    if not found:
        return index + 1, False
    low, comma, high = found.groups()
    unbounded = comma is not None and high == ""
    largest = max(int(low), int(high) if high else 0)
    if largest > MAX_REPEAT_COUNT:
        raise UnsafePatternError(f"repeat count above {MAX_REPEAT_COUNT}")
    return found.end(), unbounded


def check_pattern(pattern: str) -> None:
    """Rejects a regex that is too large or could backtrack heavily.

    The rules: at most `MAX_PATTERN_LENGTH` characters, `MAX_GROUPS` groups,
    and `MAX_UNBOUNDED_REPEATS` unbounded repeats (`*`, `+`, `{n,}`); repeat
    counts up to `MAX_REPEAT_COUNT`; no backreferences or lookaround; no
    repeat applied to a group that holds an unbounded repeat or an `|`.

    shortcut: this is a conservative scan, not a proof of linear time. It
    can refuse safe patterns. Move to a linear-time engine (RE2) if users
    need more.

    Args:
        pattern: The regex source.

    Raises:
        UnsafePatternError: The pattern breaks a rule.
    """
    if not pattern:
        raise UnsafePatternError("pattern is empty")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise UnsafePatternError(f"longer than {MAX_PATTERN_LENGTH} characters")
    stack = [_Group()]
    groups = 0
    unbounded_total = 0
    last_closed: _Group | None = None
    index = 0
    while index < len(pattern):
        char = pattern[index]
        closed, last_closed = last_closed, None
        step = 1
        unbounded = False
        quantifier = False
        if char == "\\":
            following = pattern[index + 1 : index + 2]
            if not following:
                raise UnsafePatternError("trailing backslash")
            if following.isdigit() and following != "0":
                raise UnsafePatternError("backreferences are not allowed")
            step = 2
        elif char == "[":
            step = _skip_class(pattern, index) - index
        elif char == "(":
            if pattern.startswith("(?", index) and not pattern.startswith(
                "(?:", index
            ):
                raise UnsafePatternError("only (?:...) groups are allowed")
            groups += 1
            if groups > MAX_GROUPS:
                raise UnsafePatternError(f"more than {MAX_GROUPS} groups")
            stack.append(_Group())
        elif char == ")":
            if len(stack) == 1:
                raise UnsafePatternError("unbalanced parenthesis")
            last_closed = stack.pop()
            stack[-1].unbounded |= last_closed.unbounded
            stack[-1].alternation |= last_closed.alternation
        elif char == "|":
            stack[-1].alternation = True
        elif char in "*+":
            quantifier = unbounded = True
        elif char == "{":
            after, unbounded = _check_repeat(pattern, index)
            step = after - index
            quantifier = _BOUNDED_REPEAT.match(pattern, index) is not None
        if quantifier and closed is not None:
            if closed.unbounded or (unbounded and closed.alternation):
                raise UnsafePatternError("nested repeats are not allowed")
        if unbounded:
            unbounded_total += 1
            stack[-1].unbounded = True
            if unbounded_total > MAX_UNBOUNDED_REPEATS:
                raise UnsafePatternError(
                    f"more than {MAX_UNBOUNDED_REPEATS} unbounded repeats"
                )
        index += step
    if len(stack) != 1:
        raise UnsafePatternError("unbalanced parenthesis")
    try:
        re.compile(pattern)
    except re.error as error:
        raise UnsafePatternError("not a valid regular expression") from error


def compile_pattern(pattern: str) -> re.Pattern[str]:
    """Checks a regex with `check_pattern` and compiles it, ignoring case."""
    check_pattern(pattern)
    return re.compile(pattern, re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class Matcher:
    """Matches an asset by network, hostname or application. Exactly one
    is set.

    Attributes:
        cidr: Network the asset's IP address must be inside.
        hostname_regex: Pattern searched in the asset's hostname or FQDN.
        application: An application name. Matches an asset of any type
            whose `cluster` (the application name a source gave) is
            exactly this text, as `match_application` does (spec v0.2b
            V2B-D28).
    """

    cidr: IPNetwork | None = None
    hostname_regex: re.Pattern[str] | None = None
    application: str | None = None

    def __post_init__(self) -> None:
        given = (self.cidr, self.hostname_regex, self.application)
        if sum(m is not None for m in given) != 1:
            raise ValueError(
                "set exactly one of cidr, hostname_regex and application"
            )


@dataclasses.dataclass(frozen=True)
class ExposureRule:
    """Sets exposure for assets the matcher selects."""

    matcher: Matcher
    exposure: enums.Exposure


@dataclasses.dataclass(frozen=True)
class EnvironmentRule:
    """Sets environment for assets the matcher selects."""

    matcher: Matcher
    environment: enums.Environment


@dataclasses.dataclass(frozen=True)
class AssetOverride:
    """Explicit context for one asset. Fields left None fall through.

    Attributes:
        fqdn: Lower-case FQDN of the asset, or None.
        ip_address: Exact IP address of the asset, or None.
        environment: Environment to force, or None.
        exposure: Exposure to force, or None.
        owner: Owner to force, or None.
    """

    fqdn: str | None = None
    ip_address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    environment: enums.Environment | None = None
    exposure: enums.Exposure | None = None
    owner: str | None = None

    def __post_init__(self) -> None:
        if (self.fqdn is None) == (self.ip_address is None):
            raise ValueError("set exactly one of fqdn and ip_address")


@dataclasses.dataclass(frozen=True)
class OwnershipRule:
    """Names the owner of assets that run a product, have a hostname, or
    belong to an application.

    Attributes:
        name: Label for the rule, used in messages.
        owner: Team that owns matching assets.
        match_cpe: CPE name (lower case). Matches an asset CPE equal to it
            or extending it with more `:` fields.
        match_hostname: Pattern searched in the hostname or FQDN.
        match_application: An application name. Matches an asset of any
            type (host, repository, container) whose `cluster` (the
            application name a source gave) is exactly this text (spec
            v0.2 V2-D6).
        domains: The remediation domains the rule claims, or None for every
            domain (V2-D15). A rule with a filter claims no
            finding in domain `UNKNOWN` and no lookup that has no domain.
            It limits who the rule names as owner, not what the asset is:
            the CPE that makes an asset an appliance ignores it.
    """

    name: str
    owner: str
    match_cpe: str | None = None
    match_hostname: re.Pattern[str] | None = None
    match_application: str | None = None
    domains: frozenset[enums.RemediationDomain] | None = None

    def __post_init__(self) -> None:
        matchers = (self.match_cpe, self.match_hostname, self.match_application)
        if sum(m is not None for m in matchers) != 1:
            raise ValueError(
                "set exactly one of match_cpe, match_hostname and "
                "match_application"
            )


@dataclasses.dataclass(frozen=True)
class FleetRules:
    """Everything `fleet_rules.yaml` says. Lists keep file order.

    `FleetRules()` is the "no rules" value: everything evaluates to unknown.
    """

    default_environment: enums.Environment = enums.Environment.UNKNOWN
    default_exposure: enums.Exposure = enums.Exposure.UNKNOWN
    asset_overrides: tuple[AssetOverride, ...] = ()
    exposure_rules: tuple[ExposureRule, ...] = ()
    environment_rules: tuple[EnvironmentRule, ...] = ()
    asset_ownership_rules: tuple[OwnershipRule, ...] = ()
    domain_owners: Mapping[enums.RemediationDomain, str] = dataclasses.field(
        default_factory=dict
    )
    ecosystem_owners: Mapping[enums.PackageEcosystem, str] = dataclasses.field(
        default_factory=dict
    )
    epss_hysteresis: float = DEFAULT_EPSS_HYSTERESIS
    minor_releases_may_break: frozenset[tuple[enums.PackageEcosystem, str]] = (
        frozenset()
    )
    """Packages the team adds to the shipped list of packages whose minor
    releases may break (UE-D2), as `(ecosystem,
    name)`, the PyPI name normalised."""
    successors: Mapping[tuple[enums.PackageEcosystem, str], str] = (
        dataclasses.field(default_factory=dict)
    )
    """Renames the team adds to the shipped list (V4-D15): an
    artifact with no fix, as `(ecosystem, name)`, to the name to move to."""
    retired_alternatives: Mapping[tuple[enums.PackageEcosystem, str], str] = (
        dataclasses.field(default_factory=dict)
    )
    """The team's decision on each retired project that has no successor
    (V4-D15): a group or `group:artifact` to `accept` (take
    Patchtrain's shipped suggestion) or the team's own alternative."""
    java_vendors_by_team: Mapping[str, enums.JavaVendor] = dataclasses.field(
        default_factory=dict
    )
    """The JDK vendor of each team's apps where no build file names one
    (`java_vendors.teams`, V4-D30)."""
    java_vendors_by_asset: Mapping[str, enums.JavaVendor] = dataclasses.field(
        default_factory=dict
    )
    """The same per asset ID (`java_vendors.assets`); it wins over the
    team's."""


@dataclasses.dataclass(frozen=True)
class AssetFacts:
    """What the rules may look at on one asset."""

    hostname: str | None = None
    fqdn: str | None = None
    ip_address: str | None = None
    cpes: tuple[str, ...] = ()
    asset_type: enums.AssetType = enums.AssetType.HOST
    cluster: str | None = None


@dataclasses.dataclass(frozen=True)
class FleetContext:
    """The evaluated context of one asset, frozen on each decision.

    `cluster` is the asset's application name, which Stage 4 matches a
    cluster-scoped exception against. `owner_pinned` is True when a person
    chose the owner for this asset in `asset_overrides` (V2-D10). Neither
    is stored on the decision. `owner_source` says which layer chose the
    owner, and is stored (OS-D18).
    """

    environment: enums.Environment = enums.Environment.UNKNOWN
    exposure: enums.Exposure = enums.Exposure.UNKNOWN
    owner: str = UNKNOWN_OWNER
    cluster: str | None = None
    owner_pinned: bool = dataclasses.field(default=False, compare=False)
    owner_source: enums.OwnerSource = dataclasses.field(
        default=enums.OwnerSource.NONE, compare=False
    )

    @property
    def has_unknown(self) -> bool:
        """True if environment, exposure, or owner is unknown."""
        return (
            self.environment == enums.Environment.UNKNOWN
            or self.exposure == enums.Exposure.UNKNOWN
            or self.owner == UNKNOWN_OWNER
        )
