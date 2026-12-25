"""Loads and validates `fleet_rules.yaml` (design section 5.4).

The file is untrusted input. It is parsed with a restricted safe loader (no
tags that build objects, no aliases, no duplicate keys), size-limited, and
checked against a strict schema. Every failure becomes a `UserError` that
names the problem and never echoes file content.
"""

import dataclasses
import hashlib
import ipaddress
import os
import pathlib
import re
from collections.abc import Iterable
from typing import Any, Final, Self

import pydantic

from patchtrain.domain import cpe
from patchtrain.domain import domains
from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import strict_yaml
from patchtrain.feeds import registry
from patchtrain.policy import successors as successors_policy
from patchtrain.policy import upgrade_warnings
from patchtrain.services import errors

MAX_FILE_BYTES = 1024 * 1024
MAX_RULES = 5000
_MAX_TEXT = 128
_MAX_ERRORS = 10


class FleetRulesError(errors.UserError):
    """`fleet_rules.yaml` is missing, unreadable, or invalid."""

    default_code = "SETTINGS_INVALID"


@dataclasses.dataclass(frozen=True)
class LoadedRules:
    """Validated rules and the hash of the file they came from.

    Attributes:
        rules: The rules, ready for `policy.fleet_context.resolve`.
        file_hash: SHA-256 (hex) of the file bytes, stored on the run.
    """

    rules: fleet.FleetRules
    file_hash: str


def _text(value: str) -> str:
    """Validates a free-text field: trimmed, non-empty, short, printable."""
    value = value.strip()
    if not value or len(value) > _MAX_TEXT or not value.isprintable():
        raise ValueError(f"must be 1 to {_MAX_TEXT} printable characters")
    return value


def _pattern(value: str) -> str:
    try:
        fleet.check_pattern(value)
    except fleet.UnsafePatternError as error:
        raise ValueError(str(error)) from error
    return value


def _network(value: str) -> str:
    try:
        ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as error:
        raise ValueError("not a valid network") from error
    return value.strip()


def _keys(info: pydantic.ValidationInfo) -> dict[str, enums.RemediationDomain]:
    """The domain keys this run accepts: the loaded table's, else the shipped.

    Args:
        info: What pydantic knows about the validation in progress.

    Returns:
        Lower-case key to domain.
    """
    context = info.context
    if context and "keys" in context:
        return dict(context["keys"])
    return fleet.DOMAIN_KEYS


class _Model(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(extra="forbid", frozen=True)


def _exactly_one(model: _Model, *names: str) -> None:
    given = [n for n in names if getattr(model, n) is not None]
    if len(given) != 1:
        raise ValueError("set exactly one of " + ", ".join(names))


class _Defaults(_Model):
    """The `defaults:` section."""

    environment: enums.Environment = enums.Environment.UNKNOWN
    exposure: enums.Exposure = enums.Exposure.UNKNOWN


class _Policy(_Model):
    """The `policy:` section."""

    # The limits are checked below, with the loader's own message; they are
    # also given here so the settings schema carries them (OS-D31).
    epss_hysteresis: float = pydantic.Field(
        default=fleet.DEFAULT_EPSS_HYSTERESIS,
        json_schema_extra={
            "minimum": 0,
            "maximum": fleet.MAX_EPSS_HYSTERESIS,
        },
    )

    @pydantic.field_validator("epss_hysteresis", mode="before")
    @classmethod
    def _check_type(cls, value: object) -> object:
        # A `StrictFloat | StrictInt` union put "float" and "int" in the error
        # location, which the loader shows as "(unknown key)". Check the type
        # here so the location stays `policy.epss_hysteresis`.
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ValueError("must be a number")
        return value

    @pydantic.field_validator("epss_hysteresis")
    @classmethod
    def _check_margin(cls, value: float) -> float:
        # `not (a <= x <= b)` also rejects NaN, which no comparison accepts.
        if not 0 <= value <= fleet.MAX_EPSS_HYSTERESIS:
            raise ValueError(
                f"must be between 0 and {fleet.MAX_EPSS_HYSTERESIS}"
            )
        return float(value)


class _Override(_Model):
    """One `asset_overrides` entry."""

    fqdn: pydantic.StrictStr | None = None
    ip_address: pydantic.StrictStr | None = None
    environment: enums.Environment | None = None
    exposure: enums.Exposure | None = None
    owner: pydantic.StrictStr | None = None

    @pydantic.field_validator("fqdn", "owner")
    @classmethod
    def _check_text(cls, value: str | None) -> str | None:
        return None if value is None else _text(value)

    @pydantic.field_validator("ip_address")
    @classmethod
    def _check_ip(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                ipaddress.ip_address(value.strip())
            except ValueError as error:
                raise ValueError("not a valid IP address") from error
        return value

    @pydantic.model_validator(mode="after")
    def _check(self) -> Self:
        _exactly_one(self, "fqdn", "ip_address")
        if not (self.environment or self.exposure or self.owner):
            raise ValueError("sets none of environment, exposure, owner")
        return self


class _PatternRule(_Model):
    """A rule that selects assets by network, hostname or application."""

    cidr: pydantic.StrictStr | None = None
    hostname_regex: pydantic.StrictStr | None = None
    application: pydantic.StrictStr | None = None

    @pydantic.field_validator("cidr")
    @classmethod
    def _check_cidr(cls, value: str | None) -> str | None:
        return None if value is None else _network(value)

    @pydantic.field_validator("hostname_regex")
    @classmethod
    def _check_regex(cls, value: str | None) -> str | None:
        return None if value is None else _pattern(value)

    @pydantic.field_validator("application")
    @classmethod
    def _check_application(cls, value: str | None) -> str | None:
        return None if value is None else _text(value)

    @pydantic.model_validator(mode="after")
    def _check(self) -> Self:
        _exactly_one(self, "cidr", "hostname_regex", "application")
        return self

    def matcher(self) -> fleet.Matcher:
        return fleet.Matcher(
            cidr=ipaddress.ip_network(self.cidr) if self.cidr else None,
            hostname_regex=(
                fleet.compile_pattern(self.hostname_regex)
                if self.hostname_regex
                else None
            ),
            application=self.application,
        )


class _ExposureRule(_PatternRule):
    exposure: enums.Exposure


class _EnvironmentRule(_PatternRule):
    environment: enums.Environment


class _OwnershipRule(_Model):
    """One `asset_ownership_rules` entry."""

    name: pydantic.StrictStr
    owner: pydantic.StrictStr
    match_cpe: pydantic.StrictStr | None = None
    match_hostname: pydantic.StrictStr | None = None
    match_application: pydantic.StrictStr | None = None
    domains: list[pydantic.StrictStr] | None = pydantic.Field(
        default=None, min_length=1
    )

    @pydantic.field_validator("domains")
    @classmethod
    def _check_domains(
        cls, value: list[str] | None, info: pydantic.ValidationInfo
    ) -> list[str] | None:
        keys = _keys(info)
        # The message never names the entry: it is the file's own text.
        if value is not None and (
            set(value) - set(keys) or len(value) > len(keys)
        ):
            raise ValueError("each entry must be a domain: " + ", ".join(keys))
        return value

    @pydantic.field_validator("name", "owner")
    @classmethod
    def _check_text(cls, value: str) -> str:
        return _text(value)

    @pydantic.field_validator("match_application")
    @classmethod
    def _check_application(cls, value: str | None) -> str | None:
        return None if value is None else _text(value)

    @pydantic.field_validator("match_cpe")
    @classmethod
    def _check_cpe(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        if not cpe.is_name(value):
            raise ValueError("not a CPE name (cpe:/... or cpe:2.3:...)")
        return value

    @pydantic.field_validator("match_hostname")
    @classmethod
    def _check_regex(cls, value: str | None) -> str | None:
        return None if value is None else _pattern(value)

    @pydantic.model_validator(mode="after")
    def _check(self) -> Self:
        _exactly_one(self, "match_cpe", "match_hostname", "match_application")
        return self


def _no_duplicates(label: str, keys: list[Any]) -> None:
    if len(set(keys)) != len(keys):
        raise ValueError(f"{label}: duplicate rule")


class _JavaVendors(_Model):
    """`java_vendors`: the JDK vendor where no build file names one (V4-D30).

    An asset's own entry wins over its team's.
    """

    teams: dict[pydantic.StrictStr, enums.JavaVendor] = pydantic.Field(
        default_factory=dict, max_length=MAX_RULES
    )
    assets: dict[pydantic.StrictStr, enums.JavaVendor] = pydantic.Field(
        default_factory=dict, max_length=MAX_RULES
    )

    @pydantic.field_validator("teams", "assets")
    @classmethod
    def _check_keys(
        cls, value: dict[str, enums.JavaVendor]
    ) -> dict[str, enums.JavaVendor]:
        return {_text(key): vendor for key, vendor in value.items()}


class _Document(_Model):
    """The whole file."""

    defaults: _Defaults = _Defaults()
    policy: _Policy = _Policy()
    asset_overrides: list[_Override] = pydantic.Field(
        default_factory=list, max_length=MAX_RULES
    )
    exposure_rules: list[_ExposureRule] = pydantic.Field(
        default_factory=list, max_length=MAX_RULES
    )
    environment_rules: list[_EnvironmentRule] = pydantic.Field(
        default_factory=list, max_length=MAX_RULES
    )
    asset_ownership_rules: list[_OwnershipRule] = pydantic.Field(
        default_factory=list, max_length=MAX_RULES
    )
    domain_owners: dict[str, pydantic.StrictStr] = pydantic.Field(
        default_factory=dict
    )
    ecosystem_owners: dict[enums.PackageEcosystem, pydantic.StrictStr] = (
        pydantic.Field(default_factory=dict)
    )
    minor_releases_may_break: dict[
        enums.PackageEcosystem, list[pydantic.StrictStr]
    ] = pydantic.Field(default_factory=dict)
    successors: dict[
        enums.PackageEcosystem, dict[pydantic.StrictStr, pydantic.StrictStr]
    ] = pydantic.Field(default_factory=dict)
    retired_alternatives: dict[
        enums.PackageEcosystem, dict[pydantic.StrictStr, pydantic.StrictStr]
    ] = pydantic.Field(default_factory=dict)
    java_vendors: _JavaVendors = _JavaVendors()

    @pydantic.field_validator("retired_alternatives")
    @classmethod
    def _check_retired(
        cls, value: dict[enums.PackageEcosystem, dict[str, str]]
    ) -> dict[enums.PackageEcosystem, dict[str, str]]:
        # V4-D15: a decision on a retired project. The message never
        # repeats the file's text.
        if set(value) - registry.CEILING_ECOSYSTEMS:
            raise ValueError("each key must be one of: maven, npm, pypi")
        if sum(len(names) for names in value.values()) > MAX_RULES:
            raise ValueError(f"at most {MAX_RULES} names")
        for ecosystem, pairs in value.items():
            for key, answer in pairs.items():
                _check_retired_pair(ecosystem, key, answer)
        return value

    @pydantic.field_validator("successors")
    @classmethod
    def _check_successors(
        cls, value: dict[enums.PackageEcosystem, dict[str, str]]
    ) -> dict[enums.PackageEcosystem, dict[str, str]]:
        # V4-D15: a rename of an artifact with no fix, for an ecosystem with
        # a registry. The message never repeats the file's text.
        if set(value) - registry.CEILING_ECOSYSTEMS:
            raise ValueError("each key must be one of: maven, npm, pypi")
        if sum(len(names) for names in value.values()) > MAX_RULES:
            raise ValueError(f"at most {MAX_RULES} names")
        for ecosystem, names in value.items():
            if not all(
                registry.is_valid_name(ecosystem, n)
                for pair in names.items()
                for n in pair
            ):
                raise ValueError(
                    f"a {ecosystem.value} name is not a valid package name"
                )
        return value

    @pydantic.field_validator("minor_releases_may_break")
    @classmethod
    def _check_listed(
        cls, value: dict[enums.PackageEcosystem, list[str]]
    ) -> dict[enums.PackageEcosystem, list[str]]:
        # UE-D2: names a registry could publish, for an ecosystem with a
        # registry. The message never repeats the file's text.
        if set(value) - registry.CEILING_ECOSYSTEMS:
            raise ValueError("each key must be one of: maven, npm, pypi")
        if sum(len(names) for names in value.values()) > MAX_RULES:
            raise ValueError(f"at most {MAX_RULES} names")
        for ecosystem, names in value.items():
            if not all(registry.is_valid_name(ecosystem, n) for n in names):
                raise ValueError(
                    f"a {ecosystem.value} name is not a valid package name"
                )
        return value

    @pydantic.field_validator("domain_owners")
    @classmethod
    def _check_domain_owners(
        cls, value: dict[str, str], info: pydantic.ValidationInfo
    ) -> dict[str, str]:
        keys = _keys(info)
        # The message never names the key: it is the file's own text.
        if set(value) - set(keys):
            raise ValueError("each key must be a domain: " + ", ".join(keys))
        return {key: _text(owner) for key, owner in value.items()}

    @pydantic.field_validator("ecosystem_owners")
    @classmethod
    def _check_owners(
        cls, value: dict[enums.PackageEcosystem, str]
    ) -> dict[enums.PackageEcosystem, str]:
        return {key: _text(owner) for key, owner in value.items()}

    @pydantic.model_validator(mode="after")
    def _check_duplicates(self) -> Self:
        # A later rule with the same matcher can never win (first match
        # wins), so a repeat is a mistake, not a refinement.
        _no_duplicates(
            "asset_overrides",
            [
                (o.fqdn or "").lower()
                or str(ipaddress.ip_address(o.ip_address or ""))
                for o in self.asset_overrides
            ],
        )
        _no_duplicates(
            "exposure_rules",
            [
                (r.cidr, (r.hostname_regex or "").lower(), r.application)
                for r in self.exposure_rules
            ],
        )
        _no_duplicates(
            "environment_rules",
            [
                (r.cidr, (r.hostname_regex or "").lower(), r.application)
                for r in self.environment_rules
            ],
        )
        _no_duplicates(
            "asset_ownership_rules",
            [
                (
                    r.match_cpe,
                    (r.match_hostname or "").lower(),
                    r.match_application,
                    tuple(sorted(set(r.domains or ()))),
                )
                for r in self.asset_ownership_rules
            ],
        )
        _no_duplicates(
            "asset_ownership_rules names",
            [r.name.lower() for r in self.asset_ownership_rules],
        )
        return self

    def to_rules(
        self, keys: dict[str, enums.RemediationDomain]
    ) -> fleet.FleetRules:
        """Builds the domain rules. The fields were validated above.

        Args:
            keys: Lower-case key to domain, for `domains` and `domain_owners`.

        Returns:
            The rules.
        """
        return fleet.FleetRules(
            default_environment=self.defaults.environment,
            default_exposure=self.defaults.exposure,
            epss_hysteresis=self.policy.epss_hysteresis,
            asset_overrides=tuple(
                fleet.AssetOverride(
                    fqdn=o.fqdn.lower() if o.fqdn else None,
                    ip_address=(
                        ipaddress.ip_address(o.ip_address.strip())
                        if o.ip_address
                        else None
                    ),
                    environment=o.environment,
                    exposure=o.exposure,
                    owner=o.owner,
                )
                for o in self.asset_overrides
            ),
            exposure_rules=tuple(
                fleet.ExposureRule(r.matcher(), r.exposure)
                for r in self.exposure_rules
            ),
            environment_rules=tuple(
                fleet.EnvironmentRule(r.matcher(), r.environment)
                for r in self.environment_rules
            ),
            asset_ownership_rules=tuple(
                fleet.OwnershipRule(
                    name=r.name,
                    owner=r.owner,
                    match_cpe=r.match_cpe,
                    match_hostname=(
                        fleet.compile_pattern(r.match_hostname)
                        if r.match_hostname
                        else None
                    ),
                    match_application=r.match_application,
                    domains=(
                        frozenset(keys[key] for key in r.domains)
                        if r.domains
                        else None
                    ),
                )
                for r in self.asset_ownership_rules
            ),
            domain_owners={
                keys[key]: owner for key, owner in self.domain_owners.items()
            },
            ecosystem_owners=dict(self.ecosystem_owners),
            minor_releases_may_break=frozenset(
                (ecosystem, upgrade_warnings.listed_key(ecosystem, name))
                for ecosystem, names in self.minor_releases_may_break.items()
                for name in names
            ),
            retired_alternatives={
                (ecosystem, key): answer
                for ecosystem, pairs in self.retired_alternatives.items()
                for key, answer in pairs.items()
            },
            successors={
                (ecosystem, upgrade_warnings.listed_key(ecosystem, old)): new
                for ecosystem, pairs in self.successors.items()
                for old, new in pairs.items()
            },
            java_vendors_by_team=dict(self.java_vendors.teams),
            java_vendors_by_asset=dict(self.java_vendors.assets),
        )


_PROJECT_NAME: Final = re.compile(
    r"[A-Za-z0-9_.@/-]{1,200}(?::[A-Za-z0-9_.-]{1,200})?"
)
_MAX_ALTERNATIVE: Final = 200


def _check_retired_pair(
    ecosystem: enums.PackageEcosystem, key: str, answer: str
) -> None:
    """Checks one `retired_alternatives` entry (V4-D15).

    Raises:
        ValueError: The project name is not usable, the alternative is not
            1 to 200 printable ASCII characters, or `accept` is given for
            a project the shipped list has no suggestion for.
    """
    if not _PROJECT_NAME.fullmatch(key):
        raise ValueError(f"a {ecosystem.value} project name is not valid")
    if not (
        0 < len(answer) <= _MAX_ALTERNATIVE
        and answer.isascii()
        and answer.isprintable()
    ):
        raise ValueError("an alternative must be 1 to 200 printable characters")
    if answer == successors_policy.ACCEPT and not (
        ecosystem == enums.PackageEcosystem.MAVEN
        and key in successors_policy.RETIRED_GROUPS
    ):
        raise ValueError(
            f"Patchtrain has no suggestion to accept for a {ecosystem.value}"
            " project"
        )


def _field_names(keys: Iterable[str]) -> frozenset[str]:
    """Every name the schema defines: section and field names, and the
    ecosystem names that key `ecosystem_owners`."""
    models = (_Defaults, _Override, _ExposureRule, _EnvironmentRule)
    names = {
        name
        for model in (*models, _OwnershipRule, _Policy, _Document, _JavaVendors)
        for name in model.model_fields
    }
    pydantic_markers = {"[key]"}  # Added to the location of a bad dict key.
    return frozenset(
        names
        | pydantic_markers
        | {e.value for e in enums.PackageEcosystem}
        | set(keys)
    )


_EXAMPLE = "examples/fleet_rules.example.yaml"


def _where(location: tuple[int | str, ...], keys: Iterable[str]) -> str:
    """A location with any part that came from the file replaced."""
    return strict_yaml.describe_location(location, _field_names(keys))


def _describe(error: pydantic.ValidationError, keys: Iterable[str]) -> str:
    """Summarizes validation errors by location, without the bad values."""
    lines = []
    for item in error.errors(include_input=False, include_url=False)[
        :_MAX_ERRORS
    ]:
        where = _where(item["loc"], keys)
        lines.append(f"  {where}: {item["msg"]}")
    extra = len(error.errors()) - _MAX_ERRORS
    if extra > 0:
        lines.append(f"  ...and {extra} more")
    return "\n".join(lines)


def parse(
    data: bytes, table: domains.DomainTable = domains.DEFAULT
) -> LoadedRules:
    """Validates the bytes of a `fleet_rules.yaml`.

    Args:
        data: The raw file content.
        table: The remediation domains in use; `domain_owners` keys and the
            `domains` of an ownership rule must name one. The shipped
            table by default (a `domains.yaml` adds to it).

    Returns:
        The rules and the SHA-256 of `data`.

    Raises:
        FleetRulesError: The content is too large, not valid UTF-8 YAML, or
            fails the schema.
    """
    if len(data) > MAX_FILE_BYTES:
        raise FleetRulesError(
            f"fleet rules file is larger than {MAX_FILE_BYTES} bytes"
        )
    try:
        document = strict_yaml.load(data.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise FleetRulesError("fleet rules file is not valid UTF-8") from error
    except strict_yaml.YamlError as error:
        if error.too_deep:
            raise FleetRulesError(
                "fleet rules file is nested too deeply"
            ) from error
        raise FleetRulesError(
            f"fleet rules file is not valid YAML{error.where}: {error.reason}"
        ) from error
    if not isinstance(document, dict):
        raise FleetRulesError("fleet rules file must be a mapping of sections")
    keys = table.keys
    try:
        rules = _Document.model_validate(
            document, context={"keys": keys}
        ).to_rules(keys)
    except pydantic.ValidationError as error:
        raise FleetRulesError(
            f"fleet rules file is invalid (accepted keys: {_EXAMPLE}):\n"
            + _describe(error, keys)
        ) from error
    except ValueError as error:
        raise FleetRulesError(
            f"fleet rules file is invalid: {error}"
        ) from error
    return LoadedRules(rules, hashlib.sha256(data).hexdigest())


def load(
    path: pathlib.Path, table: domains.DomainTable = domains.DEFAULT
) -> LoadedRules:
    """Reads and validates a fleet rules file.

    Args:
        path: The file to read (at most `MAX_FILE_BYTES` are read).
        table: The remediation domains in use (see `parse`).

    Returns:
        The rules and the SHA-256 of the file.

    Raises:
        FleetRulesError: The file cannot be read, or `parse` rejects it.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise FleetRulesError(
            f"cannot read fleet rules file {os.fspath(path)}"
        ) from error
    return parse(data, table)


SettingsModel = _Document
"""The model that checks `fleet_rules.yaml`; its JSON Schema ships (OS-D31)."""
