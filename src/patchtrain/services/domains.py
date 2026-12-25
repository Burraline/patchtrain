"""Loads and validates `domains.yaml` (V2B-D10, owner accepted
2026-11-28).

The file adds remediation domains and rules to the shipped table. Its rules
are tried after the shipped ones, in the file's order, and cannot replace
them. Read with the same strict rules as `fleet_rules.yaml` and `teams.yaml`
(decision 0014): a restricted safe loader, a size limit, a strict schema, and
errors that name the problem and its location but never echo the file's own
text. A rule can only test the inputs the classifier already reads; it cannot
run code.
"""

import dataclasses
import hashlib
import os
import pathlib
import re
from typing import Self

import pydantic

from patchtrain.domain import domains
from patchtrain.domain import enums
from patchtrain.domain import strict_yaml
from patchtrain.services import errors

NO_DOMAINS = "none"
"""The `domains_hash` of a run made without a `domains.yaml`."""
MAX_FILE_BYTES = 128 * 1024
MAX_DOMAINS = 50
MAX_RULES = 100
MAX_CASES = 20
MAX_DESCRIPTION = 200
_MAX_ERRORS = 10
_EXAMPLE = "examples/domains.example.yaml"
_SOURCE_CLASS = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}")
_DOMAIN = enums.RemediationDomain


class DomainsError(errors.UserError):
    """`domains.yaml` is missing, unreadable, or invalid."""

    default_code = "SETTINGS_INVALID"


@dataclasses.dataclass(frozen=True)
class LoadedDomains:
    """A validated table and the hash of the file it came from.

    Attributes:
        table: The shipped domains and rules, then the file's.
        file_hash: SHA-256 (hex) of the file bytes.
    """

    table: domains.DomainTable
    file_hash: str


class _Model(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(extra="forbid", frozen=True)


class _NewDomain(_Model):
    """One `domains` entry."""

    name: pydantic.StrictStr
    description: pydantic.StrictStr = pydantic.Field(
        default="", max_length=MAX_DESCRIPTION
    )

    @pydantic.field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        if not domains.NAME_PATTERN.fullmatch(value):
            raise ValueError(
                "a domain name is upper case letters, digits and _, starting"
                " with a letter, at most 48 characters"
            )
        if value in {str(d) for d in enums.RemediationDomain}:
            raise ValueError("this name is one of the shipped domains")
        return value

    @pydantic.field_validator("description")
    @classmethod
    def _check_description(cls, value: str) -> str:
        # Control, bidirectional and zero-width characters and line breaks
        # would reach a later report. The message never echoes it.
        if not value.isprintable():
            raise ValueError("has a control or invisible character")
        return value


def _only(
    value: list[str] | None, allowed: set[str], label: str
) -> list[str] | None:
    """Keeps a condition's list only when every entry is a defined value.

    Args:
        value: The list from the file, or None.
        allowed: The values the enum defines.
        label: What each entry is, for the message.

    Returns:
        The list unchanged, or None when the condition is not set.

    Raises:
        ValueError: The list is empty or has an entry that is not allowed.
    """
    if value is None:
        return None
    if not value or set(value) - allowed:
        raise ValueError(
            f"each {label} must be one of: " + ", ".join(sorted(allowed))
        )
    return value


class _When(_Model):
    """The conditions of one case; all that are set must hold."""

    asset_type: list[pydantic.StrictStr] | None = None
    ecosystem: list[pydantic.StrictStr] | None = None
    source_format: list[pydantic.StrictStr] | None = None
    source_class: list[pydantic.StrictStr] | None = pydantic.Field(
        default=None, max_length=10
    )
    cpe_rule: pydantic.StrictBool | None = None

    @pydantic.field_validator("asset_type")
    @classmethod
    def _check_asset_type(cls, value: list[str] | None) -> list[str] | None:
        return _only(value, {m.value for m in enums.AssetType}, "asset type")

    @pydantic.field_validator("ecosystem")
    @classmethod
    def _check_ecosystem(cls, value: list[str] | None) -> list[str] | None:
        return _only(
            value, {m.value for m in enums.PackageEcosystem}, "ecosystem"
        )

    @pydantic.field_validator("source_format")
    @classmethod
    def _check_source_format(cls, value: list[str] | None) -> list[str] | None:
        return _only(
            value, {m.value for m in enums.SourceFormat}, "source format"
        )

    @pydantic.field_validator("source_class")
    @classmethod
    def _check_source_class(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and (
            not value or not all(_SOURCE_CLASS.fullmatch(v) for v in value)
        ):
            raise ValueError(
                "each source_class is lower case letters, digits, . _ -"
            )
        return value


class _CaseEntry(_Model):
    """One `cases` entry of a rule."""

    when: _When
    because: pydantic.StrictStr

    def to_case(self) -> domains.Case:
        """Builds the domain case. The fields were validated above."""
        when = self.when
        return domains.Case(
            because=self.because,
            asset_types=(
                frozenset(enums.AssetType(v) for v in when.asset_type)
                if when.asset_type
                else None
            ),
            ecosystems=(
                frozenset(enums.PackageEcosystem(v) for v in when.ecosystem)
                if when.ecosystem
                else None
            ),
            source_formats=(
                frozenset(enums.SourceFormat(v) for v in when.source_format)
                if when.source_format
                else None
            ),
            source_classes=(
                frozenset(when.source_class) if when.source_class else None
            ),
            cpe_rule=when.cpe_rule,
        )

    @pydantic.model_validator(mode="after")
    def _check_case(self) -> Self:
        case = self.to_case()
        if not case.has_condition():
            raise ValueError("a case needs at least one condition (when)")
        reason = domains.check_because(case)
        if reason:
            raise ValueError(reason)
        return self


class _RuleEntry(_Model):
    """One `rules` entry."""

    domain: pydantic.StrictStr
    cases: list[_CaseEntry] = pydantic.Field(min_length=1, max_length=MAX_CASES)


class _Document(_Model):
    """The whole file."""

    domains: list[_NewDomain] = pydantic.Field(
        default_factory=list, max_length=MAX_DOMAINS
    )
    rules: list[_RuleEntry] = pydantic.Field(
        default_factory=list, max_length=MAX_RULES
    )

    @pydantic.model_validator(mode="after")
    def _check_document(self) -> Self:
        if not self.domains and not self.rules:
            raise ValueError("the file adds no domain and no rule")
        names = [d.name for d in self.domains]
        if len(set(names)) != len(names):
            raise ValueError("domains: two domains have the same name")
        known = {
            str(d) for d in enums.RemediationDomain if d != _DOMAIN.UNKNOWN
        } | set(names)
        for number, rule in enumerate(self.rules):
            if rule.domain not in known:
                raise ValueError(
                    f"rules.{number}.domain: must be a shipped domain (not"
                    " UNKNOWN) or one added under domains"
                )
        return self


def _field_names() -> frozenset[str]:
    return frozenset(
        set(_NewDomain.model_fields)
        | set(_When.model_fields)
        | set(_CaseEntry.model_fields)
        | set(_RuleEntry.model_fields)
        | set(_Document.model_fields)
        | {"[key]"}
    )


def _describe(error: pydantic.ValidationError) -> str:
    lines = []
    for item in error.errors(include_input=False, include_url=False)[
        :_MAX_ERRORS
    ]:
        where = strict_yaml.describe_location(item["loc"], _field_names())
        lines.append(f"  {where}: {item["msg"]}")
    extra = len(error.errors()) - _MAX_ERRORS
    if extra > 0:
        lines.append(f"  ...and {extra} more")
    return "\n".join(lines)


def parse(data: bytes) -> LoadedDomains:
    """Validates the bytes of a `domains.yaml` and adds it to the shipped table.

    Args:
        data: The raw file content.

    Returns:
        The shipped domains and rules followed by the file's, and the SHA-256
        of `data`.

    Raises:
        DomainsError: The content is too large, not valid UTF-8 YAML, or fails
            the schema.
    """
    if len(data) > MAX_FILE_BYTES:
        raise DomainsError(
            f"domains file is larger than {MAX_FILE_BYTES} bytes"
        )
    try:
        document = strict_yaml.load(data.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise DomainsError("domains file is not valid UTF-8") from error
    except strict_yaml.YamlError as error:
        if error.too_deep:
            raise DomainsError("domains file is nested too deeply") from error
        raise DomainsError(
            f"domains file is not valid YAML{error.where}: {error.reason}"
        ) from error
    if not isinstance(document, dict):
        raise DomainsError(
            "domains file must be a mapping with domains and rules"
        )
    try:
        parsed = _Document.model_validate(document)
    except pydantic.ValidationError as error:
        raise DomainsError(
            f"domains file is invalid (accepted keys: {_EXAMPLE}):\n"
            + _describe(error)
        ) from error
    descriptions = dict(domains.SHIPPED_DESCRIPTIONS)
    for entry in parsed.domains:
        descriptions[enums.RemediationDomain(entry.name)] = entry.description
    added = tuple(
        domains.Rule(
            enums.RemediationDomain(rule.domain),
            tuple(case.to_case() for case in rule.cases),
        )
        for rule in parsed.rules
    )
    table = domains.DomainTable(descriptions, domains.SHIPPED_RULES + added)
    return LoadedDomains(table, hashlib.sha256(data).hexdigest())


def load(path: pathlib.Path) -> LoadedDomains:
    """Reads and validates a domains file.

    Args:
        path: The file to read (at most `MAX_FILE_BYTES` are read).

    Returns:
        The table and the SHA-256 of the file.

    Raises:
        DomainsError: The file cannot be read, or `parse` rejects it.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise DomainsError(
            f"cannot read domains file {os.fspath(path)}"
        ) from error
    return parse(data)


SettingsModel = _Document
"""The model that checks `domains.yaml`; its JSON Schema ships (OS-D31)."""
