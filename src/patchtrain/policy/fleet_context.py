"""Evaluates fleet rules for one asset (design section 5.4).

Pure: rules and asset facts are passed in. Rules are first-match-wins.
Exposure and environment are decided independently. Per field, an asset
override beats the pattern rules, which beat the file defaults.
"""

import dataclasses
import enum
import ipaddress
from collections.abc import Iterable, Sequence
from typing import NamedTuple, TypeVar

from patchtrain.domain import enums
from patchtrain.domain import fleet
from patchtrain.domain import teams as team_types

_T = TypeVar("_T")


def _address(
    text: str | None,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parses an IP address, or returns None if it is missing or invalid."""
    if not text:
        return None
    try:
        return ipaddress.ip_address(text.strip())
    except ValueError:
        return None


def _names(asset: fleet.AssetFacts) -> list[str]:
    """Returns the asset's hostname and FQDN, within the length limit."""
    candidates = (asset.hostname, asset.fqdn)
    return [
        name
        for name in candidates
        if name and len(name) <= fleet.MAX_HOSTNAME_LENGTH
    ]


def _matches(matcher: fleet.Matcher, asset: fleet.AssetFacts) -> bool:
    if matcher.application is not None:
        return _application_matches(matcher.application, asset)
    if matcher.cidr is not None:
        address = _address(asset.ip_address)
        return (
            address is not None
            and address.version == matcher.cidr.version
            and address in matcher.cidr
        )
    pattern = matcher.hostname_regex
    return pattern is not None and any(
        pattern.search(name) for name in _names(asset)
    )


def _override_for(
    rules: fleet.FleetRules, asset: fleet.AssetFacts
) -> fleet.AssetOverride | None:
    fqdn = asset.fqdn.lower() if asset.fqdn else None
    address = _address(asset.ip_address)
    for override in rules.asset_overrides:
        if fqdn is not None and override.fqdn == fqdn:
            return override
        if address is not None and override.ip_address == address:
            return override
    return None


def _cpe_matches(rule_cpe: str, cpes: Iterable[str]) -> bool:
    """True if an asset CPE equals the rule CPE or extends it by fields."""
    return any(
        cpe == rule_cpe or cpe.startswith(rule_cpe + ":")
        for cpe in (c.lower() for c in cpes)
    )


def matching_cpe_rule(
    rules: Sequence[fleet.OwnershipRule], asset: fleet.AssetFacts
) -> str | None:
    """Names the first ownership rule that matches the asset by CPE.

    Args:
        rules: The ownership rules, in file order.
        asset: The asset's facts.

    Returns:
        The rule's name, or None if no `match_cpe` rule matches. A hostname
        rule never counts: it says who owns an asset, not what it is.
    """
    for rule in rules:
        if rule.match_cpe is not None and _cpe_matches(
            rule.match_cpe, asset.cpes
        ):
            return rule.name
    return None


def _application_matches(
    rule_application: str, asset: fleet.AssetFacts
) -> bool:
    """True if the asset's application name is exactly the rule's.

    Args:
        rule_application: The rule's `match_application` text.
        asset: The asset facts; `cluster` holds the application name a
            source gave. Any asset type matches (spec v0.2 V2-D6).

    Returns:
        True if `asset.cluster` equals `rule_application`.
    """
    return asset.cluster == rule_application


def _claims(
    rule: fleet.OwnershipRule, domain: enums.RemediationDomain | None
) -> bool:
    """True if the rule may name an owner for a finding in `domain`."""
    return rule.domains is None or (
        domain is not None and domain in rule.domains
    )


def _ownership_owner(
    rules: Sequence[fleet.OwnershipRule],
    asset: fleet.AssetFacts,
    domain: enums.RemediationDomain | None = None,
) -> str | None:
    for rule in rules:
        if not _claims(rule, domain):
            continue
        if rule.match_cpe is not None:
            if _cpe_matches(rule.match_cpe, asset.cpes):
                return rule.owner
        elif rule.match_application is not None:
            if _application_matches(rule.match_application, asset):
                return rule.owner
        elif rule.match_hostname is not None and any(
            rule.match_hostname.search(name) for name in _names(asset)
        ):
            return rule.owner
    return None


def _first(
    asset: fleet.AssetFacts,
    rules: Iterable[tuple[fleet.Matcher, _T]],
    default: _T,
) -> _T:
    """Returns the value of the first rule that matches, else `default`."""
    for matcher, value in rules:
        if _matches(matcher, asset):
            return value
    return default


def resolve(
    rules: fleet.FleetRules,
    asset: fleet.AssetFacts,
    ecosystem: enums.PackageEcosystem | None = None,
    domain: enums.RemediationDomain | None = None,
) -> fleet.FleetContext:
    """Evaluates the context of one asset, for one kind of finding.

    Owner precedence (spec v0.2 V2-D6): `asset_overrides`, then
    `asset_ownership_rules`, then the `domain_owners` entry for the finding's
    remediation domain, then the `ecosystem_owners` entry for its package
    ecosystem, then unknown. An asset rule always beats a domain or ecosystem
    entry. `UNKNOWN` is not a domain with an owner. An ownership rule with a
    `domains` filter only claims findings in those domains (spec v0.2
    V2-D15), so it no longer takes the other layers of the same asset.

    Args:
        rules: The loaded fleet rules.
        asset: What is known about the asset.
        ecosystem: Ecosystem of the finding's package, for the ecosystem
            fallback. None skips the fallback.
        domain: The finding's remediation domain, for the domain fallback.
            None skips it.

    Returns:
        The environment, exposure, and owner. `unknown` where no rule decides.
    """
    override = _override_for(rules, asset)
    environment = override.environment if override else None
    if environment is None:
        environment = _first(
            asset,
            ((r.matcher, r.environment) for r in rules.environment_rules),
            rules.default_environment,
        )
    exposure = override.exposure if override else None
    if exposure is None:
        exposure = _first(
            asset,
            ((r.matcher, r.exposure) for r in rules.exposure_rules),
            rules.default_exposure,
        )
    owner, source = _owner(rules, asset, override, ecosystem, domain)
    return fleet.FleetContext(
        environment=environment,
        exposure=exposure,
        owner=owner or fleet.UNKNOWN_OWNER,
        cluster=asset.cluster,
        owner_pinned=bool(override and override.owner),
        owner_source=source,
    )


def _owner(
    rules: fleet.FleetRules,
    asset: fleet.AssetFacts,
    override: fleet.AssetOverride | None,
    ecosystem: enums.PackageEcosystem | None,
    domain: enums.RemediationDomain | None,
) -> tuple[str | None, enums.OwnerSource]:
    """The owner the first layer names, and which layer it was (V2-D6)."""
    if override and override.owner:
        return override.owner, enums.OwnerSource.ASSET_OVERRIDE
    owner = _ownership_owner(rules.asset_ownership_rules, asset, domain)
    if owner:
        return owner, enums.OwnerSource.OWNERSHIP_RULE
    owner = rules.domain_owners.get(domain) if domain is not None else None
    if owner:
        return owner, enums.OwnerSource.DOMAIN_OWNER
    owner = (
        rules.ecosystem_owners.get(ecosystem) if ecosystem is not None else None
    )
    if owner:
        return owner, enums.OwnerSource.ECOSYSTEM_OWNER
    return None, enums.OwnerSource.NONE


class TeamAssignment(NamedTuple):
    """What the team registry did to one finding's owner.

    Attributes:
        context: The context, with owner `unassigned` when the team does not
            accept the domain and the owner came from a rule.
        note: Why, for the domain evidence; empty when nothing changed.
        pinned_mismatch: True when a person chose the owner in
            `asset_overrides` and its team does not accept the domain: the
            owner stays, and evaluate warns (spec V2-D10).
    """

    context: fleet.FleetContext
    note: str
    pinned_mismatch: bool


def assign_team(
    context: fleet.FleetContext,
    domain: enums.RemediationDomain,
    registered: team_types.Teams | None,
) -> TeamAssignment:
    """Applies the team registry to an owner (spec v0.2 V2-D10).

    A finding whose domain its owner's team does not accept goes to the
    reserved owner `unassigned`. An owner chosen for one asset in
    `asset_overrides` is the exception: it stays with its team. Owners that
    name no registered team (`unknown`, `unassigned`) are left alone. The
    domain `UNKNOWN` is accepted by no team. Only the owner changes: the
    tier, lifecycle state, queue and SLA do not.

    Args:
        context: The finding's resolved context.
        domain: The finding's remediation domain.
        registered: The registered teams, or None for no registry.

    Returns:
        The context to use and why it changed, if it did.
    """
    team = registered.get(context.owner) if registered else None
    if team is None or domain in team.accepts:
        return TeamAssignment(context, "", False)
    if context.owner_pinned:
        return TeamAssignment(context, "", True)
    note = (
        f"owner {context.owner} does not accept {domain.value}, so the"
        " finding is unassigned"
    )
    return TeamAssignment(
        dataclasses.replace(
            context,
            owner=fleet.UNASSIGNED_OWNER,
            owner_source=enums.OwnerSource.TEAM_REGISTRY,
        ),
        note,
        False,
    )


class Source(NamedTuple):
    """One context field of an asset and what set it (OS-D20).

    Attributes:
        value: The value, as written in output.
        source: `asset_override`, `rule`, `default` or `none`.
        rule: For `rule`, the list the rule is in (`exposure_rules`,
            `environment_rules` or `asset_ownership_rules`); else None.
        position: For `rule`, the rule's place in that list, counted from
            1; else None.
        name: For an ownership rule, its name; else None.
    """

    value: str
    source: str
    rule: str | None = None
    position: int | None = None
    name: str | None = None


class ContextSources(NamedTuple):
    """An asset's own context and what set each part (OS-D20).

    Attributes:
        exposure: The exposure.
        environment: The environment.
        owner: The asset's own owner (OS-D4).
    """

    exposure: Source
    environment: Source
    owner: Source


def _first_rule(
    asset: fleet.AssetFacts,
    name: str,
    rules: Sequence[tuple[fleet.Matcher, enum.Enum]],
    default: enum.Enum,
) -> Source:
    """The first matching rule of a list, else the default, else none."""
    for position, (matcher, value) in enumerate(rules, start=1):
        if _matches(matcher, asset):
            return Source(value.value, "rule", name, position)
    if default.value != "unknown":
        return Source(default.value, "default")
    return Source(default.value, "none")


def _own_owner(
    rules: fleet.FleetRules,
    asset: fleet.AssetFacts,
    override: fleet.AssetOverride | None,
) -> Source:
    """The asset's own owner (OS-D4) and what set it."""
    if override and override.owner:
        return Source(override.owner, "asset_override")
    for position, rule in enumerate(rules.asset_ownership_rules, start=1):
        if rule.domains is None and _ownership_owner([rule], asset):
            return Source(
                rule.owner,
                "rule",
                "asset_ownership_rules",
                position,
                rule.name,
            )
    return Source(fleet.UNKNOWN_OWNER, "none")


def explain(rules: fleet.FleetRules, asset: fleet.AssetFacts) -> ContextSources:
    """Says what sets an asset's own exposure, environment and owner.

    The values are those `resolve` gives with no domain or ecosystem, so the
    owner is the asset's own (OS-D4): its `asset_overrides` owner, else the
    first `asset_ownership_rules` entry with no `domains`.

    Args:
        rules: The loaded fleet rules.
        asset: What is known about the asset.

    Returns:
        Each field's value and source (OS-D20).
    """
    override = _override_for(rules, asset)
    if override and override.exposure:
        exposure = Source(override.exposure.value, "asset_override")
    else:
        exposure = _first_rule(
            asset,
            "exposure_rules",
            [(r.matcher, r.exposure) for r in rules.exposure_rules],
            rules.default_exposure,
        )
    if override and override.environment:
        environment = Source(override.environment.value, "asset_override")
    else:
        environment = _first_rule(
            asset,
            "environment_rules",
            [(r.matcher, r.environment) for r in rules.environment_rules],
            rules.default_environment,
        )
    return ContextSources(
        exposure, environment, _own_owner(rules, asset, override)
    )
