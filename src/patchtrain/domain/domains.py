"""The table of remediation domains and the rules that place a finding in one.

Spec v0.2b V2B-D10 (accepted 2026-11-28): the domains and their rules are data
a user can add to, not code. The shipped table (`DEFAULT`) is exactly the
classifier of v0.2a (V2-D5, ADR 0019) plus the sixth domain
`CONTAINER_IMAGE`, with the same rule numbers and the same evidence text, so a
run with no `domains.yaml` behaves as before. A user's domains and rules are
tried after the shipped rules, in the user's order, and never replace them.

Pure: nothing is read or written here. `services/domains.py` loads the file.
"""

import dataclasses
import re
import string
from collections.abc import Mapping

from patchtrain.domain import enums

_DOMAIN = enums.RemediationDomain
NAME_PATTERN = re.compile(r"[A-Z][A-Z0-9_]{0,47}")
"""What a domain name looks like: upper case letters, digits and `_`."""
MAX_BECAUSE = 200
PLACEHOLDERS = frozenset(
    {"asset_type", "ecosystem", "cpe_rule", "source_class", "source_format"}
)
"""The names an evidence template may use, each filled with a value the
classifier read, never with a host name."""


@dataclasses.dataclass(frozen=True)
class Case:
    """One way a rule can match. Every condition that is set must hold.

    A condition left as None is not tested. A case with no condition at all
    would match everything, so the loader refuses one.

    Attributes:
        asset_types: Asset types that match.
        ecosystems: Package ecosystems that match (the finding has one).
        source_formats: Scan formats that match.
        source_classes: Scanner result classes that match (a Trivy `os-pkgs`
            or `lang-pkgs`), set by the Trivy adapter.
        cpe_rule: True when an ownership rule must match the asset by CPE,
            False when none may, None when it does not matter.
        because: The evidence text, with `{placeholders}` from
            `PLACEHOLDERS` for the conditions this case sets.
    """

    because: str
    asset_types: frozenset[enums.AssetType] | None = None
    ecosystems: frozenset[enums.PackageEcosystem] | None = None
    source_formats: frozenset[enums.SourceFormat] | None = None
    source_classes: frozenset[str] | None = None
    cpe_rule: bool | None = None

    def required_placeholders(self) -> frozenset[str]:
        """Returns the placeholders this case's conditions can fill.

        Returns:
            The names a `because` may use, from the conditions that are set.
        """
        found = set()
        if self.asset_types:
            found.add("asset_type")
        if self.ecosystems:
            found.add("ecosystem")
        if self.source_formats:
            found.add("source_format")
        if self.source_classes:
            found.add("source_class")
        if self.cpe_rule:
            found.add("cpe_rule")
        return frozenset(found)

    def has_condition(self) -> bool:
        """Tells whether any condition is set.

        Returns:
            True when the case tests something.
        """
        return any(
            value is not None
            for value in (
                self.asset_types,
                self.ecosystems,
                self.source_formats,
                self.source_classes,
                self.cpe_rule,
            )
        )


def check_because(case: Case) -> str | None:
    """Checks an evidence template against its case.

    Args:
        case: The case whose `because` is checked.

    Returns:
        The reason it is not allowed, or None when it is. A template may use
        only `PLACEHOLDERS`, plain (no format spec, conversion or attribute),
        and only those whose condition the case sets, and only printable
        characters (no control, format such as U+202E or U+200B, or line
        break).
    """
    if not case.because.strip():
        return "needs a reason (because)"
    if len(case.because) > MAX_BECAUSE:
        return f"because is longer than {MAX_BECAUSE} characters"
    if not case.because.isprintable():
        # Control, bidirectional and zero-width characters and line breaks
        # would reach a later report.
        return "because has a control or invisible character"
    allowed = case.required_placeholders()
    try:
        parsed = list(string.Formatter().parse(case.because))
    except ValueError:
        return "because has an unmatched brace"
    for _, field, spec, conversion in parsed:
        if field is None:
            continue
        if spec or conversion:
            return "because may use only plain {name} placeholders"
        if field not in PLACEHOLDERS:
            return "because uses a placeholder that is not allowed"
        if field not in allowed:
            return "because uses a placeholder its conditions do not set"
    return None


@dataclasses.dataclass(frozen=True)
class Rule:
    """A domain and the cases that place a finding in it.

    Attributes:
        domain: The domain a matching finding gets.
        cases: The ways the rule matches, tried in order.
    """

    domain: enums.RemediationDomain
    cases: tuple[Case, ...]


@dataclasses.dataclass(frozen=True)
class DomainTable:
    """The domains a run knows and the rules that place findings.

    Attributes:
        descriptions: Domain name to a short description, in the order the
            domains are listed (shipped first). `UNKNOWN` is always there.
        rules: The rules, first match wins; the shipped ones come first. A
            rule's number in the evidence is its position, counting from 1.
    """

    descriptions: Mapping[enums.RemediationDomain, str]
    rules: tuple[Rule, ...]

    @property
    def names(self) -> tuple[enums.RemediationDomain, ...]:
        """Every domain, shipped first."""
        return tuple(self.descriptions)

    @property
    def keys(self) -> dict[str, enums.RemediationDomain]:
        """Lower-case key to domain, for `domain_owners` and `accepts`.

        `UNKNOWN` is left out: it has no owner of its own.
        """
        return {
            domain.value.lower(): domain
            for domain in self.descriptions
            if domain != _DOMAIN.UNKNOWN
        }


_A = enums.AssetType
_E = enums.PackageEcosystem

SHIPPED_DESCRIPTIONS: dict[enums.RemediationDomain, str] = {
    _DOMAIN.OS_PACKAGE: "An operating-system package on a host.",
    _DOMAIN.APPLIANCE: "A vendor appliance: the vendor controls the fix.",
    _DOMAIN.INSTALLED_SOFTWARE: "A product with no package manager, on a host.",
    _DOMAIN.APPLICATION_DEPENDENCY: "A language dependency of an application.",
    _DOMAIN.APPLICATION_CODE: (
        "A weakness in an application's own code, from a code scanner."
    ),
    _DOMAIN.CONTAINER_IMAGE: (
        "An operating-system package in a container image."
    ),
    _DOMAIN.UNKNOWN: "No rule places the finding. Never guessed.",
}

SHIPPED_RULES: tuple[Rule, ...] = (
    Rule(
        _DOMAIN.APPLIANCE,
        (
            Case(
                "the asset is an appliance",
                asset_types=frozenset({_A.APPLIANCE}),
            ),
            Case(
                'ownership rule "{cpe_rule}" matches the asset CPE',
                cpe_rule=True,
            ),
            Case(
                "the package ecosystem is appliance",
                ecosystems=frozenset({_E.APPLIANCE}),
            ),
        ),
    ),
    Rule(
        _DOMAIN.OS_PACKAGE,
        (
            Case(
                "{ecosystem} package on a host",
                asset_types=frozenset({_A.HOST}),
                ecosystems=frozenset({_E.RPM, _E.DEB, _E.APK}),
            ),
        ),
    ),
    Rule(
        _DOMAIN.INSTALLED_SOFTWARE,
        (
            Case(
                "a product with no package manager on a host",
                asset_types=frozenset({_A.HOST}),
                ecosystems=frozenset({_E.PRODUCT}),
            ),
        ),
    ),
    Rule(
        _DOMAIN.APPLICATION_DEPENDENCY,
        (
            Case(
                "{ecosystem} dependency",
                ecosystems=frozenset(
                    {_E.PYPI, _E.NPM, _E.MAVEN, _E.GO, _E.CARGO, _E.RUBYGEMS}
                ),
            ),
            Case(
                "reported by an SBOM source",
                source_formats=frozenset({enums.SourceFormat.CYCLONEDX_JSON}),
            ),
        ),
    ),
    Rule(
        _DOMAIN.CONTAINER_IMAGE,
        (
            Case(
                "{ecosystem} package in a container image",
                asset_types=frozenset({_A.CONTAINER}),
                ecosystems=frozenset({_E.RPM, _E.DEB, _E.APK}),
            ),
        ),
    ),
)

DEFAULT = DomainTable(SHIPPED_DESCRIPTIONS, SHIPPED_RULES)
"""The table a run uses when no `domains.yaml` is given."""
