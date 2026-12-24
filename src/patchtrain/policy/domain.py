"""Remediation domain classifier (spec v0.2 V2-D5, ADR 0019, design 5.7).

The domain says what kind of change fixes a finding, which decides who can
make it. A table of rules runs once per finding, first match wins, and each
rule says why it matched, so a later run can explain the route. Asset-level
evidence comes first and beats package-level evidence: an `rpm` found on an
appliance is an appliance finding, because the vendor controls the supported
fix. A finding no rule places is `UNKNOWN`, which is never guessed.

The domain never changes the tier, lifecycle, queue, or SLA. Pure: nothing is
read or written here.
"""

import re
from collections.abc import Sequence
from typing import NamedTuple

from patchtrain.domain import domains
from patchtrain.domain import enums


class Inputs(NamedTuple):
    """What the classifier reads about one finding.

    Attributes:
        asset_type: The kind of asset the finding is on.
        ecosystem: The finding's package ecosystem, or None.
        cpe_rule: The name of an ownership rule that matches the asset by
            CPE, or None.
        source_format: The format of the scan that last reported the finding,
            or None if unknown.
        source_class: The scanner's own class for the result (a Trivy
            `os-pkgs` or `lang-pkgs`), or None when the source has none.
    """

    asset_type: enums.AssetType
    ecosystem: enums.PackageEcosystem | None
    cpe_rule: str | None = None
    source_format: enums.SourceFormat | None = None
    source_class: str | None = None


class Result(NamedTuple):
    """The domain of one finding and why.

    Attributes:
        domain: The remediation domain.
        evidence: The rule number and the input that matched it, for the
            decision. Never a host name.
    """

    domain: enums.RemediationDomain
    evidence: str


UNPLACED = Result(enums.RemediationDomain.UNKNOWN, "no rule places it")
CODE = Result(
    enums.RemediationDomain.APPLICATION_CODE,
    "a code scanner's result (SARIF): the fix is in the code",
)
"""Where every SARIF finding goes (spec v0.4 V4-D12). Not a table rule, so
the shipped rules keep their numbers and no `domains.yaml` moves it."""


def _matches(case: domains.Case, inputs: Inputs) -> bool:
    """Tells whether every condition of a case holds for a finding.

    Args:
        case: The case; a condition that is None is not tested.
        inputs: What the classifier reads.

    Returns:
        True when the finding meets all the conditions that are set.
    """
    return (
        (case.asset_types is None or inputs.asset_type in case.asset_types)
        and (
            case.ecosystems is None
            or (
                inputs.ecosystem is not None
                and inputs.ecosystem in case.ecosystems
            )
        )
        and (
            case.source_formats is None
            or (
                inputs.source_format is not None
                and inputs.source_format in case.source_formats
            )
        )
        and (
            case.source_classes is None
            or (
                inputs.source_class is not None
                and inputs.source_class in case.source_classes
            )
        )
        and (
            case.cpe_rule is None
            or case.cpe_rule == (inputs.cpe_rule is not None)
        )
    )


def _evidence(case: domains.Case, inputs: Inputs) -> str:
    """Writes the evidence of a matching case from its template.

    Args:
        case: The case that matched; its template was checked on load.
        inputs: What the classifier read.

    Returns:
        The template with each placeholder filled from the input it names.
    """
    return case.because.format(
        asset_type=inputs.asset_type.value,
        ecosystem=inputs.ecosystem.value if inputs.ecosystem else "",
        cpe_rule=inputs.cpe_rule or "",
        source_class=inputs.source_class or "",
        source_format=inputs.source_format.value
        if inputs.source_format
        else "",
    )


def classify(
    inputs: Inputs, table: domains.DomainTable = domains.DEFAULT
) -> Result:
    """Places a finding in a remediation domain.

    Args:
        inputs: The asset type, ecosystem, matching CPE rule and source.
        table: The domains and rules to use. The shipped table by default;
            a `domains.yaml` adds rules after the shipped ones (V2B-D10).

    Returns:
        `CODE` for a SARIF finding; else the domain of the first rule that
        matches, with its evidence (`rule N: ...`, N counting from 1), or
        `UNPLACED` (domain `UNKNOWN`) when no rule does.
    """
    if inputs.source_format == enums.SourceFormat.SARIF_JSON:
        return CODE
    for number, rule in enumerate(table.rules, start=1):
        for case in rule.cases:
            if _matches(case, inputs):
                return Result(
                    rule.domain, f"rule {number}: {_evidence(case, inputs)}"
                )
    return UNPLACED


def with_parent(result: Result, parent: str | None) -> Result:
    """Places a finding by the parent component its source names.

    Only the vendor of the parent can replace a library embedded in it, so
    the finding takes the parent's domain: `INSTALLED_SOFTWARE`. An
    `APPLIANCE` result stands, because the appliance's own product is
    already the component (spec v0.2e HI-D5, V2-D12).

    Args:
        result: The finding's domain from `classify`.
        parent: The finding's parent component, or None.

    Returns:
        `result` when there is no parent or it is `APPLIANCE`, else
        `INSTALLED_SOFTWARE` with evidence that names no value.
    """
    if parent is None or result.domain == enums.RemediationDomain.APPLIANCE:
        return result
    return Result(
        enums.RemediationDomain.INSTALLED_SOFTWARE,
        "parent: the source names the component that carries it",
    )


_CPE_SPLIT = re.compile(r"(?<!\\):")
_CPE_UNNAMED = frozenset({"", "*", "-"})


def appliance_product(cpes: Sequence[str]) -> str | None:
    """Names the appliance from its operating-system CPEs, as `vendor/product`.

    Only the `o` part counts (spec V2-D12): a scanner also lists the
    applications it finds, and one of those would otherwise name the
    appliance and merge unrelated appliances into one action.

    Args:
        cpes: The asset's CPE strings, in either the 2.2 URI form
            (`cpe:/o:vendor:product:...`) or the 2.3 form
            (`cpe:2.3:o:vendor:product:...`). A colon escaped with a
            backslash belongs to the name.

    Returns:
        `vendor/product` of the first `o` CPE whose vendor and product are
        both named (not empty, `*` or `-`), or None.
    """
    for cpe in cpes:
        fields = _CPE_SPLIT.split(cpe.strip().lower())
        if fields[:2] == ["cpe", "2.3"]:
            fields = fields[2:]  # part, vendor, product, ...
        elif len(fields) > 1 and fields[1].startswith("/"):
            fields = [fields[1][1:]] + fields[2:]
        else:
            continue
        if len(fields) < 3 or fields[0] != "o":
            continue
        vendor, product = (f.replace("\\:", ":") for f in fields[1:3])
        if vendor not in _CPE_UNNAMED and product not in _CPE_UNNAMED:
            return f"{vendor}/{product}"
    return None


def component(
    domain: enums.RemediationDomain,
    package_name: str | None,
    package_key: str,
    advisory_id: str,
    product: str | None,
    parent: str | None = None,
) -> str:
    """Says what a fix changes, for the grouping key (spec V2-D7).

    Args:
        domain: The finding's remediation domain.
        package_name: The extracted package name, or None.
        package_key: The finding's package key (`vendor/product` for
            installed software).
        advisory_id: The finding's advisory, used when nothing else names it.
        product: The appliance product from `appliance_product`, or None.
        parent: The parent component the source names, or None (spec
            v0.2e HI-D5).

    Returns:
        The appliance product for `APPLIANCE` (never the embedded component,
        so one vendor release groups its embedded findings), `vendor/product`
        for `INSTALLED_SOFTWARE`, else the package name or the advisory. An
        appliance whose product is unknown keeps the embedded component, so
        its findings are not merged into one action (open question V2-D12).
        A named parent comes next, so one vendor release of the parent is
        one action for the libraries it carries.
    """
    if domain == enums.RemediationDomain.APPLIANCE and product:
        return product
    if parent:
        return parent
    if domain == enums.RemediationDomain.INSTALLED_SOFTWARE:
        return package_key
    return package_name or advisory_id
