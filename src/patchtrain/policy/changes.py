"""What counts as one change, at report time (V2-D24 (b)).

An action (V2-D7) is one stored `remediation_key`. Some sets of actions are
one change for the person who makes it: the binaries of one source package,
a kernel family, or every dependency of one image (one rebuild). The stored
key is not changed; `actions` counts changes beside actions from these
rules:

- `os_package`: the source package when the scanner gave it, else the
  binary, with the kernel family (`kernel`, `kernel-*`) as one; per owner
  and fix.
- `container_image`: one rebuild per owner and image name.
- `application_dependency`: one bump per owner, repository and package.
- every other domain, and keys stored before v0.2a: as the action.

Pure functions: no store, file, clock or network access.
"""

from typing import NamedTuple

from patchtrain.domain import enums

_D = enums.RemediationDomain
_KERNEL = "kernel"


class Decided(NamedTuple):
    """What the change rules read about one stored decision.

    Attributes:
        finding_id: The finding.
        asset_id: Its asset.
        domain: The decision's remediation domain.
        remediation_key: The stored key.
        own_action: True when the finding counts as its own action (no
            known fix in a domain of `OWN_ACTION_DOMAINS`).
        package: The finding's package name, or None.
        source: The source package the scanner named, or None.
        application: The application name the decision was made with (an
            image without its tag, or a repository), or None.
    """

    finding_id: str
    asset_id: str
    domain: str
    remediation_key: str
    own_action: bool
    package: str | None
    source: str | None
    application: str | None


def _family(package: str) -> str:
    """The name a binary package is changed under.

    Args:
        package: A binary or source package name, lower case.

    Returns:
        `kernel` for the kernel family, else the name.
    """
    return _KERNEL if package.startswith(_KERNEL + "-") else package


def change_key(decided: Decided) -> tuple[str, ...]:
    """The change a decision belongs to.

    Args:
        decided: The decision's facts.

    Returns:
        A key that is equal for decisions that are one change. It never
        leaves the report: only counts and finding IDs do.
    """
    parts = decided.remediation_key.split(":")
    if decided.own_action:
        return ("finding", decided.finding_id)
    if len(parts) != 4:
        return ("action", decided.remediation_key)
    owner, _, component, fix = parts
    domain = decided.domain
    where = decided.application or decided.asset_id
    if domain == _D.OS_PACKAGE.value:
        name = (decided.source or decided.package or component).lower()
        return (owner, domain, _family(name), fix)
    if domain == _D.CONTAINER_IMAGE.value:
        return (owner, domain, where)
    if domain == _D.APPLICATION_DEPENDENCY.value:
        return (owner, domain, where, component)
    return ("action", decided.remediation_key)


def group(decisions: list[Decided]) -> list[list[str]]:
    """Groups decisions into changes.

    Args:
        decisions: The decisions of one queue and domain.

    Returns:
        The finding IDs of each change, each list sorted, and the lists in
        the order of their first finding ID.
    """
    found: dict[tuple[str, ...], list[str]] = {}
    for decided in decisions:
        found.setdefault(change_key(decided), []).append(decided.finding_id)
    return sorted((sorted(ids) for ids in found.values()), key=lambda i: i[0])
