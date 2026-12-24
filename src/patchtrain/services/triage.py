"""Triage use cases."""

from patchtrain.domain import enums
from patchtrain.policy import priority


def what_if_priority(
    kev: bool,
    epss: float | None,
    cvss: float | None,
    exposure: enums.Exposure,
    environment: enums.Environment,
) -> priority.Classification:
    """Classifies one hypothetical finding.

    Args:
        kev: True if the CVE is in CISA KEV.
        epss: EPSS score from 0 to 1, or None.
        cvss: CVSS base score, or None.
        exposure: Asset exposure.
        environment: Asset environment.

    Returns:
        The priority tier and the rule that produced it.
    """
    return priority.classify(
        priority.Context(kev, epss, cvss, exposure, environment)
    )
