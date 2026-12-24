"""CISA Known Exploited Vulnerabilities catalog.

`parse` is a pure function from bytes to a typed result. The JSON is treated
as untrusted: a strict model checks the fields we rely on and ignores the
rest, so new upstream fields do not break us.
"""

import dataclasses

import pydantic

from patchtrain.domain import identity
from patchtrain.feeds import errors

URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
MAX_BYTES = 20 * 1024 * 1024


class _Entry(pydantic.BaseModel):
    """One catalog entry. Only `cveID` is used."""

    model_config = pydantic.ConfigDict(
        strict=True, extra="ignore", populate_by_name=True
    )

    cve_id: str = pydantic.Field(alias="cveID", pattern=identity.CVE_ID.pattern)


class _Catalog(pydantic.BaseModel):
    """The catalog envelope."""

    model_config = pydantic.ConfigDict(
        strict=True, extra="ignore", populate_by_name=True
    )

    catalog_version: str = pydantic.Field(alias="catalogVersion", min_length=1)
    date_released: str = pydantic.Field(alias="dateReleased", min_length=1)
    count: int = pydantic.Field(ge=0)
    vulnerabilities: list[_Entry]


@dataclasses.dataclass(frozen=True)
class KevCatalog:
    """The parts of the catalog the engine needs.

    Attributes:
        catalog_version: CISA's version string.
        date_released: CISA's release timestamp, as published.
        cve_ids: Every CVE in the catalog.
    """

    catalog_version: str
    date_released: str
    cve_ids: frozenset[str]


def parse(data: bytes) -> KevCatalog:
    """Parses and validates a KEV catalog.

    Args:
        data: The JSON document.

    Returns:
        The validated catalog.

    Raises:
        FeedFormatError: The document is invalid, or its `count` does not
            match the number of entries.
    """
    try:
        catalog = _Catalog.model_validate_json(data)
    except pydantic.ValidationError as error:
        raise errors.FeedFormatError(
            f"KEV catalog failed validation ({error.error_count()} problems)"
        ) from error
    if catalog.count != len(catalog.vulnerabilities):
        raise errors.FeedFormatError(
            "KEV catalog count does not match its entries"
        )
    return KevCatalog(
        catalog_version=catalog.catalog_version,
        date_released=catalog.date_released,
        cve_ids=frozenset(e.cve_id for e in catalog.vulnerabilities),
    )
