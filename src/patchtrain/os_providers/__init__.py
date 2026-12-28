"""OS provider registry."""

from __future__ import annotations

from patchtrain.os_providers import alpine as _alpine_mod
from patchtrain.os_providers import amazon as _amazon_mod
from patchtrain.os_providers import debian as _debian_mod
from patchtrain.os_providers import redhat as _redhat_mod
from patchtrain.os_providers import ubuntu as _ubuntu_mod
from patchtrain.os_providers.base import FeedSpec, OSProvider

PROVIDERS: tuple[OSProvider, ...] = (
    _redhat_mod.PROVIDER,
    _amazon_mod.PROVIDER,
    _debian_mod.PROVIDER,
    _alpine_mod.PROVIDER,
    _ubuntu_mod.PROVIDER,
)

PROVIDERS_BY_ID: dict[str, OSProvider] = {p.os_id: p for p in PROVIDERS}


def get_provider(os_id: str) -> OSProvider:
    """Returns the provider for *os_id*, or raises ``KeyError``."""
    return PROVIDERS_BY_ID[os_id]


__all__ = [
    "PROVIDERS",
    "PROVIDERS_BY_ID",
    "FeedSpec",
    "OSProvider",
    "get_provider",
]
