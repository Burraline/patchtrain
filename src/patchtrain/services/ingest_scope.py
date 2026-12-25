"""What a scan file given to `ingest --scope` may be about (OS-D28).

A scope entry is typed: `host:NAME`, `cidr:NETWORK`, `image:REPOSITORY` or
`repo:ID`. An asset is in scope when its ID matches one entry, and the ID
alone decides: the ID is what the scan's findings are stored under and
what an absent finding closes on, so a name or address the file gives
beside it never widens the scope.

- `host:NAME` matches an asset `fqdn:NAME` or `host:NAME`. `host:*.SUFFIX`
  matches an `fqdn:` asset whose name ends in `.SUFFIX`, not `SUFFIX`
  itself. Names compare without case.
- `cidr:NETWORK` matches an asset `ip:ADDRESS` inside the network.
- `image:REPOSITORY` matches an asset `image:REPOSITORY:TAG`, any tag or
  digest.
- `repo:ID` matches an asset `repo:ID`, without case.

An asset named by a cloud instance or agent ID (`cloud:`, `agent:`) or a
filesystem path (`fs:`) matches no entry.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import re
from collections.abc import Iterable, Sequence
from typing import Final

from patchtrain.domain import identity

KINDS: Final = ("host", "cidr", "image", "repo")
"""The scope entry types, as typed before the colon."""

_LABEL: Final = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_NAME: Final = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
_SUFFIX: Final = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
_MAX_NAME: Final = 253


@dataclasses.dataclass(frozen=True)
class Scope:
    """The entries of `--scope`, ready to match asset IDs.

    Attributes:
        hosts: Exact host names, lower-cased.
        suffixes: Domain suffixes from `host:*.SUFFIX`, with the dot,
            lower-cased.
        networks: The `cidr:` networks.
        images: Image repositories, lower-cased.
        repos: Repository IDs, lower-cased.
    """

    hosts: frozenset[str] = frozenset()
    suffixes: tuple[str, ...] = ()
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    images: frozenset[str] = frozenset()
    repos: frozenset[str] = frozenset()

    def allows(self, asset_id: str) -> bool:
        """Says whether an asset is in scope, by its ID.

        Args:
            asset_id: A stored or parsed asset ID, such as `fqdn:a.b.c`.

        Returns:
            True when one entry matches the ID.
        """
        kind, _, value = asset_id.partition(":")
        if kind in ("fqdn", "host"):
            name = value.lower()
            return name in self.hosts or (
                kind == "fqdn" and name.endswith(self.suffixes)
            )
        if kind == "ip":
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                return False
            return any(address in network for network in self.networks)
        if kind == "image":
            return value.rpartition(":")[0] in self.images
        if kind == "repo":
            return value.lower() in self.repos
        return False

    def outside(self, asset_ids: Iterable[str]) -> int:
        """Counts the assets that are not in scope.

        Args:
            asset_ids: The IDs of the assets a file names.

        Returns:
            How many of them no entry matches.
        """
        return sum(
            1 for asset_id in set(asset_ids) if not self.allows(asset_id)
        )


def parse(values: Sequence[str]) -> Scope | None:
    """Reads the values of `--scope`.

    Args:
        values: Each `--scope` value as typed.

    Returns:
        The scope, or None when no value was given.

    Raises:
        ValueError: A value has no known type or a malformed name, network,
            image or repository. The message names the type, never the
            value.
    """
    if not values:
        return None
    hosts: set[str] = set()
    suffixes: list[str] = []
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    images: set[str] = set()
    repos: set[str] = set()
    for value in values:
        kind, sep, text = value.strip().partition(":")
        kind = kind.lower()
        if not sep or kind not in KINDS or not text:
            raise ValueError(
                "each value is host:NAME, cidr:NETWORK, image:REPOSITORY or"
                " repo:ID"
            )
        if kind == "host":
            name, wildcard = _host(text)
            if wildcard:
                suffixes.append("." + name)
            else:
                hosts.add(name)
        elif kind == "cidr":
            networks.append(_network(text))
        elif kind == "image":
            images.add(_image(text))
        else:
            repos.add(_repo(text))
    return Scope(
        frozenset(hosts),
        tuple(suffixes),
        tuple(networks),
        frozenset(images),
        frozenset(repos),
    )


def _host(text: str) -> tuple[str, bool]:
    """Reads the NAME of `host:NAME`.

    Args:
        text: What follows `host:`.

    Returns:
        The name, lower-cased and without `*.`, and whether it had `*.`.

    Raises:
        ValueError: The name is not a host name, or after `*.` not a name
            of at least two labels.
    """
    name = text.lower().rstrip(".")
    wildcard = name.startswith("*.")
    if wildcard:
        name = name[2:]
    pattern = _SUFFIX if wildcard else _HOST_NAME
    if len(name) > _MAX_NAME or pattern.fullmatch(name) is None:
        raise ValueError(
            "a host: value is a host name, or *. and a domain of at least two"
            " labels"
        )
    return name, wildcard


def _network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Reads the NETWORK of `cidr:NETWORK`.

    Args:
        text: What follows `cidr:`.

    Returns:
        The network.

    Raises:
        ValueError: The text is not a network with a prefix length, or has
            host bits set.
    """
    if "/" not in text:
        raise ValueError("a cidr: value is a network with a prefix length")
    try:
        return ipaddress.ip_network(text, strict=True)
    except ValueError as error:
        raise ValueError(
            "a cidr: value is a network with a prefix length and no host bits"
        ) from error


def _image(text: str) -> str:
    """Reads the REPOSITORY of `image:REPOSITORY`.

    Args:
        text: What follows `image:`.

    Returns:
        The repository, lower-cased, as image asset IDs name it.

    Raises:
        ValueError: The text has a tag or digest, or is not an image name.
    """
    name = text.lower()
    if "@" in name or ":" in name.rsplit("/", 1)[-1]:
        raise ValueError(
            "an image: value is a repository with no tag or digest; every tag"
            " of it is in scope"
        )
    try:
        found = identity.image_identity(name)
    except ValueError as error:
        raise ValueError("an image: value is not a valid image name") from error
    return str(found.cluster)


def _repo(text: str) -> str:
    """Reads the ID of `repo:ID`.

    Args:
        text: What follows `repo:`.

    Returns:
        The ID as repository asset IDs name it, after `repo:`.

    Raises:
        ValueError: The text is not a repository URL or full path.
    """
    try:
        found = identity.repository_identity(text)
    except ValueError as error:
        raise ValueError(
            "a repo: value is a repository URL or full path"
        ) from error
    return found.asset_id.removeprefix("repo:")
