"""Stable identifiers for assets and findings (design sections 4.1, 4.2)."""

import dataclasses
import enum
import ipaddress
import re
import unicodedata
import uuid

from patchtrain.domain import enums

# Fixed namespace so finding IDs are the same on every machine and run.
FINDING_NAMESPACE = uuid.UUID("6f1b6d8e-3c0a-5d6e-9a52-7a4e5d1c9b10")

_IPV4_SUBNET_BITS = 24

# The one definition of a CVE ID (group 1 is the year). Feeds and parsers
# use it so a file path, a feed row, and a scan all mean the same thing.
# ASCII digits only (`\d` would take any Unicode digit). Python callers use
# `fullmatch`, since `$` alone lets a trailing newline through; the anchors
# are for pydantic, whose engine reads `$` as the end of the text.
CVE_ID = re.compile(r"^CVE-([0-9]{4})-[0-9]{4,}$")


@dataclasses.dataclass(frozen=True)
class HostIdentity:
    """The resolved identifier of a host and how far to trust it."""

    asset_id: str
    confidence: enums.IdentityConfidence


def _clean(value: str | None) -> str | None:
    """Returns the stripped value, or None if missing or blank."""
    if value is None:
        return None
    value = value.strip()
    return value or None


def _parse_ip(
    value: str | None,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Returns the parsed address, or None if absent or not an address."""
    value = _clean(value)
    if value is None:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


# --- cloud instances and scanner asset IDs (ID-D2, ID-D7) -----

AWS_INSTANCE = re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")
AWS_ACCOUNT = re.compile(r"[0-9]{12}")
AWS_REGION = re.compile(r"[a-z]{2}(?:-[a-z]{1,16}){1,3}-[0-9]{1,2}")
AGENT_SOURCE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
AGENT_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
_MAX_CLOUD_PART = 32
CLOUD_PREFIX = "cloud:"
AGENT_PREFIX = "agent:"
RANK_SCOPED = 6
"""`rank` of a cloud ID with its account and region."""
RANK_UNSCOPED = 5
"""`rank` of a cloud ID without them (ID-D8)."""


class IdentityKind(str, enum.Enum):
    """One kind of identity an asset can be known by (ID-D3).

    `CLOUD`, `AGENT` and `FQDN` are strong: one is enough to say two rows
    name the same host (ID-D4). `INSTANCE` (an instance ID without its
    account and region) matches only when the match is unique (ID-D8).
    `HOSTNAME` and `IP` never match on their own.
    """

    CLOUD = "cloud"
    INSTANCE = "instance"
    AGENT = "agent"
    FQDN = "fqdn"
    HOSTNAME = "hostname"
    IP = "ip"


_SHARED_SUFFIXES = (".compute.internal", ".ec2.internal", ".localdomain")
_SHARED_NAMES = frozenset({"localhost", "localhost.localdomain"})


def is_shared_name(fqdn: str) -> bool:
    """Says whether an FQDN is unique only inside one network.

    AWS private DNS names (`*.compute.internal`, `*.ec2.internal`) repeat
    across VPCs and accounts, and `localhost` and `*.localdomain` across
    any hosts, so such a name never matches or merges on its own (spec
    v0.2d ID-D4, amended by the owner on 2026-12-12).

    Args:
        fqdn: A lowercase FQDN without a trailing dot.

    Returns:
        True for those names.
    """
    return fqdn in _SHARED_NAMES or fqdn.endswith(_SHARED_SUFFIXES)


STRONG_KINDS = frozenset(
    {IdentityKind.CLOUD, IdentityKind.AGENT, IdentityKind.FQDN}
)


def _part(value: str | None, pattern: re.Pattern[str], what: str) -> str:
    """Checks one part of a cloud or agent ID, read case-insensitively.

    Args:
        value: The cell, or None.
        pattern: Its full pattern.
        what: Its name, for the message.

    Returns:
        The part, stripped and lowercase.

    Raises:
        ValueError: The part is missing, too long, or fails the pattern.
            The message never repeats the value.
    """
    cleaned = (_clean(value) or "").lower()
    if len(cleaned) > 128 or not pattern.fullmatch(cleaned):
        raise ValueError(f"unusable {what}")
    return cleaned


def aws_instance(
    instance_id: str, account: str | None, region: str | None
) -> str:
    """Builds the cloud part of an EC2 asset ID (ID-D2, ID-D8).

    Args:
        instance_id: The EC2 instance ID (`i-` and 8 or 17 hex digits).
        account: The 12-digit AWS account ID, or None.
        region: The AWS region, such as `ap-southeast-2`, or None.

    Returns:
        `aws:<account>:<region>:<instance>` when both the account and the
        region are given, else `aws:<instance>` (unscoped).

    Raises:
        ValueError: A part fails its pattern, or only one of the account
            and the region is given. The message never repeats a value.
    """
    instance = _part(instance_id, AWS_INSTANCE, "instance ID")
    if _clean(account) is None and _clean(region) is None:
        return f"aws:{instance}"
    if _clean(account) is None or _clean(region) is None:
        raise ValueError("give both the account ID and the region, or neither")
    scope = _part(account, AWS_ACCOUNT, "account ID")
    where = _part(region, AWS_REGION, "region")
    if len(where) > _MAX_CLOUD_PART:
        raise ValueError("unusable region")
    return f"aws:{scope}:{where}:{instance}"


def agent(source: str, agent_id: str) -> str:
    """Builds the agent part of a scanner asset ID (ID-D7).

    Args:
        source: The source name the mapping gives, such as `plerion`.
        agent_id: The source's own ID for the asset.

    Returns:
        `<source>:<id>`, both lowercase.

    Raises:
        ValueError: A part fails its pattern. The message never repeats a
            value.
    """
    name = _part(source, AGENT_SOURCE, "agent source")
    return f"{name}:{_part(agent_id, AGENT_ID, "agent ID")}"


def is_scoped(cloud: str) -> bool:
    """Says whether a cloud part carries its account and region.

    Args:
        cloud: The part after `cloud:`, as `aws_instance` builds it.

    Returns:
        True for `aws:<account>:<region>:<instance>`.
    """
    return cloud.count(":") == 3


def instance_of(cloud: str) -> str:
    """Returns the provider and instance ID of a cloud part.

    Args:
        cloud: The part after `cloud:`.

    Returns:
        `aws:<instance>`, the same for a scoped and an unscoped ID.
    """
    parts = cloud.split(":")
    return f"{parts[0]}:{parts[-1]}"


def rank(asset_id: str) -> int:
    """How strongly an asset ID names its host (ID-D2, ID-D4).

    Args:
        asset_id: A stored asset ID.

    Returns:
        6 for a scoped cloud ID, 5 for an unscoped one, 4 for an agent ID,
        3 for an FQDN, 2 for a host name in a subnet, 1 for an IP, and 0
        for anything else (an image, a repository), which never merges.
    """
    if asset_id.startswith(CLOUD_PREFIX):
        return (
            RANK_SCOPED
            if is_scoped(asset_id.removeprefix(CLOUD_PREFIX))
            else RANK_UNSCOPED
        )
    for prefix, value in (("agent:", 4), ("fqdn:", 3), ("host:", 2)):
        if asset_id.startswith(prefix):
            return value
    return 1 if asset_id.startswith("ip:") else 0


def identities(
    asset_id: str,
    *,
    fqdn: str | None = None,
    hostname: str | None = None,
    ip_address: str | None = None,
) -> tuple[tuple[IdentityKind, str], ...]:
    """Lists every identity a scan gives for one host (ID-D3).

    Args:
        asset_id: The asset ID `resolve_asset_identity` chose.
        fqdn: The FQDN, or None.
        hostname: The short host name, or None.
        ip_address: The address, or None.

    Returns:
        (kind, value) pairs, values lowercase, without repeats. The cloud
        or agent identity comes from the asset ID itself.
    """
    found: list[tuple[IdentityKind, str]] = []
    if asset_id.startswith(CLOUD_PREFIX):
        cloud = asset_id.removeprefix(CLOUD_PREFIX)
        if is_scoped(cloud):
            found.append((IdentityKind.CLOUD, cloud))
        found.append((IdentityKind.INSTANCE, instance_of(cloud)))
    elif asset_id.startswith(AGENT_PREFIX):
        found.append((IdentityKind.AGENT, asset_id.removeprefix(AGENT_PREFIX)))
    name = _clean(fqdn)
    if name:
        name = name.lower().rstrip(".")
        shared = is_shared_name(name)
        found.append(
            (IdentityKind.HOSTNAME if shared else IdentityKind.FQDN, name)
        )
    short = _clean(hostname)
    if short:
        found.append((IdentityKind.HOSTNAME, short.lower()))
    address = _parse_ip(ip_address)
    if address is not None:
        found.append((IdentityKind.IP, str(address)))
    return tuple(dict.fromkeys(found))


def display_name(
    asset_id: str,
    *,
    fqdn: str | None = None,
    hostname: str | None = None,
    ip_address: str | None = None,
) -> str:
    """The name people see for an asset (ID-D6). Never a made-up name.

    Args:
        asset_id: The asset ID.
        fqdn: The asset's FQDN, or None.
        hostname: Its short host name, or None.
        ip_address: Its address, or None.

    Returns:
        The FQDN, else the short host name, else the instance ID, else the
        scanner's asset ID, else the IP, else the asset ID itself.
    """
    for value in (fqdn, hostname):
        if _clean(value):
            return str(_clean(value))
    if asset_id.startswith(CLOUD_PREFIX):
        return asset_id.rsplit(":", 1)[-1]
    if asset_id.startswith(AGENT_PREFIX):
        return asset_id.rsplit(":", 1)[-1]
    return _clean(ip_address) or asset_id


def resolve_asset_identity(
    *,
    agent_id: str | None = None,
    fqdn: str | None = None,
    hostname: str | None = None,
    ip_address: str | None = None,
    cloud: str | None = None,
) -> HostIdentity:
    """Resolves a host to a stable asset ID.

    The first rule that applies wins: cloud instance, agent ID, FQDN,
    hostname plus IPv4 /24, then IP address (ID-D2). IPv6
    addresses skip the hostname rule.

    Args:
        agent_id: Scanner agent ID: a bare ID (`agent:<id>`, as before), or
            `<source>:<id>` from `agent`.
        fqdn: Fully qualified domain name.
        hostname: Short host name.
        ip_address: IPv4 or IPv6 address.
        cloud: A cloud instance from `aws_instance`, or None.

    Returns:
        The asset ID and its confidence.

    Raises:
        ValueError: If none of the inputs identifies the host.
    """
    if cloud:
        return HostIdentity(
            f"{CLOUD_PREFIX}{cloud}", enums.IdentityConfidence.HIGH
        )
    agent_text = _clean(agent_id)
    if agent_text:
        return HostIdentity(
            f"{AGENT_PREFIX}{agent_text}", enums.IdentityConfidence.HIGH
        )

    name = _clean(fqdn)
    if name:
        canonical = name.lower().rstrip(".")
        return HostIdentity(f"fqdn:{canonical}", enums.IdentityConfidence.HIGH)

    address = _parse_ip(ip_address)
    short = _clean(hostname)
    if short and isinstance(address, ipaddress.IPv4Address):
        subnet = ipaddress.ip_network(
            f"{address}/{_IPV4_SUBNET_BITS}", strict=False
        )
        return HostIdentity(
            f"host:{short.lower()}@{subnet}", enums.IdentityConfidence.MEDIUM
        )

    if address is not None:
        return HostIdentity(f"ip:{address}", enums.IdentityConfidence.LOW)
    raise ValueError("host has no usable identifier")


_PYPI_SEPARATORS = re.compile(r"[-_.]+")


def pypi_name(name: str) -> str:
    """Normalises a PyPI project name (PEP 503; owner, 2026-12-13).

    PyPI treats `-`, `_` and `.` alike and ignores case, and scanners write
    a name either way (Trivy as the requirements file has it, `Werkzeug`;
    Grype and OSV-Scanner in lower case). Every PyPI finding is keyed by
    this form, so one package is one finding whichever scanner found it.

    Args:
        name: A PyPI project name as some source wrote it.

    Returns:
        The name in lower case with each run of `-`, `_` and `.` as one `-`.
    """
    return _PYPI_SEPARATORS.sub("-", name).lower()


def finding_id(
    asset_id: str,
    advisory_id: str,
    package_key: str,
    arch: str = "",
    package_slot: str = "",
) -> uuid.UUID:
    """Returns the deterministic ID of a finding's natural key.

    A UUIDv5, so the same key always gives the same ID and re-ingesting a
    scan updates findings instead of duplicating them. It is still a
    surrogate: it is not a column of the key.

    Args:
        asset_id: The asset's ID.
        advisory_id: The CVE or scanner advisory ID.
        package_key: The package's identity key (`records.FindingRecord`).
        arch: The package architecture, or empty.
        package_slot: The kernel stream for a package with several installs,
            or empty.

    Returns:
        The finding's UUIDv5.
    """
    # NUL cannot appear in the parts, so it separates them unambiguously.
    key = "\x00".join((asset_id, advisory_id, package_key, arch, package_slot))
    return uuid.uuid5(FINDING_NAMESPACE, key)


def decision_id(run_id: str, finding: uuid.UUID) -> str:
    """Returns the deterministic ID of one finding's decision in one run."""
    return str(
        uuid.uuid5(FINDING_NAMESPACE, f"decision\x00{run_id}\x00{finding}")
    )


# --- scanned artifacts: images, repositories, filesystems (V2B-D2) ----

MAX_ARTIFACT_NAME = 256
_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
_TAG = re.compile(r"[a-z0-9_][a-z0-9_.-]{0,127}")
LATEST = "latest"
# A path that names one place whatever folder Trivy ran in: POSIX `/...`, a
# Windows drive `C:\...` or `C:/...`, or a UNC share `\\host\...`.
_ABSOLUTE_PATH = re.compile(r"/|[A-Za-z]:[\\/]|\\\\")
_URL_AUTHORITY_END = re.compile(r"[/?#]")
_URL_QUERY_OR_FRAGMENT = re.compile(r"[?#]")
# A host with an optional numeric port: `host`, `host:8443`, `[::1]:8443`.
_URL_HOST = re.compile(r"(\[[^\]/@]*\]|[^:\[\]/@]+)(:[0-9]*)?")
# `user@host:path`, the form git uses for SSH remotes.
_SCP_REMOTE = re.compile(r"[^/\\:@]+@[^/\\:@]+:")
RELATIVE_PATH_ERROR = (
    "it is a relative path (such as `.`), which names a different folder"
    " depending on where Trivy ran, so two folders could become one asset;"
    " re-run Trivy with the folder's full path, from inside the folder:"
    ' trivy fs --format json --output report.json "$PWD"'
)
"""Why a relative `ArtifactName` is refused. Never echoes it."""


@dataclasses.dataclass(frozen=True)
class ArtifactIdentity:
    """The identity of a scanned image, repository or filesystem.

    Attributes:
        asset_id: `image:NAME:TAG`, `repo:NAME` or `fs:PATH`.
        asset_type: `container` for an image; `repo` for a repository or a
            filesystem path.
        cluster: The image name without its tag, so one exception or
            ownership rule by application name covers every tag; the
            repository name; None for a filesystem.
        tag: The tag as stored (`latest` for none, `@` plus 12 hex digits of
            the digest for a reference by digest only), or None.
        digest: The `sha256:` digest the reference names, or None.
        spelling: A repository's name as typed, with its case and without
            credentials (V4-D52); None for anything else.
    """

    asset_id: str
    asset_type: enums.AssetType
    cluster: str | None
    tag: str | None = None
    digest: str | None = None
    spelling: str | None = None


def _artifact_text(value: str) -> str:
    """Checks the text of a scanned artifact's name.

    Args:
        value: The name as the report gives it.

    Returns:
        The stripped text.

    Raises:
        ValueError: It is empty, too long, or holds a control, format or
            white-space character other than a plain space inside the name.
    """
    text = value.strip()
    if not text or len(text) > MAX_ARTIFACT_NAME:
        raise ValueError(
            f"the artifact name must be 1 to {MAX_ARTIFACT_NAME} characters"
        )
    if any(
        not ch.isprintable() or ch.isspace() or unicodedata.category(ch) == "Cf"
        for ch in text
    ):
        raise ValueError("the artifact name has an unusable character")
    return text


_IMAGE_PATH = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")
"""One path component of an image name (OCI distribution reference)."""
_IMAGE_REGISTRY = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*"
    r"(?::[0-9]{1,5})?"
)
"""A registry host with an optional port (OCI distribution reference)."""


def _valid_image_name(name: str) -> bool:
    """Checks a lower-cased image name against the OCI reference grammar.

    The first component is a registry when it has a `.` or a `:`, or is
    `localhost`, as the Docker client reads it.

    Args:
        name: The name, without tag or digest.

    Returns:
        True when every path component, and the registry if any, is valid.
    """
    parts = name.split("/")
    first = parts[0]
    if len(parts) > 1 and (
        "." in first or ":" in first or first == "localhost"
    ):
        if _IMAGE_REGISTRY.fullmatch(first) is None:
            return False
        parts = parts[1:]
    return all(_IMAGE_PATH.fullmatch(part) for part in parts)


def image_identity(reference: str) -> ArtifactIdentity:
    """Builds the identity of a container image from its reference.

    The name identifies the image and the tag separates its releases (owner
    answer 2026-11-28, V2B-D2): one tagged release can be vulnerable and
    another not. A reference with no tag is `latest`, as registries read it,
    and one by digest only is told apart by the first 12 hex digits of the
    digest (`@0123456789ab`), because a digest names exactly one build.

    Args:
        reference: The image reference, such as `registry:5000/team/app:1.4.2`,
            `team/app`, or `team/app@sha256:...`.

    Returns:
        The identity; the name is lower-cased.

    Raises:
        ValueError: The reference is empty, too long, or has an unusable
            character, or its name (OCI reference grammar), tag or digest is
            malformed. The message never repeats the reference.
    """
    text = _artifact_text(reference).lower()
    digest = None
    if "@" in text:
        text, _, tail = text.partition("@")
        found = _DIGEST.fullmatch(tail)
        if found is None or not text:
            raise ValueError("the image digest is not sha256:<64 hex digits>")
        digest = tail
    tag = None
    name = text
    last = text.rsplit("/", 1)[-1]
    if ":" in last:
        name, _, tag = text.rpartition(":")
        if not name or _TAG.fullmatch(tag) is None:
            raise ValueError("the image tag is not valid")
    if not name or not _valid_image_name(name):
        raise ValueError("the image name is not valid")
    if tag is None:
        tag = f"@{digest[7:19]}" if digest else LATEST
    return ArtifactIdentity(
        f"image:{name}:{tag}", enums.AssetType.CONTAINER, name, tag, digest
    )


def clean_repository_url(url: str) -> str:
    """Removes what could hold a secret from a repository URL.

    A token can sit in the user part (`https://user:token@host/...`), the
    query (`?token=...`) or the fragment, so none of them becomes part of an
    asset ID (query and fragment, owner 2026-12-08). A password
    holding an unencoded `/` (`https://user:p/ss@host/x`) would end the host
    part early and leave `user:p` as the host, so a host part that is not a
    host and a numeric port is refused.

    Args:
        url: A URL with a `scheme://` part.

    Returns:
        The scheme, host (with any port) and path, unchanged in case.

    Raises:
        ValueError: The URL has no host, or its port is not a number.
    """
    scheme, sep, rest = url.partition("://")
    end = _URL_AUTHORITY_END.search(rest)
    authority = rest[: end.start()] if end else rest
    path = rest[end.start() :] if end else ""
    host = authority.rpartition("@")[2]
    if not host:
        raise ValueError("the repository URL has no host")
    if _URL_HOST.fullmatch(host) is None:
        raise ValueError(
            "the repository URL's host part is not a host with an optional"
            " numeric port (is there an unencoded `/` in a password?)"
        )
    path = _URL_QUERY_OR_FRAGMENT.split(path, maxsplit=1)[0]
    return f"{scheme}{sep}{host}{path}"


def repository_identity(name: str) -> ArtifactIdentity:
    """Builds the identity of a scanned repository from its name or URL.

    Args:
        name: The repository's `ArtifactName`: its URL for `trivy repo`, or
            the path as typed for `trivy fs` on a git work tree.

    Returns:
        `repo:NAME` (lower-cased), with the name as the cluster. A user
        name and password, a query and a fragment in a URL are left out,
        so a token never becomes part of an asset ID.

    Raises:
        ValueError: The name is empty, too long, or has an unusable
            character; it is a URL with no host; or it is a relative path,
           which would make every folder scanned as `.` one
            asset.
    """
    text = _artifact_text(name)
    if "://" in text:
        text = clean_repository_url(text)
    elif not (_ABSOLUTE_PATH.match(text) or _SCP_REMOTE.match(text)):
        raise ValueError(RELATIVE_PATH_ERROR)
    lowered = text.lower()
    return ArtifactIdentity(
        f"repo:{lowered}",
        enums.AssetType.REPO,
        lowered,
        spelling=text,
    )


_SOURCE_LIMIT = 200


def source_repository_identity(label: str) -> ArtifactIdentity | None:
    """Reads an image's source label as a repository (V4-D54).

    The label is untrusted text. Only an `https://` URL with a host and a
    path of at least two parts is used; a trailing `.git` and `/` are
    dropped, then the repository is named as `trivy repo` names it
    (credentials, query and fragment left out, lower-cased).

    Args:
        label: The value of `org.opencontainers.image.source`.

    Returns:
        The repository's identity, or None when the label is not usable.
    """
    if (
        not isinstance(label, str)
        or not 1 <= len(label) <= _SOURCE_LIMIT
        or not label.isascii()
        or not label.isprintable()
        or not label.startswith("https://")
    ):
        return None
    try:
        clean = clean_repository_url(label)
    except ValueError:
        return None
    clean = clean.rstrip("/").removesuffix(".git").rstrip("/")
    path = clean.partition("://")[2].partition("/")[2]
    if len([part for part in path.split("/") if part]) < 2:
        return None
    try:
        return repository_identity(clean)
    except ValueError:
        return None


def is_relative_path(name: str) -> bool:
    """Says whether an artifact name is a relative path, such as `.`.

    Args:
        name: The name as a report gives it.

    Returns:
        False for a URL, a full path (POSIX, a Windows drive or a UNC share)
        and a `user@host:path` remote; True for anything else.
    """
    text = name.strip()
    return not ("://" in text or is_full_path(text) or _SCP_REMOTE.match(text))


def is_full_path(name: str) -> bool:
    """Says whether a name is a full path, one place wherever Trivy ran.

    Args:
        name: The name or path.

    Returns:
        True for a POSIX `/...` path, a Windows drive `C:\\...` or
        `C:/...`, or a UNC share `\\\\host\\...`.
    """
    return _ABSOLUTE_PATH.match(name.strip()) is not None


def filesystem_identity(path: str) -> ArtifactIdentity:
    """Builds the identity of a scanned filesystem path.

    Args:
        path: The scan's `ArtifactName`, a path. Case is kept: paths are
            case-sensitive.

    Returns:
        `fs:PATH`, with no cluster.

    Raises:
        ValueError: The path is empty, too long, has an unusable
            character, or is relative.
    """
    text = _artifact_text(path)
    if not _ABSOLUTE_PATH.match(text):
        raise ValueError(RELATIVE_PATH_ERROR)
    return ArtifactIdentity(f"fs:{text}", enums.AssetType.REPO, None)
