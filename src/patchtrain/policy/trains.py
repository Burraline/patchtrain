"""Release trains: artifacts that share one version (V4-D8 (a)).

Moving one artifact of a train alone, such as `spring-web` to 7.0.9 while
`spring-core` stays on 5.3, does not build. A train's package targets on
one asset are raised to one common version. Version
management by a BOM or a parent is read from the dependency graph
(V4-D10), not from this list. Pure data and one look-up.
"""

import re
from collections.abc import Mapping
from typing import Final

from patchtrain.domain import enums

_E = enums.PackageEcosystem

RELEASE_TRAINS: Final = {
    (_E.MAVEN, "org.springframework"): (
        "Spring Framework: every artifact is released with one version,"
        " https://github.com/spring-projects/spring-framework/blob/main/"
        "framework-bom/framework-bom.gradle"
    ),
    (_E.MAVEN, "org.springframework.security"): (
        "Spring Security: every artifact is released with one version,"
        " https://github.com/spring-projects/spring-security/blob/main/"
        "bom/spring-security-bom.gradle"
    ),
    (_E.MAVEN, "org.springframework.boot"): (
        "Spring Boot: every artifact is released with one version,"
        " https://github.com/spring-projects/spring-boot/tree/main/"
        "platform/spring-boot-dependencies"
    ),
    (_E.MAVEN, "io.netty"): (
        "Netty: the artifacts of one release share one version, as"
        " netty-bom manages them, https://github.com/netty/netty/blob/4.1/"
        "bom/pom.xml; netty-tcnative has its own version and is left out"
    ),
    (_E.MAVEN, "org.apache.logging.log4j"): (
        "Log4j 2: log4j-bom manages every artifact at one version,"
        " https://logging.apache.org/log4j/2.x/components.html;"
        " log4j-api-scala and log4j-api-kotlin are separate projects with"
        " their own versions and are left out"
    ),
    (_E.MAVEN, "ch.qos.logback"): (
        "Logback: logback-core and logback-classic share one version, and"
        " logback-classic warns at start-up when they differ,"
        " https://logback.qos.ch/news.html; logback-access moved to its own"
        " repository with its own version line and is left out"
    ),
    (_E.MAVEN, "org.apache.poi"): (
        "Apache POI: the project recommends the same version of every POI"
        " jar, and poi-ooxml and poi-scratchpad depend on poi of that"
        " version, https://poi.apache.org/ and"
        " https://poi.apache.org/components/; the old ooxml-schemas and"
        " ooxml-security artifacts have their own versions and are left out"
    ),
}
"""The shipped trains, each a Maven group whose artifacts share one version,
with its source. A train holds only the group named, not its subgroups.

Jackson (`com.fasterxml.jackson.core`) is not on the list: its project
releases jackson-annotations as `2.20` with no patch number while
jackson-databind is `2.20.1`
(https://github.com/FasterXML/jackson-annotations/blob/2.x/release-notes/\
VERSION-2.x), so its artifacts do not share one version."""

_NOT_IN_TRAIN: Final = {
    (_E.MAVEN, "io.netty"): ("netty-tcnative",),
    (_E.MAVEN, "org.apache.logging.log4j"): (
        "log4j-api-scala",
        "log4j-api-kotlin",
    ),
    (_E.MAVEN, "ch.qos.logback"): ("logback-access",),
    (_E.MAVEN, "org.apache.poi"): ("ooxml-schemas", "ooxml-security"),
}
"""Artifacts of a train's group that have their own version, by artifact ID
prefix (the Scala artifacts end in the Scala version)."""


def train_of(ecosystem: enums.PackageEcosystem, name: str) -> str | None:
    """Names the release train a package belongs to.

    Args:
        ecosystem: The package's ecosystem.
        name: The package name, `group:artifact` for Maven.

    Returns:
        The train's group, or None when the package is on no shipped train.
    """
    group, _, artifact = name.partition(":")
    if not artifact or (ecosystem, group) not in RELEASE_TRAINS:
        return None
    if artifact.startswith(_NOT_IN_TRAIN.get((ecosystem, group), ())):
        return None
    return group


BOOT_GROUP: Final = "org.springframework.boot"
FRAMEWORK_GROUP: Final = "org.springframework"
SECURITY_GROUP: Final = "org.springframework.security"

BOOT_PAIRS: Final = {
    "2.7": "5.3",
    "3.0": "6.0",
    "3.1": "6.0",
    "3.2": "6.1",
    "3.3": "6.1",
    "3.4": "6.2",
    "3.5": "6.2",
    "4.0": "7.0",
    "4.1": "7.0",
    "4.2": "7.1",
}
"""Each Spring Boot line to the Spring Framework line its BOM manages
(`spring-boot-dependencies`). Boot 3.5 requires Framework 6.2.19 or above
and Boot 4.0 requires 7.0.11 or above (V4-D40)."""

BOOT_PAIRS_SOURCE: Final = (
    "https://docs.spring.io/spring-boot/3.5/system-requirements.html and"
    " https://docs.spring.io/spring-boot/4.0/system-requirements.html; the"
    " release-by-release pairing was read from the Boot BOMs"
)

BOOT_SECURITY_PAIRS: Final = {
    "2.7": "5.7",
    "3.0": "6.0",
    "3.1": "6.1",
    "3.2": "6.2",
    "3.3": "6.3",
    "3.4": "6.4",
    "3.5": "6.5",
    "4.0": "7.0",
    "4.1": "7.1",
    "4.2": "7.2",
}
"""Each Spring Boot line to the Spring Security line its BOM manages
(`spring-security.version`, V4-D75)."""

BOOT_SECURITY_PAIRS_SOURCE: Final = (
    "the `spring-security.version` property of each line's newest"
    " spring-boot-dependencies POM on Maven Central (2.7.18, 3.0.13, 3.1.12,"
    " 3.2.12, 3.3.13, 3.4.13, 3.5.16, 4.0.11, 4.1.4, 4.2.1), read 2026-12-23,"
    " https://repo1.maven.org/maven2/org/springframework/boot/"
    "spring-boot-dependencies/"
)

_LINE: Final = re.compile(r"^(\d+)\.(\d+)(?:\.|$)")


def framework_line(version: str) -> str | None:
    """Names the `major.minor` line of a Spring version.

    Args:
        version: A version such as `7.0.9` or `3.5.14`.

    Returns:
        The line such as `7.0`, or None when it cannot be read.
    """
    found = _LINE.match(version)
    return f"{found[1]}.{found[2]}" if found else None


def boot_framework_line(
    version: str, pairs: Mapping[str, str] | None = None
) -> str | None:
    """Names the Spring Framework line a Spring Boot release manages.

    Args:
        version: A Spring Boot version.
        pairs: The table to read: `BOOT_SECURITY_PAIRS` for the Spring
            Security line; `BOOT_PAIRS` when None.

    Returns:
        The paired line, or None for a Boot line not in `pairs`.
    """
    line = framework_line(version)
    return (pairs or BOOT_PAIRS).get(line) if line else None


def boot_lines_pairing(
    line: str, pairs: Mapping[str, str] | None = None
) -> list[str]:
    """Lists the Spring Boot lines that manage a Framework line.

    Args:
        line: A Spring Framework line such as `7.0`, or a Spring Security
            line with `BOOT_SECURITY_PAIRS`.
        pairs: The table to read; `BOOT_PAIRS` when None.

    Returns:
        The Boot lines, lowest first.
    """
    return sorted(
        (boot for boot, fw in (pairs or BOOT_PAIRS).items() if fw == line),
        key=lambda text: tuple(int(part) for part in text.split(".")),
    )
