"""Artifacts that moved or were retired (V4-D15).

A finding whose package has no fix upstream (`UPSTREAM_UNPATCHED`) can still
have a way forward: the project moved the artifact to a new name, ended its
life with a named successor, or retired it. A warning names where, and the
lifecycle stays the same. A retired project with no successor also gets a
closest alternative, said to be the project's own suggestion or Patchtrain's.
The shipped list is short and each entry cites its project's own statement;
a team adds its own renames in the fleet rules (`successors`). Pure data and
one look-up.
"""

from collections.abc import Mapping
from typing import Final

from patchtrain.domain import enums

_E = enums.PackageEcosystem

SUCCESSORS: Final = {
    "commons-lang:commons-lang": (
        "org.apache.commons:commons-lang3",
        "Lang 3 is the maintained line; its package is org.apache.commons."
        "lang3 and it is not a drop-in replacement",
        "https://commons.apache.org/proper/commons-lang/article3_0.html",
    ),
    "commons-httpclient:commons-httpclient": (
        "org.apache.httpcomponents:httpclient",
        "Commons HttpClient 3.x is end of life and HttpComponents HttpClient"
        " replaces it",
        "https://hc.apache.org/httpclient-legacy/index.html",
    ),
    "dom4j:dom4j": (
        "org.dom4j:dom4j",
        "dom4j 2.x is published under the org.dom4j group",
        "https://github.com/dom4j/dom4j",
    ),
    "software.amazon.ion:ion-java": (
        "com.amazon.ion:ion-java",
        "from 1.4.0 ion-java has a new Maven group and Java package",
        "https://amazon-ion.github.io/ion-docs/news/2019/04/24/"
        "ion-java-1_4_0-released.html",
    ),
    "log4j:log4j": (
        "org.apache.logging.log4j:log4j-core",
        "Log4j 1 reached end of life in 2015 and the project recommends"
        " Log4j 2",
        "https://logging.apache.org/log4j/1.2/",
    ),
    "struts:struts": (
        "org.apache.struts:struts2-core",
        "Struts 1 is end of life and the project advises investigating"
        " Struts 2 as its successor framework",
        "https://struts.apache.org/struts1eol-announcement.html",
    ),
    "org.apache.struts:struts-core": (
        "org.apache.struts:struts2-core",
        "Struts 1 is end of life and the project advises investigating"
        " Struts 2 as its successor framework",
        "https://struts.apache.org/struts1eol-announcement.html",
    ),
    "axis:axis": (
        "org.apache.axis2:axis2-kernel",
        "Axis 1.x is end of life and superseded by Axis2, CXF and Metro",
        "https://axis.apache.org/axis2/java/core/docs/migration.html",
    ),
    "org.apache.axis:axis": (
        "org.apache.axis2:axis2-kernel",
        "Axis 1.x is end of life and superseded by Axis2, CXF and Metro",
        "https://axis.apache.org/axis2/java/core/docs/migration.html",
    ),
    "org.bouncycastle:bcprov-jdk15on": (
        "org.bouncycastle:bcprov-jdk18on",
        "the -jdk15on artifacts ended at 1.70 and are end of life; releases"
        " from 1.71 ship as -jdk18on",
        "https://github.com/bcgit/bc-java",
    ),
    "org.bouncycastle:bcpkix-jdk15on": (
        "org.bouncycastle:bcpkix-jdk18on",
        "the -jdk15on artifacts ended at 1.70 and are end of life; releases"
        " from 1.71 ship as -jdk18on",
        "https://github.com/bcgit/bc-java",
    ),
    "commons-configuration:commons-configuration": (
        "org.apache.commons:commons-configuration2",
        "Configuration 2 has new Maven coordinates and package names and is"
        " not a drop-in replacement",
        "https://commons.apache.org/proper/commons-configuration/userguide/"
        "upgradeto2_0.html",
    ),
    "org.apache.velocity:velocity": (
        "org.apache.velocity:velocity-engine-core",
        "Velocity Engine 2.0 moved to a new Maven path, and the upgrade notes"
        " list the changes from 1.7",
        "https://velocity.apache.org/engine/2.0/upgrading.html",
    ),
    "org.codehaus.jackson:jackson-mapper-asl": (
        "com.fasterxml.jackson.core:jackson-databind",
        "Jackson 1.x is deprecated with no further releases; 2.x is still"
        " maintained, and the project recommends 3.x (tools.jackson) for new"
        " work",
        "https://github.com/FasterXML/jackson",
    ),
}
"""Shipped Maven renames and named successors: the old `group:artifact` to
the new one, a note, and the project's own statement. An entry needs that
statement as its source."""

SUGGESTERS: Final = (
    "the project's suggestion",
    "Patchtrain's suggestion, not the project's",
)
"""Who a closest alternative comes from."""

RETIRED_GROUPS: Final = {
    "org.apache.tiles": (
        "Apache Tiles was retired and moved to the Apache Attic in 2019",
        "https://attic.apache.org/projects/tiles.html",
        "Thymeleaf fragments and its Layout Dialect for Spring MVC pages"
        " (Thymeleaf; https://www.thymeleaf.org/), or SiteMesh 3, which"
        " decorates pages with a shared layout, the nearest match to Tiles"
        " layouts (SiteMesh; https://sitemesh.org/)",
        SUGGESTERS[1],
    ),
    "oro": (
        "Jakarta ORO was retired and moved to the Apache Attic in 2010",
        "https://attic.apache.org/projects/jakarta-oro.html",
        "the regular expressions built into the JDK, java.util.regex"
        " (the project's own retirement note; https://jakarta.apache.org/oro/)",
        SUGGESTERS[0],
    ),
}
"""Shipped Maven groups whose project was retired with no successor
project: a note, the project's own statement, the closest alternative with
its source, and who suggests it."""

RETIRED_CRATES: Final = {
    "atty": (
        "atty is unmaintained, RUSTSEC-2024-0375",
        "https://rustsec.org/advisories/RUSTSEC-2024-0375.html",
        "std::io::IsTerminal in the standard library, stable since Rust 1.70"
        " (the project's README; https://github.com/softprops/atty)",
        SUGGESTERS[0],
    ),
    "failure": (
        "failure is deprecated and end of life, RUSTSEC-2020-0036",
        "https://rustsec.org/advisories/RUSTSEC-2020-0036.html",
        "anyhow in place of failure::Error, and thiserror in place of"
        " #[derive(Fail)] (the project's README;"
        " https://github.com/rust-lang-deprecated/failure)",
        SUGGESTERS[0],
    ),
}
"""Shipped Rust crates retired with no successor crate, in the same form as
`RETIRED_GROUPS`, keyed by crate name."""


def shipped_retired(
    ecosystem: enums.PackageEcosystem, key: str
) -> tuple[str, str, str, str] | None:
    """The shipped entry of a retired project, if there is one.

    Args:
        ecosystem: The package's ecosystem.
        key: A Maven group, or a Rust crate name.

    Returns:
        The note, source, closest alternative and who suggests it, or None.
    """
    if ecosystem == _E.MAVEN:
        return RETIRED_GROUPS.get(key)
    if ecosystem == _E.CARGO:
        return RETIRED_CRATES.get(key)
    return None


ACCEPT: Final = "accept"
"""The value of a fleet-rules `retired_alternatives` entry that takes the
shipped suggestion as the team's own."""


def warning(
    ecosystem: enums.PackageEcosystem,
    name: str,
    added: Mapping[tuple[enums.PackageEcosystem, str], str] | None = None,
    retired: Mapping[tuple[enums.PackageEcosystem, str], str] | None = None,
    relocated: tuple[str, str] | None = None,
) -> str | None:
    """Names where an artifact with no fix moved, or that it was retired.

    Args:
        ecosystem: The package's ecosystem.
        name: The package name, `group:artifact` for Maven.
        added: The team's own renames, as `(ecosystem, old name)` to the
            new name (fleet rules `successors`); they win over the shipped
            list.
        retired: The team's decisions on retired projects, as `(ecosystem,
            group or name)` to `accept` (take the shipped suggestion as
            their own) or their own alternative (fleet rules
            `retired_alternatives`). A name entry wins over its
            group's.
        relocated: For Maven, the release whose POM was read on Maven
            Central and where its `<relocation>` says the artifact moved
            (V4-D49); used after the shipped list, before the
            retired groups.

    Returns:
        The warning text, or None when the artifact has no entry.
    """
    if added and (ecosystem, name) in added:
        return (
            f"successor: {name} has no fix; move to {added[ecosystem, name]}"
            " (fleet rules)"
        )
    if ecosystem == _E.MAVEN and name in SUCCESSORS:
        moved, note, source = SUCCESSORS[name]
        return (
            f"successor: {name} has no fix; move to {moved} ({note}; {source})"
        )
    if relocated is not None and relocated[1]:
        release, moved = relocated
        return (
            f"successor: {name} has no fix; move to {moved} (the POM of"
            f" {name} {release} on Maven Central says it was relocated)"
        )
    group, _, artifact = name.partition(":")
    if ecosystem == _E.CARGO:
        group, artifact = name, name
    shipped = shipped_retired(ecosystem, group)
    team = next(
        (
            retired[ecosystem, key]
            for key in (name, group)
            if retired and (ecosystem, key) in retired
        ),
        None,
    )
    if team == ACCEPT and shipped is None:
        team = None
    if not artifact or (shipped is None and team is None):
        return None
    if shipped is None:
        return (
            f"retired: {name} has no fix (fleet rules). Alternative (fleet"
            f" rules): {team}"
        )
    note, source, closest, who = shipped
    head = (
        f"retired: {name} has no fix and no successor project ({note};"
        f" {source}). "
    )
    if team is None:
        return f"{head}Closest alternative ({who}): {closest}"
    if team == ACCEPT:
        owner = who.partition(", ")[0]
        return f"{head}Alternative (accepted from {owner}): {closest}"
    return f"{head}Alternative (fleet rules): {team}"
