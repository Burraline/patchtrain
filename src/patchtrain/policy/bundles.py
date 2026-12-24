"""Artifacts whose code another artifact bundles (V4-D79).

OSV lists an Apache Tomcat advisory for the artifacts it names, often
`org.apache.tomcat:tomcat-catalina` and not `tomcat-embed-core`, which
bundles Catalina's classes. Each `tomcat-embed-*` jar is built from the
same classes as a set of Tomcat's module jars, and every Tomcat artifact
of a release has that release's version, so an advisory's ranges for a
bundled module read the same for the embed jar. The list is short and
checked at Tomcat's own build files. Pure data and one look-up.
"""

from typing import Final

_TOMCAT: Final = "org.apache.tomcat:tomcat-"

BUNDLES: Final = {
    "org.apache.tomcat.embed:tomcat-embed-core": tuple(
        _TOMCAT + name
        for name in (
            "api",
            "catalina",
            "coyote",
            "coyote-ffm",
            "jaspic-api",
            "jni",
            "juli",
            "servlet-api",
            "util",
            "util-scan",
        )
    ),
    "org.apache.tomcat.embed:tomcat-embed-el": tuple(
        _TOMCAT + name for name in ("el-api", "jasper-el")
    ),
    "org.apache.tomcat.embed:tomcat-embed-jasper": tuple(
        _TOMCAT + name for name in ("jasper", "jsp-api")
    ),
    "org.apache.tomcat.embed:tomcat-embed-websocket": tuple(
        _TOMCAT + name
        for name in ("websocket", "websocket-api", "websocket-client-api")
    ),
}
"""Each embed jar (`group:artifact`) to the Maven artifacts whose classes
it is built from. `tomcat-websocket-client-api` is published from Tomcat
10.1 on; on 9.0 its classes are in `tomcat-websocket-api`.
`tomcat-coyote-ffm` holds the OpenSSL classes built only with a Java 25
compiler; their packages are under `org/apache/tomcat/util/`, which the
core jar takes in."""

BUNDLES_SOURCE: Final = (
    "the `files.tomcat-embed-*` patternsets of build.xml, and the jar to"
    " artifact names of res/maven/mvn-pub.xml, on Tomcat's 9.0.x, 10.1.x,"
    " 11.0.x and main (12.0) branches, https://github.com/apache/tomcat,"
    " read 2026-12-24"
)


def bundled(name: str) -> tuple[str, ...]:
    """The Maven artifacts whose code one artifact bundles.

    Args:
        name: A Maven `group:artifact`.

    Returns:
        The bundled artifacts, or empty when the artifact has no entry.
    """
    return BUNDLES.get(name, ())
