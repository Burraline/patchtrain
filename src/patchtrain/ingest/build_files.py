"""The Java level and JDK vendor a project's own build files state.

Spec v0.4 V4-D29 and V4-D30 (2026-12-20). A Trivy repository scan lists
the dependencies, not the Java the app runs on, so the build files are
read beside it: a Maven `pom.xml`, a Gradle `build.gradle` or
`build.gradle.kts`, and a Dockerfile. They are read statically: Maven and
Gradle are never run, nothing is fetched, and a parent POM or a Gradle
property file is not read. The files are untrusted input: each is capped
in size, the POM is parsed with defusedxml, and a refused value is never
echoed.
"""

import re
from collections.abc import Iterable
from typing import Final

# ParseError only; parsing goes through defusedxml.
from xml.etree import ElementTree  # nosec B405

from defusedxml import ElementTree as safe_et
from defusedxml import common as safe_common

from patchtrain.domain import enums
from patchtrain.domain import records

MAX_BYTES: Final = 1024 * 1024
"""The largest build file read."""

_POM: Final = "{http://maven.apache.org/POM/4.0.0}"
_POM_PROPERTIES: Final = (
    "maven.compiler.release",
    "maven.compiler.target",
    "java.version",
)
"""Where a POM states its level. `java.version` is the property Spring Boot's
parent maps to the compiler's release."""
_POM_SETTINGS: Final = ("release", "target")
_LEVEL: Final = re.compile(r"(?:1\.)?([1-9][0-9]?)")
_PLACEHOLDER: Final = re.compile(r"\$\{([A-Za-z0-9_.-]{1,100})\}")


Vendor = enums.JavaVendor
Kind = enums.BuildFileKind
JavaBuild = records.JavaRuntime


class BuildFileError(ValueError):
    """A build file cannot be read: its name, size or content."""


def kind_of(name: str) -> Kind:
    """Says what a build file is from its base name.

    Args:
        name: The file's base name.

    Returns:
        Its kind.

    Raises:
        BuildFileError: The name is not one of the build files read.
    """
    lower = name.lower()
    if lower == "pom.xml" or lower.endswith(".pom"):
        return Kind.POM
    if lower in ("build.gradle", "build.gradle.kts"):
        return Kind.GRADLE
    if (
        lower in ("dockerfile", "containerfile")
        or lower.endswith(".dockerfile")
        or lower.startswith("dockerfile.")
    ):
        return Kind.DOCKERFILE
    raise BuildFileError(
        "a build file must be pom.xml, build.gradle, build.gradle.kts or a"
        " Dockerfile"
    )


def read_java(files: Iterable[tuple[Kind, bytes]]) -> JavaBuild:
    """Reads the Java level and vendor from a project's build files.

    The level comes from the POM or the Gradle file (V4-D29); with several
    of them, they must agree. The vendor comes from the Dockerfile's last
    `FROM` (the image the app runs in), else the Gradle toolchain `vendor`
    (V4-D30).

    Args:
        files: Each file's kind and bytes.

    Returns:
        What the files say.

    Raises:
        BuildFileError: A file is too large, is not text, or a POM is not
            safe XML.
    """
    levels: dict[Kind, set[str]] = {}
    vendors: dict[Kind, Vendor] = {}
    for kind, data in files:
        if len(data) > MAX_BYTES:
            raise BuildFileError(
                f"a build file is larger than {MAX_BYTES // 1024} KB"
            )
        if kind is Kind.POM:
            levels.setdefault(kind, set()).update(_pom_levels(data))
            continue
        text = _text(data)
        if kind is Kind.GRADLE:
            levels.setdefault(kind, set()).update(_gradle_levels(text))
            if (vendor := _gradle_vendor(text)) is not None:
                vendors.setdefault(kind, vendor)
        elif (vendor := dockerfile_vendor(text)) is not None:
            vendors[kind] = vendor
    found = set().union(*levels.values()) if levels else set()
    level = next(iter(found)) if len(found) == 1 else None
    level_from = (
        next(k for k in (Kind.POM, Kind.GRADLE) if levels.get(k))
        if level is not None
        else None
    )
    vendor_from = next(
        (k for k in (Kind.DOCKERFILE, Kind.GRADLE) if k in vendors), None
    )
    return JavaBuild(
        level,
        level_from,
        vendors[vendor_from] if vendor_from is not None else None,
        vendor_from,
    )


def _text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise BuildFileError("a build file is not UTF-8 text") from error


def _level(text: str | None) -> str | None:
    found = _LEVEL.fullmatch((text or "").strip())
    return found.group(1) if found is not None else None


def _pom_levels(data: bytes) -> set[str]:
    """The levels a POM states outside profiles, its own `${...}` resolved."""
    try:
        root = safe_et.fromstring(
            data, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except safe_common.DefusedXmlException as error:
        raise BuildFileError("a POM has an unsafe XML construct") from error
    except ElementTree.ParseError as error:
        raise BuildFileError("a POM is not XML") from error
    properties = {}
    holder = root.find(f"{_POM}properties")
    for child in holder if holder is not None else ():
        if isinstance(child.tag, str) and child.tag.startswith(_POM):
            properties[child.tag[len(_POM) :]] = (child.text or "").strip()
    texts = [properties.get(name) for name in _POM_PROPERTIES]
    for plugins in ("build/plugins", "build/pluginManagement/plugins"):
        path = "/".join(f"{_POM}{part}" for part in plugins.split("/"))
        for plugin in root.findall(f"{path}/{_POM}plugin"):
            if plugin.findtext(f"{_POM}artifactId") != "maven-compiler-plugin":
                continue
            texts.extend(
                plugin.findtext(f"{_POM}configuration/{_POM}{setting}")
                for setting in _POM_SETTINGS
            )
    levels = set()
    for text in texts:
        placeholder = _PLACEHOLDER.fullmatch((text or "").strip())
        if placeholder is not None:
            text = properties.get(placeholder.group(1))
        if (level := _level(text)) is not None:
            levels.add(level)
    return levels


_GRADLE_COMMENT: Final = re.compile(
    r"(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')|/\*.*?\*/|//[^\n]*",
    re.DOTALL,
)
"""A string literal (kept, group 1) or a comment (dropped), so `//` in
`"https://..."` is not a comment."""


def _without_comments(text: str) -> str:
    return _GRADLE_COMMENT.sub(lambda found: found.group(1) or "", text)


_GRADLE_LEVELS: Final = (
    re.compile(r"JavaLanguageVersion\.of\(\s*['\"]?([0-9.]{1,4})['\"]?\s*\)"),
    re.compile(
        r"(?:source|target)Compatibility\s*(?:=|\.set\()?\s*"
        r"(?:JavaVersion\.VERSION_([0-9_]{1,4})|['\"]([0-9.]{1,4})['\"]"
        r"|([0-9.]{1,4})\b)"
    ),
    re.compile(r"jvmToolchain\(\s*([0-9]{1,2})\s*\)"),
)
_GRADLE_VENDOR: Final = re.compile(r"JvmVendorSpec\.([A-Z_]{1,30})")
_GRADLE_VENDORS: Final = {
    "ADOPTIUM": Vendor.TEMURIN,
    "AMAZON": Vendor.CORRETTO,
    "ORACLE": Vendor.ORACLE,
}


def _gradle_levels(text: str) -> set[str]:
    """The levels a Gradle build states (toolchain or compatibility)."""
    code = _without_comments(text)
    levels = set()
    for pattern in _GRADLE_LEVELS:
        for found in pattern.finditer(code):
            value = next(group for group in found.groups() if group)
            if (level := _level(value.replace("_", "."))) is not None:
                levels.add(level)
    return levels


def _gradle_vendor(text: str) -> Vendor | None:
    found = _GRADLE_VENDOR.search(_without_comments(text))
    return _GRADLE_VENDORS.get(found.group(1)) if found else None


_UBI: Final = re.compile(r"ubi[0-9]{1,2}")
"""A Red Hat Universal Base Image folder, `ubi8` or `ubi9`, directly above
an `openjdk` image: a looser `/ubi` match named mirrors Red
Hat."""

_FROM: Final = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE | re.MULTILINE
)


def dockerfile_vendor(text: str) -> Vendor | None:
    """The JDK vendor a Dockerfile's last `FROM` image names (V4-D30).

    Args:
        text: The Dockerfile.

    Returns:
        The vendor, or None when the image names none this tool knows (an
        `openjdk` or distribution image, or a build-argument image).
    """
    images = _FROM.findall(text)
    return image_vendor(images[-1]) if images else None


def image_vendor(image: str) -> Vendor | None:
    """The JDK vendor an image reference names.

    Args:
        image: A reference such as `eclipse-temurin:8-jre`.

    Returns:
        The vendor, or None.
    """
    head, _, last = image.lower().split("@", 1)[0].rpartition("/")
    name = last.split(":", 1)[0]
    path = f"{head}/{name}" if head else name
    if name == "eclipse-temurin" or path.endswith("adoptium/temurin"):
        return Vendor.TEMURIN
    if name == "amazoncorretto" or path.endswith("amazoncorretto"):
        return Vendor.CORRETTO
    parent = head.rsplit("/", 1)[-1]
    if "openjdk" in name and (
        _UBI.fullmatch(parent) is not None
        or path.startswith("registry.access.redhat.com/")
        or path.startswith("registry.redhat.io/")
    ):
        return Vendor.REDHAT
    if path.startswith("container-registry.oracle.com/java/"):
        return Vendor.ORACLE
    return None
