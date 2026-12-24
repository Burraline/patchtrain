#!/usr/bin/env python3
"""Trims a public benchmark target's scanner output into a fixture.

The scanner benchmark (SB-D2) commits the
output of Trivy, Grype and OSV-Scanner on public targets only, trimmed to the
sampled findings. This tool does the trimming, and GO-D7's stripping:

* Only the fields the Patchtrain adapters read are kept. Free text (titles,
  descriptions, advisory details, image history) is dropped, which keeps the
  fixtures small and leaves no third-party text behind.
* The local folder a repository was scanned in becomes `/benchmark/<name>`,
  the same in all three tools, so they name the same asset. Grype's own
  settings (its cache and output paths) are dropped.
* With `--keep FILE`, only the findings listed are kept: one JSON array of
  `[advisory, package, version]` triples, matched as each adapter reports
  them (the CVE when GO-D1 gives one; the package name in lower case with
  `-`, `_` and `.` alike, as PEP 503 has it for PyPI).

A person still reads the output before it is committed, and
`tests/benchmark_fixtures_test.py` fails on any local path, user name or
machine name left in it.

Usage: trim.py TOOL NAME IN OUT [--root LOCAL_DIR] [--keep FILE]
"""

import argparse
import json
import pathlib
import re
import sys
from typing import Any

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
# PEP 503: scanners write a PyPI name with any case and separator.
_SEPARATORS = re.compile(r"[-_.]+")
_Keep = set[tuple[str, str, str]] | None
"""The findings to keep, as `_key` gives them; None keeps every one."""


def _swap(value: str, root: str | None, name: str) -> str:
    """Replaces the local scan root at the start of a path."""
    if root and (value == root or value.startswith(root + "/")):
        return f"/benchmark/{name}" + value[len(root) :]
    return value


def _key(advisory: str, package: str, version: str) -> tuple[str, str, str]:
    return (
        advisory.upper() if _CVE.fullmatch(advisory) else advisory,
        _SEPARATORS.sub("-", package.lower()),
        version,
    )


def _wanted(keep: _Keep, *key: str) -> bool:
    return keep is None or _key(*key) in keep


def _one_cve(ids: list[str]) -> str | None:
    cves = {i.upper() for i in ids if _CVE.fullmatch(i)}
    return cves.pop() if len(cves) == 1 else None


def trivy(
    doc: dict[str, Any], root: str | None, name: str, keep: _Keep
) -> dict[str, Any]:
    """Trims a Trivy report.

    Args:
        doc: The report, decoded.
        root: The local folder a repository was scanned in, or None.
        name: The target's short name.
        keep: The findings to keep, or None for every one.

    Returns:
        The trimmed report.
    """
    meta = doc.get("Metadata") or {}
    results = []
    for result in doc.get("Results") or []:
        vulns = [
            {
                k: v[k]
                for k in (
                    "VulnerabilityID",
                    "PkgID",
                    "PkgName",
                    "PkgIdentifier",
                    "InstalledVersion",
                    "FixedVersion",
                    "Status",
                    "Severity",
                )
                if k in v
            }
            for v in result.get("Vulnerabilities") or []
            if _wanted(
                keep, v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"]
            )
        ]
        if not vulns:
            continue
        for v in vulns:
            ident = v.get("PkgIdentifier") or {}
            v["PkgIdentifier"] = {
                k: ident[k] for k in ("PURL", "UID") if k in ident
            }
        ids = {v.get("PkgID") for v in vulns} | {
            v["PkgIdentifier"].get("UID") for v in vulns
        }
        packages = [
            {
                k: p[k]
                for k in (
                    "ID",
                    "Identifier",
                    "SrcName",
                    "SrcVersion",
                    "SrcRelease",
                    "SrcEpoch",
                )
                if k in p
            }
            for p in result.get("Packages") or []
            if p.get("ID") in ids
            or (p.get("Identifier") or {}).get("UID") in ids
        ]
        for p in packages:
            ident = p.get("Identifier") or {}
            p["Identifier"] = {
                k: ident[k] for k in ("PURL", "UID") if k in ident
            }
        kept = {
            "Target": _swap(result.get("Target", ""), root, name),
            "Class": result["Class"],
            "Type": result["Type"],
            "Vulnerabilities": vulns,
        }
        if packages:
            kept["Packages"] = packages
        results.append(kept)
    out_meta = {
        k: meta[k] for k in ("OS", "ImageID", "RepoDigests") if k in meta
    }
    return {
        "SchemaVersion": doc["SchemaVersion"],
        "ArtifactName": _swap(doc["ArtifactName"], root, name),
        "ArtifactType": doc["ArtifactType"],
        "Metadata": out_meta,
        "Results": results,
    }


def grype(
    doc: dict[str, Any], root: str | None, name: str, keep: _Keep
) -> dict[str, Any]:
    """Trims a Grype report.

    Args:
        doc: The report, decoded.
        root: The local folder a repository was scanned in, or None.
        name: The target's short name.
        keep: The findings to keep, or None for every one.

    Returns:
        The trimmed report.
    """
    matches = []
    for m in doc["matches"]:
        v, a = m["vulnerability"], m["artifact"]
        related = [r["id"] for r in m.get("relatedVulnerabilities") or []]
        advisory = (
            v["id"]
            if _CVE.fullmatch(v["id"])
            else (_one_cve(related) or v["id"])
        )
        package = a["name"]
        if a["type"] == "java-archive" and str(a.get("purl", "")).startswith(
            "pkg:maven/"
        ):
            group, _, art = a["purl"][10:].partition("@")[0].partition("/")
            package = f"{group}:{art}"
        if not _wanted(keep, advisory, package, a["version"]):
            continue
        matches.append(
            {
                "vulnerability": {
                    "id": v["id"],
                    "severity": v.get("severity"),
                    "fix": {
                        k: v["fix"][k]
                        for k in ("versions", "state")
                        if k in v["fix"]
                    },
                },
                "relatedVulnerabilities": [{"id": r} for r in related],
                "artifact": {
                    k: a[k]
                    for k in ("name", "version", "type", "purl", "upstreams")
                    if k in a
                },
            }
        )
    source = doc["source"]
    target = source["target"]
    if isinstance(target, dict):
        target = {
            k: target[k]
            for k in ("userInput", "imageID", "repoDigests")
            if k in target
        }
    else:
        target = _swap(target, root, name)
    return {
        "matches": matches,
        "source": {"type": source["type"], "target": target},
        "distro": {
            k: doc["distro"][k]
            for k in ("name", "version")
            if k in doc.get("distro", {})
        },
        "descriptor": {
            "name": "grype",
            "version": doc["descriptor"]["version"],
        },
    }


def osv_scanner(
    doc: dict[str, Any], root: str | None, name: str, keep: _Keep
) -> dict[str, Any]:
    """Trims an OSV-Scanner report.

    Args:
        doc: The report, decoded.
        root: The local folder a repository was scanned in, or None.
        name: The target's short name.
        keep: The findings to keep, or None for every one.

    Returns:
        The trimmed report.
    """
    results = []
    for result in doc["results"]:
        packages = []
        for entry in result["packages"]:
            pkg = entry["package"]
            groups = [
                g
                for g in entry.get("groups") or []
                if _wanted(
                    keep,
                    _one_cve(g["ids"] + g.get("aliases", [])) or g["ids"][0],
                    pkg["name"],
                    pkg["version"],
                )
            ]
            if not groups:
                continue
            ids = {i for g in groups for i in g["ids"]}
            records = []
            for record in entry.get("vulnerabilities") or []:
                if record.get("id") not in ids:
                    continue
                records.append(
                    {
                        "id": record["id"],
                        "modified": record["modified"],
                        "aliases": record.get("aliases", []),
                        "affected": [
                            {
                                "package": {
                                    k: x["package"][k]
                                    for k in ("ecosystem", "name")
                                    if k in x.get("package", {})
                                },
                                "ranges": x.get("ranges", []),
                            }
                            for x in record.get("affected") or []
                            if x.get("package", {}).get("name") == pkg["name"]
                        ],
                    }
                )
            packages.append(
                {
                    "package": {
                        k: pkg[k] for k in ("name", "version", "ecosystem")
                    },
                    "vulnerabilities": records,
                    "groups": [
                        {
                            k: g[k]
                            for k in ("ids", "aliases", "max_severity")
                            if k in g
                        }
                        for g in groups
                    ],
                }
            )
        if packages:
            results.append(
                {
                    "source": {
                        "path": _swap(result["source"]["path"], root, name),
                        "type": result["source"]["type"],
                    },
                    "packages": packages,
                }
            )
    return {"results": results}


TOOLS = {"trivy": trivy, "grype": grype, "osv-scanner": osv_scanner}


def dump(doc: dict[str, Any]) -> str:
    """Writes a trimmed report as stable JSON.

    Keys are sorted at every level so a rerun gives the same bytes, except
    that a Grype report keeps `matches` first, as Grype writes it: auto
    detection reads the start of the file (`scanners._GRYPE_START`).

    Args:
        doc: The trimmed report.

    Returns:
        The JSON text, ending in a newline.
    """
    ordered = json.loads(json.dumps(doc, sort_keys=True))
    if "matches" in ordered:
        ordered = {"matches": ordered.pop("matches"), **ordered}
    return json.dumps(ordered, indent=1) + "\n"


def main(argv: list[str]) -> int:
    """Trims one report.

    Args:
        argv: The command-line arguments, without the program name.

    Returns:
        The exit status.
    """
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tool", choices=sorted(TOOLS))
    parser.add_argument("name", help="the target's short name, e.g. pygoat")
    parser.add_argument("source", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("--root", help="the local folder a repo was scanned in")
    parser.add_argument("--keep", type=pathlib.Path)
    args = parser.parse_args(argv)
    keep = None
    if args.keep:
        keep = {
            _key(*k) for k in json.loads(args.keep.read_text(encoding="utf-8"))
        }
    doc = json.loads(args.source.read_text(encoding="utf-8"))
    trimmed = TOOLS[args.tool](doc, args.root, args.name, keep)
    args.out.write_text(dump(trimmed), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
