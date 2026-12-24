"""Trims stored feed snapshots to what the benchmark fixtures need.

Usage: trim_feeds.py DB SNAPSHOTS OUT

DB is a Patchtrain database with every benchmark fixture ingested, and
SNAPSHOTS its snapshot folder after `sync-feeds`. Each feed's newest
snapshot is cut down to the advisories and packages of the stored findings,
in its stored format, and written to OUT/<feed>/<file> with a manifest
(`feeds.json`) naming each file's feed and download time. The scoring test
stores the files as snapshots and evaluates offline.

Spec SB-D2 allows committing trimmed output of public sources only; every
file here is public vendor data.
"""

import bz2
import gzip
import hashlib
import io
import json
import pathlib
import re
import sys
import zipfile
from typing import Any

import duckdb

_DEF = re.compile(r"<definition .*?</definition>\n", re.S)
_REF = re.compile(
    r'(?:test_ref|object_ref|state_ref|var_ref|definition_ref)="([^"]+)"'
)
_ID = re.compile(r'\bid="([^"]+)"')


def _wanted(con: duckdb.DuckDBPyConnection) -> tuple[set[str], set[str]]:
    """Returns the advisory IDs and package names of the stored findings.

    Args:
        con: The database with the fixtures ingested.

    Returns:
        Advisory and CVE IDs (with each finding's own scanner ID), and
        package, source and key names.
    """
    ids: set[str] = set()
    names: set[str] = set()
    for row in con.execute(
        "SELECT advisory_id, cve_id, raw_plugin_id, package_name,"
        " source_component, package_key FROM findings"
    ).fetchall():
        ids.update(x for x in row[:3] if x)
        names.update(x for x in row[3:] if x)
    return ids, names


def _kev(raw: bytes, ids: set[str]) -> bytes:
    doc = json.loads(raw)
    doc["vulnerabilities"] = [
        v for v in doc["vulnerabilities"] if v["cveID"] in ids
    ]
    doc["count"] = len(doc["vulnerabilities"])
    return json.dumps(doc, indent=1).encode()


def _epss(raw: bytes, ids: set[str]) -> bytes:
    text = gzip.decompress(raw).decode()
    lines = text.splitlines(keepends=True)
    kept = [
        line
        for line in lines
        if line.startswith(("#", "cve,")) or line.split(",", 1)[0] in ids
    ]
    return gzip.compress("".join(kept).encode(), mtime=0)


# The tracker states no licence, so only the version facts the reader uses
# are kept: no CVE descriptions, notes or bug numbers (a move plan default).
_DEBIAN_RELEASE_KEYS = ("status", "fixed_version", "urgency")


def _debian_facts(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "releases": {
            codename: {k: r[k] for k in _DEBIAN_RELEASE_KEYS if k in r}
            for codename, r in entry.get("releases", {}).items()
        }
    }


def _debian(raw: bytes, ids: set[str], names: set[str]) -> bytes:
    doc = json.loads(gzip.decompress(raw))
    out = {
        source: {
            cve: _debian_facts(entry)
            for cve, entry in cves.items()
            if cve in ids
        }
        for source, cves in doc.items()
        if source in names
    }
    return gzip.compress(json.dumps(out).encode(), mtime=0)


def _alpine(raw: bytes, names: set[str]) -> bytes:
    doc = json.loads(raw)
    for repos in doc["branches"].values():
        for repo in repos.values():
            repo["packages"] = [
                p for p in repo["packages"] if p["pkg"]["name"] in names
            ]
    return json.dumps(doc).encode()


def _registry(raw: bytes, names: set[str]) -> bytes:
    doc = json.loads(raw)
    doc["packages"] = {k: v for k, v in doc["packages"].items() if k in names}
    return json.dumps(doc).encode()


def _osv(raw: bytes, ids: set[str]) -> bytes:
    out = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(raw)) as src,
        zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst,
    ):
        for info in sorted(src.infolist(), key=lambda i: i.filename):
            data = src.read(info)
            record = json.loads(data)
            # Debian's DSA and DLA records name their CVEs in `upstream`.
            named = {
                record["id"],
                *record.get("aliases", []),
                *record.get("upstream", []),
            }
            if named & ids:
                # A fixed date keeps the file the same on every run.
                dst.writestr(
                    zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0)),
                    data,
                    zipfile.ZIP_DEFLATED,
                )
    return out.getvalue()


def _ubuntu(raw: bytes, ids: set[str]) -> bytes:
    """Keeps the inventory, the wanted CVEs' definitions, and what they use."""
    text = bz2.decompress(raw).decode()
    head, rest = text.split("<definitions>\n", 1)
    body, tail = rest.split("  </definitions>\n", 1)
    kept = [
        d
        for d in _DEF.findall(body)
        if 'class="inventory"' in d
        or set(re.findall(r'ref_id="([^"]+)"', d)) & ids
    ]
    refs = set(_REF.findall("".join(kept)))
    sections = {}
    for name in ("tests", "objects", "states", "variables"):
        start, end = f"  <{name}>\n", f"  </{name}>\n"
        block = tail[tail.index(start) + len(start) : tail.index(end)]
        sections[name] = re.findall(
            r"    <[^/].*?\n(?=    <[^/]|\Z)", block, re.S
        )
    changed = True
    while changed:
        before = len(refs)
        for blocks in sections.values():
            for b in blocks:
                found = _ID.search(b)
                if found and found.group(1) in refs:
                    refs.update(_REF.findall(b))
        changed = len(refs) != before
    for name, blocks in sections.items():
        start, end = f"  <{name}>\n", f"  </{name}>\n"
        keep = "".join(
            b for b in blocks if (m := _ID.search(b)) and m.group(1) in refs
        )
        tail = (
            tail[: tail.index(start) + len(start)]
            + keep
            + tail[tail.index(end) :]
        )
    out = head + "<definitions>\n" + "".join(kept) + "  </definitions>\n" + tail
    return bz2.compress(out.encode())


def main() -> None:
    """Writes the trimmed snapshots and their manifest."""
    db, snaps, out = (
        sys.argv[1],
        pathlib.Path(sys.argv[2]),
        pathlib.Path(sys.argv[3]),
    )
    con = duckdb.connect(db, read_only=True)
    ids, names = _wanted(con)
    # Red Hat files are whole per-CVE documents of up to 4 MB, so only the
    # RPM findings' CVEs are kept.
    rpm_ids = {
        row[0]
        for row in con.execute(
            "SELECT DISTINCT advisory_id FROM findings"
            " WHERE package_ecosystem = 'rpm'"
        ).fetchall()
    }
    rows = con.execute(
        "SELECT feed_name, fetched_at, local_path FROM feed_snapshots s"
        " WHERE fetched_at = (SELECT max(fetched_at) FROM feed_snapshots t"
        " WHERE t.feed_name = s.feed_name) ORDER BY feed_name"
    ).fetchall()
    manifest = []
    for feed, fetched, local in rows:
        raw = (snaps / local).read_bytes()
        if feed == "cisa_kev":
            data = _kev(raw, ids)
        elif feed == "first_epss":
            data = _epss(raw, ids)
        elif feed == "debian_tracker":
            data = _debian(raw, ids, names)
        elif feed == "alpine_secdb":
            data = _alpine(raw, names)
        elif feed.startswith("registry_"):
            data = _registry(raw, names)
        elif feed.startswith("osv_"):
            data = _osv(raw, ids)
        elif feed.startswith("ubuntu_"):
            data = _ubuntu(raw, ids)
        elif feed == "redhat_csaf":
            doc = json.loads(raw)
            doc["cves"] = {k: v for k, v in doc["cves"].items() if k in rpm_ids}
            data = json.dumps(doc, indent=1, sort_keys=True).encode()
            for digest in doc["cves"].values():
                blob = next(
                    (snaps / "redhat_csaf" / "files").glob(digest + "*")
                )
                target = out / "redhat_csaf" / "files" / blob.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(blob.read_bytes())
        else:
            data = raw
        name = pathlib.PurePosixPath(local).name
        (out / feed).mkdir(parents=True, exist_ok=True)
        (out / feed / name).write_bytes(data)
        manifest.append(
            {
                "feed": feed,
                "file": f"{feed}/{name}",
                "fetched_at": fetched.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
        print(f"{feed}: {len(raw):,} -> {len(data):,} bytes")
    (out / "feeds.json").write_text(json.dumps(manifest, indent=1) + "\n")


if __name__ == "__main__":
    main()
