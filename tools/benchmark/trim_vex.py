"""Trims Canonical's Ubuntu VEX archive to the benchmark's CVEs.

Usage: trim_vex.py ARCHIVE FIXTURES FETCHED_AT

ARCHIVE is the real `vex-all.tar.xz` (88.6 MB, 31.6 GiB unpacked, about 3
minutes to read), FIXTURES the benchmark folder (`tests/fixtures/benchmark`),
and FETCHED_AT the time it was downloaded (`2026-12-17T06:00:00Z`). The CVEs
named by the folder's scanner reports are kept, each with only the statements
and products of the releases Patchtrain reads (jammy and noble), in a
deterministic xz tar. The file is written to
`FIXTURES/feeds/ubuntu_vex/ubuntu_vex-<time>.tar.xz` and added to the
manifest `feeds.json`, replacing an earlier entry of the same feed.

Spec SB-D2 allows committing trimmed output of public sources only; Canonical's
VEX data is public (CC BY-SA 4.0, credited in `THIRD_PARTY_FEEDS.md`).
"""

import hashlib
import io
import json
import pathlib
import re
import sys
import tarfile

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_MEMBER = re.compile(r"vex/cve/[0-9]{4}/(CVE-[0-9]{4}-[0-9]{4,})\.json")
_KEPT = ("jammy", "noble")
_PRODUCT = re.compile(r"distro=(?:" + "|".join(_KEPT) + r")$")
_REPORTS = ("*.trivy.json", "*.grype.json", "*.osv.json")


def wanted(fixtures: pathlib.Path) -> set[str]:
    """Returns every CVE ID the benchmark's scanner reports name."""
    found: set[str] = set()
    for pattern in _REPORTS:
        for path in sorted(fixtures.glob(pattern)):
            found.update(_CVE.findall(path.read_text()))
    return found


def trim(document: bytes) -> bytes | None:
    """Keeps one document's statements about the kept releases' own archive.

    Args:
        document: One CVE's OpenVEX document, as JSON bytes.

    Returns:
        The trimmed JSON, or None when no product is left.
    """
    loaded = json.loads(document)
    statements = []
    for statement in loaded.get("statements", []):
        products = [
            product
            for product in statement.get("products", [])
            if _PRODUCT.search(product.get("@id", ""))
        ]
        if products:
            statements.append(
                {
                    "vulnerability": {
                        "name": statement["vulnerability"]["name"]
                    },
                    "status": statement["status"],
                    # The note tells a deferred CVE from one not yet evaluated.
                    "status_notes": statement.get("status_notes", ""),
                    "products": products,
                }
            )
    if not statements:
        return None
    return json.dumps(
        {"@context": loaded["@context"], "statements": statements},
        separators=(",", ":"),
        sort_keys=True,
    ).encode()


def build(archive: pathlib.Path, ids: set[str]) -> bytes:
    """Writes the trimmed archive: the same bytes for the same inputs."""
    kept: dict[str, bytes] = {}
    with tarfile.open(archive, "r|xz") as tar:
        for member in tar:
            found = _MEMBER.fullmatch(member.name)
            if found is None or found.group(1) not in ids:
                continue
            handle = tar.extractfile(member)
            trimmed = trim(handle.read()) if handle else None
            if trimmed is not None:
                kept[found.group(1)] = trimmed
    out = io.BytesIO()
    with tarfile.open(
        fileobj=out, mode="w:xz", format=tarfile.PAX_FORMAT
    ) as tar:
        for cve_id, data in sorted(kept.items()):
            year = cve_id.split("-")[1]
            info = tarfile.TarInfo(f"vex/cve/{year}/{cve_id}.json")
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def main() -> None:
    """Writes the trimmed archive and updates the manifest."""
    archive = pathlib.Path(sys.argv[1])
    fixtures = pathlib.Path(sys.argv[2])
    fetched = sys.argv[3]
    ids = wanted(fixtures)
    data = build(archive, ids)
    stamp = fetched.replace("-", "").replace(":", "")
    name = f"ubuntu_vex-{stamp}.tar.xz"
    target = fixtures / "feeds" / "ubuntu_vex"
    target.mkdir(parents=True, exist_ok=True)
    for old in target.glob("ubuntu_vex-*.tar.xz"):
        old.unlink()
    (target / name).write_bytes(data)
    manifest_path = fixtures / "feeds" / "feeds.json"
    manifest = [
        entry
        for entry in json.loads(manifest_path.read_text())
        if entry["feed"] != "ubuntu_vex"
    ]
    manifest.append(
        {
            "feed": "ubuntu_vex",
            "file": f"ubuntu_vex/{name}",
            "fetched_at": fetched,
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    )
    manifest.sort(key=lambda entry: entry["feed"])
    manifest_path.write_text(json.dumps(manifest, indent=1) + "\n")
    print(f"{len(ids)} CVEs named, {len(data):,} bytes kept")


if __name__ == "__main__":
    main()
