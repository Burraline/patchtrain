# 0017. Red Hat VEX: opt-in bulk seed and changes.csv mirror

Status: accepted
Date: 2026-11-25

## Context
Decision 0011 fetched one Red Hat VEX file per CVE. That sends the CVE IDs of the fleet's findings to Red Hat, which breaks the local-first rule (an owner decision). Measured on 2026-11-25, the bulk archive `csaf_vex_<date>.tar.zst` is 431,914,509 bytes, holds 78,003 files, unpacks to 24.4 GB, and its largest file is 166 MB. `changes.csv` lists every file with its change time.

## Decision
- By default `sync-feeds` makes no request to Red Hat. It keeps the newest `redhat_csaf` snapshot, or writes an empty one.
- `sync-feeds --redhat-mirror` (or `PATCHTRAIN_REDHAT_MIRROR=1`) turns the mirror on. The first run downloads the archive (resumable, checked against Red Hat's `.sha256` file, which comes from the same host, so it catches a corrupt or cut-off download and not a hostile server) and reads it as a stream with `tarfile` over `compression.zstd` (ADR 0016), validating every file. Later runs fetch every file `changes.csv` lists after the manifest's `as_of`. No request names a fleet CVE.
- `--redhat-per-cve`, its environment variable, and the per-CVE fetch are removed.
- The manifest keeps its form (`cves`) and gains an optional `as_of`. Manifests written by the per-CVE fetch still parse; one with no `as_of` is seeded on the first mirror run.
- Caps: download 1 GiB, each file 256 MiB (it was 20 MiB; the real archive has a 166 MB file, and refusing it would drop the widest CVEs), unpacked total 40 GiB, 250,000 tar entries (folders included), 1 MiB of tar headers between two files, zstd window 128 MB, and 2 hours for the download. Every decompressed byte is counted, so an oversize tar header or a flood of empty entries stops early. Only plain regular files are accepted (no sparse files). A 0.2 s pause precedes every Red Hat request. Files are staged, moved into place, and the manifest is written last, so a failed seed or archive stores nothing. A change file that fails after good ones keeps the good ones and a manifest up to the last good change time, so the next run continues there (spec V1B-D34).
- A redirect must stay on the request host.

## Consequences
The first mirror run takes about 5 minutes, needs about 2 GB of disk for the stored files, and peaks near 1.3 GB of memory while it parses the largest file. Later runs fetch only changes. Memory use is bounded by the largest single file, not the archive. If Red Hat's archive outgrows a cap, the sync fails with a message naming it; raise the constant in `feeds/redhat_archive.py` or `feeds/redhat_csaf.py`. This supersedes the "fetch on demand" part of 0011; the rest of 0011 stands.
