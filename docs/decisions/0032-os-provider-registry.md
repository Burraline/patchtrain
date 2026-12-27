# 0032. OS provider registry decouples per-OS logic from core services

Status: accepted
Date: 2026-12-27

## Context
OS-specific behavior in `patchtrain`—branch parsing, free-text OS matching,
version comparison, bulk feed descriptors, and lifecycle classification
dispatch—was previously split across `ingest`, `policy`, and
`services/feeds.py`. Adding or modifying an operating system required editing
multiple modules in lockstep, risked circular dependencies, and could drift in
feed sync or `PartialSyncError` rollback ordering.

## Decision
Introduce a registry-based provider package at `src/patchtrain/os_providers/`:

- Define `OSProvider` and `FeedSpec` in `src/patchtrain/os_providers/base.py`,
  including optional bulk-feed metadata (`enabled_key` and `use_gzip`).
- Implement one provider per OS (`redhat.py`, `amazon.py`, `debian.py`,
  `alpine.py`, `ubuntu.py`) and export `PROVIDERS`, `PROVIDERS_BY_ID`, and
  `get_provider` from `src/patchtrain/os_providers/__init__.py`.
- Place `os_providers` above `policy`, `ingest`, and `feeds` and below
  `services` under `import-linter` layering contracts.
- Keep `PROVIDERS` ordered (`rhel`, `amazon`, `debian`, `alpine`, `ubuntu`)
  to preserve existing feed sync and rollback output.
- Leave stateful or multi-artifact feeds (`redhat_csaf` mirror, Amazon Linux
  per-release feeds, Ubuntu VEX, and Debian 9-11 OSV/CVE list) in
  `services/feeds.py` with `feed_specs=()` rather than complicating `FeedSpec`.

## Consequences
- Adding an OS provider is mostly localized to a provider module, registry
  entry, and any exposed lifecycle entry point.
- Downward-only layering is enforced without circular imports.
- `FeedSpec` stays small, at the cost of keeping stateful/special-case feed
  orchestration in `services/feeds.py`.
- Revisit `FeedSpec` and the `PROVIDERS` ordering contract if a future OS
  requires multi-file atomic bulk syncing or decoupled sync order.