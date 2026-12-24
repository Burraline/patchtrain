# 0026. The server is its own repository and reads the core CLI's versioned JSON

Status: accepted
Date: 2026-12-16

The owner decided this on 2026-12-16. It replaces the 2026-12-11 decision to build the UI in this repository as a `web` extra with `patchtrain serve`.

## Context
- Patchtrain's core value is the path from a repository's vulnerabilities to green, including what will break, handed off to upgrade tools (V4-D17). That logic should stay small and portable.
- A server and UI wants more: connecting a repository and running the scan, many users, larger deployments.
- DuckDB is embedded and allows one writer process (0001), which suits a CLI and a small server but not a large one.

## Decision
- **Core stays a lightweight CLI** in this repository. It owns all routing, upgrade-path and compatibility logic. Files go in and versioned JSON comes out (for example `patchtrain plan`, schema `upgrade-plan/1`).
- **The server and UI are a separate repository** built on core. They may do more than core, such as connecting a repository and running the scan.
- **The interface is the CLI and its JSON.** The server runs the core CLI and reads its versioned JSON, rather than importing core as a Python library, so the server can be written in any language, run core in separate workers or containers, and never shares a Python version with core or depends on its internals. A thin Python API is added later only if it is needed.
- **The contract is defined once, in core.** Core publishes the JSON Schema files for its outputs and contract-tests its output against them. The server validates against those published schemas and keeps no copy. Version and break logic never goes in the server.
- **Running scanners and pulling from vendor APIs is the server's job** (owner, 2026-12-16). Scanner wrappers (Trivy, Syft, Nuclei) and the Tenable and Qualys pullers go in the server; core keeps only the importers that read their output files.
- **A scanner of our own**, if built, is a third repository that feeds core through an importer, like the Trivy, Grype and OSV-Scanner importers. Scanner, core and server are linked only by file formats.
- **Deployment:** a small or proof-of-concept setup runs DuckDB and core on one box, pod or task. A large setup runs core as its own pods or workers with the database on its own host. The server keeps storage behind a layer: DuckDB for small setups, Postgres or similar for large ones.

## Consequences
- No `src/patchtrain/web/` package, `web` extra or `patchtrain serve` in this repository; the UI is specified in the server repository.
- Every core output the server reads needs a versioned JSON Schema in this repository, with contract tests; changing one follows the schema's versioning rule (additive keeps the major, anything else bumps it).
- `docs/design.md` describes no web UI (updated 2026-12-24); the UI is specified in the server repository.
- 0001 still holds for core. Postgres applies only to the server's own storage.
- Scanner wrappers and vendor pullers planned for 1.0 belong to the server repository; a Jira export and the 1.0 hardening are decided in their own specs.
- Each repository can later have its own agent or worker for development.
- Timing is unchanged: the server repository is created after the upgrade-path work is done.
