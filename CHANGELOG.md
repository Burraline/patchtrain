# Changelog

All notable changes to Patchtrain are recorded here. The layout follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Each entry is written from the change notes merged since the last release (release process: `docs/releasing.md`).

## [1.1.0] - unreleased

The changes merged since 1.0.1 are in `changes.d` until the release, and the "Next release" issue lists them. `main` carries the development version `1.1.0.dev0` (`docs/releasing.md`).

## [1.0.1] - 2026-12-31

A patch release: `sync-feeds` no longer downloads a large OSV file again from the start after an interruption. Nothing else changes, and there is nothing to do but install it.

### Fixed

- **Feeds:** `sync-feeds` continues an interrupted OSV download (a dropped connection, a timeout or Ctrl-C) where it stopped, instead of downloading the whole file again, as long as the file has not changed upstream. This covers the six language ecosystems and OSV's Debian file (95 MB). The partial file waits in the feed's private `download` folder (`<database>.snapshots/<feed>/download/`) and is deleted once the file is stored. There is no new option (OS-D39).
- **Feeds:** a file that has finished downloading but is not yet stored is kept too, so a `sync-feeds` stopped while it checks and stores the file (a few seconds) does not download it again. The next sync first asks OSV whether the file changed: on "not modified" it checks and stores the kept file, on a newer file it downloads that one, and when OSV cannot be asked the feed fails for that sync and the newest stored snapshot stands. A kept file that fails its check is deleted and downloaded again.

## [1.0.0] - 2026-12-31

The first release. Patchtrain is a command-line tool that turns scanner output into a prioritized list of what to fix, who fixes it, by when, and which version to move to. It runs on one machine with one DuckDB file. The full rules are in `docs/design.md`.

Patchtrain is not on PyPI. Install it from the release's wheel or its tag, as the README shows, and never by name: a package named `patchtrain` on PyPI is not this project.

### Added

- **Ingest:** `ingest` reads all of these:
  - Nessus exports (`.nessus` XML and CSV);
  - Trivy, Grype and OSV-Scanner JSON;
  - SARIF 2.1.0 logs;
  - OpenVEX and CSAF VEX files;
  - any other scanner's CSV, through a YAML column mapping.

  It reads files statically and never runs them. `run FILE` ingests and evaluates in one step. It also has these options:
  - `--lockfile` reads `package-lock.json`, `uv.lock`, `poetry.lock`, `pyproject.toml`, `go.mod` and CycloneDX SBOMs, for the dependency graph.
  - `--build-file` reads `pom.xml`, Gradle files and Dockerfiles, for the Java an app runs on.
  - `--scope` names the hosts, networks, images or repositories a scan file may be about. A file naming anything else is refused whole with `OUT_OF_SCOPE`, and nothing is stored.
  - `--artifact-path` stores a Trivy repository or filesystem report made with a relative path (`trivy fs .`) under the folder's full path.
  - A named scanner (`--scanner nessus`, `--scanner trivy` and the rest) refuses a file of another format with `FILE_NOT_RECOGNISED`. `--scanner auto`, the default, picks the adapter.
- **Generic CSV:**
  - The `os` and `os_release` columns give each host's OS. Red Hat, Rocky, Alma, Amazon Linux, Debian, Alpine and Ubuntu hosts get their release branch.
  - A finding gets a package ecosystem only on evidence: the `ecosystem` column, or an RPM dist tag (`.el9`, `.amzn2023`) that matches the host's release. A product name alone is never evidence.
- **Assets:**
  - An asset can have several identities: a cloud instance ID, a scanner's own asset ID, an FQDN, a short name, an IP.
  - Assets that share a strong identity are merged by pointer, and `unmerge` undoes a merge.
  - Container images and repositories are assets of their own, linked to the hosts that run them and the repositories they are built from.
- **Closure that does not guess:** a finding missing from a scan is closed only when the scan proves it looked: credentialed checks, the same scan policy, and an unfiltered report. Otherwise it goes to `coverage-review`. A scan never closes another scanner's finding.
- **Feeds:** `sync-feeds` keeps dated snapshots, and `--offline` reuses them. The feeds are:
  - CISA KEV, FIRST EPSS and endoflife.date;
  - Amazon Linux, Debian (including Debian 9 to 11), Alpine and Ubuntu (20.04, 22.04, 24.04) advisories;
  - OSV for PyPI, npm, Maven, Go, crates.io and RubyGems;
  - package-registry versions, for the upgrade ceiling. This is on by default and sends package names only, never names on your `--registry-exclude` list. `--no-registry` turns it off;
  - opt-in: a Red Hat VEX mirror, and Canonical's VEX archive.

  Feed requests always use TLS and trust the operating system's certificate store, or `--ca-bundle`. `sync-feeds --list` shows each feed's newest stored copy, its age and its last download, without downloading anything. `snapshots prune --keep-runs N` keeps only the snapshots that the newest N runs name.
- **Evaluation:** `evaluate` gives each finding:
  - a lifecycle state;
  - a remediation domain;
  - an owner, from fleet rules, domain owners and teams;
  - a priority tier, from KEV, EPSS with hysteresis, CVSS as a fallback, exposure and environment;
  - a queue, an SLA, and a due date that does not slide.

  `evaluate --teams` checks that every fleet-rules owner is a registered team before it reads anything. Scoped, time-boxed exceptions (`exception add`, `revoke`, `list`) override the queue, and the reason is kept. An exception can name a Maven `group:artifact`, a scoped npm package or a Go module. An exception identical to one still in force is refused with `EXCEPTION_ALREADY_ACTIVE`.
- **Upgrades:** for language packages, Patchtrain gives:
  - the minimum safe version;
  - the highest non-breaking ceiling;
  - one target per package that clears every open advisory, and the path to it across lines;
  - warnings about runtime floors, known breaks, and ended Java or Node.js lines;
  - the parent dependency to bump.

  It also uses some shipped knowledge:
  - Tomcat embed jars are weighed against the advisories for the modules they bundle.
  - An advisory ID that OSV lacks is paired with the OSV advisory that cites the same report.
  - Spring Security targets are checked against Spring Framework targets when Spring Boot is absent.
  - A shipped list names the successors of moved artifacts (such as `bcprov-jdk15on` to `-jdk18on`), and the alternatives for retired ones (such as `atty` and `failure` in Rust).
- **Output:**
  - `report` (table and JSON), `actions`, `teams`, `context-coverage` (`--assets` lists every asset with its context and what set it), `coverage-review` and `priority-vs-source`.
  - `report --format json` gives each finding `first_seen_at`, `compensating_control_required`, and `steps` that explain its lifecycle, domain, owner, tier and queue. `--limit N --after FINDING_ID` reads a large fleet in parts of at most 20,000 findings. Each finding also has its `ecosystem`, and a code beside any reason that tells you what to run (`lifecycle_hint_code`, `package_target_hint_code`, and each parent bump's `hint_code`), so a program that shows the report elsewhere can word the advice itself.
  - `export` writes one queue, or one team's findings, as a CSV that is safe to open in a spreadsheet.
  - `plan` writes the upgrade plan as JSON (`upgrade-plan/3`), with the run's feed credits and a code beside each piece of advice. `--emit` adds three files:
    - OpenRewrite recipes, one per stage, that move each module within its own version line;
    - a Renovate config;
    - a brief.
  - `close`, `unmerge`, `exception add`, `exception revoke` and `snapshots prune` can print a `change/1` document of what changed, who changed it and why. `sync-feeds` can print `feeds/1`.
  - Every JSON document follows one output standard, `patchtrain-output/1`, set out in the [JSON output](https://github.com/Burraline/patchtrain/blob/v1.0.0/docs/guide/output.md) guide. There is a schema for each document, shipped in the package, plus error codes, warnings a program can read, and times in whole seconds ending in `Z`.
  - With `--format json`, a failure prints the `error/1` document on standard output. A wrong command line exits 2 and gives the hint `see patchtrain <command> --help`.
- **Settings schemas:** the package ships a JSON Schema for each settings file: fleet rules, teams, domains, and a generic CSV column mapping (`src/patchtrain/schemas/settings-*.schema.json`).
- **Licences:** the package ships `patchtrain/NOTICE.md`, with the MIT licence of the Node.js Security Working Group's data. `report` credits each feed the run used. `THIRD_PARTY_FEEDS.md` records each feed's terms.

### Moving from ShisaGate

The project was called ShisaGate before 1.0, and it is now **Patchtrain**, by Burraline (decision 0031):
- The command, package and import name are `patchtrain`.
- The variables use `PATCHTRAIN_`.
- The default database is `patchtrain.duckdb`.

There are no old-name aliases. The schemas still accept `shisagate-output/1` for older files. Each command warns about any `SHISAGATE_` variable still set, without printing its value, and about a `shisagate.duckdb` left at the default path. The getting-started guide's "Moving from ShisaGate" section lists the steps.

The JSON documents of pre-release builds changed before 1.0. The `upgrade-plan/2` schema stays for older plan files, and the [JSON output](https://github.com/Burraline/patchtrain/blob/v1.0.0/docs/guide/output.md) guide describes each document as 1.0 writes it.

[1.0.1]: https://github.com/Burraline/patchtrain/releases/tag/v1.0.1
[1.0.0]: https://github.com/Burraline/patchtrain/releases/tag/v1.0.0
