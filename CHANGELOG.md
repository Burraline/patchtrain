# Changelog

All notable changes to Patchtrain are recorded here. The layout follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Each entry is written from the change notes merged since the last release (release process: `docs/releasing.md`).

## [1.1.0] - 2027-01-02

A minor release: plans for container images and hosts. A plan now says where each package was found, plans a package compiled into a program or bundled in another package through its owner, tells an image or host how to change, and marks a finding that is likely not affected, always with the reason. The JSON report gains `locations`, `likely_not_affected` and `fixed_version`. The schemas stay `report/1` and `upgrade-plan/3`, because fields are only added.

### Upgrading

- A database from 1.0 gains its new column the first time a command opens it. Its stored findings have no location, so package locations, and the steps for compiled and bundled packages, appear only once each asset is scanned again and the new scan file is ingested. Evaluating again is not enough.
- `plan` on a run with no findings now exits 0 instead of 1 (see Changed). A script that reads exit code 1 as "nothing to plan" must read the plan's empty `assets` instead.

### Added

- **Reports:** each `report/1` finding has `fixed_version`, the vendor's fixed version of a system package when one is known (the version the reason shows as `(fix X)`), or null, and always null for any package that is not an rpm, deb or apk one, whose target is `package_target`. For a fix only Ubuntu Pro publishes, it is that Ubuntu Pro version. The property is optional, so the schema stays `report/1`.
- **Plans:** a package compiled into a Go or Rust program, or bundled in another package (such as pip's own setuptools), is no longer planned as a version bump that would change nothing. The plan's new `owner_steps` and the brief give one step per program or package, such as "Get a release of `usr/local/bin/tool` built with `golang.org/x/net` v0.64.0 or later", with the reason. Renovate leaves them out and says why, and no lockfile is asked for them. These steps are built from the package locations, so for a database from an earlier release they appear only once the asset is scanned again and the new file is ingested (V4-D82, V4-D83, V4-D86).
- **Reports and plans:** a Trivy finding now says where its package was found: the scan's target (such as `usr/local/bin/trivy`) and the package's own path when Trivy gives one. The JSON report and the upgrade plan add `locations`, and the brief ends each package's line with `In PATH.` A database from an earlier release gains the column the first time a command opens it. Its stored findings have no location: locations appear only once the asset is scanned again and that new scan file is ingested; evaluating again is not enough (V4-D81).
- **Reports:** the JSON report gives a finding that is likely not affected (past GitHub's last known affected version, with no fix in OSV) `likely_not_affected`, with the advisory and GitHub's bound, so a reader need not parse the reason. Inside the bound, the reason now says later versions are likely not affected, according to GitHub, rather than not affected (V4-D80).
- **Plans:** the brief now tells a container image to be rebuilt (a newer base image or a build step for OS packages, a newer release or removal for a program, never an edit of files inside a program), and a host to use the package manager that installed each package, in place of "Change only these dependency versions", which stays for a repository. Each asset also gets a `Left out:` line that counts the findings the plan does not list, such as OS packages, and says why (V4-D84, V4-D85).
- **Plans and reports:** an OSV advisory that gives no fix for a package, but where GitHub says the last affected version was below a bound (such as `< 1.3.0` for a module whose vulnerable code moved elsewhere), now reads that bound. Below it, the first published release past the bound is the target. At or above it, the finding is no longer stuck with "no fixed version is known": it is `UNKNOWN`, "likely not affected, not proved", with GitHub's range in the reason, so a person can confirm it and close it with an exception, and a fix the scanner names becomes its target. It is never suppressed, because GitHub's bound can be wrong. A range with its own fix is unchanged (V4-D80).

### Changed

- **Plan:** `plan` on a run with no findings, such as one after a clean first scan or once every finding is fixed, now exits 0 with an `ok` plan whose `assets` is empty. Before, it exited 1 with `NOTHING_TO_PLAN`. `--emit` writes no file, as for any plan with no target. `NOTHING_TO_PLAN` is no longer given; a `--asset` with no finding in the run still exits 1 with `ASSET_NOT_IN_RUN`.
- **Output:** briefs, reasons and command messages no longer show internal spec IDs such as `(V4-D86)`. Runs stored earlier keep the text they were stored with until they are evaluated again.

### Fixed

- **Evaluate:** a first scan with no findings now gets a run. Before, `evaluate` refused with `NO_FINDINGS` while no finding had ever been stored, so a fleet whose every scan was clean never got a result. The run is written with no decisions, as for a fleet whose every finding is fixed, and `report`, `actions` and `context-coverage` read it. `NO_FINDINGS` now means that no scan was ever stored, and its message says so. The summary of an empty run reads "No open finding is stored; the run holds no decisions."
- **Plans:** a package with a fixable finding and one that is likely not affected keeps its target. Before, the plan took the target from whichever finding came first, so the likely-not-affected one could hide the fix, also in a program's or bundling package's step. The package's new `not_cleared` names each finding its target does not clear, with its reason. The brief says "Clears" only for the findings the target clears and names the others beside it. A step names a module installed at two versions with one minimum only once.
- **Plans:** the brief's `Left out:` line no longer says a vendor or OSV decided every not-affected finding (some are a scanner's mistake), and gives OS-package advice only for an image, host or appliance, not for a repository (V4-D85).
- **Reasons:** a version that an OSV advisory lists as affected by name, with no fixed version, gets its own reason, `OSV_NO_FIX_LISTED` ("no fixed version is known"). It no longer says later versions are not affected, which nothing in the advisory supports. The state is unchanged.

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

[1.1.0]: https://github.com/Burraline/patchtrain/releases/tag/v1.1.0
[1.0.1]: https://github.com/Burraline/patchtrain/releases/tag/v1.0.1
[1.0.0]: https://github.com/Burraline/patchtrain/releases/tag/v1.0.0
