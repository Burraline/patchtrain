<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/patchtrain-lockup-on-dark.svg">
    <img src="docs/images/patchtrain-lockup-on-light.svg" alt="Patchtrain" width="263" height="64">
  </picture>
</p>

# Patchtrain

Context-driven vulnerability triage and routing. Scanner output goes in. Out comes a prioritized list of what to fix, who fixes it, by when, and which version to move to.

- **Prioritizes by real risk**, not scanner severity: CISA KEV (known exploited), FIRST EPSS (likelihood of exploitation), and what you say about each asset (internet-facing or internal, production or not).
- **Routes each finding** to a queue (patch, modernize, compensating control, triage, suppressed, deferred), an owning team and a deadline. The owner comes from the kind of change that fixes it: an OS package, an appliance, installed software, an application dependency, application code or a container image.
- **Knows when a patch exists.** Distro trackers and OSV say whether a fix is published for the installed release, a backport already covers it, or the way out is a major upgrade.
- **Plans the upgrade** for application dependencies: the lowest safe version, the highest one that should not break, one target per package that clears every open advisory, the path there, and what may break on the way. `plan` writes it as JSON, OpenRewrite recipes or a Renovate config.
- **Runs on your machine.** One DuckDB file, no server, no account. Feeds are whole-file downloads that are the same for every user, and your scan data stays on the machine. There is one exception: by default `sync-feeds` asks the public package registries which versions of your packages exist. That sends the **names** of those packages, and no host, image, repository or CVE. One look-up also gives away part of a version you run: for a PyPI package's direct parent, the releases asked for start at the first release of the major.minor line of the lowest version you run (3.2.0 for 3.2.7), so pypi.org can tell which line of the parent you run, though usually not the exact version. Names on your exclusion list are never sent, and `--no-registry` turns the lookup off. See [getting started](docs/guide/getting-started.md).

## How it works

```
scanner output ──> ingest ──> evaluate ──> report / actions / export / plan
 (Nessus XML/CSV,   stores      applies       prioritized list, queues,
  Trivy, Grype,     assets and  KEV, EPSS,    owners, deadlines,
  OSV-Scanner,      findings    lifecycle,    upgrade targets
  SARIF, VEX,                   your rules
  generic CSV)         ^           ^
                       |           └── sync-feeds (KEV, EPSS, endoflife.date,
                       |               OS advisories, OSV, registries)
                       └── fleet_rules.yaml, teams.yaml, domains.yaml (optional)
```

## Quick start

You need [uv](https://docs.astral.sh/uv/). It installs Python 3.14 and the locked dependencies. This clones the latest release, 1.0.0; `main` is where development happens, so it is usually ahead of the latest release and calls itself a development version (such as `1.1.0.dev0`).

```
git clone --branch v1.0.0 https://github.com/Burraline/patchtrain.git
cd patchtrain
uv sync --all-extras

export PATCHTRAIN_DB=~/patchtrain-demo.duckdb       # keep it outside the repository
uv run patchtrain ingest examples/demo/demo.nessus # a small synthetic scan
uv run patchtrain sync-feeds --osv none --no-registry --no-amazon-linux --no-debian --no-alpine --no-ubuntu
uv run patchtrain evaluate --fleet-rules examples/fleet_rules.example.yaml
uv run patchtrain report
```

The demo hosts run RHEL, so the `sync-feeds` line above fetches only what they need: KEV, EPSS and endoflife.date, a few seconds. A plain `sync-feeds` downloads every default feed, several hundred MB the first time.

A trimmed report (run on 2026-12-24; feeds change daily, so yours will differ):

```
TIER      RULE  ADVISORY        PACKAGE       LIFECYCLE  QUEUE          OWNER              SLA DUE            ASSET
ACT_NOW   1     CVE-2021-44228  log4j         UNKNOWN    TRIAGE_REVIEW  linux-platform     2026-12-25 14:56Z  ext-web-01.example.test
ACT_NOW   5     CVE-2023-38545  curl          UNKNOWN    TRIAGE_REVIEW  payments-platform  2026-12-25 14:56Z  legacy-pay-01.example.test
ACT_SOON  4     CVE-2021-44228  log4j         UNKNOWN    TRIAGE_REVIEW  linux-platform     2026-12-30 14:56Z  dev-app-01.example.test
UNSCORED  15    NESSUS-700009   700009        UNKNOWN    TRIAGE_REVIEW  payments-platform  2026-12-30 14:56Z  legacy-pay-01.example.test
TRACK     11    CVE-2023-3817   openssl-libs  UNKNOWN    TRIAGE_REVIEW  linux-platform     2027-01-22 14:56Z  ext-web-01.example.test
DEFER     12    CVE-2023-3817   openssl-libs  UNKNOWN    DEFERRED       linux-platform     -                  dev-app-01.example.test
```

The same CVE lands in different tiers on different hosts because the context differs. The lifecycle is `UNKNOWN` because Red Hat data is opt-in (`sync-feeds --redhat-mirror`), and the report's `REASON` column says so. The demo and its expected output are in `examples/demo/README.md`.

> **Keep the database outside the repository.** A scan holds hostnames, addresses and installed software, which is sensitive. Never commit real scan exports. See [Getting started](docs/guide/getting-started.md#where-the-data-lives).

## Install as a command

To use `patchtrain` without a clone, install a release as a tool. You need [uv](https://docs.astral.sh/uv/), which fetches Python 3.14 when the machine lacks it. The [latest release](https://github.com/Burraline/patchtrain/releases/latest) is 1.0.0, and every release is on the [Releases page](https://github.com/Burraline/patchtrain/releases). This installs 1.0.0's wheel:

```
uv tool install --python 3.14 https://github.com/Burraline/patchtrain/releases/download/v1.0.0/patchtrain-1.0.0-py3-none-any.whl
patchtrain version
```

That puts `patchtrain` on your `PATH`, and `uv tool uninstall patchtrain` removes it. `uv tool install --python 3.14 git+https://github.com/Burraline/patchtrain@v1.0.0` installs the same release from its tag. To move to a later release, run the same command with its version and `--force`. `pipx install --python python3.14` takes the same wheel URL.

**Patchtrain is not on PyPI.** A package named `patchtrain` there is not this project, so never install it by name (`pip install patchtrain`, `pipx install patchtrain` or `uv tool install patchtrain`). Each release has a `SHA256SUMS` file and a provenance attestation: `gh attestation verify patchtrain-<version>-py3-none-any.whl --repo Burraline/patchtrain` checks a downloaded wheel. The release process is in [docs/releasing.md](docs/releasing.md).

The database is the file named by `PATCHTRAIN_DB` or `--db`, wherever you run the command. Keep it outside any repository, as above.

## Read next

| I want to... | Read |
| :--- | :--- |
| Install it and run my own scan | [Getting started](docs/guide/getting-started.md) |
| Understand tiers, queues, deadlines and owners | [How it works](docs/guide/how-it-works.md) |
| Feed it a scanner's output | [Scan files](docs/guide/scan-files.md) |
| Tell it which assets are internet-facing, production, or owned by whom | [Configuration](docs/guide/configuration.md) |
| Look up a command and its options | [Command reference](docs/guide/commands.md) |
| Read its JSON from a script | [JSON output](docs/guide/output.md) |
| Read the full rules | [Design](docs/design.md) |
| Change the code or the design | [Contributing](CONTRIBUTING.md), then the [documentation index](docs/README.md) |
| Report a security problem in Patchtrain | [Security policy](SECURITY.md) |

## Status

Patchtrain is a command-line tool, and every command above is built. The latest release is 1.0.0 ([changelog](CHANGELOG.md)). `main` is ahead of it and is not a release. What is built and what is not is in [design section 9](docs/design.md#9-scope). A web UI and server are a separate project, `patchtrain-server`, which is not public yet (decision 0026). Work is tracked in this repository's GitHub Issues.

## Develop

```
uv sync --all-extras
uv run nox          # format, lint, types, layers, security, tests (80% coverage gate)
```

How we work: [CONTRIBUTING.md](CONTRIBUTING.md). Rules: `docs/engineering_standards.md`. Feed terms and attribution: `THIRD_PARTY_FEEDS.md`. License: Apache 2.0 (`LICENSE`). The trimmed feed data used as benchmark test data keeps its sources' own terms (`tests/fixtures/benchmark/feeds/LICENSES.md`).
