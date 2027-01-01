# Getting started

From a clean checkout to a prioritized report on your own scan. Source: the code at `main` and the real CLI, as of 2026-12-24.

## 1. Install

To run a release without a clone, install its wheel from the [Releases page](https://github.com/Burraline/patchtrain/releases) as the [README](../../README.md#install-as-a-command) shows. Patchtrain is not on PyPI, and a package named `patchtrain` there is not this project, so never install it by name. The steps below use a clone, which the demo needs.

[uv](https://docs.astral.sh/uv/) installs Python 3.14 and the locked dependencies.

This clones the latest release, 1.0.1. `main` is usually ahead of it and calls itself a development version.

```
git clone --branch v1.0.1 https://github.com/Burraline/patchtrain.git
cd patchtrain
uv sync --all-extras
uv run patchtrain --help        # every command
```

### Behind a TLS-inspecting proxy

Some enterprise networks re-sign HTTPS traffic with their own certificate authority. On such a network `uv sync` can stop with `invalid peer certificate: UnknownIssuer`. This happened in a test on 30 November 2026, and the steps below fixed it with verification left on.

- **Installing:** make uv trust the operating system's certificate store, where the proxy's CA is installed, and run the install again. This keeps verification on.

  ```
  export UV_SYSTEM_CERTS=true
  uv sync --all-extras
  ```

- **Feeds:** `sync-feeds` already uses the operating system's store, so a proxy CA that is installed there works with no setting. If the CA is only in a file, `sync-feeds --ca-bundle /path/to/bundle.pem` (or `PATCHTRAIN_CA_BUNDLE`) trusts that bundle instead (see [Configuration](configuration.md)).
- **Never turn verification off.** No Patchtrain setting does, and none is needed. Turning it off for uv or pip would let anyone on the path alter the packages that are installed.
- **Keep the database outside the checkout**, as in the next section, so a scan and its feed snapshots are never inside the repository.

## Where the data lives

Everything is one DuckDB file. A scan holds hostnames, addresses, installed software and the vulnerabilities of named hosts, so the file is sensitive.

- Set `PATCHTRAIN_DB` (or pass `--db PATH` before the command) to a path **outside the checkout**, ideally on an encrypted volume. The default `./patchtrain.duckdb` is ignored by git, but `git add -f` would still publish it.
- Feed snapshots are stored beside it, in `<db>.snapshots/`.
- Never commit real scan exports. Test fixtures are synthetic.

```
mkdir -p ~/patchtrain-data
export PATCHTRAIN_DB=~/patchtrain-data/patchtrain.duckdb
```

The database is created, and upgraded when needed, the first time a command opens it. `patchtrain init-db` does only that.

### Moving from ShisaGate

Patchtrain was called ShisaGate before 2026-12-24 (decision 0031). The old names stopped working at the rename, with no aliases. An existing setup moves in four steps:

1. Reinstall the package. The command is `patchtrain`.
2. Rename the database and the files beside it together: `shisagate.duckdb` to `patchtrain.duckdb`, and its `.snapshots/` folder, `.registry-exclude.txt` and `.bak.*` files to the same new name. Or keep the old file and pass `--db`. The database itself needs no change.
3. Rename every `SHISAGATE_` variable to `PATCHTRAIN_`, for example `SHISAGATE_DB` to `PATCHTRAIN_DB`, in the shell profile, CI or service file.
4. Write any saved OpenRewrite file again with `plan --emit openrewrite`, since its recipe names are now `patchtrain.UpgradePlan`.

Until then, each command prints a warning on standard error for every `SHISAGATE_` variable still set, naming its new name but never its value, and for a `shisagate.duckdb` in the working folder when `patchtrain.duckdb` is missing and no database is named. The old names still do nothing.

JSON files saved before the rename say `shisagate-output/1`, and the schemas still accept them. Reasons stored by earlier runs keep the old name in their text.

## 2. Try the demo

`examples/demo/` holds a small synthetic scan with real public CVE IDs, so the live feeds give every tier.

```
uv run patchtrain ingest examples/demo/demo.nessus
uv run patchtrain sync-feeds --osv none --no-registry --no-amazon-linux --no-debian --no-alpine --no-ubuntu
uv run patchtrain evaluate
uv run patchtrain report
uv run patchtrain evaluate --fleet-rules examples/fleet_rules.example.yaml
uv run patchtrain report
```

The demo hosts run RHEL, so that `sync-feeds` fetches only KEV, EPSS and endoflife.date. A plain `sync-feeds` downloads every default feed (see [Network use](#network-use)). The first `evaluate` has no rules, so every asset has unknown exposure and environment and is treated as internet-facing production. The second gives the assets a context, and some findings drop to a lower tier. `examples/demo/README.md` has the expected output.

## 3. Use your own scan

1. **Ingest** the export. `ingest` says which adapter read it and how it was chosen. See [Scan files](scan-files.md).
   ```
   uv run patchtrain ingest scan.nessus
   ```
   A repeat of the same file is recognised and does nothing.
2. **Sync the feeds.** Run it again whenever you want fresh data (EPSS changes daily). `--offline` reuses the stored snapshots and makes no request.
   ```
   uv run patchtrain sync-feeds
   ```
3. **See what the rules cover.** `context-coverage` is read-only. It shows how many assets and findings have an unknown exposure, environment or owner, and suggests rules to add. It prints counts and suggested patterns only, never a scanned host name or address.
   ```
   uv run patchtrain context-coverage --fleet-rules fleet_rules.yaml
   ```
4. **Write `fleet_rules.yaml`** (and optionally `teams.yaml`) from `examples/`. See [Configuration](configuration.md).
5. **Evaluate and read the report.**
   ```
   uv run patchtrain evaluate --fleet-rules fleet_rules.yaml --teams teams.yaml   # --teams is optional
   uv run patchtrain report                 # --format json, --tier ACT_NOW
   uv run patchtrain actions                # counts per queue and domain
   ```
6. **Hand the work out.** `export` writes one queue, or one team's findings, as a CSV that is safe to open in a spreadsheet.
   ```
   uv run patchtrain export --queue PATCH --output patch.csv
   uv run patchtrain export --owner middleware-ops --teams teams.yaml   # to that team's output_dir
   uv run patchtrain export --owner linux-platform --output linux.csv
   ```
   The CSV holds the same host names and findings as the database: treat it as sensitive.

`evaluate --dry-run` computes everything and writes nothing.

**One step.** When a new scan arrives and the feeds are already synced, `run` does the ingest and the evaluate together:

```
uv run patchtrain run scan.nessus --fleet-rules fleet_rules.yaml
```

It is the same as `ingest` followed by `evaluate`, with the same options. Use `evaluate` alone when nothing new was scanned (fresh feeds, a changed rule or exception).

## What to do when

| Situation | Command |
| :--- | :--- |
| A new scan arrived | `run` (or `ingest`, then `evaluate`) |
| Feeds should be fresh | `sync-feeds`, then `evaluate` |
| Rules or exceptions changed | `evaluate` |
| A finding was fixed outside a scan | `close FINDING_ID --reason TEXT` |
| A finding is stale or needs review | `coverage-review` |

## Network use

`sync-feeds` is the only command that uses the network, and `--offline` makes it use none. Every feed is a whole file that is the same for every user, so nothing of yours is sent, except the package names in the registry lookup below.

**Downloaded by default:**
- CISA KEV, FIRST EPSS and endoflife.date (the RHEL, Node.js, JDK, Debian, Ubuntu and Alpine lists).
- Amazon Linux advisories for AL2 and AL2023, from `cdn.amazonlinux.com` (about 4.2 MB in all, checked against the SHA-256 Amazon publishes). `--no-amazon-linux` (or `PATCHTRAIN_AMAZON_LINUX=0`) skips them.
- The Debian Security Tracker's bulk file, from `security-tracker.debian.org` (about 16 MB, gzipped). For Debian 9 to 11, OSV's Debian file (about 95 MB) and the tracker's CVE list are downloaded as well. `--no-debian` skips all three.
- Alpine SecDB for every Alpine release, from `secdb.alpinelinux.org` (the index and two small files per release). `--no-alpine` skips it.
- Canonical's OVAL files for Ubuntu 20.04, 22.04 and 24.04, from `security-metadata.canonical.com` (about 10 to 14 MB each). `--no-ubuntu` skips them.
- OSV data for application packages: one file per ecosystem from `storage.googleapis.com` (PyPI 38 MB, npm 223 MB, Maven 11 MB, Go 13 MB, crates.io 4 MB, RubyGems 6 MB). A later sync fetches only the files that changed, and continues a download that was interrupted where it stopped (OS-D39). `--osv pypi,npm` (or `PATCHTRAIN_OSV`) downloads only those, and `--no-osv` (or `--osv none`) none. An ecosystem that is not downloaded gives `UNKNOWN`, with a reason such as "OSV data for pypi not downloaded (sync-feeds --osv pypi)".

**The package registry lookup sends names.** By default `sync-feeds` asks `registry.npmjs.org`, `pypi.org`, `repo1.maven.org`, `index.crates.io`, `proxy.golang.org` and `rubygems.org` which versions of your packages are published, and what runtime each needs. It sends at most one request a second, and before sending it prints how many requests go to which host. It never sends a host, image, repository or CVE. Most packages take one request, which names only the package. Three cases take more, and each request names a published version:
- **Go:** the `go.mod` of up to 60 of the versions the proxy lists, so the first run is slow and says how long. None of them is chosen by what you run.
- **Maven:** the first release of each of the newest 20 version lines (`--maven-lines`), for its Java level, and the POM of the newest release, to see whether the package moved. None of them is chosen by what you run.
- **PyPI parents:** for a PyPI package with a fix target and a direct parent, the documents of up to 40 of the parent's releases, starting at the first release of the major.minor line of the lowest version you run (3.2.0 for 3.2.7), so pypi.org can tell which line of the parent you run, though usually not the exact version. These requests are how `plan` names the parent release to bump to.

To keep names off the wire, or turn the lookup off:
- Internal and private package names must stay off the wire. The first run creates `<database>.registry-exclude.txt`, empty, and **that run sends every name**. To keep names off the wire from the start, list your internal and private packages in that file before the first run, one prefix per line (for example `@acme/` or `com.acme.`, matched case-insensitively).
- `--no-registry` (or `PATCHTRAIN_REGISTRY=0`) turns the lookup off.

**Off by default:**
- **Red Hat data.** By default no request goes to Red Hat. `sync-feeds --redhat-mirror` (or `PATCHTRAIN_REDHAT_MIRROR=1`) downloads Red Hat's public VEX archive once (about 432 MB, 2.0 GB once stored, measured on 2026-11-25), then the files Red Hat lists as changed, so no request names one of your CVEs. Without it, every RPM finding's lifecycle is `UNKNOWN` ("Red Hat lookup not enabled"). If the mirror stops part-way:
  - the files already fetched are kept, including the bulk seed;
  - the error names the CVE ID of the file that failed;
  - `sync-feeds` exits 1 after printing the feeds it did store;
  - the next run continues from where it stopped.

  Stored Red Hat files that no snapshot lists are removed after a mirror run.
- **Canonical's VEX archive.** `sync-feeds --ubuntu-vex` downloads it: one file, about 89 MB packed and 32 GB unpacked, read once in about 6 minutes. It tells an Ubuntu CVE that Canonical has not yet evaluated from one that needs a fix.

**Certificates.** Feed requests always verify the server certificate and use the operating system's store, so an enterprise proxy CA works. `sync-feeds --ca-bundle /path/to/bundle.pem` (or `PATCHTRAIN_CA_BUNDLE`) trusts only that bundle; an unreadable file stops the run without printing its path. There is no setting that turns verification off.
