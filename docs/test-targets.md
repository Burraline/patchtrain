# Public test targets: an end-to-end trial

Source: the test-target list of 2026-12-23, moved here on 2026-12-30 so the
trial can be repeated.

Public projects for testing Patchtrain end to end: scan, ingest, evaluate and
`plan`. `tools/trials/scan-targets.sh` runs the whole trial in one command.

**Safety:** these projects are exploitable on purpose. **Scan only.** Never
`docker run` or `docker compose up` them, and never build the source. The
script reads images straight from the registry by digest (Trivy's
`--image-src remote`, Grype's `registry:`), so no Docker daemon is involved,
and it clones the sources to read them, never to build them.

**Raw output stays out of the repository.** The script refuses a work folder
inside the repository. Scan reports hold local paths and real findings on
public images; nothing from a trial is committed.

## Running the trial

```bash
tools/trials/scan-targets.sh ~/patchtrain-trials/run-1
```

The script needs `trivy`, `grype`, `git` and `patchtrain` on `PATH`. Set
`PATCHTRAIN` to use another command, for example
`PATCHTRAIN="uv run patchtrain"`. Name targets after the folder to scan only those:

```bash
tools/trials/scan-targets.sh ~/patchtrain-trials/run-2 ubu2004-redis src-jsc
```

The script does these steps in order:

1. Scans each image with Trivy and Grype, as `linux/amd64`.
2. Clones each source at its commit and scans it with `trivy fs
   --offline-scan`. Maven Central refused many of Trivy's parent-POM
   look-ups with HTTP 429, so the source scans read offline.
3. Ingests each Trivy report into `trial.duckdb`, giving a source its
   `pom.xml` with `--build-file`. The Grype reports are kept alongside, for
   comparing the scanners.
4. Runs `sync-feeds`, which downloads the public feeds, then `evaluate`.
5. Writes `plan.json`, and `plan.brief.txt` when the plan has packages to
   upgrade (`plan` writes no brief for a plan of OS packages only).

Results go in the work folder: reports in `out/`, clones in `repos/`, and the
database and plan at the top.

The scanner benchmark's own targets are in `tests/fixtures/benchmark/README.md`
and `tools/benchmark/scan.sh`. They include RailsGoat `rails.5.0.0` and Gitea
`v1.10.0`, so those two are not repeated here.

## A. Old OS releases (images, from Vulhub)

| Name | OS | Image | Digest |
|---|---|---|---|
| `deb9-openssh` | Debian 9 | `vulhub/openssh:7.7` | `sha256:74d2d9c6f899aed40d9b3c50e6b0b0887a7275798a51f175d1577fe657cbac60` |
| `deb9-bind` | Debian 9 | `vulhub/bind:9.10.3` | `sha256:3fe40745b78ff793de643a0c54cd90707ba1f7b09a3f261642da571b0cbb7e33` |
| `deb10-openssl` | Debian 10 | `vulhub/openssl:1.0.1c` | `sha256:8fce5df96b86941fead129769d61bc29e60dbc640a95c52907cbb67c1b7fee7e` |
| `deb10-git` | Debian 10 | `vulhub/git:2.29.1` | `sha256:682223bb062fb074ae5c62b028443352feae7df11c6ecff11db69f91332c6031` |
| `deb11-couchdb` | Debian 11 | `vulhub/couchdb:3.2.1` | `sha256:c8aa96ab45cac0f7d2d03052c3c8d2ac218f79813f527bbd139678c12765f8ae` |
| `deb11-inetutils` | Debian 11 | `vulhub/inetutils:2.5` | `sha256:88a405fea6ca82504d8345a0b6cab0cd2a7f446458249c80fee79519e71d835c` |
| `ubu2004-redis` | Ubuntu 20.04 | `vulhub/redis:5.0.7` | `sha256:495ae9193570b0104163be0533a506479d1bf6df97cde0e74551ea0f94a6383f` |
| `alp34-zabbix` | Alpine 3.4 | `vulhub/zabbix:3.0.3-server` | `sha256:77a0dc6f151ddeefefba98660869d9541329d81163d86d0b062eddd0f2507d52` |
| `alp35-postgres` | Alpine 3.5 | `vulhub/postgres:9.6.7` | `sha256:66c0bb2ba0398c311bcca0d6b9373c396decbb4eb6286435659b15ec334b4315` |
| `alp37-gitea` | Alpine 3.7 | `vulhub/gitea:1.4.0` | `sha256:1cf5283b8139c72ac6775602a77e7d61e5f2efa82e085f2734b9f3b3f9388700` |

## B. Java 8 apps

| Project | Spring Boot | Source (name) | Image (name) |
|---|---|---|---|
| java-sec-code (JoyChou93) | 1.5.1 | commit `4711f4e186258c6e0dd5c3863e7c9592e7e9026a` (`src-jsc`) | `joychou/jsc@sha256:14a8bc44b6d1b86af69410dda33a32581b8e5e6ef3741e9bb104418444486c87`, CentOS 7 (`jsc`) |
| Spring PetClinic, branch `1.5.x` | 1.5.4 | commit `c36452a2c34443ae26b4ecbba4f149906af14717` (`src-petclinic`) | none |
| Vulhub `spring-security-oauth2/2.0.8` | 1.3.3 | `base/spring/spring-security-oauth2/2.0.8` (`src-oauth2`) | `vulhub/spring-security-oauth2@sha256:f4841c02e28129537bad08ab430c4f418508e575bd100ac8e6aeb98c54f82f4f`, Debian 9 (`oauth2`) |
| Vulhub `spring-messaging/5.0.4` | 2.0.1 | `base/spring/spring-messaging/5.0.4` (`src-messaging`) | `vulhub/spring-messaging@sha256:4fefd8c399958f2e77d733a6759e1e55483b8b778d6fac88796dd96ffe67153e`, Debian 9 (`messaging`) |
| Vulhub `fastjson/1.2.24` | 2.1.6 | `base/fastjson/1.2.24` (`src-fastjson`) | `vulhub/fastjson@sha256:4e61ce0bcf003d736b11e94fd9204b05e00827c021b6c09a3de9340856e4f158`, Debian 8 (`fastjson`) |
| Vulhub `shiro/1.2.4` | 2.2.2 | `base/shiro/1.2.4` (`src-shiro`) | `vulhub/shiro@sha256:c50c10d08a34a6e4cc2961722f08abbc74aa625887cb16b13bba5a07bca5bbd9`, Debian 8 (`shiro`) |

The Vulhub source paths are at commit
`45b1db10b7d45f20013686aa8e5cdf03893eb72d`. The script checks out only those
folders.

## Results of the first trial (2026-12-23)

All images were scanned with Trivy 0.77.0 and Grype 0.122.1, and the sources
with `trivy fs`.

- **Old OS:** on Trivy's findings, at most 9% stayed `UNKNOWN` on Debian 9
  to 11, and 0% on Ubuntu 20.04 and Alpine 3.4 to 3.7. Before Debian,
  Ubuntu and old-Alpine support, 79–100% stayed `UNKNOWN`. In hand checks,
  Debian was right in 8 of 10, Ubuntu in 4 of 4 and Alpine in 5 of 5. Both
  Debian misses and the Grype package-name gap have been fixed since.
- **Java:** Java 8 is read from every `pom.xml`. `plan` stages
  java-sec-code in this order: Java 17, then the latest 4.3.x, then Spring
  Framework 6.0, then the target. Moves to Boot 3, Framework 6 and
  Security 6 warn about Java 17 and the `javax` to `jakarta` change. The
  module-alignment and Guava fixes have landed since.
- **Limits:** the CouchDB Trivy report was over the old 64 MiB cap, which has
  since been fixed. Maven Central returned HTTP 429 to Trivy's parent-POM
  look-ups, hence `--offline-scan` for the sources.

## Suggested for the scanner benchmark (not part of the trial)

Adding a target to the benchmark needs a checked label for each sampled
finding, so it is separate work. These were suggested by the first trial:

- `vulhub/redis` (Ubuntu 20.04)
- `vulhub/gitea` (Alpine 3.7)
- `vulhub/inetutils` (Debian 11)
- `vulhub/spring-messaging` (module alignment)
- java-sec-code, for the upgrade-path benchmark
- these three projects, for ecosystems the benchmark lacks:

| Project | Ecosystem | Tag |
|---|---|---|
| symfony/demo | PHP (Composer) | `v1.2.0` |
| alacritty | Rust | `v0.4.0` |
| nopCommerce | .NET (NuGet) | `release-3.90` |
