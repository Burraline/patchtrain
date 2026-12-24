# Scanner benchmark fixtures

Source: rows SB-D2, SB-D5 and GO-D7 (`docs/spec-rows.md`). Scanned
2026-12-13.

Trimmed output of Trivy 0.77.0, Grype 0.122.1 (database built
2026-12-12T06:22:59Z, schema v6.1.10) and OSV-Scanner 2.7.1 on public targets
only. Every image was scanned as `linux/amd64` by both Trivy and Grype (Grype
was given `--platform linux/amd64`; on an arm64 host it otherwise pulls the
arm64 build), and both report the same image ID. Each report keeps the fields
the Patchtrain adapters read and only the sampled findings. A scanned repository's folder is named `/benchmark/<target>`
in all three tools.

| Target | What was scanned |
|---|---|
| dvwa | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` |
| juice-shop | `bkimminich/juice-shop@sha256:fe8cecfec60f7856a02b52072c879b1baf73f5a97faafdeb12ed9e8eaccc0c3d` |
| node14 | `node@sha256:434215b487a329c9e867202ff89e704d3a75e554822e07f3e0c0f9e606121b33` (node:14-alpine) |
| python38 | `python@sha256:8799b0564103a9f36cfb8a8e1c562e11a9a6f2e3bb214e2adc23982b36a04511` (python:3.8-slim-buster) |
| ubi8 | `registry.access.redhat.com/ubi8/ubi@sha256:6f4f2ad88d7f6590d80e6cdeeddf9d9803e9df4648f9b5e0042927403ff2ec94` (8.4) |
| ubuntu2004 | `ubuntu@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214` (20.04) |
| webgoat | `webgoat/webgoat@sha256:01672eb9aeba60d042ae1131d6de683b98fa64e9da60fa5d3daad2642a6795dd` |
| webgoat2023 | `webgoat/webgoat@sha256:2775102b8186df1656f8a69cfb7a6bf6c77b43a25fa0accd6d44e6ae04c8d3b7` (v2023.4, Spring Boot 2.7; upgrade-path set only, scanned 2026-12-14) |
| nodegoat | github.com/OWASP/NodeGoat at `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` |
| pygoat | github.com/adeyosemanputra/pygoat at `2aa4cc14f251e4a780e94e200aed6b36a5b15c21` |

Juice Shop's source at v15.0.0 (`6c95744753a77f7302f8db1e2c811e3c39d40ff7`) was
scanned too, but commits no lockfile, so no scanner reported a finding.

`sample.json` lists the 250 sampled findings (seed 20261213), drawn by
`tools/benchmark/sample.py` from the reports trimmed by
`tools/benchmark/trim.py`. A finding is distinct by target, advisory, package
and installed version; `scanners` names every tool that reported it, and each
tool's report keeps its own version of the finding. Of 6,950 distinct
findings, the sample holds apk 20, deb 107, maven 20, npm 41, pypi 25 and rpm
37; Grype reported 223 of them, Trivy 189 and OSV-Scanner 50, and 184 were
reported by two or more.

A version slot is set when a report lists more than one version of a package,
so trimming could change it. Each report therefore also keeps one finding of
every other version of a slotted package it holds. These 93 companions are
listed under `companions` in `sample.json`; they are not labelled or scored.

`tests/benchmark_fixtures_test.py` fails if any file here holds a local path,
a user name or a machine name.

## What is scored

Source: the scanner benchmark and upgrade-path benchmark specs (SB and UP
rows in `docs/spec-rows.md`), accepted 2026-12-13. Moved here 2026-12-24.

The scanner benchmark measures, on findings real scanners report, how often
Patchtrain routes a finding to the right owner and queue, gives it the right
lifecycle state and priority tier, suppresses only what should be
suppressed, and decides the same way whichever scanner reported it. It does
not compare Patchtrain with the scanners, which do not route findings, and
it uses public targets only: never fleet or customer data.

1. **By hand, once (`tools/benchmark/`):** each target is pulled by digest
   and scanned by the three tools, and each tool's version and database date
   are recorded. Images are scanned, never run.
2. **Committed:** the trimmed reports, the feeds trimmed to the sampled
   packages, synthetic fleet rules and the labels (`labels.csv`, rubric in
   `tests/LABELING.md`).
3. **Test (`tests/scanner_benchmark_test.py`):** everything is ingested into
   a temporary database and evaluated at a fixed time, with no network and no
   scanner, so it runs in CI. Each decision is compared with its label. The
   test pins the exact counts and prints precision and recall for each
   owner, queue and lifecycle state, priority-tier agreement, suppression
   precision, and agreement across scanners for findings two or more
   reported.

## Feeds

`feeds/` holds the 2026-12-13 snapshots of every feed `evaluate` reads,
trimmed by `tools/benchmark/trim_feeds.py` to the advisories and packages of
the ingested findings, in each feed's stored format, so the scoring test
(`tests/scanner_benchmark_test.py`) runs offline. `feeds.json` names each
file's feed, download time and SHA-256. Red Hat keeps only the CSAF files of
the RPM findings' 35 CVEs. The trimmed set gives the same scores as the
full feeds (about 2.9 GB, checked 2026-12-13). The Debian and Ubuntu files
fall below the size floors that tell a whole download from a cut one, so the
test lowers those floors. The Debian file keeps only version facts (each
release's status, fixed version and urgency), because the tracker states no
licence (a plan default of the move, 2026-12-23, decision 0029). These files are not under Apache 2.0:
`feeds/LICENSES.md` gives each one's source, terms, credit and changes.

`feeds/ubuntu_vex/` is the exception to the 2026-12-13 date (V4-D22).
It is Canonical's VEX archive of 2026-12-17 (88.6 MB, 80,630 CVE documents),
cut by `tools/benchmark/trim_vex.py` to the 286 CVEs the scanner reports name,
and in each only the statements and products of jammy and noble, with the
status notes that tell a deferred CVE from one not yet evaluated (176 KB). It
is added to `feeds.json` with its own time, and the scoring test builds its
extract as `sync-feeds --ubuntu-vex` does. It moves one row, S233 (jammy
"needs-triage"), from `UPSTREAM_UNPATCHED` to `UNKNOWN`; the four deferred
webgoat rows (S232, S246, S248, S250) stay `UPSTREAM_UNPATCHED`. S204 stays
wrong: VEX has no statement for noble.

## Upgrade-path set

`upgrade_sample.json` lists the upgrade-path set
(UP rows in `docs/spec-rows.md`): 17 sampled npm and PyPI rows two or
more release lines behind their first fix, and 12 findings of the Maven
target `webgoat2023` (UP-D1), trimmed with `trim.py --keep`. Its findings are
not in `sample.json` and are not scored by `tests/scanner_benchmark_test.py`.
The feeds were trimmed again on 2026-12-14 to cover them: every feed is still
the 2026-12-13 snapshot except `registry_maven`, fetched again at 20:22 UTC
for the new package names. The scanner benchmark's scores did not change.

For each row, `tests/upgrade_path_benchmark_test.py` compares the minimum safe
version and the path (every release line crossed, in order) exactly, the
runtime floor at each crossed line exactly, and the documented breaking
changes at each line by recall per category. A release line is a major
version from 1.0 up and a minor version below it (design 5.3). Distro
packages, base images and how a project's own code uses a package are out
of scope.

## Go, Ruby and Rust rows

`gitea.trivy.json`, `railsgoat.trivy.json` and `ripgrep.trivy.json` hold
Trivy 0.70.0 output (not 0.77.0 as for the targets above; the Go, Ruby and
Rust adapters read the same fields), scanned 2026-12-17 and trimmed with
`trim.py --keep` to 23 findings, one advisory per package version
(`upgrade_sample.json`, rows U013 to U035). Targets, all public:

| Target | What was scanned |
|---|---|
| gitea | the go-gitea/gitea repository at tag `v1.10.0` (`9619ccf0e54c0f8502b5e1bc7dad4d3471330f9c`) |
| railsgoat | the OWASP/railsgoat repository at tag `rails.5.0.0` (`0766ca80bf2d94acbde1dd4aaf7baf9b86afe4eb`) |
| ripgrep | the BurntSushi/ripgrep repository at tag `11.0.0` (`d7f57d9aabf90967c9b4374f2e22485b57993f00`) |

Only Trivy was run (Grype and OSV-Scanner were not installed), so these rows
name `trivy` alone. The feeds are 2026-12-17 snapshots of `osv_go`,
`osv_crates_io`, `osv_rubygems`, `registry_go`, `registry_crates` and
`registry_rubygems`, trimmed with `trim_feeds.py` and merged into
`feeds/feeds.json`; every other feed is unchanged. The scanner benchmark's
scores did not change.

## Past-support OS releases (2026-12-23)

`feeds/` gains 2026-12-23 snapshots of `osv_debian` (OSV's Debian file,
trimmed to the DSA and DLA records that name a benchmark CVE),
`ubuntu_focal`, and endoflife.date's `endoflife_debian`, `endoflife_ubuntu`
and `endoflife_alpine` lists (whole). They were trimmed with
`trim_feeds.py`, which now also matches a record's `upstream` CVE list, and
merged into `feeds/feeds.json`. Every other feed is unchanged, and the
evaluation time is still 2026-12-13. The scoring test builds the
`osv_debian` extract as `sync-feeds` does.
