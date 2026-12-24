# Labelling rubric

Source: the validation benchmark, the upgrade-ceiling accuracy check and the scanner benchmark's finding labels (SB rows in `docs/spec-rows.md`), and design section 7.3. Upgrades section written 2026-12-12; findings section written 2026-12-13.

## Upgrades (`tests/fixtures/upgrades/labelled_upgrades.csv`)

Each row is one real upgrade of a popular public package, from one published version to a later one. Only public package metadata is used. There is no fleet data and no scan data, and no build or package manager is run (owner, 2026-12-11).

**Columns:** `ecosystem` (`pypi`, `npm`, `maven`), `package` (a Maven package as `group:artifact`), `from`, `to`, `label`, `kind`, `source`.

**`label`.** The label is read only from the target release's own changelog or release notes, at the URL in `source`. When a project puts the notes in its first release candidate (pytest 8.0.0rc1), that section counts.

- `broke`: the notes document one of these:
  - a removed or incompatibly changed public API, including "remove previously deprecated code";
  - a behaviour change that now rejects input or configuration that was accepted before, such as a new default limit, or a feature that is now off by default;
  - a change of module format, such as ESM only;
  - dropping a supported runtime: a Python, Node.js or Java version.
- `not_broke`: the notes list only fixes, additions, data updates or deprecations that remove nothing.

**`kind`** says what broke: `api`, `behaviour`, `runtime` (a dropped runtime version only), or `none` for `not_broke`. When notes list several kinds, `api` beats `behaviour`, and `behaviour` beats `runtime`. A runtime drop alone usually fails at install time rather than at run time: pip, npm and Maven do not pick a release for a runtime it no longer supports. The score is therefore reported both with and without `runtime`.

**Left out.** These upgrades are not in the set:

- **Unreadable notes:** the notes could not be read at their official location (a 404 or a login page). The upgrades left out on 2026-12-12 for this reason are axios 0.26.1 to 0.27.0, rxjs 6.6.7 to 7.0.0, commons-lang3 3.12.0 to 3.13.0, commons-text 1.9 to 1.10.0, commons-io 2.11.0 to 2.12.0, snakeyaml 1.33 to 2.0, certifi 2023.11.17 to 2024.2.2, and idna 3.4 to 3.6.
- **Unclear notes:** the notes do not say whether the change breaks callers. For example, protobuf-java 3.22.0 says serialising NaN in JSON is expected to fail, but not that it was accepted before.
- **Unverified labels:** a label is never guessed from memory, from a blog post, or from a bug report.

**Choosing rows.** Each row is a popular package with a well-known release. The set was chosen to include known same-major breaks, because a `SAME_BRANCH` label on a breaking upgrade is the error that matters. It is therefore **not a random sample**. Its precision shows that misses happen and what kind they are. It does not estimate how often they happen across a fleet.

**Adding a row:** read the target version's notes at their official location, record that URL, pick the label and kind by the rules above, and update the expected counts in `tests/ceiling_accuracy_test.py`.

## Findings (`tests/fixtures/benchmark/labels.csv`)

Each row of `tests/fixtures/benchmark/sample.json` (the scanner benchmark's 250 sampled findings, SB-D5) gets one label row. Labels are read from vendor data, never from Patchtrain's output (SB-D4). They were drafted by small scripts that read the raw vendor files (OSV records, Alpine SecDB, the Debian tracker JSON, Ubuntu's per-CVE JSON and Red Hat's CSAF VEX files) with their own version comparators, then checked by reading the rows; no Patchtrain code computed them. The vendor data is the public snapshot of 2026-12-13 named below; `source` is the vendor's page for the advisory.

**Columns:** `id` (the sample row), `lifecycle`, `fix` (the fixed version; for an OS package that needs a newer release, that release; else empty), `owner`, `queue`, `tier`, `ceiling` (language packages only), `suppressed`, `source`, `note`.

### Lifecycle

The states and their order are those of design section 5.3, applied to the vendor's own data for the finding's ecosystem and release. A release "past support" is one whose end of life on endoflife.date (2026-12-13) has passed.

- **Language packages (npm, PyPI, Maven): OSV.** Every OSV record whose ID or alias is the advisory and that names the package (PyPI names compared in PEP 503 form). The version is affected when any of those records' ranges or version lists covers it. Fixes are the `fixed` events of those records.
  - `PATCH_AVAILABLE`: the lowest fix above the installed version on the same release line exists. The release line is the major (the first number of the version), or the major and minor below 1.0 (`0.2.x` and `0.5.x` are different lines), as design section 5.3 defines it.
  - `MAJOR_UPGRADE_REQUIRED`: no such fix on the installed release line, but one on a later line.
  - `UPSTREAM_UNPATCHED`: affected, with no fix above the installed version (this includes malicious packages, `MAL-` records).
  - `SCANNER_FALSE_POSITIVE`: not affected, and a fix at or below the installed version.
- **Alpine: Alpine SecDB.** The fix is the `secfixes` version that names the CVE for the package's origin (source) package, in the installed branch (`v3.17` for node:14-alpine).
  - `PATCH_AVAILABLE` when that fix is above the installed version (a fix in the installed branch wins over the branch being past support, design 5.3 step 3); `SCANNER_FALSE_POSITIVE` when at or below it; `VENDOR_NOT_AFFECTED` for a `0` fix.
  - With no entry in the installed branch, the target-major check of design 5.3 step 4: the nearest later branch with at least 12 months of support left (`v3.24`, end of life 2028-06-01). A fix there gives `MAJOR_UPGRADE_REQUIRED`; no entry there gives `UNKNOWN`, because SecDB lists only fixes.
- **Debian: the Debian Security Tracker.** DVWA runs Debian 9 (stretch), python:3.8-slim-buster Debian 10 (buster) and Juice Shop Debian 11 (bullseye), all past support. Each row is read from the tracker's page for the CVE (`https://security-tracker.debian.org/tracker/<CVE>`), whose table of fixed versions keeps the old releases, for the finding's source package, in this order:
  1. A fixed version for the installed release (from a DSA or a free LTS DLA, not paid ELTS): above the installed version `PATCH_AVAILABLE` with that fix, at or below it `SCANNER_FALSE_POSITIVE`. As for Ubuntu 20.04, a fix released while the release was supported counts.
  2. `not affected` for the installed release or for `(unstable)`: `VENDOR_NOT_AFFECTED`.
  3. No line for the installed release and an `(unstable)` fix at or below the installed version: `SCANNER_FALSE_POSITIVE` (the release shipped the fix).
  4. Otherwise the target-major check on Debian 12 (bookworm, end of life 2028-06-30): `resolved` with a version, or `0`, is `MAJOR_UPGRADE_REQUIRED`; `open` (including `unimportant`, `no-dsa` and `postponed`) is `UPSTREAM_UNPATCHED`. For a source package bookworm does not ship (such as `php7.0` and `mariadb-10.1`): `(unstable)` `(unfixed)` is `UPSTREAM_UNPATCHED` (Debian never fixed it); anything else is `UNKNOWN`.

  The first version of these labels (2026-12-13) skipped steps 1 to 3 and the `(unstable)` rule, and labelled 52 of the 68 Debian rows wrongly; the owner's spot check of row S007 found it.
- **Ubuntu: Ubuntu's CVE records.** On Ubuntu 22.04 (WebGoat), the jammy status: `released` with a version above the installed one is `PATCH_AVAILABLE`, at or below it `SCANNER_FALSE_POSITIVE`; `not-affected` is `VENDOR_NOT_AFFECTED`; `needed`, `pending` and `deferred` (affected, no fix yet) are `UPSTREAM_UNPATCHED` (design 5.3 step 5); `ignored` (no fix planned) goes to the target-major check against Ubuntu 24.04, as below. `needs-triage`, or no status for the package, is `UNKNOWN`. Ubuntu 20.04 is past standard support: a fix it released before then (a version without `esm`) above the installed version is still `PATCH_AVAILABLE`, at or below it `SCANNER_FALSE_POSITIVE`, and `not-affected` is `VENDOR_NOT_AFFECTED`; a fix only in Ubuntu Pro (ESM) is also `PATCH_AVAILABLE`, with the Pro version as the fix (V4-D71; this rule replaced "not counted as available" on 2026-12-23, when S196, S197 and S200 were relabelled). Otherwise its target-major check uses Ubuntu 24.04 (end of life 2029-05-31), because 22.04 has less than 12 months left: `released` or `not-affected` there is `MAJOR_UPGRADE_REQUIRED`, `needed`, `deferred` or `ignored` (no fix planned, the "Will not fix" of design 5.3 step 4) is `UPSTREAM_UNPATCHED`, anything else `UNKNOWN`.
- **Red Hat: the CSAF VEX file for the CVE.** The rules of design 5.3 for RHEL 8.4 (`ubi8/ubi:8.4`): the binary package's status in the stream chosen there. Red Hat names RHEL 8.10's main stream `...Z.MAIN.EUS`; it is the main stream. A package whose version has no minor in its dist tag (plain `el8`) has no known stream, so a `not affected` status is `UNKNOWN` (unconfirmed), as the design says.
- Version order: PEP 440, SemVer (npm), Maven's order of numbers and qualifiers, `apk` and `dpkg` order, `rpmvercmp`.

### Owner, queue, tier and suppression

- **Owner:** the first rule of `fleet_rules.yaml` that matches the target and the finding's remediation domain (OS packages in an image are `container_image`, language packages `application_dependency`), else `domain_owners`. An owner that does not accept the domain in `teams.yaml` gives `unassigned`.
- **Tier:** the rules of design section 5.5 for production and internet exposure (the fixture's defaults), with KEV and EPSS from the snapshot. When EPSS has no score (an advisory with no CVE), the CVSS fallback uses the score the last report ingested gives (the test ingests reports in file name order). The Grype and OSV-Scanner adapters keep no CVSS score (GO rows in `docs/spec-rows.md`), so such a row from them alone is `UNSCORED`.
- **Queue:** the Stage 3 matrix of design section 5.5 from the tier and the lifecycle state.
- **Exceptions:** the test adds the three synthetic exceptions in `exceptions.json` (design section 5.5, Stage 4). `false_positive` and `risk_accepted` make a matching row `SUPPRESSED`; `compensating_control` puts it in `COMPENSATING_CONTROL`. An advisory-cluster exception matches the image name; an advisory-owner exception matches the owner above.
- **Suppressed:** a row is suppressed when its lifecycle is `VENDOR_NOT_AFFECTED` or `SCANNER_FALSE_POSITIVE`, or a `false_positive` or `risk_accepted` exception matches it.
- **Ceiling** (npm, PyPI, Maven): the newest version the registry lists on the installed major, leaving out pre-releases and versions the registry withdrew (npm `deprecated`, PyPI `yanked`). Empty when every version on that major is withdrawn; `n/a` when the registry data was not downloaded for the package.

### Left out and other notes

- A row whose vendor data cannot be read is left out, with the reason in `note`.
- `note` records anything a reader checking the row needs, such as the source package or the target release.
- Companion findings (`companions` in `sample.json`) keep the reports' version slots and are not labelled.

### Corrections after the first run (2026-12-13)

The first scoring run was read against this rubric and the design, not against the engine's answers, and seven labels broke the written rules: five language rows below 1.0 were labelled `PATCH_AVAILABLE` across a minor (`0.2.2` to `0.5.0`), which design section 5.3 counts as another release line, and two Red Hat rows on a plain `el8` dist tag were labelled `VENDOR_NOT_AFFECTED`. They now follow the rules above. The run also found two engine bugs, which were fixed in the engine and not in the labels: one scanner closed another's findings, and Red Hat `MAIN.EUS` streams were ignored.

### Re-check of every non-Debian row (2026-12-14)

SB-D4 says one wrong row in the owner's spot check means every row is re-checked. After row S007, only the 68 Debian rows were relabelled; the other 182 rows (20 Alpine, 39 Ubuntu, 37 Red Hat, 86 npm, PyPI and Maven) were not re-checked then. They were re-checked on 2026-12-14: a new script, written from this rubric and design section 5.3 without reusing the first labelling scripts, relabelled each row's lifecycle and fix from the same vendor data (the committed 2026-12-13 snapshots in `feeds/`, and Ubuntu's per-CVE JSON of the same day), and the result was compared with `labels.csv`.

- 176 of the 182 rows matched in lifecycle and fix.
- Three Red Hat rows (S157, S164, S186) had the right lifecycle (`MAJOR_UPGRADE_REQUIRED`) but a broken `fix`: `RHEL` instead of `RHEL 9`, with the rest of the text pushed into `note`. They are corrected. `fix` is not scored, so the counts do not change.
- Three Ubuntu rows (S194, S195, S216) are `ignored` on Ubuntu 24.04, which the Ubuntu rule above did not list. Design 5.3 step 4 counts "Will not fix" on the target release as `UPSTREAM_UNPATCHED`, so the labels stand and the rule now lists `ignored`.

No lifecycle label changed. Owner, queue, tier and suppression follow from the lifecycle and the fixture rules, and were not re-derived; the `ceiling` column (registry data) was not re-checked.

## Upgrade paths (`tests/fixtures/benchmark/upgrade_paths.csv`)

Source: the upgrade-path benchmark spec (UP rows in `docs/spec-rows.md`, accepted 2026-12-13). Written 2026-12-14.

Each row is one release line crossed on the way from an installed version in `upgrade_sample.json` to its minimum safe version. The rows of one `id` are its path, in order.

**Columns:** `id`, `package`, `installed`, `advisory`, `min_safe`, `line`, `newest`, `still_vulnerable`, `runtime`, `breaks`, `pairs_with`, `source`, `note`.

- **`min_safe`:** the lowest stable release above the installed version that the advisory does not affect. For npm and PyPI the advisory data is the trimmed OSV snapshot, as for the findings above. For the Spring rows it is the vendor's own advisory on `spring.io/security`, because OSV leaves out some affected lines. A fix the advisory lists as "Enterprise Support Only" is not counted: only a release published on Maven Central is.
- **`line`:** a major from 1.0 up, a minor below 1.0 (design 5.3); Django and Spring by their feature release (`4.2`, `6.1`), as UP-D2 says. Every line above the installed one up to the line of `min_safe` is listed, using the versions the registry listed on 2026-12-14 (npm and PyPI JSON, Maven Central `maven-metadata.xml`), stable releases only.
- **`newest`:** the newest stable release in the line on that date.
- **`still_vulnerable`:** whether `newest` is affected. `unassessed` is for a Spring line the vendor advisory does not list, lying between lines it does list (Spring Boot 3.0 to 3.2, Security 6.0 to 6.2): the advisory says nothing about it, so it is not counted as safe.
- **`runtime`:** the runtime `newest` declares: npm `engines.node`, PyPI `requires_python`, or for Maven the Java version in the project's release notes or migration guide. Empty when none is declared.
- **`breaks`:** the categories of UP-D3, semicolon separated, read by hand from the project's own changelog, release notes or migration guide at `source`, for the first release of the line. `runtime_floor` is set when the notes say a runtime version was dropped or is now required, or when the declared lowest runtime rises from the previous line (an undeclared runtime before does not count). `paired_framework` is set when the line only works with certain lines of another package, named in `pairs_with` (from the package's own POM or dependency range, or the release notes). For Spring Boot, Data and Security, `pairs_with` is the Spring Framework line the release's POM uses, and the category is set only where that line differs from the previous line's (Boot 2.7, Data 2.7 and Security 5.7 use 5.3), because the break is having to move the framework too. `none documented` when the notes list no break; `not read` when the notes could not be read at their official location (jose4j, 2026-12-14), and such rows are left out of the break score.
- **`note`:** the breaks in a few words, for a reader checking the row.

**Go, Ruby and Rust rows (U013 to U035, written 2026-12-17).** One row per package version, at the line of the minimum safe version, with no crossed lines before it (these findings are not two lines behind; they are chosen for the runtime-floor warning). `runtime` is the fix's floor as its registry states it: the `go` line of its `go.mod` (`>=1.25.0`), a gem's `required_ruby_version` as written, a crate's `rust_version` (`>=1.36`), empty when it states none; `source` is the registry address. `breaks` is `runtime_floor` when the fix's floor is above the installed version's (a version that states none has the lowest floor, and a Go pseudo-version's floor is unknown, so no label) and `not read` otherwise: **no changelog was read for these rows, so the other break categories are not labelled.** `newest` is the newest final, non-withdrawn release on the line in the registry list. `still_vulnerable` is whether that release is inside the advisory's affected ranges in OSV's data. These labels come from the same public registries Patchtrain reads, so for the runtime floor they test the wiring (names, versions, the Go and Ruby choices of build and file), not an independent source; the spot check is the owner's.
