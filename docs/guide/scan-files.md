# Scan files

What `ingest` reads, and how it chooses between the adapters. Source: the code at `main` and `docs/design.md` section 4, as of 2026-12-24.

## The six adapters

| Adapter | Reads | What it knows |
| :--- | :--- | :--- |
| **Nessus** | A `.nessus` (XML) file, or a Nessus CSV export | Hosts, findings, RPM packages and the running kernel, the operating system and its branch, credentialed-scan coverage, CPEs |
| **Trivy** | A Trivy JSON report (`trivy image`, `repo` or `fs` with `--format json`) of a container image, a repository or a filesystem | The artifact as one asset (`image:NAME:TAG`, tag `latest` when none, `@` plus 12 digest digits for a reference by digest only), its operating system, and each operating-system or language package vulnerability with its installed and fixed version and Trivy's severity. Secrets, configuration and licence results are skipped and counted |
| **Grype** | A Grype JSON report (`grype IMAGE -o json`, or `grype dir:/full/path -o json`) | The image or folder as one asset, named as Trivy names it, and each match. A GHSA or other non-CVE match takes its CVE when Grype lists exactly one, and keeps its own ID as the source ID. `fixed` fix versions are the scanner's fix; `wont-fix` is kept as a status and only counted. `binary` matches (a runtime found by its file) are skipped and counted. A Debian, Ubuntu or Alpine match whose first upstream names a source with no version takes the package's own version as the source version, as dpkg and apk mean it, so it is checked by its source package; a source name or version that cannot be read gives no source |
| **OSV-Scanner** | An OSV-Scanner JSON report of a folder (`osv-scanner scan source -r --format json /full/path`) | The folder as one asset: the deepest folder that holds every lockfile listed, named as Trivy names a folder (when every lockfile is in one subfolder, that subfolder is the asset). One finding per group of records that are one vulnerability, under its CVE when it has exactly one, keeping its first record ID as the source ID. The fix versions come from the records OSV-Scanner embeds, read as the OSV feed reads them. `max_severity` gives the severity band. Images are not read (they need Docker) |
| **SARIF** | A SARIF 2.1.0 log from a code scanner (CodeQL, Semgrep, `trivy config --format sarif` and others) | The repository as one `repo` asset, named from the log's `versionControlProvenance` `repositoryUri` (or `ingest --asset URL-or-path` when the log names none). One tool and one repository per file. Only security results are kept: the rule has a `security-severity` or a `security` tag (suppressed results, level `none` and `baselineState: absent` are skipped too, and counted). A finding is the tool and rule (`tool/ruleId`) at a fingerprint (`partialFingerprints`, which survive code moving), or at file, line and rule when there is none; the title carries the message and the file and line. A later log from the same tool and category (the run's `automationDetails.id` up to its last `/`, such as CodeQL's `/language:python/`; one per file) closes the results it no longer has, but only when it is complete: a run whose `results` is absent or null, or whose invocation has `executionSuccessful: false`, closes nothing and marks the missing findings `needs_review` ("the code scan failed or gave no results list"). A log never closes another tool's or category's findings or a package scanner's, and they never close its. The `cvss` column holds the rule's `security-severity` |
| **Generic** | Any CSV, through a column mapping | Host, CVE, vendor, product, version, and optionally an application name, a source finding ID and the source's own severity and SLA |

Use Nessus for a Nessus export, because it can tell a failed credentialed check from a clean host and so close findings safely. A CSV export from Nessus carries no coverage data and never auto-closes a finding unless `--assume-credentialed` says to trust it.

## Choosing: `--scanner`

```
patchtrain ingest FILE [--scanner auto|nessus|trivy|grype|osv-scanner|generic] [--mapping FILE]
```

| Option | Behaviour |
| :--- | :--- |
| `auto` (default) | Looks at the content, never the file name. A `.nessus` file with the Nessus v2 root, or a CSV whose header has columns for `plugin_id` and `host`, is read as Nessus. A JSON file with the `SchemaVersion`, `ArtifactName` and `ArtifactType` keys of a Trivy report is read as Trivy, a JSON object whose first key is `matches` as Grype, and one whose first key is a `results` list as OSV-Scanner. Anything else is read as generic. |
| `nessus`, `trivy`, `grype`, `osv-scanner`, `sarif` | Reads it as that tool's file. A file that does not look like one is refused with `FILE_NOT_RECOGNISED` and nothing is stored; the message names the adapter that does read it, when one does. There is no fall back to generic (OS-D30). |
| `generic` | Reads it through the column mapping. A Nessus export given here is refused, with a message that names the Nessus adapter. |
| `--mapping FILE` | Chooses the generic adapter. It cannot be combined with `--scanner nessus`, `trivy`, `grype` or `osv-scanner`. |

`ingest` always prints which adapter read the file and how: `detected`, `specified` or `fell back` (with `auto` only). A fall back also prints a notice on stderr saying what was expected and what was found (never a header or cell from the file).

```
$ patchtrain ingest report.csv --scanner generic
Ingested scan-d28393c5c120 (report.csv): 3 hosts, 3 findings.
Read with the generic adapter (specified).
```

Other notes:

- There is no option for the operating system: it is read from the scan (Red Hat, Rocky, Alma and, from the OS text, Ubuntu `YY.04` or `YY.10`; anything else is reported as not recognised). A Nessus finding on an Ubuntu host gets the branch but no package data yet, so it is not checked against Ubuntu's fixes.
- Only the first 64 KiB of a file is read for detection. UTF-16 files are refused ("save it as UTF-8").
- `--max-size-mb` (default 250) is the largest file accepted.
- A Trivy report is one asset per scanned image tag: `team/app:1.4.2` and `team/app:1.4.3` are different assets that share the cluster `team/app`. A file over 256 MiB, with more than 10,000 results or 1,000,000 vulnerabilities, or with a field of the wrong type, is refused. Each vulnerability entry is cut to the fields Patchtrain reads as it is decoded, so memory follows the findings kept rather than the file's size: a Debian 11 image with 17,686 findings gave a 96.7 MB report (98% of it those entries), read with a peak of about 320 MB. For a report over the limit, the error says to scan the image with Grype instead, or with Trivy's `--severity` or `--ignore-unfixed`, which leave findings out (see the filtered report rule below); a single vulnerability missing its ID, package, installed version or severity is refused and counted, and the summary says how many.
- **Scan time and order.** A `.nessus` file carries when its hosts were scanned; the earliest start (read as UTC) is stored as the scan's time. A CSV has none, and a missing, unreadable or implausible time (more than 15 hours after the ingest time) falls back to the ingest time without an error. Only a file that has a time of its own is checked: an export dated before a stored scan of the same hosts is refused (`ingest scans oldest first`, with counts and times only), because storing it after a newer one would give those hosts a wrong history. To load old exports, ingest them oldest first.
- **A filtered Trivy report.** A finding a later report of the same artifact no longer lists is closed as fixed, unless the report looks filtered: when it lists no finding of a severity (CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN) that the artifact's open or held findings have (`--severity HIGH,CRITICAL`), or no finding without a fix where they have some (`--ignore-unfixed`), the absent findings of that class are held as `needs_review` with a reason naming the class (`coverage-review` lists them), and `ingest` says so: `1 finding closed; 2 held for review because this report lists no LOW findings (was it filtered? re-ingest with --complete if not).` A report that lists the class again closes or reopens them as usual. If the report was not filtered, `ingest FILE --complete` closes them: given for a new file it closes absent findings whatever their class; given for the file already ingested it closes the findings that scan held, as long as it is still the newest scan of the artifact. **Not detected:** a `.trivyignore` or VEX file that hides single findings while their class is still listed; those close as fixed, and the closed count is the only sign.
- A repository or folder scan is one asset per URL or full path. Trivy writes the path exactly as typed, so `trivy fs .` names every folder `.`; such a report is refused, and the error gives the command to re-run from inside the folder (`trivy fs --format json --output report.json "$PWD"`), so two checkouts can never close each other's findings. `trivy fs /full/path` works too. Without a re-run, `ingest --artifact-path /full/path` gives the folder's full path for that one report: it is checked like an artifact name, it must be a full path with no white space at its start or end, and the scan records that the path came from the option. The option is refused for an image report, for a report that already names a full path or URL, and for any other scanner's file. One report given two different paths is two scans of two assets. A user name, password, query or fragment in a repository URL (`https://user:token@host/...`, `?token=...`) is left out of the asset ID. A URL whose host part is not a host with an optional numeric port is refused, which catches an unencoded `/` in a password after a user name (`https://user:p/ss@host/...`, read as host `user:p`). A `/` in a password is not detected when the text before it is itself a valid host part: no `:` (`https://to/ken@host/...`), or a `:` followed by digits or nothing (`https://user:123/abc@host/...`, `https://user:/tok@host/...`, read as host `user` and a port). `@` is allowed in a repository path, so the part after the `/` stays in the ID. Percent-encode a `/` in any credential (`%2F`), or leave credentials out of the URL. A database that stored such IDs before this rule gets them re-keyed when it is next opened (see [Configuration](configuration.md), backups).
- A worked example is in `examples/trivy`: two tags of one image, a second image and a repository, with the rules and teams that route them.
- For an image, the scan also stores the image's digest (from the reference, or the `RepoDigests` entry for the image's own name) and Trivy's `ImageID`, only when each is exactly `sha256:` and 64 lower-case hex digits. They are kept beside the scan and are not part of the asset's identity. An image given by digest only is stored with the tag `@` plus the first 12 digits of the digest, and `ingest` says so.
- The same file ingested twice is a no-op. The scan ID is a hash of the file, plus the mapping for a generic CSV, so the same file read through a different mapping is a new scan.
- `--format generic_csv`, used before 2026-11-27, was replaced by `--scanner generic`.

## Limiting a file: `--scope`

`--scope VALUE` names what a file may be about, for a caller that may only send scans of some assets. Repeat it for several entries:

| Value | Matches |
| :--- | :--- |
| `host:NAME` | The host whose asset ID is `fqdn:NAME` or `host:NAME`, without case. |
| `host:*.DOMAIN` | Any `fqdn:` host whose name ends in `.DOMAIN`, but not `DOMAIN` itself. `DOMAIN` has at least two labels. |
| `cidr:NETWORK` | The hosts whose asset ID is an `ip:` address in the network, such as `cidr:10.20.0.0/16`. The network has no host bits set. |
| `image:REPOSITORY` | Every tag and digest of the image, such as `image:registry.example.test/team/app`. A tag or digest in the value is refused. |
| `repo:ID` | The repository asset `repo:ID`, a URL or full path, without case. |

With a scope, every asset the file names must match an entry, or `ingest` refuses the whole file with `OUT_OF_SCOPE`, exits 1 and stores nothing. The message gives how many assets are outside, never which. A file stored before is checked the same way, so `--complete` on it cannot close findings outside the scope.

An asset matches by its asset ID only, the ID its findings are stored and closed under. A name or address the file gives beside it does not count. An asset whose ID comes from a cloud instance or agent ID (`cloud:`, `agent:`), or a filesystem path (`fs:`), matches no entry. A file cannot reach another asset through a link or a merge either. A host's image or source repository is named by the file, so it must match too. When storing the file would merge one of its assets with a stored asset outside the scope, in either direction, or one of its assets is already merged with one, the file is refused with `OUT_OF_SCOPE` and nothing is stored. For example, an address `ip:192.0.2.5` stored under `--scope cidr:192.0.2.0/24` is not merged into `fqdn:e.example.test` by a file given only `--scope host:*.example.test`. Give both entries to store it.

A VEX file is refused with `OUT_OF_SCOPE`, since its statements apply to every asset (OS-D28, OS-D29).

```
$ patchtrain ingest hosts.nessus --scope host:*.web.example.test --scope cidr:10.20.0.0/16
error: hosts.nessus: 1 of the file's 3 assets is outside --scope, so nothing was stored
```

A malformed value is a usage error (exit 2), and its message names the kind of value, not the value.

## The generic CSV

A mapping file names the columns. The packaged mapping (`src/patchtrain/ingest/mappings/generic_csv.yaml`) is the default and the template; copy it, edit it, and pass it with `--mapping`. Header names are compared after lower-casing and dropping every character that is not a letter or digit, so `Product Name` and `product_name` match, and the first matching column wins.

| Field | Required | Default header names |
| :--- | :--- | :--- |
| `host` | Yes, unless `cloud_instance_id` or `agent_id` is mapped | HostName, Host, Device Name |
| `cve` | Yes, unless `finding_id` is mapped | CveId, CVE, CVE ID |
| `product` | Yes, unless `finding_id` is mapped | ProductName, Product |
| `finding_id` | An alternative to `cve` and `product` | Finding ID, FindingId |
| `vendor`, `version`, `title`, `cvss` | No | ProductVendor, ProductVersion, V_Name, CvssV3, and similar |
| `application` | No | Application, Application Name |
| `severity`, `sla_days`, `sla_breached` | No | Severity, SLA, Breached |
| `fixed_versions` | No | Fixed Versions, Fixed Version, FixedVersion |
| `cloud_instance_id`, `cloud_account_id`, `cloud_region` | No | EC2 Instance ID, AWS Account ID, AWS Region (and `AwsInstanceId`, `AwsAccountId`, `AwsRegion`) |
| `agent_id` | No, and needs `agent_source` in the mapping | None by default |
| `container_image` | No | None by default |
| `source_repository` | No | None by default |
| `parent_product`, `parent_vendor`, `parent_fixed_version` | No; a vendor or fixed version needs `parent_product` | None by default |
| `os`, `os_release` | No; a release needs `os` | OS, OSPlatform, OS Platform, Operating System; OSVersion, OS Version, OS Release |
| `ecosystem` | No | Ecosystem, Package Ecosystem |

Behaviour worth knowing:

- **The host's OS.** With `os` (and `os_release`) mapped, a host gets its OS text, such as `RHEL 9.4`. Red Hat (`RHEL`, `Red Hat Enterprise Linux`, `redhat`), Rocky, Alma, Amazon Linux (2 and 2023), Debian, Alpine and Ubuntu get their branch, so their OS package findings reach the OS sources. Windows, macOS and any other name are kept as text with no branch. When a host's rows give two different OS texts, it keeps none, and `ingest` says how many hosts. A later file with no OS leaves the stored OS alone.
- **The package ecosystem, on evidence only.** Every finding is a `product` finding unless the `ecosystem` column names another: `rpm`, `deb`, `apk`, `pypi`, `npm`, `maven`, `go`, `cargo`, `rubygems` or `product`, in any case. Any other value is refused with that list. Without the column, a version whose RPM dist tag matches the host's release (`1.1.1k-12.el9` on a Red Hat, Rocky or Alma 9 host, `.amzn2023` on Amazon Linux 2023) makes the finding `rpm`. A product name alone never does: `openssl-libs` on a RHEL host with version `3.0.7` stays a product. The finding keeps its key, so adding the column to a later export updates the same findings.
- **One finding per product.** Two products on one host and CVE stay two findings, and several versions of one product on one host each get their own finding.
- **Refused rows.** A row with no product and no finding ID, or no CVE and no finding ID, is refused and counted.
- **Short host names.** A report with short names (no dot) needs `domain_suffix` in the mapping, which asserts the short names are unique; `ingest` prints how many hosts were given it. Without it, a short name is an error, unless the row also has an instance ID or an agent ID: then the short name is kept as the host's name and needs no suffix.
- **Cloud instances and scanner IDs**. A row with an EC2 instance ID (`i-` and 8 or 17 hex digits) needs no host. With its 12-digit account ID and region, the asset is `cloud:aws:<account>:<region>:<instance>`, so the same instance ID in two accounts is two hosts. A one-account file may set `cloud_account_id` and `cloud_region` once in the mapping; a row's own columns win. Without them the asset is `cloud:aws:<instance>`, and `ingest` says how many. A scanner's own asset ID (`agent_id`) becomes `agent:<agent_source>:<id>`. A value that fails its pattern stops the file, with the row number and never the value.
- **One host, several identities.** Every identity a scan gives is kept: instance, scanner ID, FQDN, short name, IP. A later scan that names the host by a strong identity (instance, scanner ID or FQDN) finds the same asset: the asset whose ID ranks lower (in the order cloud, agent, FQDN, host, IP) is merged into the other by pointer, as an IP is merged into an FQDN, and `ingest` lists the merge. A short name or an IP never merges on its own, and neither does a name that repeats across networks: an AWS private DNS name (`*.compute.internal`, `*.ec2.internal`), `localhost` or `*.localdomain`. An instance ID without an account and region joins a scoped asset only when exactly one has that instance ID; otherwise `ingest` counts it as matching more than one asset and merges nothing. A rebuilt EC2 instance has a new instance ID, so it is a new asset even with the same name. `unmerge` undoes a merge, and the pair is never merged again.
- **A host that runs an image**. With `container_image` mapped, a row that names an image (`registry/name:tag`, as for `docker pull`) puts its finding on the image asset `image:NAME:TAG`, the same asset a Trivy report of that image uses, and records that the host runs it. Twelve hosts running one image give one finding, and `report` JSON counts the hosts in `runs_on_hosts` (hosts not seen running it for 30 days are left out). The image is owned by its own rules, such as a `match_application` rule on the image name; it never takes the host's owner, and nothing on the host closes its findings. The image name is the image's application, so the row's `application` is not used for it. An unusable reference stops the file, with the row number and never the value. `ingest` counts the images and links.
- **A host or function deployed from a repository**. With `source_repository` mapped, a cell that is an `https://` URL of a repository (a host and at least two path parts, up to 200 printable ASCII characters; a trailing `.git` and `/` are dropped, and credentials, query and fragment are left out) links the row's host or function to that repository as `deployed_from`. The link is made only when the repository is already stored (ingest its scan first); a cell never makes an asset. A function is a row whose `host` or instance column names it. `ingest` says how many links it made and how many cells it did not use, and never echoes a cell. `report` JSON gives counts only: `deployed_to_hosts` on a repository's findings (hosts linked to it and seen within 30 days) and `deployed_from_repos` on a host's. Findings, owners, merges and closures stay on their own asset.
- **A library inside another product**. With `parent_product` (and optionally `parent_vendor` and `parent_fixed_version`) mapped, a row names the product that carries the library. The finding keeps the library's CVE, but its action is the parent's upgrade: domain `installed_software`, component `vendor/product` of the parent, fix the parent's fixed version (or `none`). An appliance's own product still wins. For example:

  ```yaml
  columns:
    host: [Host]
    cve: [CVE]
    product: [Package]
    container_image: [Image]
    parent_vendor: [Parent Vendor]
    parent_product: [Parent Product]
    parent_fixed_version: [Parent Fixed Version]
  ```

- **Application name.** Stored as the asset's cluster, exactly as given, and used by `match_application` ownership rules and `advisory_cluster` exceptions. If rows disagree on an asset's application, the first is kept and `ingest` prints how many assets disagreed.
- **The source's own urgency.** `severity` (one of critical, high, medium, low, informational; `Info` in any case also reads as informational), `sla_days` (0 to 3650) and `sla_breached` (true/yes/y/1 or false/no/n/0) are stored per finding and scan. Anything else is ignored, never guessed. `priority-vs-source` compares them with the run's priority.
- **Two rows, one finding, one scan.** Every row's severity, SLA days and breach flag are kept. `priority-vs-source` takes the source's least urgent reading: a finding counts as medium or low, not breached, or long SLA only when every row says so. A blank row beside a row with facts adds nothing. Title, CVSS, version and cluster are the first row's.
- **Old scans.** Scans ingested before 2026-11-27 never stored a row for a finding with blank cells, so they keep the earlier behaviour and are not backfilled. Ingesting the same file again does not change this, because it is recognised as already ingested.

## What to do with the result

```
patchtrain sync-feeds
patchtrain evaluate --fleet-rules fleet_rules.yaml
patchtrain report
```

A finding from a generic CSV has a lifecycle of `UNKNOWN` with a reason that names its ecosystem (for example "no lifecycle source for product-version findings"): RPM, Debian, Alpine, Ubuntu and language-package findings have a lifecycle source (see `how-it-works.md`), and a vendor product with no package manager does not.

**The source's fixed versions**. With a `fixed_versions` column (one version, or several separated by `,`, `;` or `|`, at most 512 characters), such a finding gets a state from the source instead: `PATCH_AVAILABLE` with the lowest fix on the installed major release (the same minor below 1.0), else `MAJOR_UPGRADE_REQUIRED` with the lowest fix on a later one. For an installed Tomcat `9.0.73` and fixes `9.0.99, 10.1.35, 11.0.3`, the fix is `9.0.99`. Product versions are read strictly: one to eight dot-separated numbers (`9.0.73`, `10.0.17763.1234`). Any other entry, and any entry after the sixteenth, is skipped and counted in the rationale, and fixes at or below the installed version are ignored. The same rule reads any scanner's fixed version for a language package (Trivy's `FixedVersion`), but only when OSV data does not decide it: not downloaded, no advisory for the package, or no usable range. An OSV result (not affected, no fix, a fix) always wins, and vendor data for RPM and Debian packages is never replaced. The rationale names the scanner as the source and the reason it stands in for.
