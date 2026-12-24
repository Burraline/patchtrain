# Test fixtures

Everything here is synthetic. No real scan data may be added (docs/engineering_standards.md section 9): hostnames use `example.test`, addresses use documentation ranges, advisory IDs use the `CVE-2099` range.

## nessus/

| File | Purpose |
| :--- | :--- |
| `minimal.nessus` | 2 hosts. Several CVEs in one item, a no-CVE item (becomes `NESSUS-900002`), the same plugin on two ports, an informational item to skip, an informational item that carries a CVE (kept), an IP-only host, CVSS v3 and v2 |
| `no_policy.nessus` | No `<Policy>` block: policy name is absent |
| `quirks.nessus` | Invalid CVE text, unparseable and out-of-range scores, non-numeric severity, NetBIOS-only host name |
| `malformed.nessus` | Truncated XML: must fail cleanly |
| `not_nessus.xml` | Valid XML with the wrong root: must be rejected |
| `host_without_identifier.nessus` | A host with no usable name or address |
| `cpe.nessus` | Plugin 45590 output with 2.2 and 2.3 names, a mixed-case name, `p-cpe` and `x-cpe` names, an unknown part, an inline mention, a name repeated across two items, a host with no CPE, and a CPE-looking line in another plugin (must not be read) |
| `unknown_os.nessus`, `rocky_os.nessus` | One host (`host-001.example.test`) with an unrecognised OS string, and with a Rocky Linux 8 string. Used with `minimal.csv` and `minimal.nessus` for the no-OS-branch tests |
| `context.nessus` | 7 hosts for the context coverage tests: 3 `web-` hosts in 192.0.2.0/24, 2 `db-` hosts in 198.51.100.0/24, one name with no dash, one IPv6-only host with an unusable prefix |
| `context_caps.nessus` | 2 hosts with upper and mixed-case names, to show a prefix is lower-cased |
| `synthetic_small.nessus`, `synthetic_small.csv` | The same synthetic scan in both formats, written by `tools/gen_synthetic_scan.py --hosts 6 --findings-per-host 8 --seed 1`: 6 hosts, 73 items, 101 findings. A test regenerates it and compares bytes, so the generator cannot drift from the sample |
| `entity_expansion.nessus` | Nested entity definitions: must be rejected |
| `external_entity.nessus` | External entity reference: must be rejected |

## trivy/

Synthetic Trivy JSON reports. Every value is one Trivy defines (checked against its source, spec v0.2b section 3); every host is `example.test` and every advisory `CVE-2099-*` or `GHSA-2099-*`. `tests/trivy_fixtures_test.py` checks both.

| File | Purpose |
| :--- | :--- |
| `image_rhel9.json` | An RHEL 9.4 image tagged `1.4.2`: `os-pkgs` (`redhat`, one finding with no fix and status `affected`, one `kernel-headers`) and `lang-pkgs` (`npm`, one `GHSA` ID) |
| `image_amazon2023.json` | An Amazon Linux 2023 image (`amazon`) |
| `image_alpine.json`, `image_debian.json` | Alpine 3.20 (`alpine`, and `python-pkg`) and Debian 12 (`debian`) images |
| `image_no_tag.json`, `image_digest_only.json` | A reference with no tag (read as `latest`) and one by digest only, neither with `RepoTags` |
| `repository.json`, `filesystem.json` | A git repository (`pip`, `gomod`; `RepoURL`, `Branch`, `Commit`) and a filesystem (`pom`) |
| `no_vulnerabilities.json` | A result with no vulnerabilities, and `secret`, `config` and `license` results the adapter skips |
| `two_versions.json` | The same package at two installed versions in one target (`kernel-modules`, `example-lib`) |
| `missing_fields.json` | Vulnerabilities each missing one required field: ID, package name, installed version, severity |
| `statuses_and_severities.json` | Every `Status` and every `Severity` Trivy defines |
| `hostile_values.json` | A formula, an escape sequence, direction marks, a zero-width character, a line break, 3,000-character text, and an ID that is not an advisory ID |
| `wrong_types.json`, `wrong_vulnerabilities_type.json` | Wrong types: a string where a number or list is expected, `Results` as an object, `Vulnerabilities` as text or a list of non-objects |
| `not_trivy.json`, `malformed.json` | A CycloneDX document (must not be read as Trivy), and a truncated file (must fail cleanly) |

Very deep nesting and a very large report are built in the tests, not committed.

## feeds/

| File | Purpose |
| :--- | :--- |
| `kev_sample.json` | Synthetic KEV catalog in the real shape: 3 entries, one with an unknown extra field. `CVE-2099-10001` also appears in `nessus/minimal.nessus` |
| `epss_sample.csv` | Synthetic EPSS file (plain text; tests gzip it). Scores sit on the policy boundaries: 0.0499, 0.05, 0.10 |

## generic/

Synthetic inputs for the v0.2a acceptance run (`tests/v02a_acceptance_test.py`). Names use `example.test`; advisory IDs use the `CVE-2099` range.

| File | Purpose |
| :--- | :--- |
| `inventory.csv` | Generic CSV in the packaged mapping's column names: two versions of one product and a second product on one host and CVE (three findings), the same product on a second host in another application, a finding with a source ID and no product, and a row with no component and no finding ID (refused and counted) |
| `os_packages.csv` | Nessus CSV: the same `rpm` fix on two hosts (OS packages) |
| `appliance.csv` | Two embedded products on one host; the test gives the host a CPE so an ownership rule makes it an appliance |
| `dependency.csv` | One dependency on one host; the test marks its ecosystem `npm`, as an SBOM source would |
| `short_hosts.csv`, `mapping_suffix.yaml` | Short host names and a mapping that adds `domain_suffix` (and uses other column names) |
| `fleet_rules.yaml` | Owner rules for the run: an asset override, an application rule, a CPE rule, and `domain_owners` |

## Generated at test time (not committed)

`tools/anonymize_scan.py IN OUT` makes a candidate fixture from an export: see engineering standards section 9, item 6. Its output is reviewed by a person, line by line, before it is added here. `tests/anonymize_scan_test.py` plants invented identifiers and checks that none come out.

`tools/gen_synthetic_scan.py` writes a synthetic `.nessus` or Nessus CSV of any size, the same bytes for the same seed, with only `example.test` names, documentation addresses and `CVE-2099` advisories. `tests/gen_synthetic_scan_test.py` checks it parses, that ingest stores exactly the findings it reports, and that nothing falls outside the synthetic ranges. `tests/synthetic_scan_perf_test.py` (run with `PATCHTRAIN_PERF=1`) generates a file of about 50 MB and measures ingest time and peak memory.

## acceptance/

| File | Purpose |
| :--- | :--- |
| `v01b_scenarios.nessus` | The v0.1b acceptance scan (`tests/v01b_acceptance_test.py`): 19 hosts with one scenario each. RHEL 8 and 9 backports and the same advisory one build older (and one at the `ACT_SOON` tier), a Rocky host, not-affected (and below the installed minor), a fix only in the next major release, affected with no fix (not urgent and urgent), Red Hat planning no fix, an end-of-life release with and without a patch, two installed kernels, two architectures of one package, a plugin with no CVE, an appliance and an address-only host. The test supplies the Red Hat VEX files and the feeds |

## upgrades/

| File | Purpose |
| :--- | :--- |
| `labelled_upgrades.csv` | 44 real upgrades of popular public npm, PyPI and Maven packages, each labelled `broke` or `not_broke` from the target release's own notes, with the URL read (rubric `tests/LABELING.md`). Public package metadata only: no scan or fleet data. Scored by `tests/ceiling_accuracy_test.py` |
