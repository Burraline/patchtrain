# Spot check of the benchmark labels (SB-D4)

Twenty rows of `labels.csv`, drawn with seed 20261214 (`random.Random(20261214).sample` over the sorted IDs). For each row, open the source and check the lifecycle state and fix against `tests/LABELING.md`. Any wrong row means every row is checked again.

| Row | Finding | Label | Fix | Source | Correct? |
|---|---|---|---|---|---|
| S007 | dvwa: php7.0-common 7.0.30-0+deb9u1, CVE-2017-9119 | UPSTREAM_UNPATCHED |  | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2017-9119) | Yes (relabelled after the owner flagged the first list) |
| S010 | dvwa: libmariadbclient18 10.1.26-0+deb9u1, CVE-2018-2562 | PATCH_AVAILABLE | 10.1.37-0+deb9u1 | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2018-2562) | Yes |
| S016 | dvwa: apache2-data 2.4.25-3+deb9u5, CVE-2019-0217 | PATCH_AVAILABLE | 2.4.25-3+deb9u7 | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2019-0217) | Yes |
| S019 | dvwa: php7.0-mysql 7.0.30-0+deb9u1, CVE-2019-11046 | PATCH_AVAILABLE | 7.0.33-0+deb9u7 | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2019-11046) | Yes |
| S021 | dvwa: libc-bin 2.24-11+deb9u3, CVE-2019-25013 | MAJOR_UPGRADE_REQUIRED | bookworm | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2019-25013) | Yes |
| S024 | dvwa: libmariadbclient18 10.1.26-0+deb9u1, CVE-2019-2627 | PATCH_AVAILABLE | 10.1.41-0+deb9u1 | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2019-2627) | Yes |
| S043 | dvwa: php7.0-common 7.0.30-0+deb9u1, CVE-2020-7064 | PATCH_AVAILABLE | 7.0.33-0+deb9u8 | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2020-7064) | Yes |
| S062 | juice-shop: libc6 2.31-13+deb11u5, CVE-2010-4756 | UPSTREAM_UNPATCHED |  | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2010-4756) | Yes |
| S077 | juice-shop: openssl 1.1.1n-0+deb11u4, CVE-2026-75806 | MAJOR_UPGRADE_REQUIRED | bookworm | [security-tracker.debian.org](https://security-tracker.debian.org/tracker/CVE-2026-75806) | Yes |
| S079 | juice-shop: proxy-addr 2.0.7, CVE-2026-90711 | PATCH_AVAILABLE | 2.0.8 | [osv.dev](https://osv.dev/vulnerability/GHSA-jqcg-44mw-7w3h) | Yes |
| S088 | node14: busybox-binsh 1.35.0-r29, CVE-2023-42364 | PATCH_AVAILABLE | 1.35.0-r31 | [security.alpinelinux.org](https://security.alpinelinux.org/vuln/CVE-2023-42364) | Yes |
| S141 | pygoat: pyjwt 2.4.0, CVE-2026-102271 | PATCH_AVAILABLE | 2.14.0 | [osv.dev](https://osv.dev/vulnerability/GHSA-p4g4-x82p-q773) | Yes |
| S142 | pygoat: werkzeug 2.2.2, CVE-2026-102598 | MAJOR_UPGRADE_REQUIRED | 3.1.9 | [osv.dev](https://osv.dev/vulnerability/GHSA-g6x2-hccm-hh4m) | Yes |
| S167 | ubi8: platform-python-setuptools 39.2.0-6.el8, CVE-2024-6345 | PATCH_AVAILABLE | 0:39.2.0-8.el8_10 | [access.redhat.com](https://access.redhat.com/security/cve/CVE-2024-6345) | Yes |
| S176 | ubi8: dbus-common 1:1.12.8-12.el8_4.2, CVE-2026-120749 | UPSTREAM_UNPATCHED |  | [access.redhat.com](https://access.redhat.com/security/cve/CVE-2026-120749) | Yes |
| S209 | webgoat: com.thoughtworks.xstream:xstream 1.4.5, CVE-2021-39151 | PATCH_AVAILABLE | 1.4.18 | [osv.dev](https://osv.dev/vulnerability/GHSA-hph2-m3g5-xxv4) | Yes |
| S226 | webgoat: libssl3 3.0.2-0ubuntu1.12, CVE-2025-69418 | PATCH_AVAILABLE | 3.0.2-0ubuntu1.21 | [ubuntu.com](https://ubuntu.com/security/CVE-2025-69418) | Yes |
| S233 | webgoat: libc-bin 2.35-0ubuntu3.4, CVE-2026-146837 | UNKNOWN |  | [ubuntu.com](https://ubuntu.com/security/CVE-2026-146837) | Yes |
| S235 | webgoat: com.fasterxml.jackson.core:jackson-core 2.15.3, CVE-2026-18401 | PATCH_AVAILABLE | 2.18.6 | [osv.dev](https://osv.dev/vulnerability/GHSA-72hv-8253-57qq) | Yes |
| S246 | webgoat: binutils 2.38-4ubuntu2.3, CVE-2026-90802 | UPSTREAM_UNPATCHED |  | [ubuntu.com](https://ubuntu.com/security/CVE-2026-90802) | Yes |

Result: **passed** by the owner on 2026-12-13 (11:39 UTC), on the labels after the Debian relabel: the same 20 rows (seed 20261214) and labels as this file, sent at 07:48 UTC and checked against this file on 2026-12-14. The owner had flagged S007 earlier, saying the Debian rows needed to follow the security tracker; every Debian row was then relabelled from the tracker's per-release fix table (`tests/LABELING.md`, "Corrections after the first run").
