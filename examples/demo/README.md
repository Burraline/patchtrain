# Demo scan

`demo.nessus` is a small synthetic Nessus export for trying Patchtrain against the live feeds.

**What is real and what is not.** The hosts (`*.example.test`), addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), package versions, and plugin text are made up. The four CVE IDs are real and public (CVE-2021-44228, CVE-2022-4450, CVE-2023-3817, CVE-2023-38545). The CVSS scores in the file are illustrative. A CVE ID is a public name, not scan data. They are chosen so that, against the live CISA KEV and FIRST EPSS feeds, the report shows every priority tier:

| CVE | Why it is here |
| :--- | :--- |
| CVE-2021-44228 | In the CISA KEV catalog: `ACT_NOW`, or `ACT_SOON` on an internal development host |
| CVE-2023-38545 | High EPSS, not in KEV |
| CVE-2022-4450 | Middle EPSS (about 0.3), not in KEV |
| CVE-2023-3817 | Low EPSS (about 0.03), not in KEV |
| (no CVE) | A weak-cipher finding with no CVE and no score: `UNSCORED` |

Feeds change, so a later run can differ (EPSS moves daily). The test suite never uses live feeds: `tests/demo_test.py` checks the outcomes below with small fake feeds, and `tests/fixtures/` keeps its `CVE-2099` IDs.

## Run it

From the repository root, with the database outside the repository (scan data is sensitive):

```
export PATCHTRAIN_DB=~/patchtrain-demo.duckdb
uv run patchtrain ingest examples/demo/demo.nessus
uv run patchtrain sync-feeds                      # downloads KEV, EPSS, endoflife.date (no Red Hat)
uv run patchtrain evaluate                        # no fleet rules: everything is treated as internet-facing production
uv run patchtrain report
uv run patchtrain evaluate --fleet-rules examples/fleet_rules.example.yaml
uv run patchtrain report
```

Without fleet rules every asset has unknown exposure and environment, which the engine treats as internet-facing production, so both Log4j findings are `ACT_NOW`. With `examples/fleet_rules.example.yaml` the development host is internal and non-production, and the same CVE drops to `ACT_SOON`.

## Output of 2026-11-25

With the fleet rules (columns trimmed to fit; `PACKAGE` tells apart two findings of one CVE on one host). The Red Hat mirror is off, so every RPM finding is `UNKNOWN` and goes to `TRIAGE_REVIEW` with the SLA the matrix gives an unknown lifecycle:

```
TIER       RULE  ADVISORY        PACKAGE       QUEUE          SLA DUE            ASSET
ACT_NOW    1     CVE-2021-44228  log4j         TRIAGE_REVIEW  2026-11-27 08:17Z  fqdn:ext-web-01.example.test
ACT_NOW    5     CVE-2023-38545  curl          TRIAGE_REVIEW  2026-11-27 08:17Z  fqdn:legacy-pay-01.example.test
ACT_SOON  4     CVE-2021-44228  log4j         TRIAGE_REVIEW  2026-12-02 08:17Z  fqdn:dev-app-01.example.test
ACT_SOON  6     CVE-2022-4450   openssl       TRIAGE_REVIEW  2026-12-02 08:17Z  fqdn:ext-web-01.example.test
ACT_SOON  6     CVE-2022-4450   openssl-libs  TRIAGE_REVIEW  2026-12-02 08:17Z  fqdn:ext-web-01.example.test
ACT_SOON  7     CVE-2022-4450   openssl-libs  TRIAGE_REVIEW  2026-12-02 08:17Z  fqdn:prod-db-01.example.test
UNSCORED   15    NESSUS-700009   700009        TRIAGE_REVIEW  2026-12-02 08:17Z  fqdn:legacy-pay-01.example.test
TRACK      8     CVE-2022-4450   openssl-libs  TRIAGE_REVIEW  2026-12-25 08:17Z  fqdn:dev-app-01.example.test
TRACK      11    CVE-2023-3817   openssl-libs  TRIAGE_REVIEW  2026-12-25 08:17Z  fqdn:ext-web-01.example.test
TRACK      11    CVE-2023-3817   openssl-libs  TRIAGE_REVIEW  2026-12-25 08:17Z  fqdn:legacy-pay-01.example.test
DEFER      12    CVE-2023-3817   openssl-libs  DEFERRED       -                  fqdn:dev-app-01.example.test
DEFER      12    CVE-2023-3817   openssl-libs  DEFERRED       -                  fqdn:prod-db-01.example.test
```

The real report also has `LIFECYCLE` and `REASON` columns ("Red Hat lookup not enabled" on the RPM rows).

Without them, the first run on the same data gives `ACT_NOW 3, ACT_SOON 4, UNSCORED 1, TRACK 4` and no `DEFER`.

The rule numbers refer to the priority table in `docs/design.md` section 5.5.
