# Trivy demo

Four small synthetic [Trivy](https://trivy.dev) JSON reports for trying Patchtrain on container images and a repository, with the rules and teams that route them.

**What is real and what is not.** The image and repository names (`registry.example.test`, `git.example.test`), digests and package versions are made up, and the reports were written by hand, not by a Trivy run. The four CVE IDs are real and public (CVE-2021-44228, CVE-2022-4450, CVE-2023-3817, CVE-2023-38545), the ones the [Nessus demo](../demo/README.md) uses, so that against the live CISA KEV and FIRST EPSS feeds the report shows several tiers. Two findings use made-up `GHSA-2099-...` IDs with no score (`UNSCORED`).

| File | What it is |
| :--- | :--- |
| `app-1.4.2.json` | Image `registry.example.test/team/app:1.4.2` on Red Hat 9.4: three RPM packages, a Java library with the KEV CVE, a Node library, and a `secret` result that is skipped |
| `app-1.4.3.json` | The next tag of the same image: log4j and curl are gone, OpenSSL and the Node library remain |
| `worker-2.0.json` | A second image on Alpine 3.19 with one OpenSSL package |
| `api-repo.json` | A repository scan (`gomod`) with one Go module |
| `fleet_rules.yaml` | `defaults` for exposure and environment, and owners by application name (the image name, without the tag) |
| `teams.yaml` | Three teams and the domains each accepts |

## Run it

From the repository root, with the database outside the repository (scan data is sensitive):

```
export PATCHTRAIN_DB=~/patchtrain-trivy-demo.duckdb
for f in app-1.4.2 app-1.4.3 worker-2.0 api-repo; do uv run patchtrain ingest examples/trivy/$f.json; done
uv run patchtrain sync-feeds
uv run patchtrain evaluate                       # no rules: every image is internet-facing production, with no owner
uv run patchtrain evaluate --fleet-rules examples/trivy/fleet_rules.yaml --teams examples/trivy/teams.yaml
uv run patchtrain report --format json
uv run patchtrain actions
```

## What to look for

- **Ingest** prints `1 artifact, 5 findings` for the first file, and `1 result skipped` for the `secret` result: only operating-system and language packages are read.
- **Each tag is its own asset.** `app:1.4.2` and `app:1.4.3` have separate findings and history, and ingesting 1.4.3 closes nothing on 1.4.2. The image name without the tag is the application name, so one owner rule covers both.
- **Owners by image name.** With the rules, the Java and Node libraries of `app` go to `app-team`, its RPM packages go to `image-platform`, and the `worker` image goes to `tools-team`. A tag that is not in this folder, say `app:1.4.4`, gets the same owners with no change to either file.
- **Exposure comes from `defaults`.** An image has no host name or address, so no host rule can name it (rules by application name are V2B-D28). The defaults here are internal production, so with the rules `curl` moves from `ACT_NOW` to `ACT_SOON` and the low-EPSS OpenSSL finding from `TRACK` to `DEFER`, compared with the first run.
- **Lifecycle.** The Red Hat 9.4 image's RPM packages reach the Red Hat stream the same way a Red Hat host's do: with the mirror off (the default) they are `UNKNOWN` with "Red Hat lookup not enabled", and with `sync-feeds --redhat-mirror` they get a real state from the Red Hat record. Without OSV data, a Java or Node library takes Trivy's own fixed version: `PATCH_AVAILABLE`, with "the scanner's fix on the same major release" and the reason it stands in for in the rationale (V2B-D29); with `sync-feeds --osv maven,npm` OSV decides instead. The apk packages are `UNKNOWN` with a named reason until their source is synced. The tier does not wait for any of it.
- **An exception by application covers every tag:**

  ```
  uv run patchtrain exception add advisory_cluster registry.example.test/team/app risk_accepted \
      --advisory CVE-2022-4450 --reason "accepted for the demo" --expires 2099-01-01
  uv run patchtrain evaluate --fleet-rules examples/trivy/fleet_rules.yaml --teams examples/trivy/teams.yaml
  ```

  The OpenSSL finding is suppressed on both tags of `app`, and still open on `worker` (a different image).
- **The `report` table shortens a long asset name**, which can hide the tag; `report --format json` and `export` carry it in full.

## Output with fixed feeds

`tests/trivy_acceptance_test.py` checks these decisions with fake feeds (one KEV entry and four EPSS values) and the rules and teams above, and keeps them in `tests/fixtures/expected/trivy_decisions.txt`:

```
team/app:1.4.2 | CVE-2021-44228 | log4j-core   | ACT_NOW  | 2  | APPLICATION_DEPENDENCY | app-team       | TRIAGE_REVIEW
team/app:1.4.2 | CVE-2023-38545 | curl         | ACT_SOON | 7  | CONTAINER_IMAGE        | image-platform | TRIAGE_REVIEW
team/app:1.4.2 | CVE-2022-4450  | openssl-libs | ACT_SOON | 7  | CONTAINER_IMAGE        | image-platform | TRIAGE_REVIEW
team/app:1.4.2 | CVE-2023-3817  | openssl-libs | DEFER    | 12 | CONTAINER_IMAGE        | image-platform | DEFERRED
team/app:1.4.3 | CVE-2022-4450  | openssl-libs | ACT_SOON | 7  | CONTAINER_IMAGE        | image-platform | TRIAGE_REVIEW
team/worker:2.0 | CVE-2022-4450 | libcrypto3   | ACT_SOON | 7  | CONTAINER_IMAGE        | tools-team     | TRIAGE_REVIEW
```

(Three more rows, all `UNSCORED`, rule 15, `TRIAGE_REVIEW`, are the `GHSA-2099-...` findings.) Feeds change, so a live run can differ.
