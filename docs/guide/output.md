# JSON output

The rules every JSON document of Patchtrain follows, for scripts and for the `patchtrain-server` project (not public yet) that read it. Source: decision 0030, spec rows OS-D1 to OS-D27 and design section 5.8, as of 2026-12-25.

The standard is `patchtrain-output/1`. Its shared schema, `src/patchtrain/schemas/patchtrain-output-1.schema.json`, ships inside the package. A schema's `$id` is its name, not a web page to open; the files themselves are in the package. Errors, exit codes and every command's JSON document follow it. Each document has its own section below, with its schema.

## The common start

Every document begins with the same eight fields, then carries its own body:

```json
{
  "schema": "evaluation/1",
  "standard": "patchtrain-output/1",
  "core_version": "1.0.0",
  "generated_at": "2026-12-24T08:15:00Z",
  "status": "ok",
  "warnings": [{"code": "FEED_STALE", "message": "osv_npm is 9 days old"}],
  "error": null,
  "run": {"run_id": "run-1a2b3c4d", "rule_version": "0.1b", "started_at": "2026-12-24T08:14:51Z"}
}
```

- `schema` names the document and its number, such as `report/1`.
- `run` is the evaluation run the document comes from. It holds at least `run_id`, `rule_version` and `started_at`, and is `null` in a document that has no run. A dry run has a `run` object whose `run_id` is `null`.
- `warnings` lists each warning as a `code` and a `message`. The same warnings are printed as text on standard error.

## Versions

Adding a field keeps a document's number. Removing a field, renaming one or changing its meaning raises the number. A reader should ignore fields it does not know, and refuse a number it does not know.

## Shared words and the asset

Tier, queue, lifecycle, asset type, exposure and environment have one list of values each, defined in the shared schema and kept equal to the code by a test. Exposure and environment are `unknown` when no rule gave one.

An asset is the same object in every document:

```json
{"asset_id": "asset-1", "name": "web01.example.test", "type": "host", "exposure": "unknown", "environment": "production", "owner": "unassigned"}
```

`owner` is a team name, `unassigned` or `unknown`. Asset and finding IDs stay the same between runs.

`exposure` and `environment` are what the latest run decided for the asset. `owner` is the asset's own owner: its `asset_overrides` entry, else the first `asset_ownership_rules` entry with no `domains`, else `unknown`. An asset's owner and a finding's owner can differ: with a rule limited to some domains, or the `domain_owners` and `ecosystem_owners` maps, one asset's findings can go to several teams. Route by the finding's own owner, not its asset's. An asset that no run has evaluated yet is `unknown` throughout.

## Times and unknown values

Times are RFC 3339 in UTC and end in `Z`. Readers also accept `+00:00`, the form `upgrade-plan/1` and `upgrade-plan/2` wrote. A value that is not known is `null`, never an empty string or a guess.

## Errors and exit codes

| Exit code | Meaning |
| :--- | :--- |
| 0 | It worked. |
| 1 | It failed. With `--format json`, standard output holds the common start with `"status": "error"` and `error` holding `code`, `message` and `hint`. |
| 2 | The command line was wrong. When it asks for JSON, standard output holds the same error document with code `USAGE_ERROR` and schema `error/1`; the usage text goes to standard error. |

The command line asks for JSON when its last `--format`, before any `--`, is `json`. An error message never repeats text from a scanned or imported file. A code never changes meaning and is never reused; the wording of a message can change.

The text of an error always goes to standard error as `error: ...` (and `hint: ...` when there is one), with or without JSON.

## Error and warning codes

A warning's meaning starts with "Warning:". A later version may add codes, so a reader should accept one it does not know. The shared schema lists the codes of this version under `known_codes`.

| Code | Meaning |
| :--- | :--- |
| `ACTOR_UNKNOWN` | The user running the command cannot be told; give --actor. |
| `ASSET_AMBIGUOUS` | More than one asset has the name given; give the asset ID. |
| `ASSET_NOT_IN_RUN` | No finding of the run is on the asset given. |
| `ASSET_NOT_MERGED` | The asset given is not a merged asset. |
| `ASSET_SPELLINGS_MERGED` | Warning: repositories scanned under spellings that differ only in case are one asset. |
| `BUILD_FILE_NOT_GIVEN` | Plan hint: the Java level was not read, so a target's Java floor is not checked; give a build file at ingest (--build-file). |
| `DATABASE_OUT_OF_DATE` | The database schema is older than this Patchtrain; run init-db. |
| `DATABASE_ROW_INVALID` | A stored row breaks a rule and must be corrected by hand. |
| `DATABASE_TOO_OLD` | The database was made before the schema was started afresh and cannot be opened. |
| `DATABASE_UNAVAILABLE` | The database file is missing or in use by another process. |
| `EXCEPTION_ALREADY_ACTIVE` | An identical exception is already in force; the message names it. |
| `EXCEPTION_ALREADY_REVOKED` | The exception given is already revoked. |
| `EXCEPTION_NOT_FOUND` | No exception has the ID given. |
| `FEED_EXTRACT_MISSING` | A stored feed snapshot has no extract; run sync-feeds --offline. |
| `FEED_INVALID` | A stored feed snapshot or extract cannot be read or does not match its hash. |
| `FEED_MISSING` | A feed the command needs has no snapshot; run sync-feeds. |
| `FEED_SYNC_FAILED` | A feed could not be downloaded or its download was refused. |
| `FILE_EXISTS` | The output file exists; give --force to replace it. |
| `FILE_INVALID` | A file given is not valid for its format. |
| `FILE_NOT_RECOGNISED` | A scan file fits no adapter, or not the one asked for. |
| `FILE_TOO_LARGE` | A file given is larger than the limit. |
| `FILE_UNREADABLE` | A file given cannot be read. |
| `FILE_UNWRITABLE` | A file cannot be written. |
| `FINDING_ALREADY_FIXED` | The finding given is already fixed. |
| `FINDING_NOT_FOUND` | No finding has the ID given. |
| `INTERNAL_ERROR` | An unexpected failure; the traceback is on standard error. It is printed as `error/1`, with exit code 1. |
| `LOCKFILE_NOT_GIVEN` | Plan hint: the asset has no dependency graph; ingest a lockfile or CycloneDX SBOM (--lockfile), then evaluate again. |
| `MODULE_LOCKFILES_NOT_GIVEN` | Plan hint: a release train is split and only the scan's graph is stored; ingest one lockfile or SBOM per module (--lockfile), then evaluate again. |
| `NOTHING_TO_PLAN` | No longer given: since 1.1.0 a run with no finding gives a plan with no assets. A --asset with no finding in the run gives ASSET_NOT_IN_RUN. |
| `NO_FINDINGS` | No scan has been stored; ingest a scan first. |
| `NO_FLEET_RULES` | Warning: the run used no fleet rules, so every asset's exposure, environment and owner is unknown. |
| `NO_RUN` | No evaluation run has been stored; run evaluate first. |
| `OPTION_NOT_APPLICABLE` | An option given does not apply to the file or scan read. |
| `OSV_ECOSYSTEM_NOT_SYNCED` | Plan and report hint: the run read no OSV data for an ecosystem a package needs; sync it (sync-feeds --osv), then evaluate again. |
| `OUT_OF_SCOPE` | A file given to ingest --scope names an asset outside the scope, or is a VEX file; nothing was stored. |
| `OWNER_NOT_ACCEPTED` | Warning: a chosen owner was kept although its team does not accept the domain. |
| `PLAN_INPUTS_MISSING` | Warning: the plan could not use some inputs, so targets may be missing or too low. |
| `PAGE_START_NOT_FOUND` | report --after names no finding of the latest run, which may have changed since the last part; read the parts again from the first. |
| `PATH_REFUSED` | A path is a symbolic link, not a regular file or folder, or does not exist. |
| `REDHAT_LOOKUP_NOT_ENABLED` | Report hint: the run read no Red Hat data for a Red Hat finding; mirror it (sync-feeds --redhat-mirror), then evaluate again. |
| `REGISTRY_NOT_SYNCED` | Plan and report hint: the registry snapshot lacks a parent's releases or dependencies; sync it (sync-feeds --registry), then evaluate again. |
| `ROWS_REFUSED` | Warning: rows or results of a scan file were refused. |
| `RULES_DIFFER_FROM_RUN` | Warning: the fleet rules given differ from the latest run's, so the context shown is not the one its open findings were decided with. |
| `SCAN_LOOKS_FILTERED` | Warning: findings are held for review because the report looks filtered. |
| `SCAN_NOT_NEWEST` | A filtered scan is older than one already stored for the same artifact. |
| `SCAN_OUT_OF_ORDER` | A scan is older than one already stored for the same assets. |
| `SETTINGS_INVALID` | A settings file (fleet rules, teams, domains, column mapping or registry exclusions) is missing or invalid. |
| `SUGGESTIONS_NOT_ACCEPTED` | Warning: suggestions for retired projects were not accepted. |
| `SYNC_INCOMPLETE` | A feed sync stopped part way; what was received is kept, and running sync-feeds again continues it. |
| `TEAMS_FILE_NOT_USED` | Warning: the latest run did not use this teams file; run evaluate with --teams to apply it. |
| `TEAM_HAS_NO_FOLDER` | The team has no output_dir in teams.yaml. |
| `TEAM_NOT_FOUND` | No registered team has the name given. |
| `UNKNOWN_DOMAINS` | Warning: domains in the run are not in the domain table in use; give the same --domains the run used. |
| `USAGE_ERROR` | The command line is wrong; exit code 2. |
| `VEX_PRODUCTS_UNMATCHED` | Warning: VEX products have no supported package URL and match no finding. |
| `VEX_STATEMENTS_REFUSED` | Warning: VEX not_affected statements with no justification were left out. |

## `ingest/1`

`ingest FILE --format json` prints `ingest/1` (schema `ingest-1.schema.json`). `run` is `null`. The body has `scan_id`, `source_format`, `adapter` (the adapter that read a generic CSV, else `null`), `already_ingested`, `vex`, `assets` (the assets the scan covered, each the asset object) and `counts`. In `counts`, `findings` is the findings kept, `new` those seen for the first time, `closed` those the scan proved gone, `held_for_review` those it did not see but could not prove gone, and `refused` the rows or results refused; the rest are the counts the text output gives. A file ingested before has `already_ingested` true and `new` 0.

An OpenVEX or CSAF VEX file gives the same document with `scan_id` `null`, `source_format` `openvex` or `csaf_vex`, no assets, `counts` `null`, and `vex` holding `document_id`, `author`, `outcome` (`added`, `replaced`, `unchanged` or `older`), `statements` (kept), `refused` and `unmatched`. `document_id` and `author` are text taken from the VEX file as it is: treat them as untrusted input, and escape them before showing them.

Warnings: `ROWS_REFUSED`, `ASSET_SPELLINGS_MERGED` and `SCAN_LOOKS_FILTERED` for a scan, `VEX_STATEMENTS_REFUSED` and `VEX_PRODUCTS_UNMATCHED` for a VEX file.

## `evaluation/1`

`evaluate --format json` prints `evaluation/1` (schema `evaluation-1.schema.json`). The body has `previous_run_id` (the run before, `null` for the first run), `dry_run`, `counts` (`findings`, `assets`, `by_tier` and `by_queue`, every value listed, zero included) and `changes`. `changes` lists, by finding ID, each finding that is `new`, `closed`, or `changed` (a new tier, queue, owner or exposure) since the run before. Each entry has `finding_id`, `asset` (the asset object), `advisory`, `package`, `kind`, and `before` and `after` with `tier`, `queue`, `owner` (the finding's) and `exposure`; `before` is `null` for a new finding and `after` for a closed one. The first run lists no changes.

Each change carries the whole asset object, so the document grows with the number of changes. The largest document comes from a run where every finding changes, such as the first run with fleet rules after runs without them: on a trial fleet of 29,731 findings that was 21 MB. Size a reader's limit for that case.

`evaluate --dry-run --format json` compares with the latest stored run, writes nothing, and has `dry_run` true and `run.run_id` `null`. `run FILE --format json` prints `evaluation/1` with the scan's `ingest/1` body under `ingest`, and the warnings of both.

Warning: `OWNER_NOT_ACCEPTED`, one for each team and domain where an owner chosen in `asset_overrides` was kept although its team does not accept the domain.

## `report/1`

`report --format json` prints `report/1` (schema `report-1.schema.json`). `run` adds `fleet_rules_hash`, `operating_systems` (the families read with `--operating-system`, or `null` for every family), `scan_ids`, `feed_snapshot_ids` and `vex_sha256s` to the common fields. The body has `dry_run`, `findings`, `credits` and `runtimes`. Each finding carries `asset`, the asset object, and its own `owner`, which can differ from the asset's. `exception_id` and `sla_due_at` are `null` when there is none. `first_seen_at` is when a stored scan first reported the finding open, the first time ever (also for a finding that was closed and came back), or `null` when none did. `compensating_control_required` is true when the finding needs a compensating control now, until the fix lands: an `ACT_NOW` or `ACT_SOON` finding in the `MODERNIZATION` or `COMPENSATING_CONTROL` queue, or one under a `compensating_control` exception. A `TRACK` finding in the `COMPENSATING_CONTROL` queue has it false, as the queue's 90-day due date leaves time to plan one. `steps` lists why the finding is where it is, in the order `evaluate` decides: `lifecycle`, `domain`, `owner`, `priority`, `queue`, then `exception` when one changed the outcome. Each step has `step`, `result` and `reason` (`null` when the run stored none), and the owner step adds `source`: `asset_override`, `ownership_rule`, `domain_owner`, `ecosystem_owner`, `team_registry` (the team does not accept the finding's domain) or `none`. A run stored before Patchtrain recorded the source has `null` there; evaluate again to fill it. The queue step gives the queue the tier and lifecycle give, so with an exception the two steps together show the change. `credits` holds the feed credits the run needs: show them with any output made from the report. `runtimes` lists each asset's own Java line, read from its build files, with the asset object.

Advice codes in a finding (OS-D38): `lifecycle_hint_code` beside `lifecycle_reason`, `package_target_hint_code` beside `package_target_reason`, and `hint_code` in each of `parent_bumps`, each `null` when the text carries no advice. The codes are `OSV_ECOSYSTEM_NOT_SYNCED` (the finding's `ecosystem`, such as `npm`, names the OSV data to sync; `null` when no package was read), `REDHAT_LOOKUP_NOT_ENABLED` and `REGISTRY_NOT_SYNCED`, from the codes table above. `REDHAT_LOOKUP_NOT_ENABLED` is also given when notes follow the reason, such as `; Rocky/Alma use Red Hat data as an approximation`. The text keeps its wording, so a reader that shows the report outside a terminal can word the advice from the code alone. The codes are read from the stored text when the report is printed, so a run stored before they existed has them too. The lifecycle step in `steps` repeats `lifecycle_reason` and takes its code from `lifecycle_hint_code`.

`likely_not_affected` is set on a finding that stays `UNKNOWN` because its installed version is past GitHub's last known affected version and OSV lists no fix: `advisory`, the advisory whose range GitHub ends there, and `last_known_affected`, GitHub's bound, such as `< 1.3.0`. Such a finding is likely not affected, but that is not proved, so it is never suppressed: confirm it, then close it with an exception. It is `null` for every other finding, including one past the bound whose scanner fix became its target. It is read from the stored reason when the report is printed, so a run stored before the field existed has it too; a report from an older core has no such field.

`fixed_version` is the vendor's fixed version of a system package when Patchtrain knows one, such as a Red Hat, Amazon Linux, Debian, Ubuntu or Alpine fix (`1:3.0.7-27.el9`). It is the same version the reason shows as `(fix X)`, so a reader need not parse the text. When the reason says only Ubuntu Pro (ESM) publishes a fix, it is a version only Ubuntu Pro gives. It is null otherwise, and always null for any package that is not an rpm, deb or apk one, such as a language package or a Composer or NuGet product, whose target is `package_target`. A run stored before the field existed has it too, since it is read from the stored reason.

`report --dry-run --format json` evaluates without writing, and has `dry_run` true and `run.run_id` `null`.

On a large fleet, `report --format json --limit N` prints the report in parts (OS-D37). N is 1 to 20,000; a finding prints as about 2.2 KB, so a full part is about 44 MB. Each part is a whole `report/1` document with the same common start, `run`, `credits`, `runtimes` and warnings; only `findings` is cut. The findings come in the report's order, and `page` says where the part sits: `limit`, `after` (the `--after` given, or `null`), `next_after` (the finding ID to pass as `--after` for the next part, or `null` on the last part) and `total_findings` (the report's findings, within `--tier`). Without `--limit`, `page` is `null` and the report is whole. The parts add up to the whole report, with no finding repeated or left out, while the run stays the same: a reader checks that `run.run_id` is the same in every part, and reads again from the first part if it changes. An `--after` that names no finding of the report stops with `PAGE_START_NOT_FOUND`. `--limit` and `--after` work with `--format json` on the stored run only; with the table or `--dry-run` (which evaluates again on each call) they stop with `OPTION_NOT_APPLICABLE`, as does `--after` without `--limit`.

Warning: `NO_FLEET_RULES`, for a run without fleet rules. Unknown exposure and environment are then treated as internet-facing production.

## `actions/1`

`actions --format json` prints `actions/1` (schema `actions-1.schema.json`). The body has `groups`, one entry per queue and domain with the counts `actions`, `findings`, `act_now`, `with_ceiling`, `still_vulnerable` and `changes`, and `changes`, the finding IDs of each change in each queue and domain. It holds counts and finding IDs only: no host name, address or remediation key.

An action is one remediation key: findings that one fix resolves. A finding with no known fix in an installed-software or unknown domain counts as its own action. Keys stored before v0.2a have no domain and count that way. A change is what one person does: the binaries of one source package, or a kernel family, are one OS package change; every dependency of one image is one rebuild; one package in one repository is one bump. Other domains count a change per action.

## `teams/1`

`teams --teams FILE --format json` prints `teams/1` (schema `teams-1.schema.json`). The body has `groups`, one entry per team and domain with the counts `actions`, `findings` and `act_now` (a team with no finding has one entry of zeros, with domain `-`), and `unknown_domains`, the stored domains that the domain table in use does not have.

Counts only, with no host name or address. An action is one remediation key; a finding with no known fix in an installed-software or unknown domain counts as its own action.

Warnings: `TEAMS_FILE_NOT_USED`, when the latest run did not use this teams file (run `evaluate --teams` to apply it), and `UNKNOWN_DOMAINS`, when `unknown_domains` is not empty (give the same `--domains` the run used).

## `priority-vs-source/1`

`priority-vs-source --format json` prints `priority-vs-source/1` (schema `priority-vs-source-1.schema.json`). The body has `long_sla_days`, and `tiers`, the counts for `ACT_NOW`, `ACT_SOON`, `TRACK` and `DEFER`. It holds counts only.

A finding the source gave no severity, SLA or breached flag is counted under `no_source_data`, not in `medium_or_low`, `not_breached` or `long_sla`. `status_not_affected` and `status_no_fix` are a Trivy report's own status (`will not fix` also counts deferred and end of life); they are counted separately and do not change the other counts. `as_urgent` and `less_urgent` use two bands: a source Critical or High matches `ACT_NOW` and `ACT_SOON`, and a source Medium or Low matches `TRACK` and `DEFER`. A source Critical or High in `TRACK` or `DEFER`, or a source SLA already past in `DEFER`, is less urgent, and only less urgent; in `ACT_NOW` and `ACT_SOON`, `medium_or_low` is the more urgent count.

## Documents with no run

These three describe the database, not one run, so `run` is `null`.

- **`exceptions/1`:** `exception list --format json` (schema `exceptions-1.schema.json`). The body has `exceptions`, each with `exception_id`, `status`, `type`, `scope`, `finding_id`, `advisory`, `package`, `target`, `approved_by`, `reason`, `created_at`, `expires_at` and `revoked_at`. `approved_by` and `reason` are audit text typed by a person, not authentication.
- **`coverage-review/1`:** `coverage-review --format json` (schema `coverage-review-1.schema.json`). `generated_at` is the time staleness is measured against. The body has `stale_days`, `needs_review` (each with `last_observed_at` and `days_unobserved`) and `assumed_closures`. Each entry's `asset` is the asset object, with the context of the latest run that holds the asset, or `unknown` when no run does.
- **`context-coverage/1`:** `context-coverage --format json` (schema `context-coverage-1.schema.json`). The body has `total_assets`, `total_findings`, `rules_loaded`, `coverage`, `suggestions` and `skipped_provider_ids`, a count.

## `assets/1`

`context-coverage --assets --format json` prints `assets/1` (schema `assets-1.schema.json`), one entry in `assets` for every stored asset, also one with no open findings. A merged asset is listed once, as the asset it was merged into, with the findings and scans of both. **It names hosts, images and repositories, so treat it as sensitive**, unlike the counts `context-coverage` prints without `--assets`.

Each entry has:

- `asset`: the asset object. Its `exposure`, `environment` and `owner` come from the fleet rules given with `--fleet-rules`, as the rest of `context-coverage` does, and `owner` is the asset's own owner: its `asset_overrides` owner, else the first `asset_ownership_rules` entry with no `domains`. A finding's owner in `report/1` can differ.
- `context`: what set each of `exposure`, `environment` and `owner`. `source` is `asset_override`, `rule`, `default` (a value under `defaults`) or `none`. For `rule`, `rule` names the list (`exposure_rules`, `environment_rules` or `asset_ownership_rules`) and `position` is the rule's place in it, counted from 1; `name` is the ownership rule's name. They are `null` otherwise.
- `open_findings`: the latest run's open findings on the asset, by tier, every tier listed.
- `last_scan`: the newest stored scan that named the asset, with `scan_id` and `scanned_at` (the time the scan file gives, else when it was ingested), or `null`.

`run` is the latest run, whose findings are counted, or `null` when there is none (then every count is 0). Warnings: `NO_FLEET_RULES` when no rules file is given, and `RULES_DIFFER_FROM_RUN` when the file given is not the one the latest run used.

Without `--format json`, `context-coverage --assets` prints the same as a table. A value set by a rule shows the rule's place, as `internet (rule 2)`; `(override)` and `(default)` mark the others.

## `change/1`

`close`, `unmerge`, `exception add`, `exception revoke` and `snapshots prune` print `change/1` with `--format json` (schema `change-1.schema.json`), so a script can show what changed without reading the database again. `run` is always `null`. The body has:

- `action`: `close`, `unmerge`, `exception_add`, `exception_revoke` or `snapshots_prune`.
- `dry_run`: `true` only for `snapshots prune --dry-run`, which changes nothing and lists what it would remove.
- `changed`: each record changed, with its `kind` (`finding`, `asset`, `exception` or `feed_snapshot`) and `id`.
- `actor` and `reason`: the audit text as stored. For a revoke they are the revoke's, not the exception's. `snapshots prune` records neither, so both are `null`.
- `changed_at`: the time of the change.
- `exception` (an add or a revoke): the exception as `exceptions/1` writes it, with its status at `changed_at`.
- `unmerge` (an unmerge): `asset_id`, `merged_into` and `findings_unmerged`.
- `prune` (a prune): `keep`, `keep_runs` (`null` without `--keep-runs`), and for each feed `kept`, `kept_for_runs`, `removed` and `freed_bytes` (bytes freed, or that `--dry-run` would free from snapshot files and extracts), then `missing_files` and `redhat_files`.

The IDs can name a host: an unmerged asset ID such as `ip:192.0.2.30` does. A failure prints the `change/1` error document.

## `feeds/1`

`sync-feeds --format json` prints `feeds/1` (schema `feeds-1.schema.json`) after the sync, and `sync-feeds --list --format json` prints it without downloading anything. It names feeds and snapshots only, never fleet data. `run` is always `null`. The body has `last_sync_at`, the time of the latest sync that tried any feed (or `null`), and `feeds`, one entry per feed in Patchtrain's feed order:

- `feed`: its name. New feeds may be added within `feeds/1`.
- `in_last_sync`: whether the latest sync that tried any feed tried this one.
- `latest_snapshot`: the newest stored copy, with `snapshot_id`, `fetched_at` and `age_hours`, or `null`. `age_hours` is the age of the copy's content (from `fetched_at` to the generation time, to one decimal), not of the last check: a download that found nothing new, or failed, leaves it growing. `last_attempt.attempted_at` gives when the feed was last tried.
- `last_attempt`: `outcome` is `ok`, `failed` (with its `error_code`, such as `FEED_SYNC_FAILED`) or `not_tried`, and `attempted_at` is when.

A sync that stops at a failed feed remembers the failure, and the feeds after it keep their earlier attempt, as `in_last_sync` false shows. An `--offline` sync tries nothing, so it changes no attempt. A failed sync prints the `feeds/1` error document, which has `error` and no `feeds` list, like every error document; run `sync-feeds --list --format json` afterwards to read each feed's state, the failure included.

## `upgrade-plan/3`

`plan` always prints JSON: `upgrade-plan/3` (schema `upgrade-plan-3.schema.json`), on standard output or in the `--output` file. `run` adds `fleet_rules_hash`, `scan_ids` and `feed_snapshot_ids` to the common fields. The body is `assets`, one plan per asset, and each holds `asset`, the asset object. Each stage's `id` is its key (see [How it works](how-it-works.md#upgrade-plan)). Each package has `own_target`, and each of its findings has `exception_id` and `fixed_version`. `credits` is the run's feed credits, the same list `report/1` gives; they must be shown with anything made from the plan. A plan written before `credits` existed has no such field. `own_target` is `null` when `evaluate` set no target for the package, even when each finding's `fixed_version` is known, and for a run stored before `own_target` existed.

Advice codes (OS-D36): text that tells the reader what to run keeps its wording and has a code beside it, from the codes table above: `missing_inputs[].code`, `packages[].hint_code`, `stages[].hint_code` and `parent_bumps[].hint_code` (`null` when the text carries no advice). `OSV_ECOSYSTEM_NOT_SYNCED` names the ecosystem in the entry's `name` or the package's `ecosystem`.

Warnings: `PLAN_INPUTS_MISSING`, when some input could not be used (each asset's `missing_inputs` says what and how to fix it), and `SUGGESTIONS_NOT_ACCEPTED`, when suggestions for retired projects were left out. The full lines, with package names, also go to standard error. A failure with no `--output` prints the `upgrade-plan/3` error document on standard output.

`upgrade-plan/1` and `upgrade-plan/2` stay in the package for readers of older files, and their times may end in `+00:00`.

Samples of `ingest/1`, `evaluation/1`, `report/1`, `actions/1`, `teams/1`, `priority-vs-source/1`, `exceptions/1`, `coverage-review/1`, `context-coverage/1`, `assets/1`, `change/1`, `feeds/1`, `upgrade-plan/3` and `error/1` ship in `src/patchtrain/schemas/samples/`.

## Streams

With `--format json`, standard output holds the document and nothing else. Progress and warnings in text go to standard error, so `patchtrain report --format json > report.json` gives a file that parses.
