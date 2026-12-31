- Added: `report --format json` gives each finding `ecosystem`, and a code
  beside reason text that tells you what to run: `lifecycle_hint_code`,
  `package_target_hint_code` and each parent bump's `hint_code`
  (`OSV_ECOSYSTEM_NOT_SYNCED`, `REDHAT_LOOKUP_NOT_ENABLED`,
  `REGISTRY_NOT_SYNCED`, or `null`). A program that shows the report
  elsewhere can word the advice itself. The text is unchanged, the report
  stays `report/1`, and older runs get the codes too. The plan's parent
  bumps get the same `hint_code`.
