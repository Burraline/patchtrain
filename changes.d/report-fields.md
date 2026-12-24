- `report --format json` gives each finding `first_seen_at` (when a stored
  scan first reported it open), `compensating_control_required`, and
  `steps`: why the finding has its lifecycle, domain, owner, tier and
  queue, and the exception that changed it, if any. The owner step says
  which fleet rule chose the owner. Runs stored before this read `null`
  for that; evaluate again to fill it. The document stays `report/1`, and
  the table output does not change.
- The `report/1` schema now gives `upgrade_path[].still_vulnerable` as
  `yes`, `no` or `unassessed`, the words the report has always written; it
  said true or false, so a report with an upgrade path failed it.
