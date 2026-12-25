- `evaluate --teams` checks that every fleet-rules owner is a registered
  team before it reads findings or feeds, so `evaluate --dry-run` reports
  a bad owner even on a new database with no scans or feed snapshots.
