- `close`, `unmerge`, `exception add`, `exception revoke` and `snapshots
  prune` take `--format json` and print the new `change/1` document: what
  changed, who and why. An exception change includes the exception, and
  `snapshots prune --dry-run` lists what it would remove.
