- Changed: `sync-feeds --registry-exclude FILE` now checks the list even
  with `--offline` or `--no-registry`, and refuses a bad or unreadable one
  with exit 1. A list set only by `PATCHTRAIN_REGISTRY_EXCLUDE` is still
  read only when names are sent.
