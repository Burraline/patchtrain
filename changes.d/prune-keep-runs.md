- Added: `snapshots prune --keep-runs N` keeps only the snapshots the
  newest N stored runs name, so feed copies stop piling up on a machine
  that evaluates after every sync. Older runs keep their results; only
  re-running them with their exact feed data is lost.
