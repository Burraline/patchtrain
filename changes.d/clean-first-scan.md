- **Evaluate:** a first scan with no findings now gets a run. Before,
  `evaluate` refused with `NO_FINDINGS` while no finding had ever been
  stored, so a fleet whose every scan was clean never got a result. The
  run is written with no decisions, as for a fleet whose every finding is
  fixed, and `report`, `actions` and `context-coverage` read it.
  `NO_FINDINGS` now means that no scan was ever stored, and its message
  says so. The summary of an empty run reads "No open finding is stored;
  the run holds no decisions."
