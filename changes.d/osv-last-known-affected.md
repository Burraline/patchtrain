- **Plans and reports:** an OSV advisory that gives no fix for a package,
  but where GitHub says the last affected version was below a bound (such
  as `< 1.3.0` for a module whose vulnerable code moved elsewhere), now
  counts only the versions below that bound as affected. A later version
  is outside the advisory, so it no longer blocks the package's target
  with "affects the newest one", and the reason says
  `last known affected < 1.3.0`. A range with its own fix is unchanged
  (V4-D80).
