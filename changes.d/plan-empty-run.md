- **Changed behaviour, plan:** `plan` on a run with no findings, such as
  one after a clean first scan or once every finding is fixed, now exits
  0 with an `ok` plan whose `assets` is empty. Before, it exited 1 with
  `NOTHING_TO_PLAN`. `--emit` writes no file, as for any plan with no
  target. `NOTHING_TO_PLAN` is no longer given; a `--asset` with no
  finding in the run still exits 1 with `ASSET_NOT_IN_RUN`.
