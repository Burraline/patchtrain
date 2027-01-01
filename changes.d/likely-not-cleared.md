- **Plans:** a package with a fixable finding and one that is likely not
  affected keeps its target. Before, the plan took the target from
  whichever finding came first, so the likely-not-affected one could hide
  the fix, also in a program's or bundling package's step. The package's
  new `not_cleared` names each finding its target does not clear, with
  its reason. The brief says "Clears" only for the findings the target
  clears and names the others beside it. A step names a module installed
  at two versions with one minimum only once.
