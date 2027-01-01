- **Plans and reports:** an OSV advisory that gives no fix for a package,
  but where GitHub says the last affected version was below a bound (such
  as `< 1.3.0` for a module whose vulnerable code moved elsewhere), now
  reads that bound. Below it, the first published release past the bound
  is the target. At or above it, the finding is no longer stuck with "no
  fixed version is known": it is `UNKNOWN`, "likely not affected, not
  proved", with GitHub's range in the reason, so a person can confirm it
  and close it with an exception, and a fix the scanner names becomes its
  target. It is never suppressed, because GitHub's bound can be wrong. A
  range with its own fix is unchanged (V4-D80).
