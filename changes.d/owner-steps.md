- **Plans:** a package compiled into a Go or Rust program, or bundled in
  another package (such as pip's own setuptools), is no longer planned as
  a version bump that would change nothing. The plan's new `owner_steps`
  and the brief give one step per program or package, such as "Get a
  release of `usr/local/bin/tool` built with `golang.org/x/net` v0.64.0
  or later", with the reason. Renovate leaves them out and says why, and
  no lockfile is asked for them. These steps are built from the package
  locations, so for a database from an earlier release they appear only
  once the asset is scanned again and the new file is ingested (V4-D82,
  V4-D83, V4-D86).
