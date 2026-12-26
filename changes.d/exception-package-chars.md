- Changed: `exception add --package` now accepts `:`, `/` and `@`, up to
  214 characters, so an exception can name a Maven `group:artifact`, a
  scoped npm package or a Go module. Matching stays exact.
