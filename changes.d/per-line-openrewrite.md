- Changed: `plan --emit openrewrite` now moves an artifact with several
  installed lines in one stage line by line, so each module stays on its
  own line, instead of leaving it out. The file's header names each such
  artifact; check each module after the run, since a version from an
  imported BOM or a registry parent, a Gradle version catalog or
  `gradle.properties`, or a Maven child's own override of its parent's
  property is left as it is. An artifact whose lines
  cannot be told apart is still left out and named, as before.
