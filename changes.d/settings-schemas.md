- The package ships a JSON Schema for each settings file: fleet rules,
  teams, domains and a generic CSV column mapping, in
  `src/patchtrain/schemas/settings-*.schema.json`. An editor or a form can
  use them to check a file as it is written; Patchtrain's own reading of
  the file stays the final check.
