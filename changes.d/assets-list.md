- `context-coverage --assets` lists every asset with its exposure,
  environment and owner from the fleet rules given, what set each one (an
  override, which rule, or the default), its open findings by tier in the
  latest run, and its last scan. `--format json` gives `assets/1`. It names
  hosts, so treat its output as sensitive. A warning says when the rules
  file differs from the one the latest run used.
