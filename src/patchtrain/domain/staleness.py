"""The one staleness limit, shared by the coverage review and merges."""

# Days after which something not seen again counts as stale. The coverage
# review's `--stale-days` defaults to it, and an alias older than this no
# longer blocks an asset merge (spec V1B-D28).
DEFAULT_STALE_DAYS = 30
