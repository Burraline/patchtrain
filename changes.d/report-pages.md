- Added: `report --format json --limit N --after FINDING_ID` prints the
  report in parts of at most 20,000 findings, each a whole `report/1`
  document, with a `page` object saying where the next part starts.
