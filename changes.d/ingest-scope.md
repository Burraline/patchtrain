- `ingest --scope` names the hosts, networks, images or repositories a
  scan file may be about. A file naming anything else, or a VEX file, is
  refused whole with `OUT_OF_SCOPE`, and nothing is stored.
- Changed: `--scanner nessus` and `--scanner trivy` now refuse a file of
  another format with `FILE_NOT_RECOGNISED`, as the other named scanners
  do, instead of reading it with the generic adapter. Use `--scanner auto`
  (the default) to keep the fall back.
