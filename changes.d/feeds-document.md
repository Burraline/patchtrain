- `sync-feeds --format json` prints the new `feeds/1` document after a
  sync, and `sync-feeds --list` shows each feed's newest stored copy, its
  age and its last download without downloading anything. A failed
  download is remembered until a later sync tries that feed again.
