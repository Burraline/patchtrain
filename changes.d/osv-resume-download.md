- **Feeds:** `sync-feeds` continues an interrupted OSV download (a dropped
  connection, a timeout or Ctrl-C) where it stopped, instead of downloading
  the whole file again, as long as the file has not changed upstream. This
  covers the six language ecosystems and OSV's Debian file. The partial
  file waits in the feed's private `download` folder and is deleted once
  the download finishes. There is no new option (OS-D39).
