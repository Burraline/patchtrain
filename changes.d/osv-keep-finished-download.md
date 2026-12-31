- **Feeds:** an OSV download that has finished but is not yet stored is
  kept, so a `sync-feeds` stopped while it checks and stores the file
  (a few seconds) does not download it again: the next sync asks OSV
  whether the file changed, and on "not modified" checks and stores the
  same file. A finished file that fails its check is deleted
  and downloaded again (OS-D39).
