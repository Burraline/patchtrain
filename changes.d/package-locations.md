- **Reports and plans:** a Trivy finding now says where its package was
  found: the scan's target (such as `usr/local/bin/trivy`) and the
  package's own path when Trivy gives one. The JSON report and the upgrade
  plan add `locations`, and the brief ends each package's line with
  `In PATH.` A database from an earlier release gains the column the
  first time a command opens it; its findings have no location until the
  next scan (V4-D81).
