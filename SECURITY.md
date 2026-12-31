# Security policy

## Reporting a vulnerability

Report a vulnerability in Patchtrain privately, not in a public issue or pull
request.

1. Open the repository's **Security** tab and choose **Report a vulnerability**
   (GitHub private vulnerability reporting). Only you and the maintainers can
   see the report.
2. Say what you found, how to reproduce it, and what it lets an attacker do.
   A short script or a small synthetic input is the best evidence.

**Do not send real scan data**: not a real Nessus export, not a real Trivy,
Grype or OSV-Scanner report. They name real hosts and their weaknesses. Build
a synthetic file with `example.test` host names and `CVE-2099-*` IDs, or
describe the shape of the input.

## What to expect

These are targets, not guarantees; this is a small project.

- We acknowledge a report within 7 days.
- We assess it and tell you whether we accept it within 30 days.
- We fix an accepted report as soon as we can, and tell you when the fix is
  released. We ask you to keep the details private until then, and in any case
  for up to 90 days from your report. If we cannot fix it in that time, we
  agree a date with you.
- The release notes credit you, unless you prefer not to be named.

## Supported versions

Only the latest release gets fixes. Releases are on the repository's Releases
page; the latest is the second 1.0.0 release candidate, 1.0.0rc2.

## What is in scope

A flaw in Patchtrain's own code or release process, for example:

- A crafted scan file (Nessus XML or CSV, Trivy, Grype or OSV-Scanner JSON, a
  generic CSV with its column mapping) that runs code, reads or writes a file
  it should not, expands an XML entity, exhausts memory or disk, or reaches
  the database as SQL.
- A crafted feed download (KEV, EPSS, Red Hat, Debian, Alpine, Ubuntu, OSV,
  the package registries) that does the same, or a feed fetch that sends
  more than the documentation says it sends (`THIRD_PARTY_FEEDS.md`).
- A report or export that runs a formula when opened in a spreadsheet, or
  that prints a scanner's text without making it safe.
- The local database or its snapshot folder being readable by other users,
  or followed through a link to somewhere else.
- A secret or a scan's host names written to a log or a file where the
  documentation says they are not.
- The release workflow or the CI configuration letting someone else publish
  or run code with the project's credentials.

## What is out of scope

- A vulnerability in software that a scan reports. Finding those is the
  scanner's job, and routing them is Patchtrain's.
- A finding that gets the wrong tier, queue or owner. That is a bug or a
  rule question: open a normal issue with synthetic data.
- Wrong or out-of-date data in a third-party feed.
- A known vulnerability in a dependency that Patchtrain does not reach. Dependabot
  and `nox -s audit` track those. If you can reach it from Patchtrain, report it.
- Attacks that need control of the machine Patchtrain runs on, or of the
  user's own account.

## How we handle sensitive data in this repository

See `docs/engineering_standards.md` section 9 and `CONTRIBUTING.md`: real scan
data and secrets never enter the repository, and a gitleaks scan runs on every
pull request.
