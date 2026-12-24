# 0021. Feed requests trust the operating system certificate store

Status: accepted
Date: 2026-11-28

Records a decision taken on 2026-11-26 (spec row V1B-D37, accepted by the owner), which added a runtime dependency without a decision record (engineering standards 11.7).

## Context
Behind an enterprise TLS-inspecting proxy the feed fetch failed with `unable to get local issuer certificate`. Python reads its own CA paths, not the operating system store that holds the enterprise root CA (found in the first real-world test, 2026-11-26). Turning verification off is not acceptable: the feeds decide what gets patched first.

## Decision
- Feed requests (`feeds/http.py`, the only code that opens a feed connection) **always verify the server certificate**. There is no setting, option or environment variable that turns verification off.
- By default they trust the **operating system certificate store**, through the `truststore` package (`>=0.10`, a small pure-Python library that gives `ssl` the system store on macOS, Windows and Linux). It is the one runtime dependency added for this.
- `PATCHTRAIN_CA_BUNDLE=/path/to/bundle.pem` trusts **only** that bundle, for sites that do not install their CA in the system store. An unreadable bundle stops the run with a message that does not print the path.
- `sync-feeds --ca-bundle FILE` (added 2026-11-28) is the same setting on the command line, and wins over the variable. It reaches the fetchers through the service layer, not a module global.
- A certificate error gets one of two messages, neither of which repeats the host name or the underlying error text: an untrusted certificate says to set `PATCHTRAIN_CA_BUNDLE`; a certificate that is valid for another host name or address (OpenSSL codes 62 and 64) says so, because a CA bundle does not fix it.
- Redirects must stay on HTTPS and on the same host.

## Consequences
- An enterprise proxy CA installed in the system store works with no configuration.
- A new dependency to keep current. `uv run nox -s audit` covers it with the other dependencies.
- The TLS context is built per request. Measured on 2026-11-28 it costs about 0.3 ms from the system store and about 3 ms with a bundle file, which is small against a network round trip even for the Red Hat mirror's many requests, so it is **not cached**. Revisit if a profile of a mirror run shows otherwise.
- A variable under the project's old name is not read (decision 0020).
