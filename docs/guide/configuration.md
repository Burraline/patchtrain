# Configuration

The two optional files that tell Patchtrain about the fleet, and the settings that change how it runs. Source: `examples/fleet_rules.example.yaml`, `examples/teams.example.yaml` and the code at `main`, as of 2026-12-25. The example files are loaded by a test, so they cannot drift from the real loaders.

## Why configure anything

Without rules, every asset has an unknown exposure, environment and owner. The engine treats unknown as the riskiest case (internet-facing production), so nothing is missed, but nearly everything lands in the top tiers and no finding has an owner. Rules let the engine place an asset, and so rank and route it properly.

`patchtrain context-coverage --fleet-rules fleet_rules.yaml` is the feedback loop: it shows what the rules still leave unknown and suggests rules to add. It counts per finding, the same way `evaluate` does, and prints counts and suggested patterns only, never a scanned host name or address. An asset is **owner-unknown** when none of its findings has an owner, and **partly owner-unknown** when only some do.

## `fleet_rules.yaml`

Pass it with `evaluate --fleet-rules FILE` (or `PATCHTRAIN_FLEET_RULES`), and to `context-coverage`. Copy `examples/fleet_rules.example.yaml`, which explains every key. In short:

| Section | Decides | How it matches |
| :--- | :--- | :--- |
| `defaults` | Environment and exposure when nothing matches | `unknown` is the safe default |
| `asset_overrides` | Anything for one named asset (`fqdn` or `ip_address`) | Beats every other rule |
| `exposure_rules` | `internet`, `internal` or `unknown` | By `cidr`, `hostname_regex` or `application` (exact, case-sensitive, as `match_application`); first match wins |
| `environment_rules` | `production`, `non-production` or `unknown` | The same shape |
| `asset_ownership_rules` | The owner | By `match_cpe`, `match_hostname` (a regex) or `match_application` (exact, case-sensitive); each may be limited to some remediation domains with `domains:` |
| `domain_owners` | The owner by remediation domain | Keys `os_package`, `appliance`, `installed_software`, `application_dependency`, `container_image` (and any domain added in `domains.yaml`) |
| `ecosystem_owners` | The owner by package ecosystem, the last fallback | Keys `rpm`, `deb`, `apk`, `pypi`, `npm`, `maven`, `go`, `cargo`, `appliance`, `product` |
| `minor_releases_may_break` | Packages added to the shipped list of packages whose minor releases may break callers; a same-branch fix gets a warning beside its class | Keys `npm`, `pypi`, `maven`, each a list of package names |
| `successors` | Renames added to the shipped list of artifacts that moved (commons-lang, commons-httpclient, dom4j, ion-java): an artifact with no fix gets a warning naming the new one; its lifecycle does not change | Keys `maven`, `npm`, `pypi`, each a map of an old name to the name to move to |
| `retired_alternatives` | What to do about a retired project with no successor (Apache Tiles, Jakarta ORO): `accept` takes the shipped closest alternative as your decision, any other text (1 to 200 printable characters) is your own; you can also list a retired project of your own | Key `maven`, `npm` or `pypi`, each a map of a Maven group or `group:artifact` (or a package name) to `accept` or your text; `accept` only for a project the shipped list has a suggestion for |
| `java_vendors` | The JDK vendor of an app whose build files name none; an asset's entry wins over the vendor read from the build files (to correct a mislabelled image), and a team's entry applies only when none was read | `teams` and `assets`, each a map to `temurin`, `corretto`, `redhat` or `oracle` |
| `policy` | `epss_hysteresis`, 0 to 0.05, default 0.02 | See [How it works](how-it-works.md) |

Exposure and environment are decided separately for each asset. Owner precedence, first match wins: `asset_overrides`, `asset_ownership_rules`, `domain_owners`, `ecosystem_owners`, then `unknown`.

**Images and repositories.** An image or a repository has no host name or address, so `asset_overrides` and the `cidr` and `hostname_regex` rules cannot match it. An `exposure_rules` or `environment_rules` entry with `application:` can: it matches the application name exactly, so one rule covers every tag of an image. Without one, `defaults` set its exposure and environment. Its owner can follow its **application name**, which for an image is the name without the tag, so one `match_application` rule covers every tag and a tag nobody has seen yet. Give the application layer and the operating-system layer of one image different owners with `domains:` (`application_dependency` and `container_image`); `examples/trivy/fleet_rules.yaml` and `examples/trivy/teams.yaml` are a working pair.

**A server with two owners.** Infrastructure owns the operating system and developers own the application? Give the application rule `domains: [installed_software, application_dependency]`; the host's OS packages fall through to `domain_owners`.

**The file is untrusted input.** At most 1 MiB, no YAML tags, no aliases, no repeated keys, and regular expressions must be small and simple. Error messages never repeat what the file says.

## `teams.yaml`

Optional. Pass it with `evaluate --teams FILE`, `teams --teams FILE` and `export --teams FILE` (or `PATCHTRAIN_TEAMS`). Copy `examples/teams.example.yaml`.

Each team has a `name`, the remediation domains it `accepts`, and optionally a `destination` (only `csv_export`) and an `output_dir` for its export.

With a teams file:

- Every owner named in the fleet rules must be a registered team, or the rules file is refused with the section and entry number. `unknown` and `unassigned` are reserved and are not teams. `evaluate` (with `--dry-run` too) checks this first, before it reads findings or feed snapshots, so a bad owner is reported even on a database with neither.
- A finding whose owner's team does not accept its domain goes to the reserved owner `unassigned`, with the reason in its domain evidence. The queue, tier and SLA do not change.
- An owner chosen for one asset in `asset_overrides` stays, and `evaluate` prints a warning with counts and team and domain names only.
- `teams --teams FILE` counts actions per team and domain. `export --owner TEAM` writes one team's findings, to `--output` or the team's `output_dir`.
- Team names match exactly, case-sensitively: 1 to 64 letters, digits, `.`, `_` and `-`, starting with a letter or digit.

The two example files are written to work together: `examples/teams.example.yaml` registers every owner `examples/fleet_rules.example.yaml` names. When copying them, keep that in step.

Without a `teams.yaml`, owners are free text and nothing is checked. The file is at most 256 KiB and is untrusted input like the fleet rules.

## `domains.yaml`

Optional. A remediation domain says what kind of change fixes a finding, so who can make it (see [How it works](how-it-works.md#remediation-domain-and-owner)). Seven ship: `OS_PACKAGE`, `APPLIANCE`, `INSTALLED_SOFTWARE`, `APPLICATION_DEPENDENCY`, `APPLICATION_CODE` (every SARIF finding, placed before the rules), `CONTAINER_IMAGE` and `UNKNOWN`. A `domains.yaml` adds your own domains and the rules that place findings in them. Copy `examples/domains.example.yaml`, which lists the shipped rules and explains every key.

```
patchtrain evaluate --fleet-rules fleet_rules.yaml --teams teams.yaml --domains domains.yaml
```

- **Added after the shipped rules.** Your rules are tried after the shipped ones, in the order written, and cannot change or reorder them, so a finding the shipped rules place never moves. A finding no rule places is still `UNKNOWN`.
- **A domain** has an upper-case name (letters, digits and `_`, at most 48) and an optional description. Once it exists, a team can accept it (`accepts: [source_finding]`) and `domain_owners` and an ownership rule's `domains:` can name it, in lower case.
- **A rule** names a domain and one or more cases. A case matches when every condition under `when` holds: `asset_type`, `ecosystem`, `source_format`, `source_class` (a scanner's own class for a result) and `cpe_rule` (an ownership rule matches by CPE, or none does). Its `because` text is stored as the evidence (`rule 6: ...`) and may use plain `{ecosystem}`, `{asset_type}`, `{source_format}`, `{source_class}` and `{cpe_rule}` for the conditions it sets. A rule cannot run code.
- **Give every command the same file.** `evaluate`, `run`, `context-coverage`, `teams` and `export` take `--domains` (or `PATCHTRAIN_DOMAINS`), because the fleet rules and the teams file name its domains; without it they refuse a name the shipped table does not have.
- **Stored decisions keep the name.** A decision made with an added domain still reads after the file is removed.
- The file is untrusted input: at most 128 KiB, no YAML tags, no aliases, no repeated keys; errors name the location and never repeat the text.

## Schemas for the settings files

The package ships a JSON Schema (2020-12) for each settings file, in `src/patchtrain/schemas/`: `settings-fleet-rules-1.schema.json`, `settings-teams-1.schema.json`, `settings-domains-1.schema.json` and `settings-csv-mapping-1.schema.json` (a generic CSV column mapping). Each is generated from the model that checks the file, and a test fails if the two drift apart, so an editor or a form can use them to check a file as it is written. A schema cannot say everything Patchtrain checks, such as a regular expression's syntax, a CIDR block, a domain that a domains file adds, or that a rule has exactly one matcher, so Patchtrain's own reading of the file stays the final check.

## Environment variables

| Variable | Does |
| :--- | :--- |
| `PATCHTRAIN_DB` | The database file (same as `--db`) |
| `PATCHTRAIN_FLEET_RULES` | Default for `--fleet-rules` |
| `PATCHTRAIN_TEAMS` | Default for `--teams` |
| `PATCHTRAIN_DOMAINS` | Default for `--domains` |
| `PATCHTRAIN_CA_BUNDLE` | A CA bundle file to trust for feed requests, instead of the operating system's store. The option `sync-feeds --ca-bundle FILE` is the same setting, and wins when both are given. An empty variable is ignored (the system store is used); an empty `--ca-bundle ''` is refused |
| `PATCHTRAIN_REDHAT_MIRROR` | `1` turns on the Red Hat mirror for `sync-feeds` (same as `--redhat-mirror`) |
| `PATCHTRAIN_REGISTRY_EXCLUDE` | The exclusion file for the registry lookups (same as `--registry-exclude`). Default: `<database>.registry-exclude.txt`, created on the first run |
| `PATCHTRAIN_OSV` | The OSV ecosystems for `sync-feeds` to download, comma separated (same as `--osv`): `pypi`, `npm`, `maven`, `go`, `crates.io`, `rubygems`, or `none`. Every ecosystem by default; `--no-osv` wins over it |
| `PATCHTRAIN_REGISTRY` | `0` turns off the registry lookups for `sync-feeds` (same as `--no-registry`). On by default: it sends package names, never those on the exclusion list (decision 0023) |
| `PATCHTRAIN_AMAZON_LINUX` | `0` turns off the Amazon Linux advisories for `sync-feeds` (same as `--no-amazon-linux`; they are on by default) |
| `PATCHTRAIN_DEBIAN` | `0` turns off the Debian Security Tracker download for `sync-feeds` (same as `--no-debian`; on by default) |
| `PATCHTRAIN_ALPINE` | `0` turns off the Alpine SecDB download for `sync-feeds` (same as `--no-alpine`; on by default) |
| `PATCHTRAIN_UBUNTU` | `0` turns off the Ubuntu OVAL download for `sync-feeds` (same as `--no-ubuntu`; on by default) |

## Files the tool writes

- **The database** and the **feed snapshots** (`<db>.snapshots/`): sensitive.
- **Exports** (`export`): mode 0600, never over an existing file without `--force`, and never through a symbolic link. Cells that could be spreadsheet formulas get a leading single quote; nothing is removed.
- **Backups:** before a database upgrade is applied, a timestamped copy (`<db>.bak.<timestamp>`, mode 0600) is made, and the 5 most recent are kept.
