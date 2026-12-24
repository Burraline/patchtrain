# Upgrade-path spot check (UP-D3)

Ten rows of `upgrade_paths.csv`, drawn with seed 20261214: four Maven, three npm and three PyPI. For each row, open the link and check the line's newest release, whether it is still vulnerable, the runtime and the break categories. Rules: `tests/LABELING.md`, section "Upgrade paths". Any wrong row means every row is re-checked (as SB-D4).

| Row | Package | Installed to safe | Line (newest) | Still vulnerable | Runtime | Breaks | Pairs with | Notes | Source | Correct? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| S066 | tar | 4.4.19 to 8.0.0 | 5 (5.0.11) | true | >= 8 | runtime_floor;changed_default |  | error types and TAR_* codes changed; no valid entries raises TAR_BAD_ARCHIVE; node 4 dropped | [link](https://github.com/isaacs/node-tar/blob/main/CHANGELOG.md) | Yes |
| S103 | ms | 0.7.1 to 2.0.0 | 2 (2.1.3) | false | (none declared) | changed_default |  | strings over 100 characters are no longer parsed | [link](https://github.com/vercel/ms/releases/tag/2.0.0) | Yes |
| S110 | marked | 0.3.5 to 4.0.10 | 0.8 (0.8.2) | true | >= 8.16.2 | runtime_floor;removed_api |  | substitutions removed; source split into modules | [link](https://github.com/markedjs/marked/releases/tag/v0.8.0) | Yes |
| S136 | django | 3.2.18 to 4.2.16 | 4.0 (4.0.10) | true | >=3.8 | runtime_floor;removed_api;dropped_platform;changed_default |  | 3.x deprecations removed; PostgreSQL 9.6 and Oracle 12.2/18c dropped; CSRF_TRUSTED_ORIGINS needs a scheme | [link](https://docs.djangoproject.com/en/dev/releases/4.0/) | Yes |
| S154 | setuptools | 57.5.0 to 83.0.0 | 61 (61.3.1) | true | >=3.7 | changed_default |  | automatic package discovery may include files in an empty distribution | [link](https://setuptools.pypa.io/en/latest/history.html#v61-0-0) | Yes |
| S154 | setuptools | 57.5.0 to 83.0.0 | 77 (77.0.3) | true | >=3.9 | changed_default |  | PEP 639 license metadata; deprecated license classifiers raise | [link](https://setuptools.pypa.io/en/latest/history.html#v77-0-0) | Yes |
| U002 | org.bitbucket.b_c:jose4j | 0.7.6 to 0.9.6 | 0.9 (0.9.7) | false | Java 8 | not read |  | release notes not reachable 2026-12-14; 0.9.7 POM targets Java 8 | [link](https://bitbucket.org/b_c/jose4j/wiki/Release%20Notes) | Yes |
| U003 | org.springframework.boot:spring-boot | 2.7.1 to 3.5.14 | 3.0 (3.0.13) | unassessed | Java 17 | runtime_floor;removed_api;paired_framework | spring-framework 6.0 | 2.x deprecations removed; needs Spring Framework 6.0, Jakarta EE 9 (javax to jakarta), Security 6, Hibernate 6.1 | [link](https://github.com/spring-projects/spring-boot/wiki/Spring-Boot-3.0-Migration-Guide) | Yes |
| U005 | org.springframework.data:spring-data-commons | 2.7.1 to 3.5.12 | 3.2 (3.2.12) | unassessed | Java 17 | paired_framework | spring-framework 6.1 | features only; Spring Framework 6.1 | [link](https://github.com/spring-projects/spring-data-commons/wiki/Spring-Data-2023.1-(Vaughan)-Release-Notes) | Yes |
| U005 | org.springframework.data:spring-data-commons | 2.7.1 to 3.5.12 | 3.4 (3.4.13) | true | Java 17 | paired_framework | spring-framework 6.2 | features only (repository fragments SPI); Spring Framework 6.2 | [link](https://github.com/spring-projects/spring-data-commons/wiki/Spring-Data-2024.1-Release-Notes) | Yes |

**Result:** passed by the owner 2026-12-14 00:28 UTC, on these 10 rows (seed 20261214) and labels. At 00:28 UTC the owner also accepted the two Spring rules: a fix sold only through Enterprise Support does not count, and a Spring line the advisory skips is `unassessed`.

## Go, Ruby and Rust rows (U013 to U035): spot check pending

Written 2026-12-17 by the conductor; **not yet checked by the owner.** These 23 rows are mechanical (a runtime floor from the registry's own data), so the check is short: for each row open the link and confirm the fix's floor and the newest release on the line. Rules: `tests/LABELING.md`, "Go, Ruby and Rust rows". Per SB-D4, one wrong row means every row of its ecosystem is checked again.

| Row | Package | Installed to safe | Runtime of the fix | Source |
| :--- | :--- | :--- | :--- | :--- |
| U013 | golang.org/x/crypto | v0.0.0-20190701094942-... to v0.0.0-20201216223049-... | (none stated) | [link](https://proxy.golang.org/golang.org/x/crypto/@v/v0.0.0-20201216223049-8b5274cf687f.mod) |
| U014 | golang.org/x/image | v0.0.0-20190802002840-... to v0.45.0 | >=1.25.0 | [link](https://proxy.golang.org/golang.org/x/image/@v/v0.45.0.mod) |
| U015 | golang.org/x/mod | v0.1.0 to v0.40.0 | >=1.25.0 | [link](https://proxy.golang.org/golang.org/x/mod/@v/v0.40.0.mod) |
| U016 | golang.org/x/oauth2 | v0.0.0-20190604053449-... to v0.27.0 | >=1.23.0 | [link](https://proxy.golang.org/golang.org/x/oauth2/@v/v0.27.0.mod) |
| U017 | golang.org/x/text | v0.3.0 to v0.3.3 | >=1.11 | [link](https://proxy.golang.org/golang.org/x/text/@v/v0.3.3.mod) |
| U018 | golang.org/x/text | v0.3.2 to v0.3.3 | >=1.11 | [link](https://proxy.golang.org/golang.org/x/text/@v/v0.3.3.mod) |
| U019 | bcrypt | 3.1.11 to 3.1.22 | >= 0 | [link](https://rubygems.org/api/v1/versions/bcrypt.json) |
| U020 | concurrent-ruby | 1.0.5 to 1.3.7 | >= 2.3 | [link](https://rubygems.org/api/v1/versions/concurrent-ruby.json) |
| U021 | json | 2.1.0 to 2.3.0 | >= 1.9 | [link](https://rubygems.org/api/v1/versions/json.json) |
| U022 | loofah | 2.2.0 to 2.19.1 | >= 0 | [link](https://rubygems.org/api/v1/versions/loofah.json) |
| U023 | nokogiri | 1.8.2 to 1.10.3 | >= 2.3.0 | [link](https://rubygems.org/api/v1/versions/nokogiri.json) |
| U024 | rails-html-sanitizer | 1.0.3 to 1.4.4 | >= 0 | [link](https://rubygems.org/api/v1/versions/rails-html-sanitizer.json) |
| U025 | rake | 12.3.0 to 12.3.3 | >= 2.0.0 | [link](https://rubygems.org/api/v1/versions/rake.json) |
| U026 | sqlite3 | 1.3.13 to 2.10.2 | >= 3.2 | [link](https://rubygems.org/api/v1/versions/sqlite3.json) |
| U027 | websocket-driver | 0.6.5 to 0.9.0 | >= 0 | [link](https://rubygems.org/api/v1/versions/websocket-driver.json) |
| U028 | crossbeam-channel | 0.3.8 to 0.4.3 | (none stated) | [link](https://index.crates.io/cr/os/crossbeam-channel) |
| U029 | crossbeam-utils | 0.6.5 to 0.8.7 | >=1.36 | [link](https://index.crates.io/cr/os/crossbeam-utils) |
| U030 | grep-cli | 0.1.2 to 0.1.6 | (none stated) | [link](https://index.crates.io/gr/ep/grep-cli) |
| U031 | regex | 1.1.5 to 1.5.5 | (none stated) | [link](https://index.crates.io/re/ge/regex) |
| U032 | remove_dir_all | 0.5.1 to 0.8.0 | (none stated) | [link](https://index.crates.io/re/mo/remove_dir_all) |
| U033 | ripgrep | 11.0.0 to 13.0.0 | (none stated) | [link](https://index.crates.io/ri/pg/ripgrep) |
| U034 | smallvec | 0.6.9 to 0.6.10 | (none stated) | [link](https://index.crates.io/sm/al/smallvec) |
| U035 | thread_local | 0.3.6 to 1.1.4 | (none stated) | [link](https://index.crates.io/th/re/thread_local) |
