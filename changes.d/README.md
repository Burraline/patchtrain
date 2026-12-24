# Change notes, one file per pull request

A pull request that changes what a user sees adds its note here instead of editing `../CHANGELOG.md`, so parallel pull requests do not conflict over the same lines.

- Name the file after the branch topic, for example `270-ingest-count.md`.
- Write it for people who use the tool: what they can now do, what changed, and what they must do. Use one or more `- ` bullets, with continuation lines indented by two spaces.
- `nox -s changes` moves every note into the newest `CHANGELOG.md` entry, under `### Change notes`, newest first, and deletes the files. Run it at a release, or when several notes have built up, in a pull request of its own. Whoever prepares the release then sorts the notes into the entry's sections (`docs/releasing.md`).

A test (`tests/fold_changes_test.py`) checks that each note here is a bullet list.
