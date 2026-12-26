# Releasing Patchtrain

The release rules are RP-D1 to RP-D7 in `docs/spec-rows.md`, accepted by the owner on 2026-12-12 with one condition: nothing is made public until the owner says so. The first release is 1.0.0 (owner, 2026-12-23: no core release before 1.0). Written 2026-12-12, updated 2026-12-26.

## Rules

- **Versions** follow SemVer and are set by hand in `pyproject.toml`, the only source. `patchtrain version` reads them from the installed package. A pre-release uses PEP 440's form: `1.0.0rc1`, not `1.0.0-rc.1`. Between releases, `main` carries a development version such as `1.0.0.dev0`. The release check refuses to release it, because the workflow would not see its tag as a pre-release. From 1.0, a change that breaks a documented behaviour or output needs a new major version.
- **Each release has an entry in `CHANGELOG.md`.** Write it from the `changes.d` notes merged since the last release, for people who use the tool: what they can now do, what changed, and what they must do. A final release's heading has its date (`## [1.0.0] - 2027-01-15`). A pre-release reads its final version's entry, which may still say `unreleased`.
- **Tags** are `v<version>`, on a merge commit of `main`. A `v*` tag can be created but never moved or deleted (a repository rule since 2026-12-26), and release immutability locks a published release. A tag that fails therefore cannot be reused: the next attempt takes the next number.
- **A release candidate comes first.** Tag `v1.0.0rc1` before `v1.0.0`, and tag the final version only on a merge commit whose candidate has passed the release workflow.
- **Publishing is public and cannot be undone.** A version number uploaded once can never be uploaded again, even after it is deleted. Uploading to TestPyPI is public too.

## Steps

1. **Prepare.** Open a PR that sets `version` in `pyproject.toml`, runs `uv lock`, and adds or dates the `CHANGELOG.md` entry. Run `nox -s changes` to fold the change notes into the entry, in the same PR or one before it, then sort them into its sections. The reviewer reviews and merges.
2. **Tag a candidate.** On the merge commit, push a release candidate tag. This is an owner step, or the reviewer's on the owner's word. The version in `pyproject.toml` must be the candidate's (`1.0.0rc1`), since the release check compares the two:

   ```bash
   git tag -a v1.0.0rc1 -m "Patchtrain 1.0.0rc1"
   ```

   ```bash
   git push origin v1.0.0rc1
   ```

   When the candidate has passed, open a PR that sets the final version and dates the changelog entry, and tag its merge commit the same way (`v1.0.0`). A tag cannot be moved, so check the commit before pushing it.

3. **The `release` workflow runs.** Its `build` job:
   - checks the tag against the version and the changelog (`tools/check_release.py`);
   - runs every `nox` gate and the tests;
   - builds the sdist and wheel with `uv build` (the sdist holds only `src/patchtrain` and the top-level READMEs, licence and changelog);
   - installs the wheel with `uv tool install`, and checks `patchtrain version` and `--help`;
   - keeps the files as the `dist` artifact.
4. **Publish.** This step is held until the owner allows publishing (below). A pre-release tag goes to TestPyPI, and a final tag goes to PyPI. The publish job waits for the owner's approval in its GitHub environment. After a PyPI upload, the job creates the GitHub Release, with the changelog entry as its notes and the built files attached.

## Before the first publish (owner actions)

Do these only when the project may go public. First, run a trademark search for the name Patchtrain and check for existing products with the same name. This check comes from the record that chose the project's first name, which stays in the old repository (decision 0029).

1. On test.pypi.org and pypi.org, add a pending trusted publisher with these settings:
   - project `patchtrain`;
   - owner `Burraline` (the organisation);
   - repository `patchtrain`;
   - workflow `release.yml`;
   - environment `testpypi` or `pypi`.

   A pending publisher does not reserve the name.
2. In the repository settings, create the environments `testpypi` and `pypi`, with the owner as the required reviewer. **Do this before step 3.** If `RELEASE_PUBLISH` is already `true` when the first publish job runs, GitHub creates a missing environment on the spot with no required reviewer, and the owner's approval lock (RP-D5) is gone. Check each environment's "Required reviewers" setting before moving on.
3. Set the repository variable `RELEASE_PUBLISH` to `true`, only once step 2 is done. Until it is set, a tag builds and checks but publishes nothing.
4. When the repository is public, turn attestations on (RP-D6) by removing `attestations: false` from `release.yml`.
5. When the repository is public, turn on private vulnerability reporting (Settings, Security, Private vulnerability reporting). `SECURITY.md` tells reporters to use it. GitHub offers it for public repositories; check that the Security tab shows "Report a vulnerability" before announcing the release.

## When a release fails

- **The check or a gate fails on a tag:** nothing was published. The tag cannot be deleted or moved, so leave it. Fix it on `main`, set the next number in `pyproject.toml` (`1.0.0rc2` after `1.0.0rc1`, or `1.0.1` after a final `1.0.0`), and tag that merge commit.
- **The job fails after the PyPI upload but before the GitHub Release is made:** the version is on PyPI and cannot be uploaded again, so a full rerun of the workflow fails at the upload. Make the release by hand, as the job's last step does, with the files the job kept as its `dist` artifact:

   ```bash
   gh run download RUN_ID --name dist --dir dist
   ```

   ```bash
   python3 tools/check_release.py --notes v1.0.0 > notes.md
   ```

   ```bash
   gh release create v1.0.0 dist/* --title "Patchtrain 1.0.0" --notes-file notes.md --verify-tag
   ```

- **The upload fails part-way, or the release is wrong after upload:** never reuse the version. Yank it on PyPI if it is harmful, then release the next patch or pre-release number.
