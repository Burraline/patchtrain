# Releasing Patchtrain

The release rules are RP-D1 to RP-D7 in `docs/spec-rows.md`. The owner accepted them on 2026-12-12, on the condition that nothing is made public until the owner says so. The first release was 1.0.0 (owner, 2026-12-23: no core release before 1.0). A release is a GitHub release only: nothing is uploaded to PyPI or any other package index (owner, 2026-12-31). Written 2026-12-12; updated 2026-12-26, 2026-12-31 and 2027-01-01.

## Rules

- **Versions** follow SemVer and are set by hand in `pyproject.toml`, which is the only source. `patchtrain version` reads the version from the installed package.
  - A pre-release uses PEP 440's form: `1.0.0rc1`, not `1.0.0-rc.1`.
  - Between releases, `main` carries a development version such as `1.0.0.dev0`. The release check refuses to release it, because the workflow would not see its tag as a pre-release.
  - From 1.0, a change that breaks a documented behaviour or output needs a new major version.
- **Each release has an entry in `CHANGELOG.md`.** Write it from the `changes.d` notes merged since the last release, for the people who use the tool: what they can now do, what changed, and what they must do.
  - A final release's heading has its date (`## [1.0.0] - 2027-01-15`).
  - A pre-release, if one is made, reads its final version's entry, which may still say `unreleased`.
- **Tags** are `v<version>`, on a merge commit of `main`. A `v*` tag can be created but never moved or deleted (a repository rule since 2026-12-26). A tag that fails therefore cannot be reused, and the next attempt takes the next number.
- **No release candidate is needed.** A final version is tagged directly (owner, 2026-12-31: "let's drop the test versions"). The workflow still builds an `a`, `b` or `rc` tag as a draft pre-release, for a release that the owner wants tried first.
- **No package index.** The workflow has no job that uploads anywhere, and `tests/release_workflow_test.py` fails if one is added. Patchtrain is not on PyPI, and a package named `patchtrain` there is not this project.
- **Publishing a GitHub release is public and cannot be undone.** Release immutability is on, so a published release, its tag and its files are locked. The workflow therefore stops at a draft, which is not public and can be deleted, and the owner publishes it by hand.

## Steps

1. **Prepare.** Open a PR that:
   - sets `version` in `pyproject.toml` and runs `uv lock`;
   - adds the `CHANGELOG.md` entry, or dates it;
   - runs `nox -s changes` to fold the change notes into the entry, then sorts them into its sections. This can also go in an earlier PR.

   The reviewer reviews and merges.
2. **Tag it.** On the merge commit, push the version's tag. This is an owner step, or the reviewer's on the owner's word. The tag must match the version in `pyproject.toml`, since the release check compares the two:

   ```bash
   git tag -a v1.1.0 -m "Patchtrain 1.1.0"
   ```

   ```bash
   git push origin v1.1.0
   ```

   A tag cannot be moved, so check the commit before pushing it.

3. **The `release` workflow runs.**
   - Its `build` job:
     - checks the tag against the version and the changelog (`tools/check_release.py`);
     - runs every `nox` gate and the tests;
     - builds the sdist and wheel with `uv build`;
     - installs the wheel with `uv tool install`, and checks `patchtrain version` and `--help`;
     - keeps the files as the `dist` artifact.

     The sdist holds `src/patchtrain`, the top-level READMEs, the licence and the changelog, plus the `pyproject.toml`, `PKG-INFO` and `.gitignore` that the build backend always adds.
   - Its `release` job waits for the owner's approval in the `github-release` environment. Then it:
     - writes `SHA256SUMS`;
     - records a provenance attestation for each file;
     - creates a **draft** GitHub release, titled `Patchtrain <version>`, with the changelog entry as its notes and the files attached. For an `a`, `b` or `rc` tag the draft is a pre-release.
4. **Check the draft and publish it.**
   - Download its files:

     ```bash
     gh release download v1.1.0 --dir check
     ```

   - Check them: `sha256sum -c SHA256SUMS` in that folder, and `gh attestation verify patchtrain-1.1.0-py3-none-any.whl --repo Burraline/patchtrain`.
   - Install the wheel with `uv tool install --python 3.14`, and run the README demo.
   - Read the notes.
   - Then the owner presses **Publish release** on the Releases page. A draft that is wrong can be deleted instead; its tag stays, so the next attempt takes the next number.

5. **After publishing.** Open a PR that moves the README's, the getting-started guide's and this guide's install and clone steps to the new release, and sets `main` to the next development version (`1.2.0.dev0` after `1.1.0`) with `uv lock`, with a `## [1.1.0] - unreleased` changelog entry above the release's. Those steps name only a published release, never `main` or a draft, so they move only once the release is public.

## What the next release holds

An open issue titled **Next release** lists every commit merged into `main` since the latest final release tag, with its pull request and commit links. The `next-release` workflow (`.github/workflows/next-release.yml`, built from `tools/next_release.py`) rewrites it on every push to `main`, and opens it when there is none. Its token can read the code and write issues, and nothing else, so it cannot tag, release, upload or push (`tests/next_release_test.py`). The issue is not a release and is never published; a release is still made only from its tag, as above. A draft release is not used for this list: published by mistake, it would create its tag with no files, and that version number could not be used again.

## Installing a release

From the release's wheel:

```bash
uv tool install --python 3.14 https://github.com/Burraline/patchtrain/releases/download/v1.1.0/patchtrain-1.1.0-py3-none-any.whl
```

Or from the tag:

```bash
uv tool install --python 3.14 git+https://github.com/Burraline/patchtrain@v1.1.0
```

To move to a later release, run the same command with the new version and `--force`.

## Before the first release (owner actions)

1. Create the environment `github-release` in the repository settings (Settings, Environments). Add the owner as its required reviewer, and allow deployments from tags matching `v*` only. **Do this before the first tag.** If the environment is missing when the first `release` job runs, GitHub creates it on the spot with no required reviewer, and the owner's approval (RP-D5) is gone. The draft still stops anything going public. Check the environment's "Required reviewers" setting before tagging.
2. Check that these repository settings are still on:
   - release immutability (Settings, General, Releases);
   - the `v*` tag rule (Settings, Rules);
   - private vulnerability reporting (Settings, Security). `SECURITY.md` tells reporters to use it. Check that the Security tab shows "Report a vulnerability".

## When a release fails

- **The check or a gate fails on a tag:** nothing was released. The tag cannot be deleted or moved, so leave it. Fix it on `main`, set the next number in `pyproject.toml` (`1.1.1` after a failed `1.1.0`), and tag that merge commit.
- **The `release` job fails after the attestation but before the draft is made:** rerun the failed job from the run page. Nothing was public, and the job creates the draft again from the same `dist` artifact.
- **A published release is wrong:** it cannot be changed or deleted. Say so in the next release's notes, and release the next patch number.
