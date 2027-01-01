# 0033. The upgrade plan and brief for a container image

Status: accepted by the owner, 2027-01-01 (option A of each row, "Yes you can build"; "Always include the why").
Date: 2027-01-01

## Context

The first real hand-off of an upgrade brief, for a container image, showed that the brief is written for a repository:
- it names a package but not where it lives;
- it asks for a version bump of packages compiled into a program or bundled inside another package, where a bump changes nothing;
- it says nothing of the findings it leaves out;
- it suggests a lockfile where none applies.

The rows below are V4-D81 to V4-D86. Each lists the options that were weighed; option A of each was chosen. The examples use public software only: OpenTelemetry Go, pip and Trivy. The counts in them are made up.

## Rows


### V4-D81: Say where each package lives

Trivy's report gives each result's `Target`, such as `usr/local/bin/trivy` or `usr/lib/python3/site-packages`. It also gives a package's own path (`PkgPath`) when it has one, and how it was found. The Trivy reader drops all of these today, so the brief cannot say which file to change.

- **A (chosen).** Keep `Target` and `PkgPath` with each finding. Show them in `plan`, in the brief ("`setuptools` 70.3.0, in `usr/lib/python3/site-packages/pip/_vendor`") and in `report --format json`. This needs a database column and a JSON field added to `report/1` and `upgrade-plan/3`. Old scans have no location, so the column is empty for them.
- **B.** Keep the location for the plan and brief only, and add nothing to `report/1`.
- **C.** Leave it out. Rows V4-D82, V4-D83 and V4-D86 then cannot be built.

### V4-D82: A package compiled into a program is changed by getting a new program

A Go or Rust binary (Trivy `gobinary` or `rustbinary`) holds its modules and its Go toolchain (`stdlib`) inside the file. Bumping `golang.org/x/net` in that image changes nothing.

- **A (chosen).** Group these packages under their binary, with one step: "get a release of `usr/local/bin/trivy` built with `golang.org/x/net` v0.64.0 or later, and Go 1.27.5 or later". `stdlib` is named as "the Go version it was built with". Each package's target is kept as the minimum that release must contain.
- **B.** Keep one line per package, with a note that the package is compiled into `<Target>`.
- **C.** Leave binaries out of the plan and count them as not planned.

### V4-D83: A package bundled inside another package is changed through its owner

pip carries its own copy of setuptools and other packages, under `pip/_vendor`, and lists it in the SBOM inside its `.dist-info`. Upgrading setuptools on its own does not change that copy.

- **A (chosen).** When a package's path lies inside another package's folder (`…/site-packages/pip/_vendor/…`, or an SBOM shipped inside a `.dist-info`), name the owner and make the step "upgrade `pip` to a release that bundles `setuptools` 84.1.0 or later". With no registry data on what the owner bundles, the step gives no version and says why.
- **B.** Mark such a package "bundled in `pip`: upgrading it alone changes nothing", with no target and no owner step.
- **C.** Leave it as it is.

### V4-D84: The brief's instruction depends on what was scanned

"Change only these dependency versions" suits a repository. For an image, the fix is one of four things: rebuild on a newer base image, update a program, remove a tool the image does not need, or wait for a release.

- **A (chosen).** Choose the header by asset type:
  - **Repository or filesystem:** keep today's wording.
  - **Container image:** "Rebuild the image. For OS packages, use a newer base image or update them in the build. For a program, get a newer release or remove it if the image does not need it. Do not edit files inside a program. Wait where no release fixes it."
  - **Host:** the same, for packages and programs.
- **B.** Use one neutral header for every asset type.

### V4-D85: The brief says what it leaves out

In an image most findings are often OS packages with no fixed version. The plan's JSON counts them under `not_planned`, but the brief says nothing about them, so a reader can take the brief for the whole list.

- **A (chosen).** Add one line per `not_planned` reason, with its count, such as "Left out: 240 findings in OS packages with no fixed version (wait for the distribution), 0 suppressed." Nothing is listed one by one.
- **B.** Give the total only.
- **C.** List each left-out finding.

### V4-D86: The lockfile hint only where a lockfile can help

"Not checked: dependency graph (ingest with --lockfile)" does not help for a program someone else compiled, or for a package bundled inside another one.

- **A (chosen).** Show the hint only for packages read from a project's own manifests. For compiled or bundled packages, say once: "their dependencies are fixed by the program's publisher; no lockfile applies".
- **B.** Keep the hint, reworded to say when it applies.
- **C.** Leave it as it is.

## Order

V4-D81 is built first, because V4-D82, V4-D83 and V4-D86 depend on it. V4-D84 and V4-D85 are small, need no new data, and can go first on their own. No new command is needed. The rows change `plan`, the brief and `report/1`, which are shipped outputs. Each row is added to `docs/spec-rows.md` with the change that builds it. Every step, left-out group and missing target says why.
