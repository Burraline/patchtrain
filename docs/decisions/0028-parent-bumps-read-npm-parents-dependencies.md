# 0028. Parent bumps read each npm parent's own dependency ranges

Status: accepted
Date: 2026-12-20

Accepted by the owner on 2026-12-20 ("accept"), as drafted. Source: spec row V4-D11 (a), accepted on 2026-12-14, which says the parent's metadata requests follow decision 0023 and are recorded in a new decision.

## Context
A team often cannot set a transitive package's version directly. `qs` comes in through `express`, so the action is "bump express to X". V4-D11 asks for X: the lowest published version of the direct parent whose graph brings in the package target.

Direct parents are already read from Trivy's graph (V4-D24, `direct_parents`, such as `express@4.17.1`). The parent's own dependency ranges, per version, are not stored, and a parent with no finding of its own is never looked up.

What each registry gives (checked 2026-12-20):
- **npm:** `registry.npmjs.org/<name>` is the document `sync-feeds` already fetches. It holds every version's `dependencies`, so one request per parent name gives them all.
- **PyPI:** `requires_dist` is per version (`/pypi/<name>/<version>/json`), so each candidate version is one request that names a version.
- **Maven:** dependencies are in each version's POM, also one request per version. The managing BOM (Spring Boot) needs the parent chain.

## Decision
1. **npm first.** A finding's direct parents are looked up on `registry.npmjs.org` with the request `sync-feeds` already makes. PyPI and Maven wait for the lockfile graph (V4-D10, CycloneDX for Maven), which names the resolved versions without guessing.
2. **What is sent:** the parent's package name only, under ADR 0023's rules:
   - only valid names;
   - the exclusion list applies;
   - the count of names per host is printed first;
   - `--no-registry` and `--offline` send nothing;
   - one request a second, with the same response cap.
   - A parent already in the snapshot is not asked again. No version, scan detail or child name is sent.
3. **What is stored:** in `registry_npm`, each parent version's range for the packages it names directly (`dependencies`, also `optionalDependencies`). Only names that some finding's package matches are kept, so the snapshot does not grow with every dependency of every version.
4. **One level.** A bump is computed only when the parent names the package in its own `dependencies`.
   - The bump is the lowest parent version above the installed one, not a pre-release and not deprecated, whose range's highest published match (what npm would install) is at or above the package target and is not affected by the package's advisories.
   - Amended 2026-12-21 (spec row V4-D33, accepted by the owner 2026-12-20): a chain of three is now followed through its middle package, and only a longer one is reported. `sync-feeds` asks for each npm finding's direct parents by name, as item 1 allows, and the snapshot also keeps the ranges on the finding's dependents.
   - Before that amendment: a deeper chain (`express` → `body-parser` → `qs`) is reported as "through `body-parser`; needs the lockfile graph" until V4-D10.
5. **Shown** beside the package target as `parent_bump` (`express` → `4.20.0`) in the report JSON, `actions` and the plan. It is a recommendation only: the class, lifecycle, tier, queue and SLA do not change.

## Consequences
- npm learns which direct dependencies a fleet's vulnerable packages come through. These are names the user's own lockfile already lists, and they get the same protection as other names under ADR 0023.
- PyPI and Maven parent bumps are not shown until V4-D10. Their findings keep `direct_parents` without a version to bump to.
- A parent that pins a vulnerable version on every release says so ("no version of express brings in qs 6.14.0"). That points to an override (`overrides` in `package.json`) rather than a bump.
