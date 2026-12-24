# 0019. The remediation domain is classified, with evidence, not inferred from the package name

Status: accepted (the owner accepted spec rows V2-D5 to V2-D7 and V2-D10 on 2026-11-26)
Date: 2026-11-26

## Context
The first real-world test (2026-11-26) showed that priority alone does not say who can fix a finding. The same component name appears as an OS package on a server, as an embedded part of a vendor appliance, and as an application dependency. Each needs a different change by a different team. Replacing an embedded package inside a supported appliance is unsafe, and an OS patch does not fix an application dependency. Routing by package name or by host owner sends the work to the wrong team.

## Decision
Each finding gets a remediation domain (`OS_PACKAGE`, `APPLIANCE`, `INSTALLED_SOFTWARE`, `APPLICATION_DEPENDENCY`, or `UNKNOWN`) from a table of rules, first match wins. `INSTALLED_SOFTWARE` covers a vendor, product, and version with no package manager on a host (owner decision 2026-11-26). Asset-level evidence (an appliance asset, a CPE ownership rule) beats package-level evidence. The domain and the rule and inputs that produced it are stored on the decision. A finding no rule places is `UNKNOWN`: the domain gives it no owner, and its queue is whatever Stage 3 gives. The domain does not change the tier, lifecycle, queue, or SLA, and `UNKNOWN` is not a Stage 3 input. It selects the owner and sets the grouping in `remediation_key`.

When teams are registered (`teams.yaml`, spec V2-D10), a finding whose domain is not in its owner's `accepts` goes to the reserved owner `unassigned` for triage; as with `UNKNOWN`, its queue, tier and SLA do not change.

## Consequences
Routing is explainable: a later run can show why a finding went to a team. Misrouting a finding to a wrong domain is possible when the evidence is thin, so `UNKNOWN` is the default and the rules are tested against synthetic cases of every domain. Two columns are added to `decisions` with defaults, so decisions written by earlier versions still read. New domains (container base image, cloud configuration, repository) are added as rows in the table.
