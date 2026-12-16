---
title: Data needed for decisions
---

## From a snapshot to a decision

[Application context](./context.md) specifies firm-defined dimensions, dated observations, policy evaluations and management actions for this model.

The [current schema](./schema.md) answers “Which observed versions have findings?” A manager asking “Did our remediation reduce exposure this quarter?” also needs comparable scope, a history of ownership and evidence that teams deployed each change. This page proposes the minimum information for those decisions. Field names in the **today** column exist in source. All additions are proposals for review.

### What connects the journeys?

```text
Organization ── owns over time ──► Application ◄── implements ── Project
                                      │
                                runs a build in
                                      ▼
                                  Environment
                                      │
                              component observation
                                      │
                Advisory ────────► Finding ◄────── Policy evaluation
                                      │                 │
                          candidate actions       due date / exception
                           ╱            ╲
             Upgrade release        Supplier offer ◄── Entitlement
                           ╲            ╱
                             Chosen action
                                   │
                    Rollout group + delivery window
                                   │
                      Verification per application
                                   │
                       Change in observed exposure
```

A project can contribute to several applications. An application can have many deployed builds. A single component observation may match multiple advisories. A change can address several findings, and more than one change may be necessary to remove all affected copies. Track those links before adding up benefits.

## What exists and what is missing?

Optional imports, planner outputs and verification routines already address parts of these questions. Their presence in code does not establish that every dataset includes them or that every view uses them.

| Journey and decision owner | Evidence today | Proposed additions and decision test |
| --- | --- | --- |
| **J8 · P1 Senior Management** — Is exposure improving? | Scope, extraction time, filters, build counts and optional coverage data | Define a reporting period, comparable population, metric version, unit and denominator. Show source coverage and unknowns alongside both the fixed cohort and the current estate. |
| **J9 · P2 Application Portfolio Owner** — Who owns the affected service? | Department label, project identifiers and optional business unit and team from [company context](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/estate_import.py#L3550-L3625) | Link stable organizational units to parents, applications to projects and accountable owners to applications. Give each relationship effective dates and a source. Keep contributors separate from the accountable owner. Identify unassigned or disputed ownership. |
| **J10 · P3 Risk Analyst** — What must change by when? | KEV, EPSS, severity and [planner](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/patch_opportunity_planner.py#L775-L823) priority, company urgency and reasons | Record the applicable policy version, trigger event and time, deadline rule, calendar, timezone, due date and overrides per finding. Preserve the original due date alongside exceptions. Display missing deadlines as unknown. |
| **J11 · P2 Application Portfolio Owner** — What delivery work would move? | Owner, change window, runtime constraints and estimated effort | For each team and period capture available capacity, committed business delivery, reserved effort and dependencies in compatible units. Link each scenario to displaced milestones and decision owner. Keep forecasts apart from approved commitments. |
| **J12 · P5 Application Engineer** — Migrate or take a nearby patch? | Release chains, migration distance, target alternatives, rejected options and constraints | Compare options against the same findings. Add effort range, confidence, test scope, outage impact, rollback feasibility, residual exposure, delivery date and next migration obligation. Keep the reason for choosing or rejecting each path. |
| **J13 · P4 Shared Remediation Lead** — Did the rollout reach everyone? | Shared parent groups, change packages and [verification logic](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/patches/verification.mjs) | Freeze the intended applications and environments per rollout. Record wave, target artifact set, dependencies, stop conditions and per-member outcomes. Keep blocked, exempt, missing and rolled-back members visible. |
| **J14 · P3 Risk Analyst** — Why did the numbers move? | Snapshot timestamps, [plan drift detection](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/patches/planner.mjs#L622-L643) and verification results | Relate each finding to its prior observation. Record movement reason, actor or source, evidence and confidence. Separate remediation from scope, ownership, advisory, feed and policy changes. |
| **J15 · P4 Shared Remediation Lead** — Which suppliers helped? | [Provider evaluation](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/osera_backlog.py#L279-L470) includes support dates and private entitlement checks. Adoption records distinguish applicable and observed targets. | Track requests, comparable offers, rights, selected source, verified deployments and time to delivery by maintenance line. Preserve overlapping suppliers. Show uncertain attribution when identical artifacts appear in several feeds. |
| **J16 · P2 Application Portfolio Owner** — Where is support running out? | Version chain dates, dead-end classification, optional supplier support end and active inventory flags | Track each source's support claim for a package and line, evidence date, support tier, horizon, replacement path and accountable exit plan. Show upstream and contracted end dates independently, including gaps and unknowns. |
| **J17 · P3 Risk Analyst** — Does upstream health change the decision? | Package identities and release metadata identify possible subjects for analysis | Propose a [dated mapping](./upstream.md) from package or release line to upstream project, with source, confidence, assessment version and review status. Preserve ambiguous forks and unmapped packages. Use project health as context for a decision, never as proof of vulnerability or patch availability. |

## Definitions to settle before drawing trend charts

### Observation, finding and movement

- **Observation.** Record snapshot ID, source, observed time, collection time, evidence type, scope and completeness. Bind the exact component PURL and available digest to application, environment and build. Distinguish a declaration, a scanned build and a running deployment.
- **Finding.** For executive reporting, propose one affected application × environment × package family × canonical advisory. Retain all affected versions and paths underneath it. Use advisory aliases to avoid double counting. An upgrade between two vulnerable versions leaves that finding open.
- **Movement.** Compare observations within a specified cohort. First classify missing evidence and boundary changes. For comparable findings, classify introduced, reopened, continuing or verified resolved. Record newly published advisories separately from newly deployed vulnerable code. A changed policy can alter urgency without changing the underlying finding.
- **Ownership.** A transfer between units changes where work appears. It contributes zero new findings to the enterprise. Offer a historical view using ownership at observation time and a current-owner view for assigning action. Label the chosen basis.

**Example for review.** Start with 100 open findings. Teams verify 12 fixes, four new findings appear, and eight previously observed findings lose inventory coverage. The next snapshot shows 84 confirmed open and eight unresolved due to missing evidence. The observed decline of 16 includes only 12 verified fixes. If one team takes over ten findings from another, the enterprise total stays unchanged.

### Obligation, options and exceptions

An analyst may escalate a finding because it affects a critical service. A development team may judge a major upgrade infeasible before the deadline. Capture both decisions independently.

| Concept | Proposed evidence to retain | Guardrail |
| --- | --- | --- |
| Obligation | Finding, policy and revision, trigger, rationale, original and effective due dates, evaluation time | Re-evaluate on policy or exposure change. Preserve prior calculations. |
| Exception | Affected scope, requestor, approving authority, rationale, compensating controls, validity window, review date, revocation and expiry | An approved exception changes treatment. The technical finding stays visible. Reassess when the exception expires. |
| Option | Target or coordinated set, prerequisites, affected findings, effort range and unit, confidence, change risk, fallback and remaining debt | A version jump is a useful signal. Require an engineer's assessment before allocating capacity. |
| Decision | Selected option, alternatives, owner, estimate date, business impact, target window and reason | A temporary patch can resolve the immediate finding while leaving a separately owned migration obligation. |

For example, a team with 20 available engineer-days, 14 committed to business delivery and two reserved has four unallocated days. A migration estimated at six to nine days would displace two to five days unless capacity changes. A one-to-three-day patch could fit if the entitlement, testing and delivery window allow it. Count shared engineering effort once and application-specific validation once per adopting team.

### Offer, entitlement, rollout and adoption

1. **Establish demand.** Identify the package, installed maintenance line, affected advisories, acceptable migration range and needed-by date. Capture whether the team found no qualifying release, judged the jump too costly or lacked reliable evidence.
2. **Compare supply.** Each supplier can have multiple dated claims per line. Record source, publication state, exact target, applicable versions, fixed advisories, companion artifacts, support period, evidence and last successful refresh. A stale feed leaves a gap in knowledge.
3. **Check access.** Record firm or business-unit eligibility for that offering, approved repository, validity interval, terms reference and evaluation time. Keep contract details private. Distinguish available, planned, expired, inaccessible and unknown. Confirm the offer is usable at the intended deployment date.
4. **Verify adoption.** Link the chosen offer to each rollout member and compare intended with observed artifact identities. Record verification time, evidence quality, remaining vulnerable paths and regressions. An artifact in a build supports a different claim from an artifact in production.
5. **Measure effectiveness.** Compare suppliers on the same demand set and time window. Report released coverage, entitled coverage and verified adoption separately. Attribute an outcome only when selection evidence identifies a supplier. Preserve unresolved demand and the time remaining until support ends.

**Counting example.** Two suppliers each cover the same six of ten requested lines. Combined line coverage is six of ten. If four lines have confirmed entitlement and two of those have verified adoption, show all three figures with their denominators. A feed claiming six fixes cannot establish six deployments.

## Validation order

First agree on stable application identity, accountable ownership, environment and coverage. Next reconcile two snapshots with a known transfer, a missing scan and a verified upgrade. Then test a deadline with an expiring exception, a competing business milestone and two suppliers offering the same artifact. Use synthetic examples for review and keep firm-specific assignments, commercial terms and operational evidence within the firm.
