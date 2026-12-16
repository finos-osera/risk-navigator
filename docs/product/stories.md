---
title: Story backlog
---

Each row names the person making a decision, the outcome they need and a check a reviewer can run or challenge. Read the last column as a **proposed acceptance test**. The adjacent column separates what the code supports today from work that remains.

**Now** covers the shortest path to a defensible remediation decision, including checks that prevent false confidence. **Next** adds coordination, automation and reporting. This ordering is a proposal for [working group review](https://github.com/finos-osera/risk-navigator/issues/105).

[Start](#j1) · [Prioritize](#j2) · [Coordinate](#j3) · [Fix](#j4) · [Assess a gap](#j5) · [Compare sources](#j6) · [Verify](#j7)

## J1 · Onboard and validate inventory {#j1}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S01 · Now | **P2 Risk analyst** — I need a first task so I can learn the workflow without importing firm data. | Dataset selector, Dashboard and Help exist. Add a guided example. | From a fresh session, choose sample data, find one affected project and open its remediation plan. The sample label remains visible throughout. |
| S02 · Now | **P4 Platform lead** — I need to catch bad imports before colleagues rely on them. | Dataset validator exists. Connect failures to onboarding. | Remove a required field from a valid sample. The check identifies the failing field, prevents promotion and leaves the previous valid snapshot available. |
| S03 · Now | **P1 Estate lead** — I need to know how much of my estate was assessed so I can qualify the result. | FINOS refresh records coverage. Generalize the comparison to a firm's expected inventory. | With 10 expected projects, eight scanned, one failed and one excluded, report 8/10 assessed. Identify the two gaps separately and show when the inventory was collected. |

## J2 · Scope and prioritize {#j2}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S04 · Now | **P2 Risk analyst** — I need to isolate known exploited vulnerabilities in my remit to start triage. | Preserve project reference and KEV filters, Dashboard and CVE list. | With two projects sharing one known exploited CVE, select one project and KEV only. The scoped list shows one distinct CVE and one affected project. Clear scope to recover both projects. |
| S05 · Now | **P1 Estate lead** — I need our priorities to reflect business context without publishing private asset metadata. | Enterprise imports already score company context. Show reviewers which rule changed the order and test export privacy. | Give two equally exposed systems different internet-facing flags. Enable a firm rule that favors external exposure. Only the ranking changes. Missing flags read unknown. No private tags appear in supplier exports. |
| S06 · Next | **P2 Risk analyst** — I need a delegated assistant to summarize permitted findings so I can review a large queue. | Impact prompts exist. Delegated access and policy enforcement are proposed. | For an analyst restricted to group A, the assistant and human see the same scoped totals and snapshot identifier. A request for group B yields no records or counts. No draft is sent. |

## J3 · Plan shared upgrades {#j3}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S07 · Now | **P4 Platform lead** — I need to find parent upgrades that could remove exposure across teams. | Amplifiers and dependency details support investigation. Make overlap explicit. | A parent reaches the same vulnerable component twice in project A and once in B. Show two affected projects and let me inspect all three paths. Mark the benefit as estimated. |
| S08 · Next | **P4 Platform lead** — I need to compare a framework upgrade with separate library changes to avoid duplicate work. | Frameworks and Top fixes exist. Add a combined comparison. | If two proposals each address the same project, component and advisory, count the overlap once in combined benefit and list remaining affected components. |
| S09 · Next | **P1 Estate lead** — I need to assign shared work so teams know who owns the next decision. | Project groups can be heuristic. Add confirmed ownership and a handoff. | Of three projects, two have confirmed owners. The handoff lists both owners, flags the third as unassigned and preserves the source snapshot and upgrade target. |

## J4 · Fix an application {#j4}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S10 · Now | **P3 Application engineer** — I need to locate the dependency I control to plan a change. | Projects, Project CVE Remediation Plan and Libraries supply evidence. Connect incomplete paths to a next step. | Show a direct dependency and one introduced through a parent. For a missing parent, label the path incomplete and ask for dependency evidence before suggesting a direct edit. |
| S11 · Now | **P3 Application engineer** — I need to see residual exposure before I select a target. | Preserve the policy threshold and version chain. | With a threshold of 7.0, later stable versions scoring 7.0 and 6.9, and complete evidence, only the second qualifies. Show its remaining advisory alongside the recommendation. |
| S12 · Next | **P3 Application engineer** — I need a reviewable upgrade recipe to accelerate routine changes. | Preserve the direct Maven OpenRewrite workflow and its limits. | Generate YAML for a direct Maven dependency. Check package coordinates, source range and target. A transitive-only dependency must not appear as a supported direct fix. Generating a recipe leaves adoption unchanged. |

## J5 · Decide whether a nearby patch is needed {#j5}

A nearby patch would address the advisory while keeping the application within a release range the team can adopt. A version number alone cannot establish that compatibility.

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S13 · Now | **P2 Risk analyst** — I need to distinguish a release dead end from missing data to avoid overstating demand. | Dead-ends and version chains show observed paths. Add evidence quality and support horizon. | Given complete current release evidence with no qualifying target, report “no known qualifying release” with date and policy. With missing evidence, report unknown. Only show end of support when backed by a dated source. |
| S14 · Now | **P3 Application engineer** — I need to explain why an available upgrade is too disruptive to meet the deadline. | Top fixes classifies jump size. Add an adoption constraint and reassessment date. | For installed 2.4.1 and a qualifying 3.0.0, record a migration blocked by runtime compatibility. Retain 3.0.0 as an option and flag demand on 2.4.x. Removing the constraint clears that reason for demand. |
| S15 · Next | **P4 Platform lead** — I need to estimate who would benefit from a nearby patch before seeking quotes. | Backpatch Priority Calculator and simulation exist. Add explicit demand by supported range. | Of five affected projects, three accept 2.4.x and two require 2.3.x. Simulating a 2.4.x fix shows three potential beneficiaries, two outside scope and zero newly observed deployments. |

## J6 · Compare sources and request coverage {#j6}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S16 · Now | **P4 Platform lead** — I need to compare upstream, internal, commercial and OSERA options before commissioning work. | Patch inventory accepts multiple catalogs. Add a common comparison with support terms and entitlement. | For one baseline, show upstream and two commercial offers alongside any internal or OSERA evidence. Expose supplier, target, advisory coverage, source compatibility, provenance, freshness and entitlement. Unknown terms stay unknown. No supplier wins by default. |
| S17 · Now | **P2 Risk analyst** — I need to distinguish candidates from applicable fixes so I can identify unmet demand. | Preserve catalog matching, visibility, participation and exact-scope checks. | Provider A covers advisory X on the installed version. B names Y without baseline mapping. Only Y remains requested. Hiding A preserves its contribution. Disabling A restores X. Show B as a candidate for review. |
| S18 · Now | **P4 Platform lead** — I need a supplier-neutral request so I can seek coverage through the appropriate channel. | Local Request drafts and downloads exist. Add recipient-specific review and private-field checks. | Preview separate drafts for a commercial provider and OSERA using the same outstanding scope. Include package, line, advisories and reason. Exclude project names, internal tags and other suppliers' terms. Editing invalidates review. Download sends nothing. |

## J7 · Verify and report {#j7}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S19 · Now | **P3 Application engineer** — I need to verify the deployed artifact so I can close only resolved findings. | Patch inventory distinguishes published and observed artifacts. Add a per-project closure check. | A release announcement, simulation or request leaves the finding open. A fresh scan of the same project with the applicable fixed artifact and matching advisory evidence supports closure. A missing scan remains unverified. |
| S20 · Next | **P1 Estate lead** — I need to separate exposure reduction from loss of inventory coverage. | Snapshot totals exist. Add comparison across matched scopes. | Of ten previously exposed projects, six show a fix, three remain affected and one drops out of inventory. Report those groups separately with both snapshot dates and any policy change. |
| S21 · Next | **P2 Risk analyst** — I need to reproduce a decision for review without disclosing the entire estate. | Detail views expose inputs. Add a scoped decision record. | Reopen an authorized record after policy changes. Recover the original snapshot, policy, source dates, alternatives, rationale and unresolved evidence. Its export excludes unrelated projects. |

## Evidence for review

- [Viewer and recommendation logic](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/tool/risk-navigator.html) and [dataset validation](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/scripts/validate_dataset.py)
- [Firm-specific enrichment](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/docs/CUSTOMIZATION_GUIDE.md) and [kickoff discussion](https://github.com/finos-osera/risk-navigator/issues/91)
- [Multi-source catalog rules](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/docs/patch-feeds.md) and [request matching and export rules](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/docs/osera-request-cart.md)
