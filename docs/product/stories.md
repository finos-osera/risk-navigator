---
title: Story backlog
---

Each row names the person making a decision, the outcome they need and a check a reviewer can run or challenge. Read the last column as a **proposed acceptance test**. The adjacent column separates what the code supports today from work that remains.

**Now** covers the shortest path to a defensible remediation decision, including checks that prevent false confidence. **Next** adds coordination, automation and reporting. This ordering is a proposal for [working group review](https://github.com/finos-osera/risk-navigator/issues/105).

[Start](#j1) · [Prioritize](#j2) · [Coordinate](#j3) · [Fix](#j4) · [Assess a gap](#j5) · [Compare sources](#j6) · [Verify](#j7)

[Trends](#j8) · [Ownership](#j9) · [Deadlines](#j10) · [Capacity](#j11) · [Options](#j12) · [Rollout](#j13) · [Movement](#j14) · [Suppliers](#j15) · [Lifecycle](#j16) · [OSS project risk](#j17)

The figures, time limits and cost assumptions in these tests are fictional examples. Each firm would supply its own policy.

## J1 · Onboard and validate inventory {#j1}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S01 · Now | **P3 Risk Analyst** — I need a first task so I can learn the workflow without importing firm data. | Dataset selector, Dashboard and Help exist. Add a guided example. | From a fresh session, choose sample data, find one affected project and open its remediation plan. The sample label remains visible throughout. |
| S02 · Now | **P4 Shared Remediation Lead** — I need to catch bad imports before colleagues rely on them. | Dataset validator exists. Connect failures to onboarding. | Remove a required field from a valid sample. The check identifies the failing field, prevents promotion and leaves the previous valid snapshot available. |
| S03 · Now | **P2 Application Portfolio Owner** — I need to know how much of my estate was assessed so I can qualify the result. | FINOS refresh records coverage. Generalize the comparison to a firm's expected inventory. | With 10 expected projects, eight scanned, one failed and one excluded, report 8/10 assessed. Identify the two gaps separately and show when the inventory was collected. |

## J2 · Scope and prioritize {#j2}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S04 · Now | **P3 Risk Analyst** — I need to isolate known exploited vulnerabilities in my remit to start triage. | Preserve project reference and KEV filters, Dashboard and CVE list. | With two projects sharing one known exploited CVE, select one project and KEV only. The scoped list shows one distinct CVE and one affected project. Clear scope to recover both projects. |
| S05 · Now | **P2 Application Portfolio Owner** — I need our priorities to reflect business context without publishing private asset metadata. | Enterprise imports already score company context. Show reviewers which rule changed the order and test export privacy. | Give two equally exposed systems different internet-facing flags. Enable a firm rule that favors external exposure. Only the ranking changes. Missing flags read unknown. No private tags appear in supplier exports. |
| S06 · Next | **P3 Risk Analyst** — I need a delegated assistant to summarize permitted findings so I can review a large queue. | Impact prompts exist. Delegated access and policy enforcement are proposed. | For an analyst restricted to group A, the assistant and human see the same scoped totals and snapshot identifier. A request for group B yields no records or counts. No draft is sent. |

## J3 · Plan shared upgrades {#j3}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S07 · Now | **P4 Shared Remediation Lead** — I need to find parent upgrades that could remove exposure across teams. | Amplifiers and dependency details support investigation. Make overlap explicit. | A parent reaches the same vulnerable component twice in project A and once in B. Show two affected projects and let me inspect all three paths. Mark the benefit as estimated. |
| S08 · Next | **P4 Shared Remediation Lead** — I need to compare a framework upgrade with separate library changes to avoid duplicate work. | Frameworks and Top fixes exist. Add a combined comparison. | If two proposals each address the same project, component and advisory, count the overlap once in combined benefit and list remaining affected components. |
| S09 · Next | **P2 Application Portfolio Owner** — I need to assign shared work so teams know who owns the next decision. | Project groups can be heuristic. Add confirmed ownership and a handoff. | Of three projects, two have confirmed owners. The handoff lists both owners, flags the third as unassigned and preserves the source snapshot and upgrade target. |

## J4 · Fix an application {#j4}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S10 · Now | **P5 Application Engineer** — I need to locate the dependency I control to plan a change. | Projects, Project CVE Remediation Plan and Libraries supply evidence. Connect incomplete paths to a next step. | Show a direct dependency and one introduced through a parent. For a missing parent, label the path incomplete and ask for dependency evidence before suggesting a direct edit. |
| S11 · Now | **P5 Application Engineer** — I need to see residual exposure before I select a target. | Preserve the policy threshold and version chain. | With a threshold of 7.0, later stable versions scoring 7.0 and 6.9, and complete evidence, only the second qualifies. Show its remaining advisory alongside the recommendation. |
| S12 · Next | **P5 Application Engineer** — I need a reviewable upgrade recipe to accelerate routine changes. | Preserve the direct Maven OpenRewrite workflow and its limits. | Generate YAML for a direct Maven dependency. Check package coordinates, source range and target. A transitive-only dependency must not appear as a supported direct fix. Generating a recipe leaves adoption unchanged. |

## J5 · Decide whether a nearby patch is needed {#j5}

A nearby patch would address the advisory while keeping the application within a release range the team can adopt. A version number alone cannot establish that compatibility.

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S13 · Now | **P3 Risk Analyst** — I need to distinguish a release dead end from missing data to avoid overstating demand. | Dead-ends and version chains show observed paths. Add evidence quality and support horizon. | Given complete current release evidence with no qualifying target, report “no known qualifying release” with date and policy. With missing evidence, report unknown. Only show end of support when backed by a dated source. |
| S14 · Now | **P5 Application Engineer** — I need to explain why an available upgrade is too disruptive to meet the deadline. | Top fixes classifies jump size. Add an adoption constraint and reassessment date. | For installed 2.4.1 and a qualifying 3.0.0, record a migration blocked by runtime compatibility. Retain 3.0.0 as an option and flag demand on 2.4.x. Removing the constraint clears that reason for demand. |
| S15 · Next | **P4 Shared Remediation Lead** — I need to estimate who would benefit from a nearby patch before seeking quotes. | Backpatch Priority Calculator and simulation exist. Add explicit demand by supported range. | Of five affected projects, three accept 2.4.x and two require 2.3.x. Simulating a 2.4.x fix shows three potential beneficiaries, two outside scope and zero newly observed deployments. |

## J6 · Compare sources and request coverage {#j6}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S16 · Now | **P4 Shared Remediation Lead** — I need to compare upstream, internal, commercial and OSERA options before commissioning work. | Patch inventory accepts multiple catalogs. Add a common comparison with support terms and entitlement. | For one baseline, show upstream and two commercial offers alongside any internal or OSERA evidence. Expose supplier, target, advisory coverage, source compatibility, provenance, freshness and entitlement. Unknown terms stay unknown. No supplier wins by default. |
| S17 · Now | **P3 Risk Analyst** — I need to distinguish candidates from applicable fixes so I can identify unmet demand. | Preserve catalog matching, visibility, participation and exact-scope checks. | Provider A covers advisory X on the installed version. B names Y without baseline mapping. Only Y remains requested. Hiding A preserves its contribution. Disabling A restores X. Show B as a candidate for review. |
| S18 · Now | **P4 Shared Remediation Lead** — I need a supplier-neutral request so I can seek coverage through the appropriate channel. | Local Request drafts and downloads exist. Add recipient-specific review and private-field checks. | Preview separate drafts for a commercial provider and OSERA using the same outstanding scope. Include package, line, advisories and reason. Exclude project names, internal tags and other suppliers' terms. Editing invalidates review. Download sends nothing. |

## J7 · Verify and report {#j7}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S19 · Now | **P5 Application Engineer** — I need to verify the deployed artifact so I can close only resolved findings. | Patch inventory distinguishes published and observed artifacts. Add a per-project closure check. | A release announcement, simulation or request leaves the finding open. A fresh scan of the same project with the applicable fixed artifact and matching advisory evidence supports closure. A missing scan remains unverified. |
| S20 · Next | **P2 Application Portfolio Owner** — I need to separate exposure reduction from loss of inventory coverage. | Snapshot totals exist. Add comparison across matched scopes. | Of ten previously exposed projects, six show a fix, three remain affected and one drops out of inventory. Report those groups separately with both snapshot dates and any policy change. |
| S21 · Next | **P3 Risk Analyst** — I need to reproduce a decision for review without disclosing the entire estate. | Detail views expose inputs. Add a scoped decision record. | Reopen an authorized record after policy changes. Recover the original snapshot, policy, source dates, alternatives, rationale and unresolved evidence. Its export excludes unrelated projects. |

## J8 · Enterprise exposure and direction {#j8}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S22 · Now | **P1 Senior Management** — I need comparable trends to decide whether to intervene. | Dashboard summarizes a snapshot. Add a stable portfolio cohort. | With 100 applications assessed in both quarters and 18 then 12 above policy, show a six percentage point decline. Present newly covered applications separately. |
| S23 · Now | **P1 Senior Management** — I need to see concentrated exposure behind improving totals. | Project grouping exists. Add a breakdown of critical services over time. | With affected services down from 20 to 15 but affected critical services up from two to four, show both changes and link to the four services within my remit. |
| S24 · Next | **P1 Senior Management** — I need to record the action agreed at review. | Snapshot views lack an executive action history. | Attach a named owner, target of ten affected services and review date to the 15-service result. Next review shows the original target alongside the new observation or a missing-data warning. |

## J9 · Rank work across a portfolio {#j9}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S25 · Now | **P2 Application Portfolio Owner** — I need to move from a business unit to its accountable teams. | Project reference filters exist. Add a dated ownership hierarchy. | Select a division, then a team and a project. Preserve snapshot and policy through all levels. Returning to the division restores the original scope. |
| S26 · Now | **P3 Risk Analyst** — I need totals that survive shared ownership. | Project groups need explicit aggregation rules. | One service belongs to two teams and another has no owner. Count two distinct services at division level, show both team links on the first and place the second in an unassigned queue. |
| S27 · Next | **P5 Application Engineer** — I need to dispute stale ownership so work reaches the right team. | Add a correction workflow to project context. | Propose a transfer from A to B. A remains accountable until confirmation. A later snapshot shows B while the earlier review still identifies A. |

## J10 · Determine urgency and deadlines {#j10}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S28 · Now | **P3 Risk Analyst** — I need to explain when action falls due. | KEV and severity filters exist. Add a firm policy clock. | With a seven-calendar-day rule from first observation on 1 May, show 8 May as due and 9 May as one day overdue. Reimporting the same finding preserves the original date. |
| S29 · Now | **P5 Application Engineer** — I need to escalate an infeasible deadline. | Project remediation actions need delivery dates and escalation. | When the earliest tested release is 12 May against an 8 May deadline, flag four days of delay, identify the decision owner and offer an interim mitigation review. |
| S30 · Next | **P2 Application Portfolio Owner** — I need to distinguish granted exceptions from requests. | Add exception evidence and expiry to scoped reporting. | A pending request leaves the original deadline active. Approval through 15 May records approver and compensating control. On 16 May an unresolved finding returns to overdue with its original due date. |

## J11 · Balance remediation with business delivery {#j11}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S31 · Now | **P5 Application Engineer** — I need to show the delivery conflict behind a missed date. | Effort classes are available. Add estimates and team capacity. | Given 20 engineering days, 15 committed to delivery and eight needed for remediation, report a three-day shortfall. Missing estimates stay unknown. |
| S32 · Next | **P2 Application Portfolio Owner** — I need to compare the consequences of reallocating people. | Simulation estimates exposure impact. Add capacity scenarios. | Moving three days from feature work closes the shortfall and shows which milestone is affected. Retaining the original plan identifies unresolved work. Neither scenario changes observed exposure. |
| S33 · Next | **P1 Senior Management** — I need to authorize a trade-off across teams. | Add a decision record linking delivery and remediation commitments. | Select the reallocation scenario and record sponsor, affected milestone, team and review date. Reopening the plan exposes the original estimates and the assumptions behind the decision. |

## J12 · Choose an upgrade or an interim patch {#j12}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S34 · Now | **P5 Application Engineer** — I need to weigh delivery time against long-term maintenance. | Upgrade classes and patch targets exist. Add adoption estimates and duration. | Compare an eight-week migration with a two-week applicable patch against a three-week deadline. Mark only the patch as timely and retain the migration as follow-up work. |
| S35 · Now | **P4 Shared Remediation Lead** — I need to assess the cost of buying time. | Patch evidence lacks firm-specific commercial and engineering costs. | For a one-year horizon, compare a 20-day upgrade with a five-day patch plus a 10,000 fee at 1,000 per day. Show 20,000 versus 15,000 in one currency. Flag unknown renewal and future migration cost. |
| S36 · Next | **P2 Application Portfolio Owner** — I need an exit condition when I accept temporary support. | Add review dates and ownership to the chosen remedy. | For support ending 30 September and a 90-day planning window, schedule review on 2 July. If the supplier provides no end date, flag confirmation as outstanding. |

## J13 · Roll out a shared remedy {#j13}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S37 · Now | **P4 Shared Remediation Lead** — I need to identify the eligible deployment cohort. | Patch matching exists. Add rollout groups and exclusions. | Of 50 applications, 40 match the supported baseline, six need a different line and four lack version evidence. Only the 40 enter the proposed rollout. |
| S38 · Next | **P5 Application Engineer** — I need to stop a rollout when an application fails tests. | Add pilot outcomes and a release decision. | Run a five-application pilot with one failed compatibility test. Hold the remaining 35, show the failing application and capture the rollback decision before resuming. |
| S39 · Next | **P4 Shared Remediation Lead** — I need proof of adoption after distribution. | Inventory observations exist. Add rollout reconciliation. | Of 40 eligible applications, 30 show the fixed artifact, seven still show the old version and three lack a fresh scan. Report 30/40 observed and assign the ten outstanding checks. |

## J14 · Explain risk movement {#j14}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S40 · Now | **P3 Risk Analyst** — I need to reconcile opening and closing exposure. | Snapshot counts need stable finding identities and reasons for changes. | Start with 12 findings, verify five fixes and add three newly affected findings in the same cohort. Show ten open and link each movement to its source observations. |
| S41 · Now | **P3 Risk Analyst** — I need to isolate changes caused by policy. | Threshold controls exist. Add replay with recorded inputs. | On identical evidence, lowering a threshold adds four findings. Attribute all four to policy and report zero newly introduced vulnerable components. |
| S42 · Next | **P2 Application Portfolio Owner** — I need to explain a reversal after remediation. | Add longitudinal matching to project evidence. | When a previously verified fix is rolled back and the same affected version reappears, mark the finding reopened and link the prior closure. A missing scan alone cannot trigger reopening. |

## J15 · Evaluate supplier effectiveness {#j15}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S43 · Now | **P4 Shared Remediation Lead** — I need comparable coverage across suppliers. | Source matching exists. Add a common demand denominator. | Of ten exact requests, provider A covers six, B covers five and three overlap. Show eight covered across providers and two gaps. Separate unconfirmed claims from confirmed matches. |
| S44 · Next | **P3 Risk Analyst** — I need to distinguish supplier response time from internal adoption delay. | Catalog timestamps need request and deployment milestones. | For a request on 1 June, applicable release on 6 June and adoption on 20 June, show five days to supply and fourteen more to adopt. Open requests show age separately. |
| S45 · Next | **P1 Senior Management** — I need to judge renewal value from outcomes. | Add contract cost and incremental benefit to coverage evidence. | When B alone covers two requests, show the two gaps that dropping B would introduce. Separate reported adoption from availability. Suppress cost comparisons when pricing is unavailable. |

## J16 · Manage lifecycle debt {#j16}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S46 · Now | **P2 Application Portfolio Owner** — I need to locate unsupported lines even when no urgent CVE is present. | Version age is a clue. Add sourced support dates and inventory beyond vulnerable records. | Of four lines, show one past support, one ending within 90 days, one supported beyond that and one unknown. Include a confirmed unsupported line with zero known CVEs. |
| S47 · Next | **P4 Shared Remediation Lead** — I need to plan migrations backwards from support expiry. | Add migration lead times to version evidence. | For 60 days of support remaining and 80 days of migration work, show a 20-day gap and surface interim coverage options. Preserve the original upstream expiry alongside any extension. |
| S48 · Next | **P1 Senior Management** — I need to see whether investment retires old lines. | Add lifecycle history across a consistent application cohort. | Of ten legacy applications, four migrate, three buy extended maintenance and three remain unsupported. Show six still on the legacy line and three with no confirmed coverage. |

## J17 · Review OSS project risk against inventory {#j17}

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S49 · Next | **P2 Application Portfolio Owner** — I need to identify which applications depend on a project under review. | OSS Project Risk already overlays selected Risk Navigator collections. Bring project evidence into the Risk Navigator inventory. | Of three package identities, map one through a confirmed upstream reference. Keep an ambiguous name and an unmapped package unresolved. Only the confirmed match contributes to affected application counts. |
| S50 · Next | **P3 Risk Analyst** — I need to qualify project health evidence before escalating. | Project assessments have their own source context. Add evidence freshness to the proposed join. | Show assessment date and inventory date separately. Missing or stale maintenance evidence yields unknown status and a review task. Keep vulnerability severity unchanged. |
| S51 · Next | **P1 Senior Management** — I need to decide whether to exit a dependency or pay for maintenance. | Add a strategy review across the two tools. | Compare replacement lead time, migration cost and business impact with paid maintenance scope, price, end date and residual risk. If terms are missing, record an unanswered question. Save the decision owner and revisit date without automatically recommending exit. |

## Priority from management to engineering {#priorities}

[Application context and worked example](./context.md) · [J8](./journeys.md#j8) · [J9](./journeys.md#j9) · [J4](./journeys.md#j4)

| Story | Objective | Current evidence and gap | Acceptance test |
| --- | --- | --- | --- |
| S52 · Now | **P1 Senior Management** — I need a defensible list of organizations to challenge. | Add comparable rates, drivers and management actions to snapshot totals. | With four exposed applications among nine assessed, show 4/9 and one missing scan. Rank Payments first by urgent application count. Surface the overdue Markets case separately. Preserve the chosen policy on drilldown. |
| S53 · Now | **P2 Application Portfolio Owner** — I need to direct the right teams to the right fixes. | Connect project and dependency views to an accountable queue. | Two findings on one application yield one queue entry with two actions. Show its highest priority, deadline, reason, team and feasible routes. Preserve both actions when transferring to engineering. |
| S54 · Now | **P3 Risk Analyst** — I need firm-specific application classifications. | Extend existing import context with governed dimensions and versioned rules. | For the same Medium finding on a public payments portal and internal developer tool, elevate only the portal under exposure policy. Changing to severity alone leaves the advisory, severity, due dates and counts unchanged. Missing classification requires review. |
| S55 · Now | **P5 Application Engineer** — I need the portfolio ordering within my system. | Rank concrete changes by finding and inherited urgency. | Open International payments. Compare the urgent Gateway patch with the routine direct upgrade. Fixing one leaves the other open and the application exposed. |

## Evidence for review

- [Independent OSS project risk assessment](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/oss-risk/README.md)

- [Viewer and recommendation logic](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/tool/risk-navigator.html) and [dataset validation](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/scripts/validate_dataset.py)
- [Firm-specific enrichment](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/docs/CUSTOMIZATION_GUIDE.md) and [kickoff discussion](https://github.com/finos-osera/risk-navigator/issues/91)
- [Multi-source catalog rules](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/docs/patch-feeds.md) and [request matching and export rules](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/docs/osera-request-cart.md)
