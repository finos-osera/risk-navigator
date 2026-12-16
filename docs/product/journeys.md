---
title: 17 decision journeys
---

Follow a finding from discovery to verification in J1–J7. For a management review, start at [J8](#j8) and follow the evidence down to an application. Enter at the decision you own. Each **Today** paragraph describes the reviewed implementation. The flows, handoffs and completion tests describe the proposed experience, including work done outside Risk Navigator.

| Start with a question | Decision owner | Continue to |
|---|---|---|
| [J1 · Can we trust this inventory?](#j1) | P4 Shared Remediation Lead | [J2](#j2) |
| [J2 · What matters here?](#j2) | P3 Risk Analyst | [J3](#j3) or [J4](#j4) |
| [J3 · Can one change help many teams?](#j3) | P4 Shared Remediation Lead | [J4](#j4) or [J5](#j5) |
| [J4 · What do I change?](#j4) | P5 Application Engineer | [J7](#j7) or [J5](#j5) |
| [J5 · Do we need a closer fix?](#j5) | P5 Application Engineer | [J4](#j4) or [J6](#j6) |
| [J6 · Who can supply it?](#j6) | P4 Shared Remediation Lead | [J4](#j4) or [J2](#j2) |
| [J7 · Did exposure fall?](#j7) | P2 Application Portfolio Owner | [J14](#j14) or [reopen](#j2) |
| [J8 · Where should management intervene?](#j8) | P1 Senior Management | [J9](#j9) or [J14](#j14) |
| [J9 · What should each application team fix first?](#j9) | P2 Application Portfolio Owner | [J10](#j10) |
| [J10 · What is due first?](#j10) | P3 Risk Analyst | [J11](#j11) |
| [J11 · Which commitments can we fund?](#j11) | P2 Application Portfolio Owner | [J12](#j12) |
| [J12 · Upgrade or buy time?](#j12) | P2 Application Portfolio Owner | [J4](#j4) or [J6](#j6) |
| [J13 · How do we roll this out?](#j13) | P4 Shared Remediation Lead | [J7](#j7) |
| [J14 · What caused the change?](#j14) | P3 Risk Analyst | [J8](#j8) |
| [J15 · Which supplier delivered value?](#j15) | P4 Shared Remediation Lead | [J6](#j6) or [J16](#j16) |
| [J16 · Where are we accumulating lifecycle debt?](#j16) | P2 Application Portfolio Owner | [J17](#j17) |
| [J17 · Should we exit or pay for maintenance?](#j17) | P2 Application Portfolio Owner | [J11](#j11) or [J15](#j15) |

:::tip Try one case in the current viewer
Choose **OSERA Demo Data (Example)**, open **Libraries** and search for `snakeyaml`. The synthetic snapshot records version `1.33`, 24 transitive consumers and a major upgrade classification. Would you change a shared parent first? Start at [J3](#j3), then try [J5](#j5) if the migration would miss your deadline. The counts describe this fixture only.
:::

## J1 · Onboard and validate inventory {#j1}

[Stories S01–S03 and acceptance tests](./stories.md#j1)

**P4 Shared Remediation Lead** → Select snapshot → Check coverage → Release a scoped baseline to **P3 Risk Analyst**

**Today.** The dataset selector changes the inventory. Open **About** for source and limitations, then compare **Dashboard** project counts with the expected scope. The **FINOS Deep SBOM Demo** illustrates dependency paths. The broader **FINOS GitHub Org Snapshot** includes partial repository evidence. Neither establishes production deployment.

**Proposed.** At first use, walk through one sample decision before switching to firm data. On every refresh, show collection date, included projects, missing scans and dependency depth beside the expected inventory.

**Done when** P3 can name the scope and exclusions. If a critical application is missing, P4 assigns a rescan and marks its exposure unknown. Other teams can proceed with explicitly limited coverage.

## J2 · Scope and prioritize {#j2}

[Stories S04–S06 and acceptance tests](./stories.md#j2)

**P3 Risk Analyst** → Select estate → Explain urgency → Route work to **P4** or **P5**

**Today.** Use **Project Group** or **Project Reference**, then inspect **CVE list** and **Top fixes**. **KEV only** selects known exploited vulnerabilities. **EPSS Min** filters by exploitation probability. **CVSS Min** filters findings while **Policy CVSS Threshold** affects target assessment. A below-threshold target can still carry findings.

**Proposed.** Show technical severity alongside the firm's priority and the reasons for any change in order. For example, a firm may bring an internet-facing application forward while another prioritizes a payment service. Keep the underlying asset labels private. Ask P2 to resolve competing [deadlines](#j10).

**Done when** each selected item has a rationale, scope and recipient. Route shared exposure to [J3](#j3) and local work to [J4](#j4). Flag missing business tags for review instead of assigning low priority.

## J3 · Plan a shared upgrade {#j3}

[Stories S07–S09 and acceptance tests](./stories.md#j3)

**P4 Shared Remediation Lead** → Identify common parent → Compare affected projects → Agree a pilot with **P5**

**Today.** Inspect **Amplifiers** for common parents and **Frameworks** for related libraries. Cross-check affected consumers in **Projects** and direct versus transitive use in **Libraries**. A shared finding can occur on more than one path into a project.

**Proposed.** Compare the projects each candidate change could help, counting overlapping projects once. Identify paths that will remain and name the teams responsible for them. Select a representative project for a compatibility test before [broader adoption](#j13).

**Done when** P5 receives a parent or framework target, test scope and expected residual exposure. If the graph is incomplete, request better evidence through [J1](#j1). If the common upgrade is too disruptive, evaluate a [closer fix](#j5).

## J4 · Fix an application {#j4}

[Stories S10–S12 and acceptance tests](./stories.md#j4)

**P5 Application Engineer** → Trace the dependency → Prepare a change → Test → Send evidence to **P3**

**Today.** Select a project and inspect **Project CVE Remediation Plan**. Check the version chain in **Libraries**. For an eligible direct Maven dependency, use **Add to upgrade recipes** and inspect the OpenRewrite YAML or impact prompt. An unknown relationship blocks direct recipe generation.

**Proposed.** Carry the project, advisory and chosen target into the team's development workflow. For transitive use, change the owning parent where possible. For other ecosystems, provide the coordinates and rationale for a manual change. An agent may prepare the change under the engineer's permissions.

**Done when** the team records the resolved dependency tree, test result and rollout evidence for [J7](#j7). If tests fail, capture the incompatibility and reassess [J3](#j3) or [J5](#j5). Generating a recipe alone leaves the finding open.

## J5 · Decide whether a nearby patch is needed {#j5}

[Stories S13–S15 and acceptance tests](./stories.md#j5)

**P5 Application Engineer** → Compare release paths → Check feasibility with **P4** → Upgrade or investigate supply

**Today.** Check **Dead-ends**, the version chain and **Backpatch landscape**. Use **Backpatch Priority Calculator** and the library simulation to examine potential benefit. The viewer distinguishes a major-only route from a latest observed release that still needs a fix. Neither establishes a maintainer's future commitments.

**Proposed.** A nearby patch addresses the relevant advisory while keeping the application close enough to its current release to meet testing and rollout constraints. Ask what the team can actually deploy by the deadline.

| Evidence | Next decision |
|---|---|
| A target addresses the advisory and fits the change window | [Test the upgrade](#j4). |
| A fixed release exists but even a minor hop forces costly changes | Record the blocker and migration timeline. [Look for a bridge](#j6) while preserving the migration plan. |
| No suitable release appears in the snapshot | Check feed age, upstream support dates and published commitments. If the line is unsupported or the deadline is at risk, [seek coverage](#j6). |
| The latest known release is affected and no fix is known | Ask about a new fix. A backport would need an existing fix to adapt. |
| Version evidence is incomplete | Keep support status unknown and [refresh evidence](#j1). |

**Done when** P4 can explain why this line needs help, which advisories matter and when the team must act. Record confirmed end of support separately from an unsuccessful search. Take the options to [J12](#j12) for an investment decision.

## J6 · Compare sources and request coverage {#j6}

[Stories S16–S18 and acceptance tests](./stories.md#j6)

**P4 Shared Remediation Lead** → Check applicable offers → Identify gaps → Hand a candidate to **P5** or a request to **P2**

**Today.** Under **Patch inventory**, use **Manage sources** to import supplemental provider catalogs by file or HTTPS. Hiding an enabled feed retains its contribution to coverage. Disabling it removes that contribution. Compare **Browse patches** with estate opportunities. A published target without source-version evidence needs review.

**Proposed.** Compare upstream, OSERA, internal builds and multiple commercial suppliers on the same installed version and advisory set. For each offer, inspect applicability, provenance, companion artifacts, contract access, delivery date and remaining support. Ask suppliers to confirm uncertain claims. Keep prices and entitlements internal.

| Illustrative evidence for two advisories | Action |
|---|---|
| Supplier A explicitly covers the installed version for one advisory | Test that candidate and retain the second gap. |
| Supplier B lists both fixes on a related line | Obtain compatibility evidence before counting either fix. |
| Another provider has scheduled work | Check the promised date. Keep the need open until delivery and verification. |

**If a gap remains**, open **Draft patch request** from the library, review remaining advisories, save and download through **Request drafts**. Today the export is a local OSERA-format draft. Review free text for sensitive details. A firm representative must separately approve and route a request through the chosen provider's channel.

**Done when** every advisory has a test candidate or a named follow-up with a review date. P2 prioritizes outstanding demand for the firm and tracks [supplier delivery](#j15). If no supplier can deliver, return to [J2](#j2) for a risk decision. A download provides no supplier acknowledgment.

## J7 · Verify and report {#j7}

[Stories S19–S21 and acceptance tests](./stories.md#j7)

**P5 Application Engineer** → Supply rollout evidence → **P3 Risk Analyst** reconciles findings → **P2 Application Portfolio Owner** reviews residual risk

**Today.** Refresh inventory through the data pipeline. In **Patch inventory**, inspect exact target observations, remaining findings and applications still eligible. A target can be observed in one application while others still need it. The viewer alone cannot prove deployment.

**Proposed.** Compare like-for-like scopes before and after rollout. Separate verified remediation, outstanding findings, explicit exceptions and lost scan coverage. Show which changes came from new advisories or a policy change. Provide a summary with a path back to individual evidence.

**Done when** P2 can explain the change and identify the owner and next review date for each unresolved item. Send missing projects to [J1](#j1) and residual exposure to [J2](#j2). Never count a project that disappeared from inventory as fixed.

## J8 · Assess enterprise exposure and direct action {#j8}

[Stories S22–S24 and acceptance tests](./stories.md#j8)

**P1 Senior Management** → Compare organizational exposure → Identify urgent actions → Assign a decision to **P2**

**Today.** Dashboard shows the selected snapshot and filters. Changing datasets can change the population as well as the date.

**Proposed.** Begin with today’s assessed population, exposed share and count, urgent and overdue findings, missing scans and common drivers. Rank organizations by urgent burden, show rates alongside counts and drill into the specific applications requiring leadership intervention. Agree on an owner, deadline and evidence of success. [Test the policy](./context.md). At a quarterly review compare exposed critical applications, overdue items and verified closures across comparable periods. Show the denominator, coverage and policy alongside each trend. If affected applications fall from 12 of 100 to 9 of 70, the count fell but the observed proportion rose. Request the matched cohort before claiming progress.

**Done when** P1 can identify a material change, follow it to [its drivers](#j14) and record an owner and decision date. With only one period, show a baseline.

## J9 · Prioritize work across a portfolio {#j9}

[Stories S25–S27 and acceptance tests](./stories.md#j9)

**P2 Application Portfolio Owner** → Select division → Inspect service → Confirm accountable **P5** or **P4**

**Today.** Project Group and Project Reference narrow the view. A repository naming heuristic does not establish accountability.

**Proposed.** Preserve the period, policy and filters from J8. Rank the applications by their most urgent finding. Expand each to see all affected dependencies, upcoming deadlines and available upgrades or patches. Send the engineer a ranked list and request an owner and target date before balancing capacity in J11. Follow a firm-supplied hierarchy from division to service to application and dependency. Show shared services in each relevant branch and count each application once at the parent. Restrict details to the viewer's authorized scope.

**Done when** the estate total reconciles with unique applications, including unassigned ones. Route ambiguous ownership to a named steward before issuing work.

[Additional checks S52–S55](./stories.md#priorities) cover the same policy across organization, portfolio and application.

## J10 · Establish urgency and deadlines {#j10}

[Stories S28–S30 and acceptance tests](./stories.md#j10)

**P3 Risk Analyst** → Identify trigger → Apply firm policy → Confirm a due date with **P5**

**Today.** CVE list and library details provide advisory and exploitation signals. An advisory publication date alone cannot establish the firm's remediation clock.

**Proposed.** Show the trigger date, applicable rule, business calendar, original deadline and remaining time. Reassess urgency when exploitation evidence changes. Keep any approved exception, approver and expiry beside the original obligation.

**Done when** P5 can reproduce the deadline and escalate infeasible work to [J11](#j11). Send missing triggers for manual review. Never restart the clock on a routine rescan.

## J11 · Balance capacity and business delivery {#j11}

[Stories S31–S33 and acceptance tests](./stories.md#j11)

**P2 Application Portfolio Owner** → Compare demand with available time → Negotiate commitments with **P1** → Confirm owners

**Today.** Top fixes groups actions by upgrade effort. A major version jump has no fixed conversion into engineering days.

**Proposed.** Ask teams for estimates including testing and rollout. For example, 20 available days minus 14 committed to business delivery leaves six. An eight-day mandatory upgrade creates a two-day shortfall. Compare moving a feature, adding capacity, sharing the fix or using a [temporary patch](#j12). Show downstream deadlines for each option.

**Done when** the decision records funded work, displaced commitments and residual risk. Escalate any uncovered mandatory work explicitly rather than silently delaying it.

## J12 · Choose upgrade or temporary patch {#j12}

[Stories S34–S36 and acceptance tests](./stories.md#j12)

**P5** estimates migration → **P4** checks supply → **P2 Application Portfolio Owner** authorizes a route

**Today.** The backpatch calculator estimates potential benefit. Patch inventory adds evidence about available artifacts. Neither establishes the firm's migration cost.

**Proposed.** Use the feasibility result from [J5](#j5). Compare an upgrade now with a nearby patch plus later migration over the same horizon. Include testing, license fees, remaining exposure, support expiry and the cost of doing both changes. Flag missing quotes as unknown.

**Done when** the decision names the preferred path and rationale. Every temporary patch has a funded exit or a review before support expires. If neither option meets the deadline, return to [J10](#j10) for escalation.

## J13 · Coordinate mass adoption {#j13}

[Stories S37–S39 and acceptance tests](./stories.md#j13)

**P4 Shared Remediation Lead** → Pilot → Stage rollout by team → Reconcile with **P3**

**Today.** Amplifiers and Frameworks identify opportunities. Upgrade recipes can prepare changes. Patch inventory shows observed artifacts across consumers.

**Proposed.** Freeze the eligible application list for the chosen target. Assign one representative pilot and define pass, stop and rollback conditions. Expand in waves after test results and deployment evidence arrive. Pause affected waves on regression and record applications still on the old line.

**Done when** each eligible application has a verified outcome, pending owner or exception. Track new arrivals separately. Send partial rollouts to [J7](#j7) with both completed and remaining counts.

## J14 · Explain movement in risk {#j14}

[Stories S40–S42 and acceptance tests](./stories.md#j14)

**P3 Risk Analyst** → Match records across snapshots → Attribute changes → Brief **P2** and **P1**

**Today.** A filtered count describes the selected dataset. The viewer cannot tell why an application disappeared between two scans.

**Proposed.** Match application, package and advisory across periods and retain version changes as evidence. Reconcile opening exposure with additions and removals. For example, 20 open findings plus four new advisories minus six verified fixes minus two lost observations leaves 16 observed and two unresolved unknowns. Separate policy changes, exclusions and scan loss from remediation.

**Done when** every delta links to evidence or an unresolved reason. Return scan gaps to [J1](#j1) and send the reconciled movement to [J8](#j8).

## J15 · Evaluate supplier effectiveness {#j15}

[Stories S43–S45 and acceptance tests](./stories.md#j15)

**P4 Shared Remediation Lead** → Match requests to releases → Check adoption with **P5** → Advise **P2**

**Today.** Provider catalogs and imported work references describe release evidence and claims. A local draft download cannot establish a supplier's response time.

**Proposed.** For each supplier, compare eligible requests, accepted commitments, applicable fixes delivered by the agreed date and verified uptake. Use the same time window and comparable release lines. Separate supplier delay from internal testing delay. Credit overlapping offers independently but count the resolved exposure once.

**Done when** P2 can defend a renewal, escalation or coverage change with denominators and source dates. Show missing contractual evidence as unknown and avoid ranking suppliers on incomparable demand.

## J16 · Review lifecycle debt {#j16}

[Stories S46–S48 and acceptance tests](./stories.md#j16)

**P2 Application Portfolio Owner** → Group release lines → Check support horizon with **P4** → Schedule exits

**Today.** Version Age Bucket, Dead-ends and the version chain highlight candidates. Age alone does not establish end of support.

**Proposed.** Compare upstream and contracted support dates with migration lead time. A line with six months of cover and a nine-month migration needs attention now, even with no open advisory. Include repeat patch extensions and identify applications outside the vulnerability snapshot that require inventory confirmation.

**Done when** each exposed line has an owner and a migration start date, support review or evidence request. Escalate uncertain upstream viability to [J17](#j17).

## J17 · Review OSS project risk and alternatives {#j17}

[Stories S49–S51 and acceptance tests](./stories.md#j17)

**P4** checks project evidence → **P2 Application Portfolio Owner** compares exit and paid maintenance → **P1** reviews material commitments

**Today.** The separate [OSS Project Risk browser](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/oss-risk/README.md) can overlay Risk Navigator collections by package coordinates. Upstream health, ecosystem importance and firm exposure answer different questions.

**Proposed integration · hypothetical.** Join a dated firm inventory to project evidence inside the review. Verify package-to-project mappings, forks and covered versions. Distinguish stale or missing evidence from confirmed abandonment. For a critical dependency with limited maintainer capacity, compare replacement effort and operational disruption with paid maintenance scope, duration, price and exit conditions.

**Done when** P2 records an exit plan, time-limited maintenance agreement or a dated investigation. Ambiguous matches stay unknown. A score alone cannot authorize retirement or procurement. Route funding to [J11](#j11) and supplier review to [J15](#j15).

---

**Implementation references** · [Viewer](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/tool/risk-navigator.html) · [Demo inventory](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/data/finos-sample-platform.json) · [Provider feeds](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/docs/patch-feeds.md) · [Request drafts](https://github.com/finos-osera/risk-navigator/blob/55768355cb6aea93ce8ebad0f9e967d748ea68d9/docs/osera-request-cart.md)
