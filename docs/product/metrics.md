---
title: Measuring risk and remediation
---

**Proposed measurement rules for J8–J17.** Start with the question senior management is likely to ask when the chart goes down. *Did we fix anything, or did we stop looking?* Every change in a headline number should lead to the records that explain it.

The [current schema](./schema.md) supports counts of observed projects, packages and advisories. The [pipeline](./pipeline.md) supplies version and patch evidence. Consistent application identities, historical observations, deployment evidence, ownership history, deadlines and capacity estimates require additional firm inputs. Show **unavailable** when evidence is missing. All worked numbers below are illustrative.

## Reading the estate report · J8 and J9 {#estate}

Start with [application context](./context.md). Rank organizations by urgent applications and show overdue cases, exposed share and unassessed assets alongside each count.

**P1 Senior Management** sees the trend, the affected business services, the uncertainty and the decision needed. **P2 Application Portfolio Owner** can open the same period and filter from firm to division, team, application and finding. Preserve the dates, evidence level, policy and filters at every step.

| Measure | Count once per | Interpretation |
|---|---|---|
| Inventory coverage | Expected in-scope application | Fresh, complete, successfully assessed applications divided by all expected applications. Show failed, partial, stale and missing counts separately. |
| Exposed applications | Assessed application with at least one open finding | Show the number and share among fully assessed applications. List known exposures from incomplete scans separately. |
| Open exposure | Application × deployment environment × versionless package identity × canonical advisory | Keep versions, deployment instances and dependency paths underneath. One unresolved instance keeps the finding open. |
| Urgent exposure | Open finding meeting the selected policy | Include affected critical services and overdue counts. Show unclassified cases alongside them. |
| Concentration | Unique exposed applications for a package divided by all exposed applications in the same cohort | A shared library can justify a coordinated fix. Package percentages overlap. |
| Distinct advisories | Canonical advisory after alias resolution | One advisory across 30 applications can mean 30 exposures and one advisory. |

Use a firm-supplied application register for the coverage denominator. If only repository evidence exists, label the unit **observed repositories**. Do not infer a one-to-one relationship with applications. When the expected population is unknown, report the observed count and withhold the coverage percentage. A zero denominator yields **N/A**.

**Roll-up test.** Division A owns seven affected applications and division B supports five. Two appear in both views. The firm has ten affected applications. Recompute totals from the union of stable IDs and rates from the underlying counts. For an additive budget view, allocate each application to one accountable owner at the reporting date, retain unassigned records and show supporting teams separately. Changing owners moves the record between teams without removing exposure from the firm.

## Preserve comparable history · J8 and J14 {#history}

For each observation, preserve the collection time and reporting cutoff in UTC, snapshot ID, expected population, scan outcomes, identity map, ownership hierarchy, evidence source and level, advisory and alias revisions, policy version, feed dates and exclusion reasons. Keep each decision's effective date, recorded date, author and evidence reference. A correction produces a new revision. Retain the original report.

Offer two explicitly labelled views.

- **As reported** reproduces what was known at each cutoff, including the rules and organizational structure in effect then.
- **Comparable** applies one policy, alias map, scope definition and ownership basis to both dates. Use the intersection of successfully assessed applications at equivalent evidence levels. Show excluded counts and explain changes in advisory knowledge separately. If the earlier inputs cannot support replay, flag the break and suppress the percentage trend.

Use daily observations where available and the last valid observation at each reporting cutoff within the firm's freshness window. Leave gaps visible. A stale last-known finding stays in an unresolved evidence queue until a later assessment establishes its state. Do not interpolate closures.

### Reconcile every movement {#movement}

**P3 Risk Analyst** matches stable finding keys between cutoffs. Retain a finding across version changes while the advisory still applies. Compare the observed urgent population using mutually exclusive reasons for every entry and exit.

| Example movement over one month | Signed count | Evidence to inspect |
|---|---:|---|
| Opening urgent findings | 100 | Prior report |
| New or reopened affected deployments | +12 | Deployment history and refreshed inventory |
| Newly disclosed advisories on existing versions | +6 | Advisory publication and applicable range |
| Newly assessed applications | +8 | Scope and coverage change |
| Moved into urgency under changed rules | +4 | Replayed policy comparison |
| Verified upgrades, removals or patches | −18 | Change record and complete follow-up evidence |
| Advisory withdrawn or applicability corrected | −3 | Source revision |
| Risk moved outside the reporting boundary | −2 | Scope history |
| Lost observation | −5 | Failed or stale inventory |
| **Closing observed urgent findings** | **102** | **100 + 30 − 28** |

The report rose by two even though teams resolved 18 findings. Five more need evidence. Neither a policy change nor lost observation earns remediation credit.

First reconcile identity corrections and boundary changes, then scan availability, advisory revisions, policy changes and finally technical changes. Preserve secondary causes. If attribution remains ambiguous, count the signed difference in **unexplained** and require investigation. The reconciliation residual after all categories must be zero. Retained findings do not enter the bridge. An accepted exception remains visible in technical exposure. A recurrence after verified closure starts a linked episode.

## Urgency and delivery capacity · J10 and J11 {#delivery}

| Decision | Proposed rule |
|---|---|
| P3 · What needs action first? | Record severity, known exploitation, exploit probability and observation date, reachability, external exposure, business impact and control evidence. Show the rule and inputs behind each priority. Missing context stays unknown. |
| P5 Application Engineer · When is it due? | Apply the firm's versioned deadline rule to its stated trigger, such as first detection or advisory publication. Store the original deadline, revised deadline, approval and expiry. Use the firm's calendar and time zone. Separate overdue, due within the planning window, later and missing deadline. |
| P2 · Are teams meeting obligations? | For the cohort originally due in the period, divide the count verified closed on time by the total obligations due. Include still-open obligations. Report approved deferrals separately and retain the original clock across ownership changes. |
| P4 Shared Remediation Lead · Can we fit the work? | Estimate low, likely and high person-days per change, including shared engineering once and local testing and rollout per team. Compare demand due in the window with staffed days less leave, operations and committed business delivery. Show shortfall by team and skill. |
| P1 · What trade-off requires approval? | Compare scenarios for protected delivery, additional staff or deferred commitments. Show deadlines missed, affected services, change windows and residual exposure under each. |

**Capacity test.** A team has 60 staffed days, 10 reserved for operations and 35 committed to business delivery. A shared upgrade needs eight days plus three application tests at four days each. The team needs 20 days and has 15. Escalate the five-day shortfall. Starting a change five days earlier only helps if capacity and release windows exist then. Unknown estimates stay visible as unestimated work.

## Compare migration, nearby fixes and sustained debt · J12 and J16 {#lifecycle}

Keep two dimensions visible for each route, including waiting.

| Exposure if we wait | Risk of making the change |
|---|---|
| Urgent findings, affected services, exploitation evidence, days until deadline, remaining support window | Breaking changes, direct and transitive consumers, test confidence, downtime, rollback readiness and engineering effort |
| Estimate findings remaining at each proposed rollout date. Count the union of affected keys across overlapping actions. | Compare patch, minor, major, replacement and shared-parent changes. Version distance is a starting clue. Obtain the owner's feasibility estimate. |

Track **exposure-days** as the sum of daily unresolved finding counts over assessed days. Publish missing observation days. For projections, state the assumed deployment dates and expected residual findings. Keep projected savings separate from verified results.

Track **lifecycle debt** per application × package × maintained line, including packages with zero current CVEs. Record upstream support end, provider support end, entitlement, evidence date and migration plan. Count lines past support, approaching end within a stated horizon, covered only by extended support and of unknown status. Show affected applications, age since upstream support ended and days to the next support expiry. A nearby patch can resolve an advisory while the migration obligation remains.

A snapshot dead end means no qualifying later release was observed. A large jump can create demand even when a release exists. Neither proves end of support. Confirm supplier coverage and the service's migration window before recording an unmet need.

## Measure adoption and supplier outcomes · J13 and J15 {#suppliers}

**P4** freezes the eligible baseline for a campaign using application, environment, source package version, advisory and agreed target criteria. Keep a stable application denominator for management and a component-instance breakdown for engineering. Track later arrivals separately.

1. **Demand** counts unique affected applications and outstanding finding keys. Group related needs by package, line and advisory across teams.
2. **Supply** separates promised, published, applicable and entitled fixes. Calculate coverage from the union of baseline findings with a usable fix divided by baseline findings. Show unknown applicability and stale feeds.
3. **Rollout** reports started, partial, complete, rolled back and unknown. Verified adoption requires fresh deployment evidence for every targeted instance in the application. Record approved alternatives and decommissioning separately.
4. **Outcome** reports verified findings resolved, residual exposure and elapsed days from availability to adoption. Report median and 90th percentile among completed cases with sample size, plus open cases and their age. A published fix alone resolves zero findings.

**Supplier attribution test.** For 100 applications with one need each, two commercial providers cover 60 and 45 of those needs, with 20 in common. Combined coverage is 85%. If 40 deployments use A and 18 use B across 58 distinct eligible applications, credit 58 verified adoptions only when evidence confirms complete rollout. Record actual artifact provenance. Ambiguous provenance goes to an unattributed bucket. Keep competing offers visible without awarding duplicate resolution credit.

Compare upstream, OSERA, commercial and internal sources on matched cohorts and comparable release lines. Show exclusive coverage, residual gaps, request-to-usable-release time, adoption delay, withdrawals and failed rollouts. Start the supplier clock at confirmed receipt, excluding unsubmitted drafts. Separate supplier delays from internal testing. Keep commercially sensitive terms and firm-specific impact inside the authorized scope.

## Keep upstream project risk distinct · J17 {#upstream}

Link a package to the [OSS project scorecard](https://github.com/finos-osera/risk-navigator/tree/5576835/oss-risk) with mapping confidence, observation date and evidence source. Display upstream maintenance activity, contributor concentration and ecosystem dependency alongside the firm's deployed versions, exposure and available alternatives. Show unknown or disputed project mappings explicitly.

A declining maintenance signal can trigger a lifecycle review even with zero current advisories. A healthy project can still have a vulnerable installed version. Changing the project score alone must leave finding totals, remediation credit and patch adoption unchanged.
