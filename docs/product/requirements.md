---
title: Enterprise requirements and gaps
sidebar_label: Requirements and gaps
---

## What to preserve

The [viewer](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/risk-navigator.html) registers 13 modes. The [README](https://github.com/finos-osera/risk-navigator/blob/5576835/README.md) lists seven and embedded help describes eleven. Use the following map to check a redesign for lost functionality.

| Journey | Preserve today | Check before changing navigation |
|---|---|---|
| J1 · S01–03 | Dataset selector, Dashboard, Help | Can a newcomer distinguish sample, incomplete and stale data? |
| J2 · S04–06 | CVE list, Projects, scoped filters, policy threshold | Can the analyst explain a local priority without exposing internal tags? |
| J3 · S07–09 | Top fixes, Amplifiers, Frameworks | Does estimated benefit count overlapping paths twice? |
| J4 · S10–12 | Libraries, Project CVE Remediation Plan, Maven recipe cart | Can the engineer trace the direct parent and recover an unsupported path? |
| J5 · S13–15 | Dead-ends, Backpatch landscape, Backpatch Priority Calculator, simulator | Is the gap a missing release, an impractical migration or missing evidence? |
| J6 · S16–18 | Patch inventory, Request drafts | Which enabled sources contributed, which assertions are uncertain and what can leave the firm? |
| J7 · S19–21 | Adopted view and snapshot evidence | Did a change fix the finding or did the application drop out of scope? |

## New decisions to test

| Journey | Acceptance checks | Required evidence |
|---|---|---|
| [J8 · Executive trends](./journeys.md#j8) | [S22–24](./stories.md#j8) | Comparable scopes, targets and uncertainty |
| [J9 · Ownership](./journeys.md#j9) | [S25–27](./stories.md#j9) | Dated hierarchy, stable app IDs and unmatched inventory |
| [J10 · Urgency](./journeys.md#j10) | [S28–30](./stories.md#j10) | Policy version, start event, deadline and exception |
| [J11 · Capacity](./journeys.md#j11) | [S31–33](./stories.md#j11) | Staff effort, elapsed time and committed work |
| [J12 · Options](./journeys.md#j12) | [S34–36](./stories.md#j12) | Release, compatibility, effort, test and change risk |
| [J13 · Rollout](./journeys.md#j13) | [S37–39](./stories.md#j13) | Target cohorts and observed deployments |
| [J14 · Movement](./journeys.md#j14) | [S40–42](./stories.md#j14) | Matched findings and reasons for change |
| [J15 · Suppliers](./journeys.md#j15) | [S43–45](./stories.md#j15) | Entitlements and attributable benefit |
| [J16 · Lifecycle](./journeys.md#j16) | [S46–48](./stories.md#j16) | Support horizon and migration owner |
| [J17 · Project outlook](./journeys.md#j17) | [S49–51](./stories.md#j17) | Package mapping, confidence and decision history |

Review the [measurement rules](./metrics.md) and [data gaps](./data-gaps.md) before agreeing to an acceptance test.

## Enterprise parking lot

The first six needs come from [#105](https://github.com/finos-osera/risk-navigator/issues/105). The review checks are proposed. None selects a database or requires the hosted demo to change.

| ID | Need | Proposed check |
|---|---|---|
| E01 | Login and role-based access · J2 | A user losing access cannot retrieve another group's findings through a saved link, export or delegated actor. |
| E02 | Process data server-side for restricted firms · J1 | Inspect what reaches the browser. A summary request contains no full software bill of materials or unrelated projects. |
| E03 | Organization-aware views · J2 | Roll up a shared project once. Identify unassigned projects. Test access separately from filtering. |
| E04 | API for enterprise dashboards · J7 | Match scope, policy, snapshot ID, freshness and distinct totals with the authorized viewer. |
| E05 | Firm configuration · J2 | Change the priority of an internet-facing asset without editing source. Reject invalid settings with a field-level error. |
| E06 | Private, disconnected operation · J1 | Import approved local snapshots with outbound access disabled. Show last successful refresh and stale sources. |
| E07 | Delegation · kickoff · J2 | Limit the assistant to the sponsor's permitted scope and record the source of its recommendation. |
| E08 | Scale · kickoff · J3 | Measure first usable result and filter latency on a representative large estate. Agree volumes and thresholds with firms. |
| E09 | Disclosure · proposed · J6 | Inspect a draft for private identifiers and competing suppliers' terms. Require another review after edits. |
| E10 | Accessible decisions · proposed · J5 | Reach each choice by keyboard and identify every state with color removed. |

## Decisions for the working group

- **First release.** Should a single view retain scope across J2, J4 and J5? Compare time to a defensible decision with the current tab sequence.
- **Demand.** Should the acceptable range come from an application owner, a central rule or both? Try three teams with incompatible runtime deadlines. Record the override owner and expiry.
- **Evidence.** Who verifies supplier entitlement, artifact compatibility and release support? What minimum evidence permits adoption? Use the [remediation standards](https://github.com/finos-osera/remediation-standards) as a reference when asking each supplier for evidence.
- **Sharing.** Which aggregated priorities can a representative share with [OSERA](https://github.com/finos-osera/community)? Compare a private procurement request with a collective backlog contribution. Capture the smallest permitted payload for each.
