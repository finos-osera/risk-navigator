---
title: Personas and handoffs
---

Five decisions shape this proposal. A person may make several of them. The profiles describe responsibilities to validate with firms. Each firm still defines its own access controls, approval authorities and escalation routes. An agent working for a person inherits that person's scope and needs the same evidence.

| Start with the decision | Who takes it | What colleagues receive |
|---|---|---|
| Where can we afford to divert engineering time? | [P1 · Estate Lead](#p1) | Portfolio commitments and escalations |
| Which exposure needs action, and by when? | [P2 · Risk Analyst](#p2) | Affected scope, policy rationale and deadline |
| What can we safely deploy? | [P3 · Application Owner / Engineer](#p3) | Tested change and deployment evidence |
| What can we solve once for many teams? | [P4 · Shared Remediation Lead](#p4) | Supported solution and adoption plan |
| Are our investments reducing material risk? | [P5 · Senior Management](#p5) | Funding decisions and direction on residual risk |

**A common question on every return visit** is “What changed in my scope since I last looked?” Compare two dated assessments using the same organizational boundary and policy. Separate verified fixes, new exposure, inventory changes and gaps. Show the first assessment as a baseline when no comparable history exists. [J14 explains the reconciliation](./journeys.md#j14).

## P1 · Estate Lead {#p1}

*“I own several programs. If we move people off customer delivery this month, which risks will we actually retire?”*

An Estate Lead owns outcomes across a portfolio, potentially spanning several levels of an organization. At a planning review or when a new deadline lands, start with **every expected application**, including those with no recorded findings and those awaiting assessment.

- Follow a division into a department, application and dependency version. At each level show inventory coverage, severity, urgency, available fixes, engineering effort and how the firm's risk measure was calculated. Count a shared application once in the parent total.
- Separate routine upgrades from major migrations and unsupported releases. Compare what each team can finish before its deadline with business commitments that would slip.
- Agree owners, dates and capacity with P3. Ask P4 for a shared solution where several teams face the same blocker. Escalate unachievable obligations to P2 and the firm's designated decision maker.

**Success.** The lead can explain the risk expected to remain at the deadline, then reconcile that forecast with observed results across the portfolio.

[Explore the hierarchy](./journeys.md#j9) · [Plan capacity](./journeys.md#j11) · [Verify outcomes](./journeys.md#j7)

## P2 · Risk Analyst {#p2}

*“Which applications need action first, and where would a single intervention change the position across divisions?”*

A security professional works across authorized organizational boundaries. A new advisory, exploitation signal, policy change or decline in upstream maintenance can trigger a review.

- Assess severity alongside exposure, criticality, affected versions and the quality of the evidence. Explain the rule that sets urgency, its effective date and the resulting deadline.
- Trace repeated transitive paths to a common parent. Confirm which applications it affects and where a direct upgrade would leave residual exposure.
- Send an actionable obligation to P3 and P1. For blocked upgrades, identify the minimum coverage needed and initiate a search for commercial support with P4. Reassess urgency if supplier evidence or timelines change.

**Success.** Owners can reproduce the priority decision. An analyst can identify overdue work, distinguish exceptions from closures and challenge claimed reductions that came from missing scans.

[Scope exposure](./journeys.md#j2) · [Set urgency](./journeys.md#j10) · [Investigate upstream risk](./journeys.md#j17)

## P3 · Application Owner / Engineer {#p3}

*“Can we meet this deadline without introducing a regression just before a business release?”*

The owner is accountable for a specific application. The engineer may perform the investigation and implementation on the owner's behalf. Their shared starting point is the deployed version and the dependency path that introduced it.

- Identify the direct dependency to change, affected transitive dependencies, candidate versions, remaining findings and required companion upgrades.
- Compare migration time, compatibility, test scope, release windows and rollback effort. A nearby patch may be quicker, but it can still require testing and leave the team on an aging line.
- Give P1 a feasible plan or explain the blocker before the deadline. Ask P4 for missing coverage. Return deployment evidence to P2 and keep a dated migration commitment when a temporary fix buys time.

**Success.** A subsequent observation confirms the intended change in the affected environment. The owner knows which findings remain and when to revisit the release line.

[Trace a dependency](./journeys.md#j4) · [Assess a gap](./journeys.md#j5) · [Compare options](./journeys.md#j12) · [Track deferred work](./journeys.md#j16)

## P4 · Shared Remediation Lead {#p4}

*“Can we remove this blocker for many teams, and which eligible applications still need to adopt the solution?”*

This is a central engineering or remediation responsibility. P2 establishes why exposure matters and when action is due. P4 works out how to supply a repeatable solution and helps teams deploy it.

- Confirm affected applications, common parents, acceptable release lines, deadlines and overlapping demand. Test whether one framework change would help more teams than several isolated fixes.
- Compare upstream releases, internal maintenance, OSERA and multiple commercial providers. Check exact applicability, provenance, entitlement, delivery date and support horizon. Route purchases through the firm's authorized buyer.
- Publish tested guidance and coordinate rollout with P3. Track eligible, deployed, verified, blocked and unknown consumers. Send blockers to P1 and evidence of realized benefit to P2 and P5.

**Success.** The team can show which deployments resolved exposure, which consumers still need assistance and where another supplier or migration is required.

[Validate inventory](./journeys.md#j1) · [Find shared changes](./journeys.md#j3) · [Compare providers](./journeys.md#j6) · [Coordinate adoption](./journeys.md#j13)

## P5 · Senior Management {#p5}

*“Did our support spend reduce exposure, and which remaining risks require an enterprise decision?”*

At an investment or oversight review, start with comparable enterprise trends. Drill into a division when the direction, coverage or cost needs explanation. P1 manages delivery within a portfolio. P5 decides where the institution should invest across portfolios.

- Review material exposure, overdue obligations, unsupported dependencies and coverage gaps. Separate risk removed by teams from new findings that mask their progress.
- Compare eligible applications, available fixes, verified adoption and residual exposure by supplier. Ask whether poor outcomes reflect unavailable coverage, delayed rollout or unsuitable fixes.
- Where an upstream project is deteriorating, ask P2 to validate the evidence, P4 to assess paid maintenance and P1 to estimate exit cost. Fund a time-bound strategy and set the next review date.

**Success.** Each investment decision has an expected result, accountable executive and a date to compare it with verified reduction and remaining lifecycle risk.

[Review enterprise trends](./journeys.md#j8) · [Assess supplier effectiveness](./journeys.md#j15) · [Review support or exit](./journeys.md#j17)

## Test the handoffs in one meeting

Use this fictional case. Three teams consume the same library. A migration takes eight weeks. A finding is due in three weeks. Two teams can adopt a commercial fix in one week. The third runs an uncovered line. A project health assessment also suggests declining maintenance.

| Handoff | Evidence that should travel with the decision |
|---|---|
| P2 → P1 and P3 | Affected versions, policy, deadline and the uncertainty in the project assessment. A maintenance concern alone cannot establish a vulnerability or mandate exit. |
| P3 → P4 | Tested constraints, supported ranges and the uncovered line. Keep private application details inside the firm. |
| P4 → P1 and P3 | Two eligible consumers, evidence for the fix, an alternative for investigation and an owner for the gap. |
| P1 → P2 and P5 | Release commitments, business work displaced, escalation for the third application and a costed migration option. |
| P3 → P2 → P5 | Verify each deployment. If both eligible teams succeed, report **2 of 2 eligible adopted** and **1 of 3 affected still exposed**. Keep the maintenance decision open. |

**Review prompt.** Who at your firm can approve a deadline exception, authorize a support contract or direct an exit? If these decisions require another team, record that handoff and the evidence it needs.
