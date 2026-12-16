---
title: Run a team review in 20 minutes
sidebar_label: Team walkthrough
---

**Aim for one concrete outcome.** Agree on a decision Risk Navigator should support, the evidence a person needs and one example that would prove the design works.

If this is your first visit, [read the introduction](./review.mdx). For a five-minute review, <a href="/estate/?tour=1#application">jump to the application decision</a>, compare the two options and [capture one correction](#feedback).

## Before the meeting

Share this page. Ask one person to drive the fictional example and another to take notes. Invite people to speak for whichever roles they know. One person can cover several roles. No setup, uploads or advance reading are needed.

<a href="/estate/?tour=1" target="_blank" rel="noopener noreferrer">Open the guided tour in a second tab →</a>

Share the tour tab. Use **Next** to move between roles. Each stop selects the relevant organization. **Reset example** starts again. The tour runs locally in each viewer’s tab, so ask everyone to follow the presenter.

## Minutes 0–2 · Set the scene

> We have 21 days to address a finding in International payments. A major upgrade takes eight weeks. A supplier can provide a temporary fix. As we go, tell us where your team would make a different decision or ask for more evidence.

Explain that the screens are proposals with fictional data. The current viewer is available separately under **Launch Tool**. Save layout suggestions until the group has agreed what the person needs to decide.

## Minutes 2–12 · Two minutes per role

**1. Senior Management · [J8](./journeys.md#j8)**

Ask which organization needs direction first. Payments has two urgent applications. Markets has one urgent and overdue application. Decide which intervention cannot wait. On comparable applications, eight opening findings plus two new findings minus five fixes leaves five findings across four applications. Archive missed its June scan and is excluded from both months. Would the group accept that comparison?

**2. Application Portfolio Owner · [J9](./journeys.md#j9)**

Start with the ranked queue. Compare the public Direct debit portal and the internal Pricing developer tool under the same Medium advisory. Narrow Organization to Payments / Cross-border and set **Business work** to 18 and leave **Team days** at 20. Two days remain for a three-day patch. Who can move a business commitment or supply the missing day?

**3. Risk Analyst · [J17](./journeys.md#j17)**

Under **Portfolio response**, try **Plan exit**. A release line has lost support. A wider project health assessment is less certain. What would justify paying for maintenance instead of migrating? Which evidence would you verify first?

**4. Application Engineer · [J12](./journeys.md#j12)**

For International payments, identify the urgent dependency and the separate routine upgrade. Then switch **Test a plan** between **Major upgrade** and **Bridge**. The bridge is a temporary patch. It fits the calendar but still needs that extra engineer-day. Who owns the later migration, and when will they revisit it?

**5. Shared Remediation Lead · [J15](./journeys.md#j15)**

Compare each supplier’s eligible applications with observed installations. Commercial A has one verified adoption among three eligible applications. What would prove the other two teams have deployed a fix?

## Minutes 12–17 · Test one requirement

Pick the point where the team disagreed most. Open its journey above and follow the story link. Read the acceptance test aloud. Ask someone to give a counterexample.

For example, [S34](./stories.md#j12) checks whether an option can meet a deadline. [S31](./stories.md#j11) checks staffing. Should an option display both answers together? Use the [measurement rules](./metrics.md) or [data gaps](./data-gaps.md) if the discussion turns to evidence.

## Minutes 17–20 · Record the decision {#feedback}

Copy the block below into your meeting notes. Read it back and agree who will follow up. If the group disagrees, record the alternatives and what evidence would settle the question.

```text
Role and journey / story ID
What we observed
What should happen instead, and why
Example input and expected result
Agreed change or open question
Follow-up owner and review date
```

**Example · P5 / J12 / S34.** With 21 days left, a seven-day patch needs three engineer-days and the team has two. Show “Fits deadline, short one engineer-day.” The portfolio owner will check whether another team can help before the next planning meeting.

[Leave a comment on draft PR #106](https://github.com/finos-osera/risk-navigator/pull/106#issuecomment-new) or give your notes to the facilitator. The PR is public. Use fictional examples and omit private identifiers, customer data and commercial terms. The tour does not submit feedback.

## Optional follow-ups

- [Check competing patch claims](./decision.mdx) if providers overlap or compatibility is uncertain.
- [Inspect the upstream evidence](./upstream.md) for real sample matches and the proposed inventory integration.
- [Review the current schema](./schema.md) and [pipeline](./pipeline.md) with engineers before changing the data contract.
