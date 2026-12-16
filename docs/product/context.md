---
title: How application context changes priority
sidebar_label: Application context
---

**One vulnerability, two decisions.** A public payments portal and an internal developer tool both run a version of example-codec affected by MED-02. The technical severity is Medium in both places. The firm brings the portal forward because it is exposed to the internet and processes payments and personal information. The engineering team can schedule the internal tool's upgrade within its normal window.

<a href="/estate/#executive">Compare organizations</a> · <a href="/estate/#estate">Inspect the portfolio queue</a> · [Acceptance checks](./stories.md#priorities)

## Give firms control of their classifications

The [enterprise importer](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/estate_import.py#L3514-L3548) already uses context such as criticality and exposure. The following decision model is proposed. Keep business context on the deployed application, since the same package can serve very different purposes.

| Record | Minimum information | Example |
|---|---|---|
| Application and deployment | Stable application ID, environment, responsible team, effective organization path | Payments / Domestic / Direct debit portal, production |
| Firm dimension | Stable key, definition, allowed values, steward, effective dates and sensitivity | Business function, payments processing, handles personally identifiable information (PII), service tier, jurisdiction |
| Observation | Application, environment, dimension, value, evidence source, confidence, observed time and expiry | Public inbound access confirmed from a service register. Outbound-only internet access is a separate value. |
| Finding | Deployment, package, advisory, severity, affected version and dependency paths | MED-02, Medium, example-codec 2.4.1 |
| Policy evaluation | Version, effective time, matched conditions, priority, rationale, deadline source and any approved override | Public service handling PII meets the urgent rule. |
| Management action | Scope, accountable portfolio owner, requested outcome, date, acknowledgement and evidence | Confirm the portal fix and rescan before the existing deadline. |

Allow multiple attributes on the same application. Keep team ownership separate from overlapping business classifications. Map local names, such as customer data or regulated service, to documented definitions before aggregating across groups. Do not publish internal tags, customer details or business mappings to suppliers.

## Try two policies

In the fictional estate, **Business context** makes overdue and Critical findings urgent. It also makes Medium findings urgent when a publicly reachable application handles payments or PII. **Severity only** uses Critical severity for urgency. Both show missed deadlines separately and put overdue items first. Low findings in this example are routine. These examples illustrate ordering only. They never reset obligations or modify the original advisory.

A firm could group the same inventory by business service, jurisdiction or regulatory class. Count each application once per group and deduplicate at the parent. Missing or expired evidence requires confirmation, never an assumption that the application is internal. A known urgent trigger still applies. Show the policy version on exports, retain prior decisions and separate policy changes from remediation.

## Reconcile the decisions

| Scope | Default June example | Decision |
|---|---|---|
| Senior Management | 10 expected, 9 assessed, 4 exposed, 5 open findings. Three applications need urgent action. | Ask Payments for plans on both urgent systems and escalate the overdue Markets finding immediately. |
| Application Portfolio Owner | Two exposed applications in Payments. The portal has seven days left and International payments has 21. | Assign the portal first. Agree a bridge and later migration for International payments, plus an independent routine upgrade. |
| Application Engineer | International payments has a Critical transitive finding and a Low direct finding. | Test the urgent Gateway fix first. Verify each dependency separately. The second finding stays open after the first fix. |

The executive view compares **urgent application counts** and shows rates, coverage and missed dates beside them. This is one transparent measure of exposure. It cannot estimate financial loss or prove that the division with the most affected applications faces the largest potential loss.

[Measurement rules](./metrics.md) · [Data requirements](./data-gaps.md) · [Team review](./concepts.md)
