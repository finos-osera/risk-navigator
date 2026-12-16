---
title: Should we keep depending on this project?
sidebar_label: OSS project risk
---

[Journey J17](./journeys.md#j17) · [Stories S49–S51](./stories.md#j17)

An application can have no open findings and still depend on a project whose maintainers can no longer support the release it needs. Conversely, a healthy upstream project may have stopped supporting one older branch. Before asking teams to migrate, distinguish **the health of the project**, **support for the installed line** and **known exposure in the application**.

## What the two tools can do today

The separate [OSS Project Risk browser](https://risknav.osera.finos.org/oss-risk/browser.html) starts with project scorecards. Its [Enterprise overlay](https://github.com/finos-osera/risk-navigator/blob/5576835/oss-risk/browser.html#L2461-L2523) selects a Risk Navigator collection, matches package coordinates against `libraries[]`, then recalculates derived scores on copies of the records. It counts distinct consumer project IDs. A consumer with both kinds of paths counts as direct in the package summary.

**Reproduce a match.** Choose the [60 backpatch scorecards](https://github.com/finos-osera/risk-navigator/blob/5576835/oss-risk/data/finos-osera-backpatch-scorecards.json) and the [OSERA Demo Data (Example)](https://github.com/finos-osera/risk-navigator/blob/5576835/data/finos-sample-platform.json) overlay at revision `5576835`. Running the browser's matching function on these files gives four matches.

| Maven package | Observed release | Direct consumers | Transitive only |
|---|---|---:|---:|
| org.yaml:snakeyaml | 1.33 | 0 | 24 |
| com.fasterxml.jackson.core:jackson-databind | 2.14.2 | 24 | 0 |
| org.apache.logging.log4j:log4j-core | 2.14.1 | 5 | 0 |
| org.apache.activemq:activemq-client | 5.17.2 | 0 | 8 |

The sample is synthetic. Consumers can overlap across rows. The overlay uses a vulnerability-focused slice, can encounter truncated ID lists and fills unsupported-version counts with zero. An unmatched package or zero in this field cannot establish that a firm has no dependency or that its release is supported.

For SnakeYAML, the snapshot was extracted on **23 June 2026**. The scorecard file was generated on **4 November 2026** and reports confidence of **0.72**. Individual observations have their own dates. This demonstrates a coordinate match only. Refresh the evidence before making any judgment about the project.

## Proposed inventory view in Risk Navigator

Start with **all observed dependencies in the authorized portfolio**, including those without known vulnerabilities. Keep unmatched inventory visible. OSS Project Risk owns its methodology and evidence collection. Risk Navigator would consume a dated version of its output and record the firm's decisions separately.

1. **Identify the package.** Derive a versionless package URL from the observation and scorecard, respecting ecosystem-specific case rules. For example, `pkg:maven/org.yaml/snakeyaml@1.33` maps to `pkg:maven/org.yaml/snakeyaml`. Retain the exact release, artifact identity, path and owner for impact analysis.
2. **Check provenance.** Store the mapped repository, scorecard version, evidence links and match basis. Route competing repository mappings, forks and repackaged artifacts to review. Never infer a match from a display name alone.
3. **Check the dates.** Show inventory collection time, scorecard generation time and underlying observation dates. Flag missing, stale or conflicting evidence against firm policy. Keep historical decisions tied to the evidence available at the time.
4. **Show the consequences.** Display affected owners, direct and indirect paths, shared parents, critical services and alternatives beside the upstream signals. Count each application once per selected scope. A partial scan gives a lower bound.
5. **Keep the measures separate.** Show maintenance, governance, security and confidence alongside release support and vulnerability findings. Do not add the scorecard's enterprise priority to an estate exposure total. This can count the same exposure twice. Keep private asset metadata inside the firm.

## Decision review

The **Risk Analyst** opens a review with evidence and a reason. The **Shared Remediation Lead** checks supply and shared alternatives. The **Application Engineer** tests feasibility. The **Application Portfolio Owner** records the decision, funding, owner and review date. For enterprise-wide commitments, **Senior Management** approves the strategy and sees affected critical services, outstanding commitments and progress.

| Choice | Evidence the reviewer needs | Follow-up |
|---|---|---|
| Continue and monitor | Current maintenance evidence, suitable release support and acceptable local exposure | Name a review date and triggers such as a support withdrawal. |
| Fund maintenance or buy support | Named provider, covered versions, response terms, delivery evidence, entitlement, cost and expiry | Verify the contract covers the deployed line. Track patch delivery, testing and adoption separately. |
| Plan an exit | Persistent unmet needs, viable replacement, affected teams, migration effort and deadline | Agree any temporary support bridge, track replacement by owner and verify removal through a fresh inventory. |
| Gather evidence | Missing scorecard, uncertain identity or inconsistent dates | Assign an investigator. Keep urgent vulnerability work moving under existing policy. |

## Acceptance examples for discussion

- **S49.** A complete inventory includes a package with no CVEs and one with no scorecard. Both remain visible. Only the first receives upstream signals if its identity is confirmed.
- **S50.** A stale assessment triggers review without changing vulnerability severity. An offer covers release 3.x while the estate uses 2.x. Keep the gap open. A signed 2.x agreement changes support status only, leaving findings open until verified.
- **S51.** Of ten applications asked to exit, six confirm removal, three still consume the project transitively and one failed its scan. Report six verified exits, three remaining and one unknown. A shared parent upgrade could help the three.

**Working group question.** Who can require an exit, approve an exception or commit to paid maintenance, and what evidence should cause that decision to be revisited?
