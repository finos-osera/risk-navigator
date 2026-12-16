---
title: From inventory to a patch decision
---

**Current behavior · [source snapshot 5576835](https://github.com/finos-osera/risk-navigator/tree/5576835)**

Three inputs change independently. A new advisory can change a finding on the next build. A new provider feed can change patch coverage in the browser today. Neither proves that anyone deployed a patch.

| Evidence | Flow | Question answered |
|---|---|---|
| Estate snapshot | Inventory → advisory matches → ranked findings | What did we observe at scan time? |
| Provider catalogues | Published targets → applicability checks → outstanding advisories | Is there a candidate for this version? |
| Work references and local drafts | Imported work → coverage review → explicit download | What demand remains to be communicated? |

## 1 · Build and publish the estate snapshot

The [FINOS refresh](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/refresh_finos.py) is a reproducible example of the pipeline. Other scopes can start with sample data or CycloneDX input. See the [dataset schema](./schema.md) for the resulting document.

| Stage | Implementation and output | What can go wrong |
|---|---|---|
| Scan | `extract_org.py` reads active public non-fork FINOS repositories. It extracts declared coordinates and selected npm runtime lockfile edges, including parents. | The scan caps manifests at 32 per repository and lockfiles at four per selected repository. Ranges are approximations. Repository declarations cannot establish runtime presence. |
| Match | `fetch_osv_source.py` checks the OSV archive. `build_package_allowlist.py` limits local ingestion to inventory packages. `ingest_vulns.py` builds a local lookup. `resolve_osv_inventory.py` queries OSV for supported observed package versions, including range matches. | Exact-version queries disclose package coordinates and versions to OSV. Evaluate this before reusing the public sample workflow with private data. Unsupported versions can be skipped. |
| Join | `write_scope_extract` produces six CSVs for consumer projects, dependency edges, vulnerable libraries, version chains, amplifiers and CVE edges. `fetch_external.py` supplies CISA KEV membership and FIRST EPSS by CVE. | A missing score can contribute zero to ranking. Keep missing evidence visible when comparing priorities. |
| Aggregate | `build_dataset.py` groups releases by package, joins findings by versioned identity, counts distinct consumers, computes upgrade distance and groups amplifiers and frameworks. Metadata overlays supply scope context. | A project can appear against multiple libraries. Adding row counts overstates unique reach. |
| Compact | `compact_dataset` shares version chains by key, truncates summaries and indexes all observed dependency edges, including packages without findings. | The vulnerable library list alone cannot answer whether a patched target is present. |
| Gate | `validate_dataset.py` checks required keys, package URLs and references such as project-to-library and shared chains. The refresh also rejects failed repository scans and artifacts above 5 MiB for the dataset or 256 KiB for the report. | Passing structural checks cannot establish complete inventory. Inspect truncation, timestamps and source checksums in `data/finos-coverage.json`. |
| Publish | The [weekly or manual workflow](https://github.com/finos-osera/risk-navigator/blob/5576835/.github/workflows/refresh-finos.yml) runs tests and proposes a sample update. `tool/manifest.json` points to `data/finos-github-org.json`. The [site build](https://github.com/finos-osera/risk-navigator/blob/5576835/website/scripts/copy-tool-assets.mjs) copies selected datasets and viewer assets. | Publication is separate from scanning. Check the selected dataset's inventory date, query date and feed refresh dates independently. |

## 2 · Interpret a dead end or an expensive upgrade

[find_nearest_safe](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/common.py#L186-L234) selects the nearest comparable, later general-availability release with maximum CVSS **below 7.0**. A qualifying release can still carry findings. The viewer also applies a configurable threshold to displayed chain labels. Changing a display threshold does not rebuild the published JSON.

| Observation | Current interpretation | Decision to validate with reviewers |
|---|---|---|
| No qualifying later release and a numeric current version prefix | `DEAD_END` | Check freshness and supplier evidence. A gap in observed releases cannot predict future support. |
| No candidate and no parseable numeric prefix | `UNKNOWN` | Resolve version identity before treating this as unmet demand. |
| Installed release is the newest observed and has CVEs or fails the safety flag | `CREATE_PATCH` takes precedence in the backpatch assessment | Verify upstream plans. An empty chain can trigger this via fallback to the installed release. |
| No qualifying patch on the installed line, but a higher minor in the same major qualifies | `BACKPATCH_LIKELY` when a backpatch action is offered | Ask whether this minor move fits the service's release window. |
| No qualifying patch or higher minor, with a major-only route or dead end | `BACKPATCH_PROBABLE` when a backpatch action is offered | Compare migration impact with a nearer fix from any eligible provider. |

**Field trap.** The builder's `max_safe_patch_same_minor` uses the minor line of the **nearest candidate**. The [viewer assessment](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/risk-navigator.html#L2150-L2218) checks the installed major and minor before counting that value as a nearby patch.

### Reproduce a ranking

In [OSERA Demo Data](https://github.com/finos-osera/risk-navigator/blob/5576835/data/finos-sample-platform.json), look up `pkg:maven/org.yaml/snakeyaml@1.33`. The sample has 24 consumers, one CVE, no KEV flag and maximum EPSS 0.99615. Both candidate fields point to 2.0, a major move. A fix on 1.33 remains a distinct possibility to investigate.

[Top fixes](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/risk-navigator.html#L4225-L4320) ranks actions in descending order.

```text
base = consumers × (1 + CVE count / 10) × KEV factor × (1 + max EPSS)
KEV factor = 3 if listed, otherwise 1
major upgrade = 24 × 1.1 × 1 × 1.99615 / 4       ≈ 13.17
backpatch alternative = same base / 2.8 × 2       ≈ 37.64
```

The effort divisors are patch 1, minor 2, major 4, unknown 5 and dead end 6. Alternative backpatch rows use 2.8 with a multiplier of 1.4 for minor or 2 for major. Amplifiers and frameworks use grouped inputs and divisors of 3 and 4. These weights can favor a nearby fix **before anyone confirms supply**. Scores do not measure migration cost, contractual entitlement or business criticality.

## 3 · Match providers independently of the build

[Catalogue matching](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/patches/catalog.mjs) supports supplemental JSON files and HTTPS sources alongside OSERA. Enabled feeds participate even when their details are hidden. OSERA refresh pairs OpenVEX fixed statements with release-set publication evidence. A failed refresh can leave an older snapshot in use.

| Supplemental v1 object | Contract |
|---|---|
| Feed | `schema_version: 1`, stable `id`, `provider`, `generated_at`, `patches[]`. Reimport replaces the same feed ID. |
| Patch | `id`, exact versioned target package URL, `source_versions[]`, nonempty `advisories[]` and `state` of released, planned, withdrawn or superseded. |
| Supporting evidence | Optional versionless `source_package` for changed coordinates, grouped advisory `aliases` and `evidence` link. |

**Example with two suppliers.** Supplier A publishes a matching advisory but lists no source versions. Its target remains a candidate. Supplier B publishes an uncontested fix explicitly listing the installed version. Its matching advisory counts as covered for the exact request. Confirm entitlement, compatibility and residual risk separately. Conflicting evidence can block a target. Observing the exact patched artifact counts as adoption in the inventory, subject to the scan limitations above.

## 4 · Review the remaining demand

The [request module](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/patches/requests.mjs) keys drafts by package, precision and line. It merges advisory aliases and remediation options. An exact fix cannot clear demand for an entire minor or major line.

- **Input** requires an example versioned package URL, matching exact version or line such as `1.2.x` or `1.x`, and CVE or GHSA identifiers. Optional v1 work records add an HTTPS URL and status of `requested`, `in_progress` or `covered`. Without a work snapshot, existing work is unknown.
- **Review** removes applicable or observed fixes from exact-version demand. Fully covered requests require an incompatibility explanation. Work references must overlap in advisory and match the request key.
- **Output** is a local `schema_version: 1` document of kind `osera-coverage-request`. Each entry in `requests[]` carries versionless `package`, `scope.precision`, `scope.value`, `advisories[]` and `acceptable_remediation[]` chosen from backpatch, upstream-fix and replacement. Optional `rationale` and `incompatibility` need manual confidentiality review.

**Boundary for the proposed product.** Matching already accepts multiple providers. The downloaded format remains OSERA-specific. A provider-neutral handoff needs a reviewed recipient and permitted fields. A download supplies no submission receipt, supplier commitment or deployment evidence.
