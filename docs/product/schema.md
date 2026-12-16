---
title: Current data schema
---

# Current data schema

**What can we tell a team about its options?** A snapshot links a consuming project to a vulnerable package version, the advisories recorded against it and other versions seen by the builder. Provider feeds supply separate evidence about patches. Neither source guarantees that a release line will receive future fixes.

This describes the JSON read by Risk Navigator at [5576835](https://github.com/finos-osera/risk-navigator/tree/55768355cb6aea93ce8ebad0f9e967d748ea68d9). The field types below describe observed values and producer behavior. The validator checks a smaller set of conditions. No storage engine is assumed.

## Follow one dependency

```text
Scope snapshot ─── meta + departments[]
    │
    ├── consumer_projects[] ◄─────────────────┐
    │      │ vulnerable_library_ids[]         │ consumer_project_ids[]
    │      ▼                                  │
    ├── libraries[] ──────────────────────────┘
    │      ├── cves[]               advisory occurrences
    │      ├── version_chain[]      inline releases
    │      └── version_chain_ref ─► version_chains[package PURL]
    └── amplifier_clusters[]        parent package groups
           └── amplified_libraries[] ──► libraries[].id
```

In the [synthetic sample](https://github.com/finos-osera/risk-navigator/blob/5576835/data/finos-sample-platform.json), follow project `github|finos|legend-studio` through its `vulnerable_library_ids`. One matching library has these values, shown as a projection.

```json
{
  "id": "pkg:maven/org.springframework/spring-beans@5.3.17",
  "direct_consumer_count": 0,
  "transitive_consumer_count": 24,
  "nearest_safe_version": "5.3.18",
  "max_safe_patch_same_minor": "5.3.31",
  "effort_class": "PATCH"
}
```

The row includes `CVE-2022-22965`. All 24 consumers in this sample use the dependency transitively. Look up the parent before asking a team to edit its manifest. The two proposed versions answer different questions about this historical sample. Neither is a recommendation for today's production systems.

## Snapshot dictionary

[The manifest](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/manifest.json) lists `datasets[]` with string fields `label`, `url`, `description`, `source_type`, `coverage`, `limitations` and `docs_url`. The URL selects one snapshot. Treat IDs as scoped to that snapshot unless their cross-snapshot identity is established.

**Required** means key presence checked by [validate_dataset.py](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/validate_dataset.py). A present key can still carry an empty or null value. The five required root keys are `meta`, `departments`, `consumer_projects`, `libraries` and `amplifier_clusters`.

### Scope and provenance

| Field in `meta` | Shape | Interpretation |
| --- | --- | --- |
| `scope_type`, `scope_name` | Required strings | Scope kind and name used for this build |
| `extracted_at` | Required timestamp string | Check separate inventory and advisory dates where supplied |
| `filters_applied` | Required object | Build exclusions by qualifier, namespace and minimum severity |
| `external_signals` | Required object | KEV and EPSS load flags, fetch time, entry counts and optional enrichment diagnostics |
| `counts` | Required object | Integer totals for consumer projects, distinct vulnerable versions, amplifier clusters and KEV-listed libraries plus `effort_class_distribution` by class |
| `scope_label`, `division`, `division_short`, `branding` | Optional strings and branding object | Display metadata |
| `inventory_scanned_at`, `vulnerabilities_queried_at`, `vulnerabilities_fetched_at`, `coverage` | Optional timestamps and coverage object | Public snapshot provenance and completeness |

### Projects and departments

The builder emits the following records. The validator checks project library references when a library ID set exists. It does not validate all nested fields, uniqueness or reciprocal links.

| Record | Fields and meaning |
| --- | --- |
| `departments[]` | `name` string and `project_count` integer. A rollup by label, without a hierarchy or access rules |
| `consumer_projects[]` identity | String `id` is the join key. `namespace`, `meta`, `proj`, `release`, `project_ref` are strings. `aliases` is a string list for lookup |
| Organizational attributes | `department`, `eonid`, `tai_system` are strings that may be blank or placeholders |
| Exposure | `vulnerable_library_ids` contains versioned package URLs (PURLs). Integer `vulnerable_library_count` and its `direct_`, `transitive_` and optional `unknown_` variants count vulnerable versions |
| Risk | Numeric `max_cvss` and integer `kev_vulnerability_count`. The latter counts libraries with a known exploited vulnerability, so it cannot serve as a distinct advisory count |

### Vulnerable library versions

Each `libraries[]` row represents one package version across its consumers. A family of versions can therefore occupy several rows.

| Required keys | Type and meaning |
| --- | --- |
| `id` | Valid versioned PURL string. Join on the whole identity |
| `namespace`, `meta`, `proj`, `release` | Strings for ecosystem, group or scope, name and version. Library `meta` is distinct from the top-level object |
| `max_cvss`, `cve_count`, `cves` | Number, integer and array of advisory records |
| `is_kev_listed`, `epss_max` | Boolean known-exploitation indicator and numeric maximum exploitation probability |
| `consumer_project_ids`, `direct_consumer_project_ids` | Lists of project ID strings. The first can be truncated |
| `direct_consumer_count`, `transitive_consumer_count`, `total_consumer_count` | Integer project counts. Allow for unknown relationship types |
| `version_chain` | Release array. Can be empty when shared by reference |
| `nearest_safe_version`, `max_safe_patch_same_minor` | Version strings or null |
| `distance_to_safe`, `effort_class` | String categories such as `PATCH`, `MINOR`, `MAJOR`, `DEAD_END`, `UNKNOWN` |

**Additional producer fields** vary across snapshot generations.

| Group | Fields and interpretation |
| --- | --- |
| Identity | `purl` mirrors the versioned ID and `package_purl` omits the version. Older samples omit both |
| Advisory summary | String `highest_priority`, `max_exploitability`, integer `kev_cve_count`, list `kev_cve_ids`, numeric `epss_avg` and integer `epss_count` of positive values. Missing EPSS can become zero |
| Dependency evidence | `unknown_consumer_project_ids` list, integer `unknown_consumer_count`, `dependency_classification` of direct, transitive, mixed or unknown, numeric `transitive_heaviness_ratio` |
| Coordination | `library_itso` object with system, owner and department, `frameworks` list of names, numeric `risk_signal` for ranking |
| Parents | Nullable `top_amplifier` and array `all_amplifiers`. Each gives four package coordinates plus integer `amplifier_consumer_count` |

[The builder](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/build_dataset.py#L957-L1084) stores up to 200 consumer IDs and 50 advisories per library. Check `consumer_project_ids_truncated` and `cves_truncated` before interpreting detail lists. Consumer totals precede slicing, while `cve_count` reflects the retained list. `all_amplifiers_truncated` flags more than 20 parents even though this builder emits the full parent list.

Each `cves[]` record pairs a string `cve_id` with numeric `cvss`, `epss` and `epss_pctile`, boolean `kev`, and string `priority` and `exploit`. Enrichment can add `title`, `summary`, `description`, `published`, `modified` and `cve_source`. Deduplicate by advisory across versions for portfolio counts and check aliases across feeds.

### Releases and remediation distance

Each release carries `release` (string), `release_id` (numeric in the sample), `max_cvss` (number), `cve_count` (integer), `is_safe` (boolean) and possible `release_date`, `release_published_at` and `release_date_source` strings. The library also carries its own `release_date`. When `version_chain_ref` is set, resolve its **versionless** PURL against the root `version_chains` map before interpreting an empty inline array.

[The selection function](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/common.py#L186-L238) considers later comparable general-availability releases with maximum CVSS below 7.0 at build time. The viewer can apply a different policy threshold. The stored maximum patch is taken from the **nearest candidate's** major and minor line, which may differ from the installed line.

| Observation | Decision it supports | Missing evidence |
| --- | --- | --- |
| `DEAD_END` | Search configured suppliers for a nearby patch | No qualifying later release was found for a numerically parseable current version. This cannot establish end of support |
| `UNKNOWN` | Resolve identity and version evidence first | No comparable candidate and no usable numeric current prefix in the no-candidate branch |
| Large jump | Compare migration with a fix on the installed line | Version distance alone cannot establish engineering cost, runtime compatibility or delivery date |

### Shared parents and full inventory

`amplifier_clusters[]` groups by versionless `amplifier_id` PURL with display string `amplifier_label`. Its `amplified_libraries` list points to versioned library IDs. `consumer_project_count_affected` can use preaggregated hints. `cve_count_total` sums library counts and may repeat advisories.

[The public snapshot compactor](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/refresh_finos.py#L38-L83) adds optional `dependency_inventory` version 1. Unlike the vulnerability slice, its `projects` and `libraries` string arrays also support observations without findings. Use `edge_columns` to decode `edges`. For example, the public row `[1,2517,0,"runtime",2516]` links `projects[1]` to `libraries[2517]` through parent `libraries[2516]`. A direct flag of 1 indicates a direct edge. The parent index can be null. These indices refer to the inventory's own arrays. Read `evidence` before inferring deployment.

## Optional evidence and provider contracts

**Enterprise import.** The builder can add `meta.estate_import` with schema version, compatibility, completeness and counts, plus root `unmapped_records`. Projects can carry builds, deployments, counts and environments. Libraries can carry observed PURLs, qualifiers, subpaths, digests, dependency paths, scopes, observation time, identity status, repackaging and uncertainty reasons. [Company overlays](https://github.com/finos-osera/risk-navigator/blob/5576835/scripts/estate_import.py#L3550-L3710) add project `company_context` and `overlay_priority_score`, including inputs for exposure, criticality, ownership and change windows. These private attributes need an explicit sharing boundary.

**Provider catalogs.** [The viewer adapter](https://github.com/finos-osera/risk-navigator/blob/5576835/tool/patches/catalog.mjs#L29-L60) accepts multiple formats including OpenVEX and provider catalogs. In normalized version 1, the feed identifies `id`, `provider`, `generated_at` and `patches[]`. Each patch carries an ID, exact target PURL, source versions, advisories and state (released, planned, withdrawn or superseded). Evidence, aliases and companions provide context. Keep the provider and feed ID alongside each assertion when different suppliers offer the same artifact.

**Adoption snapshot.** The synthetic sample also contains `patch_feed_adoption`. Its `snapshot_id` and `snapshot_date` describe a separate observation. Check scope before joining `application_id` to project IDs.

| Keys | Grain and use |
| --- | --- |
| `feeds[]`, `feed_conflicts[]`, `ambiguous_records[]` | Provider and adapter, source URL, refresh time, snapshot version, enabled flag, validation and matching problems |
| `instance_records[]` | Application and observed PURL, maintenance line, eligibility, applicable and blocked patches, VEX assessments, matched patch, addressed and residual CVEs, observation basis and staleness |
| `package_summaries[]`, `metrics`, `uncovered_demand_cart[]` | Line-level adoption, snapshot totals and draft demand for gaps |

**Review question.** What evidence should allow a firm to conclude that a supported nearby release is unlikely? The base snapshot has no required supplier support horizon, commercial entitlement, migration budget or guaranteed delivery date. Compare available offers, identify unqueried or stale feeds, and distinguish a planned release from one available for testing.

## Recheck the contract

All four manifest datasets passed the current validator at the revision above. Run from the repository root.

```bash
for scope in finos-sample-platform finos-sbom-demo finos-deep-sbom-demo finos-github-org
do
  python3 scripts/validate_dataset.py "data/$scope.json" || exit 1
done
```

Passing checks key presence, selected container types, PURLs and certain references. It leaves freshness, provider coverage, inventory completeness and real-world compatibility for separate review.
