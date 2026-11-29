// Pure catalog and estate matching functions shared by the coverage view and request cart.
import { formatPurl, parsePurlSpec, sameArtifactPurl } from '../purl-identity.mjs';

export const unique = values => [...new Set(values.filter(Boolean))].sort();
const strings = value => Array.isArray(value) && value.every(x => typeof x === 'string' && x.trim());
export function purl(value) {
  const parsed = parsePurlSpec(value, { requireVersion: true });
  if (!parsed.valid) return null;
  const decodedName = [parsed.namespace, parsed.name].filter(Boolean).join('/');
  return {
    key: `${parsed.type}/${decodedName}`,
    ecosystem: parsed.type,
    namespace: parsed.namespace,
    name: decodedName,
    package_purl: parsed.package_purl,
    version: parsed.version,
    exact: parsed.canonical_purl
  };
}
export function libraryPurl(lib) {
  if (!lib || typeof lib !== 'object') return '';
  if (purl(lib.purl)) return purl(lib.purl).exact;
  if (purl(lib.id)) return purl(lib.id).exact;
  if (!lib.namespace || !lib.proj || !lib.release) return '';
  return formatPurl({ type: lib.namespace, namespace: lib.meta || '', name: lib.proj, version: lib.release });
}
export function sameArtifact(a, b) {
  return sameArtifactPurl(a, b);
}
export function normalizeFeed(doc, source = 'Imported feed', releaseSets = null) {
  // Accept the provider catalog contract used by the Python evaluator (#69).
  if (doc?.document?.schema_version === 'osera-patch-catalog/v1' || doc?.schema_version === 'osera-patch-catalog/v1') {
    const config = doc.config || {}, raw = doc.document || doc;
    doc = { schema_version: 1, id: config.feed_id || raw.feed_id || source,
      provider: config.provider || raw.provider || 'Member', generated_at: raw.as_of || raw.updated || raw.timestamp,
      version: config.snapshot_version || raw.snapshot_version || raw.version || 1,
      patches: (raw.patches || []).map((p, i) => ({ ...p, id: p.patch_id || `patch-${i}`,
        target: p.replacement_purl, source_versions: p.applicable_versions || [], advisories: p.fixed_advisories || [],
        aliases: (p.fixed_advisories || []).length === 1 ? [[...p.fixed_advisories, ...(p.aliases || [])]] : [],
        state: p.withdrawn ? 'withdrawn' : ['supported_line','backlog_closed','draft','candidate','coverage_commitment','future_availability'].includes(p.release_state) || (p.available_from && p.available_from > (raw.as_of || raw.updated || raw.timestamp || '')) ? 'planned' : p.release_state || 'released', evidence: p.evidence_links || source,
        companions: p.required_companions || [] })) };
  }
  const errors = [], patches = [];
  if (!doc || typeof doc !== 'object') throw new Error('Feed must be a JSON object.');
  if (doc.schema_version === 1 && Array.isArray(doc.patches)) {
    if (!doc.id || !doc.provider || !doc.generated_at) throw new Error('Catalog requires id, provider and generated_at.');
    for (const [index, item] of doc.patches.entries()) {
      if (!item || !item.id || !purl(item.target) || !strings(item.source_versions) ||
          !strings(item.advisories) || !item.advisories.length ||
          !['released', 'planned', 'withdrawn', 'superseded'].includes(item.state) ||
          (item.source_package && !purl(`${item.source_package}@placeholder`))) {
        errors.push(`Patch ${index + 1}: invalid id, target, source versions, advisories or release state.`); continue;
      }
      patches.push({ ...item, provider: String(item.provider || doc.provider), source,
        package: item.source_package ? purl(`${item.source_package}@placeholder`).key : purl(item.target).key,
        aliases: Array.isArray(item.aliases) ? item.aliases.filter(x => strings(x) && x.length) : [],
        status: 'fixed', evidence: item.evidence || source });
    }
  } else if (doc['@context'] === 'https://openvex.dev/ns/v0.2.0' && Array.isArray(doc.statements)) {
    if (!doc['@id'] || !doc.timestamp) throw new Error('OpenVEX requires @id and timestamp.');
    if (releaseSets && (!Array.isArray(releaseSets.sets) || releaseSets.feed_version !== doc.version)) {
      throw new Error('OSERA VEX and release sets have different versions; refresh both together.');
    }
    const setsByTarget = new Map();
    for (const set of releaseSets?.sets || []) {
      for (const coord of set.coordinates || []) {
        const match = /^([^:]+):([^@]+)@(.+)$/.exec(coord);
        if (match) setsByTarget.set(`pkg:maven/${match[1]}/${match[2]}@${match[3]}`, set);
      }
    }
    for (const [index, statement] of doc.statements.entries()) {
      const advisory = statement?.vulnerability?.name || statement?.vulnerability?.['@id'];
      if (!advisory || !['fixed', 'affected', 'not_affected', 'under_investigation'].includes(statement.status) ||
          !Array.isArray(statement.products) || !statement.products.length) {
        errors.push(`Statement ${index + 1}: missing vulnerability, products or supported status.`); continue;
      }
      for (const product of statement.products) {
        const target = product?.['@id'], identity = purl(target);
        if (!identity) { errors.push(`Statement ${index + 1}: product is not an exact package URL.`); continue; }
        const set = setsByTarget.get(target);
        patches.push({ id: `${target}:${advisory}`, target, package: identity.key, source_versions: [],
          advisories: [advisory], aliases: [[advisory, ...(statement.vulnerability.aliases || [])]],
          status: statement.status, provider: releaseSets ? 'OSERA' : String(doc.author || 'OpenVEX'),
          supplier: statement.supplier || '', source, evidence: doc['@id'],
          state: releaseSets ? (set?.state === 'in the feed' ? 'released' : 'held') : 'unverified',
          release_set: set?.set || '', companions: set?.coordinates || [] });
      }
    }
  } else throw new Error('Supported formats: patch catalog schema_version 1 or OpenVEX v0.2.0.');
  return { id: String(doc.id || doc['@id']), provider: String(doc.provider || doc.author || 'OpenVEX'),
    version: doc.version ?? doc.feed_version ?? 1, generated_at: doc.generated_at || doc.last_updated || doc.timestamp,
    source, patches, errors, enabled: true, loaded_at: new Date().toISOString() };
}
export function activePatches(feeds) {
  return feeds.filter(feed => feed.enabled).flatMap(feed => feed.patches.map(p => ({ ...p, feed_id: feed.id })));
}
export function aliasResolver(patches) {
  const parent = new Map();
  const root = x => { if (!parent.has(x)) parent.set(x, x); if (parent.get(x) !== x) parent.set(x, root(parent.get(x))); return parent.get(x); };
  for (const patch of patches) for (const group of patch.aliases || []) {
    for (const id of group) parent.set(root(id), root(group[0]));
  }
  return id => root(String(id));
}
const artifactKey = target => {
  const parsed = purl(target);
  return parsed ? parsed.exact : target;
};
export function coverageIndex(patches) {
  const canonical = aliasResolver(patches), packages = new Map();
  for(const patch of patches) for(const key of unique([patch.package,purl(patch.target)?.key])) {
    if(!packages.has(key))packages.set(key,[]);
    packages.get(key).push(patch);
  }
  const blocked = new Set(), digests = new Map();
  for (const patch of patches) if (patch.artifact_digest) {
    const key = artifactKey(patch.target);
    if (!digests.has(key)) digests.set(key, new Set());
    digests.get(key).add(patch.artifact_digest);
  }
  for (const patch of patches) if (digests.get(artifactKey(patch.target))?.size > 1) {
    for (const advisory of patch.advisories) blocked.add(`${artifactKey(patch.target)}|${canonical(advisory)}`);
  }
  for(const patch of patches) if(patch.status !== 'fixed' || ['withdrawn','held'].includes(patch.state)) {
    for(const advisory of patch.advisories)blocked.add(`${artifactKey(patch.target)}|${canonical(advisory)}`);
  }
  return {canonical,packages,blocked};
}
export function coverage(identity, advisoryIds, patches, prepared = coverageIndex(patches)) {
  const parsed = purl(identity), {canonical,packages,blocked} = prepared;
  const ids = unique(advisoryIds.map(canonical));
  const relevant = (packages.get(parsed?.key)||[]).filter(p=>p.package===parsed?.key || sameArtifact(p.target,identity));
  const conflicts = patch => patch.advisories.some(a=>blocked.has(`${artifactKey(patch.target)}|${canonical(a)}`));
  const released = relevant.filter(p => p.status === 'fixed' && p.state === 'released' && !conflicts(p));
  const adopted = released.filter(p => sameArtifact(p.target, identity));
  const options = released.filter(p => p.advisories.some(a => ids.includes(canonical(a))));
  const available = options.filter(p => p.package === parsed?.key && p.source_versions.includes(parsed?.version));
  const covered = unique([...available, ...adopted].flatMap(p => p.advisories.map(canonical)));
  return { adopted, available, candidates: options.filter(p => !available.includes(p) && !adopted.includes(p)),
    other: relevant.filter(p => !released.includes(p)),
    remaining: advisoryIds.filter(id => !covered.includes(canonical(id))),
    covered: advisoryIds.filter(id => covered.includes(canonical(id))) };
}
// Expand #48's compact inventory without requiring that PR or mutating findings.
export function inventoryLibraries(dataset) {
  const entries = (dataset.libraries || []).map(lib => ({
    ...lib,
    consumer_project_ids: [...(lib.consumer_project_ids || [])],
    direct_consumer_project_ids: [...(lib.direct_consumer_project_ids || [])],
  }));
  const byId = new Map();
  for (const lib of entries) {
    if (lib.id) byId.set(lib.id, lib);
    const canon = libraryPurl(lib);
    if (canon && !byId.has(canon)) byId.set(canon, lib);
  }
  const inventory = dataset.dependency_inventory;
  if (inventory?.schema_version !== 1) return entries;
  const columns = inventory.edge_columns || [];
  const allowed = new Set((dataset.consumer_projects || []).map(p => p.id));
  for (const edge of inventory.edges || []) {
    const project = inventory.projects[edge[columns.indexOf('project')]];
    const id = inventory.libraries[edge[columns.indexOf('library')]];
    if (!id || !allowed.has(project)) continue;
    const direct = !!edge[columns.indexOf('direct')];
    if (dataset.inventory_scope?.directOnly && !direct || dataset.inventory_scope?.transitiveOnly && direct) continue;
    const parsed = parsePurlSpec(id, { requireVersion: true, allowLegacyPipe: true });
    const canonicalId = parsed.valid ? parsed.canonical_purl : '';
    let lib = byId.get(id) || (canonicalId ? byId.get(canonicalId) : undefined);
    if (!lib) {
      const namespace = parsed.valid ? parsed.type : '';
      const meta = parsed.valid ? parsed.namespace : '';
      const proj = parsed.valid ? parsed.name : '';
      const release = parsed.valid ? parsed.version : '';
      if (!namespace || !proj || !release || /[${}]/.test(release) || release === 'unspecified') continue;
      lib = {
        id: canonicalId,
        purl: canonicalId,
        namespace,
        meta,
        proj,
        release,
        cves: [],
        inventory_only: true,
        consumer_project_ids: [],
        direct_consumer_project_ids: [],
      };
      entries.push(lib);
      byId.set(id, lib);
      byId.set(canonicalId, lib);
    }
    lib.consumer_project_ids.push(project);
    if (direct) lib.direct_consumer_project_ids.push(project);
  }
  return entries.map(lib => ({
    ...lib,
    consumer_project_ids: unique(lib.consumer_project_ids),
    direct_consumer_project_ids: unique(lib.direct_consumer_project_ids),
  }));
}
export function estateRows(dataset) {
  // One component instance is a project + exact package identity, not an edge/path count.
  const instances = new Map();
  for (const lib of inventoryLibraries(dataset)) {
    const identity = libraryPurl(lib);
    for (const project of unique(lib.consumer_project_ids || [])) {
      const key = `${project}|${identity || lib.id}`;
      const previous = instances.get(key);
      const advisories = unique([...(previous?.advisories || []), ...(lib.cves || []).map(c => c.cve_id)]);
      instances.set(key, { key, project, identity, library: lib, advisories,
        direct: !!previous?.direct || (lib.direct_consumer_project_ids || []).includes(project) });
    }
  }
  return [...instances.values()];
}
export function analyze(dataset, feeds, filters = {}) {
  const patches = activePatches(feeds).filter(p => !filters.feed || p.feed_id === filters.feed);
  const prepared = coverageIndex(patches);
  const projects = (dataset.consumer_projects || []).filter(p => !filters.project || p.id === filters.project);
  const matchesByIdentity = new Map();
  const rows = estateRows(dataset).filter(row => !filters.project || row.project === filters.project)
    .filter(row => !filters.search || `${row.identity} ${row.advisories.join(' ')}`.toLowerCase().includes(filters.search.toLowerCase()))
    .map(row => {
      const matchKey = JSON.stringify([row.identity, row.advisories]);
      if (!matchesByIdentity.has(matchKey)) matchesByIdentity.set(matchKey, coverage(row.identity, row.advisories, patches, prepared));
      const result = matchesByIdentity.get(matchKey);
      const status = !purl(row.identity) ? 'unknown' : result.adopted.length ? 'observed' : result.available.length ? 'available' : result.candidates.length ? 'candidate' : result.other.length ? 'unconfirmed' : 'gap';
      return { ...row, ...result, status };
    });
  const eligible = rows.filter(r => r.available.length || r.adopted.length);
  return { rows: rows.filter(r => !filters.status || r.status === filters.status),
    totalProjects: unique([...projects.map(p => p.id), ...rows.map(r => r.project)]).length,
    availableProjects: unique(rows.filter(r => r.available.length).map(r => r.project)).length,
    observedProjects: unique(rows.filter(r => r.adopted.length).map(r => r.project)).length,
    eligible: eligible.length, observed: eligible.filter(r => r.adopted.length).length,
    candidates: rows.filter(r => r.candidates.length).length,
    unknown: rows.filter(r => ['unknown', 'unconfirmed'].includes(r.status)).length };
}
export { parseCatalogCsv, normalizeCommonCatalogEntry, comparePatchOptions, ingestOseraBacklogSnapshot, reconcileBacklogWithEstate } from './backlog.mjs';
