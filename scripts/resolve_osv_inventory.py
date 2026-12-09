"""Resolve OSV advisories for observed package versions via inventory-scoped querybatch."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import sqlite3
import time
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote

from common import canonical_library_id, make_library_id, parse_library_id, split_coords
from extract_org import now_iso
from ingest_vulns import IDENTITY_SCHEMA_VERSION, ensure_schema, ingest_records, metadata_path_for_db, write_json_file

API = 'https://api.osv.dev/v1'
ECOSYSTEMS = {'npm': 'npm', 'maven': 'Maven', 'pypi': 'PyPI'}
EXACT_VERSION_RE = re.compile(r'[0-9][0-9A-Za-z_.+!-]*')
WILDCARD_SEGMENT_RE = re.compile(r'(?:^|\.)[xX](?:$|\.)')
OSV_CACHE_SCHEMA_VERSION = 1
DEFAULT_FRESHNESS_TTL_SECONDS = 86400
DEFAULT_BATCH_SIZE = 100
MAX_OSV_PAGES = 50


def _parse_iso_dt(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _sha256_json(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


def classify_library_id_for_osv(library_id: str) -> Tuple[str, str, Optional[Dict[str, Any]]]:
    """Classify an observed library identity as exact, unresolved_range, or unsupported_ecosystem.

    Never labels unresolved declared ranges or unsupported ecosystems as clean.
    """
    canonical = canonical_library_id(library_id) or str(library_id or '').strip()
    ns, meta, proj, version = parse_library_id(canonical)
    if not ns or not proj or ns not in ECOSYSTEMS:
        return 'unsupported_ecosystem', canonical, None
    if not version or not EXACT_VERSION_RE.fullmatch(version) or WILDCARD_SEGMENT_RE.search(version):
        return 'unresolved_range', canonical, None
    name = f'{meta}:{proj}' if ns == 'maven' else (f'{meta}/{proj}' if meta else proj)
    query = {'package': {'ecosystem': ECOSYSTEMS[ns], 'name': name}, 'version': version}
    return 'exact', canonical, query


def request_json(url: str, payload: Any = None) -> Any:
    data = json.dumps(payload).encode() if payload is not None else None
    for attempt in range(3):
        try:
            req = urllib.request.Request(
                url,
                data=data,
                headers={'Content-Type': 'application/json', 'User-Agent': 'risk-navigator/0.1'},
            )
            with urllib.request.urlopen(req, timeout=60) as response:
                return json.load(response)
        except Exception:
            if attempt == 2:
                raise
            time.sleep(attempt + 1)


def query_versions_with_metadata(
    items: Sequence[Tuple[str, Dict[str, Any]]],
) -> Tuple[Dict[str, Set[str]], Dict[str, List[Dict[str, str]]], int]:
    """Run paginated OSV /v1/querybatch preserving both matched IDs and advisory modified stamps."""
    findings: Dict[str, Set[str]] = defaultdict(set)
    vulns_by_lid: Dict[str, Dict[str, str]] = {lid: {} for lid, _ in items}
    pending = list(items)
    batch_requests = 0
    while pending:
        batch_requests += 1
        if batch_requests > MAX_OSV_PAGES:
            raise ValueError(f'OSV pagination exceeded maximum page limit ({MAX_OSV_PAGES})')
        response = request_json(f'{API}/querybatch', {'queries': [q for _, q in pending]})
        if not isinstance(response, dict) or not isinstance(response.get('results'), list):
            raise ValueError('Malformed OSV batch response')
        results = response['results']
        if len(results) != len(pending):
            raise ValueError('Incomplete OSV batch response')
        following: List[Tuple[str, Dict[str, Any]]] = []
        for (lid, query), result in zip(pending, results):
            if not isinstance(result, dict):
                raise ValueError(f'Malformed OSV batch entry for {lid}')
            for vuln in result.get('vulns', []) or []:
                if not isinstance(vuln, dict) or not vuln.get('id'):
                    continue
                vid = str(vuln['id'])
                modified = str(vuln.get('modified') or '')
                findings[vid].add(lid)
                prev_mod = vulns_by_lid[lid].get(vid, '')
                if vid not in vulns_by_lid[lid] or modified > prev_mod:
                    vulns_by_lid[lid][vid] = modified
            if result.get('next_page_token'):
                following.append((lid, {**query, 'page_token': result['next_page_token']}))
        pending = following
    normalized_by_lid = {
        lid: [{'id': vid, 'modified': mod} for vid, mod in sorted(vmap.items())]
        for lid, vmap in vulns_by_lid.items()
    }
    return findings, normalized_by_lid, batch_requests


def query_versions(items: Sequence[Tuple[str, Dict[str, Any]]]) -> Dict[str, Set[str]]:
    findings, _, _ = query_versions_with_metadata(items)
    return findings


_ORIGINAL_QUERY_VERSIONS = query_versions


def observed_record(record: Dict[str, Any], identities: Iterable[str], queried: Iterable[str] = ()) -> Optional[Dict[str, Any]]:
    """Add only API-confirmed observed versions to their matching affected package."""
    if record.get('withdrawn'):
        return None
    result = copy.deepcopy(record)
    confirmed = {canonical_library_id(lid) for lid in identities}
    queried_set = {canonical_library_id(lid) for lid in queried}
    for affected in result.get('affected', []):
        package = affected.get('package', {})
        coords = split_coords(package.get('ecosystem', ''), package.get('name', ''))
        observed = [release for ns, meta, proj, release in map(parse_library_id, confirmed) if (ns, meta, proj) == coords]
        # A fetched advisory can also enumerate legacy-prefixed versions that a
        # different exact query rejected. Do not reintroduce those during ingest.
        retained = []
        for version in affected.get('versions', []):
            lid = canonical_library_id(make_library_id(*coords, version))
            if lid not in queried_set or lid in confirmed:
                retained.append(version)
        affected['versions'] = sorted(set(retained) | set(observed))
    return result


def load_osv_cache(cache_path: Optional[Path]) -> Dict[str, Any]:
    empty = {
        'schema_version': OSV_CACHE_SCHEMA_VERSION,
        'identity_schema_version': IDENTITY_SCHEMA_VERSION,
        'version_queries': {},
        'advisory_details': {},
    }
    if cache_path is None or not cache_path.exists():
        return empty
    try:
        payload = json.loads(cache_path.read_text(encoding='utf-8'))
    except Exception:
        return empty
    if not isinstance(payload, dict):
        return empty
    if payload.get('schema_version') != OSV_CACHE_SCHEMA_VERSION or payload.get('identity_schema_version') != IDENTITY_SCHEMA_VERSION:
        return empty
    vq = payload.get('version_queries')
    ad = payload.get('advisory_details')
    return {
        'schema_version': OSV_CACHE_SCHEMA_VERSION,
        'identity_schema_version': IDENTITY_SCHEMA_VERSION,
        'version_queries': dict(vq) if isinstance(vq, dict) else {},
        'advisory_details': dict(ad) if isinstance(ad, dict) else {},
    }


def save_osv_cache(cache_path: Path, cache: Dict[str, Any]) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cache_path.with_suffix(cache_path.suffix + '.tmp')
    tmp_path.write_text(json.dumps(cache, sort_keys=True, separators=(',', ':')) + '\n', encoding='utf-8')
    tmp_path.replace(cache_path)


def _extract_cve_aliases(record: Dict[str, Any]) -> List[str]:
    candidates = [str(record.get('id') or '')]
    for alias in record.get('aliases') or []:
        if isinstance(alias, str):
            candidates.append(alias)
    return sorted({c.strip().upper() for c in candidates if c.strip().upper().startswith('CVE-')})


def resolve_inventory(
    db: Path,
    edges: Sequence[Any],
    local: Path,
    *,
    cache_path: Optional[Path] = None,
    freshness_ttl_seconds: int = DEFAULT_FRESHNESS_TTL_SECONDS,
    queried_at: Optional[str] = None,
    force_refresh: bool = False,
    batch_size: int = DEFAULT_BATCH_SIZE,
    write_db_meta: Optional[bool] = None,
) -> Dict[str, Any]:
    """Resolve inventory-scoped OSV findings into SQLite without requiring global all.zip (#73 Workstream 2).

    Preserves full compatibility with `resolve_inventory(db, edges, local)` while supporting:
    - Cold-start SQLite schema creation (`ensure_schema(conn)`) with zero `all.zip` prerequisite.
    - Shared persistent positive/negative query caching with bounded freshness TTL expiry.
    - Advisory detail caching keyed by `(osv_id, modified)` so unchanged details are reused.
    - Explicit tracking of unresolved declared ranges, unsupported ecosystems, withdrawn advisories,
      and non-CVE advisories so unassessed or non-CVE exposure is never silently treated as clean.
    """
    started = time.monotonic()
    effective_queried_at = str(queried_at).strip() if isinstance(queried_at, str) and queried_at.strip() else now_iso()
    now_dt = _parse_iso_dt(effective_queried_at) or datetime.now(timezone.utc)
    ttl = max(0, int(freshness_ttl_seconds))
    effective_batch_size = max(1, int(batch_size))

    items: List[Tuple[str, Dict[str, Any]]] = []
    unresolved_range_versions: List[str] = []
    unsupported_ecosystem_versions: List[str] = []

    seen_lids = sorted({canonical_library_id(e.library_id) or str(e.library_id or '').strip() for e in edges if getattr(e, 'library_id', '')})
    for lid in seen_lids:
        category, canonical_lid, query = classify_library_id_for_osv(lid)
        if category == 'exact' and query is not None:
            items.append((canonical_lid, query))
        elif category == 'unresolved_range':
            unresolved_range_versions.append(canonical_lid)
        else:
            unsupported_ecosystem_versions.append(canonical_lid)

    resolved_cache_path = cache_path if cache_path is not None else (Path(local) / 'osv-cache.json')
    cache = load_osv_cache(resolved_cache_path)
    version_query_cache: Dict[str, Dict[str, Any]] = cache['version_queries']
    advisory_details_cache: Dict[str, Dict[str, Any]] = cache['advisory_details']

    pending_items: List[Tuple[str, Dict[str, Any]]] = []
    query_cache_hits = 0
    negative_cache_hits = 0
    negative_cache_expired = 0

    for lid, query in items:
        cached_entry = None if force_refresh else version_query_cache.get(lid)
        if isinstance(cached_entry, dict) and isinstance(cached_entry.get('vulns'), list):
            checked_dt = _parse_iso_dt(cached_entry.get('checked_at'))
            if checked_dt is not None:
                age_seconds = (now_dt - checked_dt).total_seconds()
                if 0 <= age_seconds < ttl:
                    query_cache_hits += 1
                    if len(cached_entry['vulns']) == 0:
                        negative_cache_hits += 1
                    continue
                if len(cached_entry['vulns']) == 0:
                    negative_cache_expired += 1
        pending_items.append((lid, query))

    print(
        f'Checking {len(items)} observed package versions against OSV ranges '
        f'({len(pending_items)} uncached/expired, {query_cache_hits} cached)',
        flush=True,
    )

    querybatch_requests = 0
    fresh_vulns_by_lid: Dict[str, List[Dict[str, str]]] = {}

    if pending_items:
        batches = [pending_items[i : i + effective_batch_size] for i in range(0, len(pending_items), effective_batch_size)]
        use_monkeypatched_qv = query_versions is not _ORIGINAL_QUERY_VERSIONS

        def _run_batch(batch: List[Tuple[str, Dict[str, Any]]]) -> Tuple[Dict[str, List[Dict[str, str]]], int]:
            if use_monkeypatched_qv:
                batch_matched = query_versions(batch)
                per_lid: Dict[str, List[Dict[str, str]]] = {lid: [] for lid, _ in batch}
                for osv_id, lids in sorted(batch_matched.items()):
                    for lid in sorted(lids):
                        canon = canonical_library_id(lid) or lid
                        if canon in per_lid:
                            per_lid[canon].append({'id': str(osv_id), 'modified': ''})
                return per_lid, 1
            _, per_lid, req_count = query_versions_with_metadata(batch)
            return per_lid, req_count

        if len(batches) == 1:
            per_lid_res, req_count = _run_batch(batches[0])
            querybatch_requests += req_count
            fresh_vulns_by_lid.update(per_lid_res)
        else:
            with ThreadPoolExecutor(max_workers=4) as pool:
                for per_lid_res, req_count in pool.map(_run_batch, batches):
                    querybatch_requests += req_count
                    fresh_vulns_by_lid.update(per_lid_res)

    # Assemble updated query entries in memory first (never mutate cache file before all network work succeeds)
    next_version_query_cache = copy.deepcopy(version_query_cache)
    for lid, vulns_list in fresh_vulns_by_lid.items():
        next_version_query_cache[lid] = {
            'checked_at': effective_queried_at,
            'vulns': vulns_list,
            'response_sha256': _sha256_json(vulns_list),
        }

    matched: Dict[str, Set[str]] = defaultdict(set)
    needed_modified: Dict[str, str] = {}
    for lid, _ in items:
        entry = next_version_query_cache.get(lid) or {}
        for v in entry.get('vulns') or []:
            vid = str(v['id'])
            mod = str(v.get('modified') or '')
            matched[vid].add(lid)
            if vid not in needed_modified or mod > needed_modified[vid]:
                needed_modified[vid] = mod

    ids = sorted(matched)
    ids_to_fetch: List[str] = []
    detail_cache_hits = 0
    for rid in ids:
        expected_mod = needed_modified.get(rid, '')
        cached_detail = None if force_refresh else advisory_details_cache.get(rid)
        if (
            isinstance(cached_detail, dict)
            and isinstance(cached_detail.get('record'), dict)
            and cached_detail['record'].get('id') == rid
            and expected_mod != ''
            and str(cached_detail.get('modified') or '') == expected_mod
        ):
            detail_cache_hits += 1
        else:
            ids_to_fetch.append(rid)

    fetched_records: Dict[str, Dict[str, Any]] = {}
    if ids_to_fetch:
        def _fetch_one(rid: str) -> Tuple[str, Dict[str, Any]]:
            rec = request_json(f'{API}/vulns/{quote(rid, safe="")}')
            if not isinstance(rec, dict) or rec.get('id') != rid:
                raise ValueError(f'Invalid OSV advisory detail payload for {rid}')
            return rid, rec

        if len(ids_to_fetch) == 1:
            rid, rec = _fetch_one(ids_to_fetch[0])
            fetched_records[rid] = rec
        else:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for rid, rec in pool.map(_fetch_one, ids_to_fetch):
                    fetched_records[rid] = rec

    next_advisory_details_cache = copy.deepcopy(advisory_details_cache)
    for rid, rec in fetched_records.items():
        next_advisory_details_cache[rid] = {
            'retrieved_at': effective_queried_at,
            'modified': str(rec.get('modified') or ''),
            'sha256': _sha256_json(rec),
            'record': rec,
        }

    records = [next_advisory_details_cache[rid]['record'] for rid in ids]
    queried = {lid for lid, _ in items}
    withdrawn_advisories_filtered: List[str] = []
    non_cve_advisories: List[Dict[str, Any]] = []
    adjusted: List[Dict[str, Any]] = []

    for record in records:
        rid = str(record['id'])
        if record.get('withdrawn'):
            withdrawn_advisories_filtered.append(rid)
            continue
        obs = observed_record(record, matched[rid], queried)
        if obs is None:
            withdrawn_advisories_filtered.append(rid)
            continue
        cve_aliases = _extract_cve_aliases(obs)
        if not cve_aliases:
            non_cve_advisories.append(
                {
                    'advisory_id': rid,
                    'aliases': [str(a) for a in (obs.get('aliases') or []) if str(a).strip()],
                    'library_ids': sorted(matched[rid]),
                    'modified': str(obs.get('modified') or ''),
                    'summary': str(obs.get('summary') or '')[:300],
                }
            )
        adjusted.append(obs)

    # All network work succeeded; update SQLite atomically and persist caches.
    db_path = Path(db)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        ensure_schema(conn)
        # Normalize legacy DB rows too: exact-query results must supersede all
        # equivalent package spellings and v/V release prefixes in the archive.
        rows = conn.execute('SELECT rowid, namespace, meta, proj, release FROM vuln_version_edges').fetchall()
        stale = [(row[0],) for row in rows if canonical_library_id(make_library_id(*row[1:])) in queried]
        conn.executemany('DELETE FROM vuln_version_edges WHERE rowid=?', stale)
        if withdrawn_advisories_filtered:
            conn.executemany(
                'DELETE FROM vuln_version_edges WHERE osv_id=?',
                [(vid,) for vid in withdrawn_advisories_filtered],
            )
        vuln_count, edge_count = ingest_records(conn, adjusted, progress_every=0)
    finally:
        conn.close()

    updated_cache = {
        'schema_version': OSV_CACHE_SCHEMA_VERSION,
        'identity_schema_version': IDENTITY_SCHEMA_VERSION,
        'version_queries': next_version_query_cache,
        'advisory_details': next_advisory_details_cache,
    }
    save_osv_cache(resolved_cache_path, updated_cache)

    osv_snapshot_sha256 = _sha256_json(
        {
            'queries': {lid: next_version_query_cache[lid]['response_sha256'] for lid, _ in items},
            'advisories': {rid: next_advisory_details_cache[rid]['sha256'] for rid in ids},
        }
    )
    osv_snapshot_id = f'osv-query-{osv_snapshot_sha256[:12]}'
    observed_ts_candidates = [
        str(next_version_query_cache[lid].get('checked_at') or '')
        for lid, _ in items
        if isinstance(next_version_query_cache.get(lid), dict)
    ] + [
        str(next_advisory_details_cache[rid].get('retrieved_at') or '')
        for rid in ids
        if isinstance(next_advisory_details_cache.get(rid), dict)
    ]
    non_empty_obs = [ts for ts in observed_ts_candidates if ts]
    evidence_observed_at = max(non_empty_obs) if non_empty_obs else effective_queried_at
    duration_seconds = round(time.monotonic() - started, 4)

    db_meta_path = metadata_path_for_db(db_path)
    existing_db_meta = {}
    if db_meta_path.exists():
        try:
            existing_db_meta = json.loads(db_meta_path.read_text(encoding='utf-8'))
        except Exception:
            existing_db_meta = {}
    should_write_meta = (
        write_db_meta
        if write_db_meta is not None
        else (not db_meta_path.exists() or existing_db_meta.get('mode') == 'inventory-scoped')
    )
    if should_write_meta:
        write_json_file(
            db_meta_path,
            {
                'mode': 'inventory-scoped',
                'updated_at': evidence_observed_at,
                'checked_at': effective_queried_at,
                'db_path': str(db_path),
                'vulnerability_count': int(vuln_count),
                'version_edge_count': int(edge_count),
                'osv_snapshot_id': osv_snapshot_id,
                'osv_snapshot_sha256': osv_snapshot_sha256,
                'fingerprint': {
                    'mode': 'inventory-scoped',
                    'identity_schema_version': IDENTITY_SCHEMA_VERSION,
                    'osv_snapshot_sha256': osv_snapshot_sha256,
                    'queried_package_versions': len(items),
                },
            },
        )

    stats = {
        'mode': 'inventory-scoped',
        'queried_at': effective_queried_at,
        'checked_at': effective_queried_at,
        'evidence_observed_at': evidence_observed_at,
        'osv_snapshot_id': osv_snapshot_id,
        'osv_snapshot_sha256': osv_snapshot_sha256,
        'queried_package_versions': len(items),
        'evaluated_library_ids': [lid for lid, _ in items],
        'matched_advisories': len(ids),
        'active_advisories': len(adjusted),
        'withdrawn_advisories_filtered': withdrawn_advisories_filtered,
        'non_cve_advisory_count': len(non_cve_advisories),
        'unresolved_range_versions': unresolved_range_versions,
        'unsupported_ecosystem_versions': unsupported_ecosystem_versions,
        'querybatch_requests': querybatch_requests,
        'detail_requests': len(ids_to_fetch),
        'query_cache_hits': query_cache_hits,
        'query_cache_misses': len(pending_items),
        'negative_cache_hits': negative_cache_hits,
        'negative_cache_expired': negative_cache_expired,
        'detail_cache_hits': detail_cache_hits,
        'freshness_ttl_seconds': ttl,
        'duration_seconds': duration_seconds,
        'method': 'OSV querybatch exact-version matching with persistent query and advisory-detail caching (no global all.zip)',
        'limitations': 'The viewer is CVE-based; advisories without a CVE alias are preserved in non_cve_advisories evidence rather than shown as CVE findings.',
    }
    local_dir = Path(local)
    local_dir.mkdir(parents=True, exist_ok=True)
    (local_dir / 'osv-exact-versions.json').write_text(
        json.dumps(
            {
                'stats': stats,
                'matches': {k: sorted(v) for k, v in matched.items()},
                'non_cve_advisories': non_cve_advisories,
                'unresolved_range_versions': unresolved_range_versions,
                'unsupported_ecosystem_versions': unsupported_ecosystem_versions,
            },
            indent=2,
        )
        + '\n',
        encoding='utf-8',
    )
    return stats
