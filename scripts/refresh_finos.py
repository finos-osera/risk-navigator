#!/usr/bin/env python3
"""Refresh configured FINOS / FINOS Labs collections with inventory-scoped OSV, shared caches, and safe publication."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from build_dataset import build_dataset
from build_package_allowlist import read_dep_edges
from common import canonical_library_id, make_package_id, parse_package_id
from extract_org import DepEdge, Project, extract_finos_github_org, now_iso, write_scope_extract
from fetch_external import KEV_URL, fetch_epss, fetch_json_conditional, normalize_kev
from incremental_refresh_pipeline import (
    build_assessment_receipt,
    compute_canonical_assessment_sha256,
    load_collections_config,
    publish_collection_artifacts_safely,
    refresh_shared_evidence_sources_conditionally,
    update_pipeline_status_document,
    validate_assessment_receipt,
)
from ingest_vulns import file_sha256
from resolve_osv_inventory import DEFAULT_FRESHNESS_TTL_SECONDS, resolve_inventory
from validate_dataset import validate

ROOT = Path(__file__).resolve().parents[1]
SCOPE = "finos-github-org"
LOCAL = ROOT / "data/local/finos-refresh"
SHARED_CACHE_DIR = ROOT / "data/local/shared-evidence"
COLLECTIONS_CONFIG_PATH = ROOT / "data/collections/collections.json"
MAX_DATASET_BYTES = 5 * 1024 * 1024
MAX_REPORT_BYTES = 256 * 1024


def run(script: str, *args: object) -> None:
    subprocess.run([sys.executable, str(ROOT / "scripts" / script), *map(str, args)], cwd=ROOT, check=True)


def read_rows(path: Path) -> List[Dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _sha256_json(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _detect_git_commit(root_dir: Path) -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=root_dir,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return out or None
    except Exception:
        return None


def resolve_collection_config(
    collection_id: str,
    config_path: Optional[Path] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Resolve an active refreshable collection from data/collections/collections.json.

    Refuses curated demo datasets so automated refresh can never overwrite curated demos (#73 Workstream 1).
    """
    cfg_path = config_path or COLLECTIONS_CONFIG_PATH
    config = load_collections_config(cfg_path)
    curated_ids = {str(d.get("collection_id") or "") for d in (config.get("curated_demos") or []) if isinstance(d, dict)}
    if collection_id in curated_ids:
        raise ValueError(
            f"Collection '{collection_id}' is a curated demo (deliberate_release_only); refusing automated refresh."
        )
    for item in config.get("collections") or []:
        if isinstance(item, dict) and str(item.get("collection_id") or "") == collection_id:
            return item, config
    known = sorted(str(c.get("collection_id") or "") for c in (config.get("collections") or []) if isinstance(c, dict))
    raise ValueError(f"Unknown collection '{collection_id}'. Expected one of: {', '.join(known)}")


def compact_dataset(dataset: Dict[str, Any], edges: Sequence[DepEdge]) -> Dict[str, Any]:
    """Keep evidence and every version, but avoid repeating long advisory prose."""
    # Full upstream descriptions remain in the ignored local database. The UI can
    # show a short summary and the authoritative CVE reference for further detail.
    chains: Dict[str, Any] = {}
    for lib in dataset["libraries"]:
        key = make_package_id(lib["namespace"], lib["meta"], lib["proj"])
        chain = lib.get("version_chain", [])
        if key in chains and chains[key] != chain:
            raise ValueError(f"Inconsistent version chains for {key}")
        chains[key] = chain
        lib["version_chain"] = []
        lib["version_chain_ref"] = key
        lib["library_itso"] = {"tai_system": "unknown", "primary_owner": "unknown", "department": "Unknown"}
        for cve in lib["cves"]:
            description = cve.get("description", "")
            summary = cve.get("summary") or description
            cve["summary"] = summary[:500] + ("…" if len(summary) > 500 else "")
            cve["description"] = ""
    dataset["version_chains"] = chains
    # Preserve all extracted inventory, including packages without CVEs. Indexed
    # edges prevent repeating long coordinates and repository names thousands of times.
    normalized_edges = [
        DepEdge(
            consumer_id=e.consumer_id,
            library_id=canonical_library_id(e.library_id) or e.library_id,
            direct=e.direct,
            qualifier=e.qualifier,
            parent_id=(canonical_library_id(e.parent_id) or e.parent_id) if e.parent_id else "",
        )
        for e in edges
    ]
    libraries = sorted({e.library_id for e in normalized_edges} | {e.parent_id for e in normalized_edges if e.parent_id})
    projects = sorted({e.consumer_id for e in normalized_edges})
    lib_index = {value: index for index, value in enumerate(libraries)}
    project_index = {value: index for index, value in enumerate(projects)}
    dataset["dependency_inventory"] = {
        "schema_version": 1,
        "evidence": "Repository declarations and selected npm lockfiles; not deployed estate evidence.",
        "libraries": libraries,
        "projects": projects,
        "edge_columns": ["project", "library", "direct", "qualifier", "parent"],
        "edges": sorted(
            {
                (
                    project_index[e.consumer_id],
                    lib_index[e.library_id],
                    e.direct,
                    e.qualifier,
                    lib_index[e.parent_id] if e.parent_id else None,
                )
                for e in normalized_edges
            },
            key=str,
        ),
    }
    return dataset


def publish(
    dataset: Dict[str, Any],
    report: Dict[str, Any],
    *,
    scope: str = SCOPE,
    dataset_dest: Optional[Path] = None,
    coverage_dest: Optional[Path] = None,
    receipt: Optional[Dict[str, Any]] = None,
    receipt_dest: Optional[Path] = None,
    manifest_path: Optional[Path] = None,
    staging_dir: Optional[Path] = None,
    max_dataset_bytes: Optional[int] = None,
    max_report_bytes: Optional[int] = None,
    inject_mid_publish_failure: bool = False,
) -> Dict[str, Any]:
    """Validate and safely publish dataset, coverage report, and optional assessment receipt.

    Preserves full compatibility with legacy `publish(dataset, report)` callers while routing
    receipt-backed publications through `publish_collection_artifacts_safely()` with rollback.
    """
    effective_max_dataset = MAX_DATASET_BYTES if max_dataset_bytes is None else int(max_dataset_bytes)
    effective_max_report = MAX_REPORT_BYTES if max_report_bytes is None else int(max_report_bytes)

    staging = staging_dir if staging_dir is not None else (LOCAL / "publish")
    staging.mkdir(parents=True, exist_ok=True)
    target_dataset = dataset_dest if dataset_dest is not None else (ROOT / "data" / f"{scope}.json")
    target_coverage = coverage_dest if coverage_dest is not None else (ROOT / "data" / "finos-coverage.json")

    staged_dataset = staging / target_dataset.name
    staged_report = staging / target_coverage.name
    dataset_text = json.dumps(dataset, separators=(",", ":")) + "\n"
    report_text = json.dumps(report, indent=2) + "\n"
    staged_dataset.write_text(dataset_text, encoding="utf-8")
    staged_report.write_text(report_text, encoding="utf-8")

    for path, limit in [(staged_dataset, effective_max_dataset), (staged_report, effective_max_report)]:
        if path.stat().st_size > limit:
            raise RuntimeError(
                f"Refusing to publish {path.name}: {path.stat().st_size:,} bytes exceeds {limit:,}; staged output stays local"
            )
    errors = validate(staged_dataset)
    if errors:
        raise RuntimeError("; ".join(errors))
    if report.get("repositories_failed"):
        raise RuntimeError("Repository scans failed; inspect local coverage report before publishing")

    if receipt is not None:
        target_receipt = receipt_dest if receipt_dest is not None else (ROOT / "data/receipts" / f"{scope}.receipt.json")
        return publish_collection_artifacts_safely(
            dataset=dataset,
            coverage_report=report,
            receipt=receipt,
            dataset_dest=target_dataset,
            coverage_dest=target_coverage,
            receipt_dest=target_receipt,
            manifest_path=manifest_path,
            max_dataset_bytes=effective_max_dataset,
            max_report_bytes=effective_max_report,
            inject_mid_publish_failure=inject_mid_publish_failure,
        )

    for src, dst in [(staged_dataset, target_dataset), (staged_report, target_coverage)]:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return {
        "published": True,
        "dataset_bytes": staged_dataset.stat().st_size,
        "report_bytes": staged_report.stat().st_size,
    }


def _load_shared_sources_state(state_path: Path) -> Dict[str, Dict[str, Any]]:
    if not state_path.exists():
        return {}
    try:
        payload = json.loads(state_path.read_text(encoding="utf-8"))
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def _save_shared_sources_state(state_path: Path, state: Dict[str, Dict[str, Any]]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = state_path.with_suffix(state_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(state_path)


def _refresh_kev_conditionally(
    shared_cache_dir: Path,
    *,
    conditional_fetcher: Callable[[str, Dict[str, str]], Dict[str, Any]] = fetch_json_conditional,
    freshness_ttl_seconds: int = DEFAULT_FRESHNESS_TTL_SECONDS,
    checked_at: Optional[str] = None,
    force_refresh: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """Fetch CISA KEV conditionally via ETag / Last-Modified (HTTP 304 reuse) without demo fallback."""
    state_path = shared_cache_dir / "shared-sources-state.json"
    prior_state = _load_shared_sources_state(state_path)
    result = refresh_shared_evidence_sources_conditionally(
        source_specs={
            "cisa_kev": {
                "url": KEV_URL,
                "freshness_ttl_seconds": freshness_ttl_seconds,
            }
        },
        conditional_fetcher=conditional_fetcher,
        previous_source_state=prior_state,
        checked_at=checked_at,
        security_freshness_ttl_seconds=freshness_ttl_seconds,
        force_refresh=force_refresh,
    )
    kev_entry = result["sources"]["cisa_kev"]
    raw_payload = kev_entry.get("payload")
    if not isinstance(raw_payload, dict):
        raise RuntimeError("CISA KEV conditional refresh produced an invalid payload.")

    # Normalize raw CISA KEV feed once while preserving original fetched_at on HTTP 304
    if "data" in raw_payload and isinstance(raw_payload.get("data"), dict):
        kev_doc = {
            "fetched_at": str(kev_entry.get("fetched_at") or result["checked_at"]),
            "checked_at": str(kev_entry.get("checked_at") or result["checked_at"]),
            "data": raw_payload["data"],
        }
    else:
        normalized = normalize_kev(raw_payload)
        kev_doc = {
            "fetched_at": str(kev_entry.get("fetched_at") or normalized["fetched_at"]),
            "checked_at": str(kev_entry.get("checked_at") or result["checked_at"]),
            "data": normalized["data"],
        }

    next_state = dict(prior_state)
    next_state["cisa_kev"] = kev_entry
    _save_shared_sources_state(state_path, next_state)
    return kev_doc, kev_entry, result["measurements"]


def _resolve_meta_overlay(
    root_dir: Path,
    collection_cfg: Dict[str, Any],
    *,
    bulk_osv: bool,
) -> Dict[str, Any]:
    cid = str(collection_cfg["collection_id"])
    meta_path = root_dir / "data/meta" / f"{cid}-meta.json"
    if meta_path.exists():
        overlay = json.loads(meta_path.read_text(encoding="utf-8"))
    else:
        org_list = ", ".join(collection_cfg.get("organizations") or [])
        overlay = {
            "scope_type": "public-github-org",
            "scope_name": cid,
            "scope_label": str(collection_cfg.get("label") or cid),
            "stage_posture": str(collection_cfg.get("stage_posture") or "production_governed"),
            "division": f"{org_list} public repositories",
            "division_short": org_list or cid,
            "project_group_mode": "metadata",
            "filter_labels": {"project_group": "Repository topic", "project_reference": "Repository"},
        }

    stage_posture = str(collection_cfg.get("stage_posture") or "production_governed")
    overlay["stage_posture"] = stage_posture
    is_labs = cid == "finos-labs" or stage_posture == "early_stage_experimental"
    vuln_source = (
        "OSV all.zip bulk reconciliation filtered by allowlist + exact-version querybatch, plus CISA KEV and FIRST EPSS"
        if bulk_osv
        else "Inventory-scoped OSV querybatch exact-version matching with persistent caching (no global all.zip), plus conditional CISA KEV and FIRST EPSS"
    )
    overlay["dataset_methodology"] = {
        "summary": (
            "Early-stage / experimental FINOS Labs public non-fork active repository manifests."
            if is_labs
            else "Live FINOS public non-fork active repository manifests, with selected npm v2/v3 runtime lockfile graphs."
        ),
        "vulnerability_source": vuln_source,
        "build_command": f"python3 scripts/refresh_finos.py --collection {cid}" + (" --bulk-osv" if bulk_osv else ""),
        "limitations": [
            "Declared manifest ranges are approximated by the existing parser; only lockfile entries represent resolved versions.",
            "No repository builds are executed. Maven/Gradle inheritance, Yarn/pnpm/Python lockfiles and container contents are not fully resolved.",
            "Unresolved version ranges and unsupported ecosystems remain tracked explicitly and are never labeled clean.",
            "Repository evidence is not proof of deployed versions or patch adoption. Unscanned dependencies are unknown, not clean.",
            "Advisory descriptions are shortened for distribution; non-CVE advisories are preserved in collection evidence.",
        ],
    }
    return overlay


def _load_or_init_status_doc(status_path: Path, checked_at: str) -> Dict[str, Any]:
    if status_path.exists():
        try:
            doc = json.loads(status_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("pipelines"), list):
                return doc
        except Exception:
            pass
    return {
        "schema_version": "1",
        "generated_at": checked_at,
        "checked_at": checked_at,
        "pipelines": [],
    }


def _record_status_update(
    status_path: Optional[Path],
    *,
    collection_id: str,
    attempt: Dict[str, Any],
    validated_candidate: Optional[Dict[str, Any]] = None,
    promote_to_published: bool = False,
    failure_summary: Optional[str] = None,
    failure_code: Optional[str] = None,
    measurements: Optional[Dict[str, Any]] = None,
    checked_at: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if status_path is None:
        return None
    eff_checked = checked_at or now_iso()
    base_doc = _load_or_init_status_doc(status_path, eff_checked)
    updated = update_pipeline_status_document(
        base_doc,
        collection_id=collection_id,
        attempt=attempt,
        validated_candidate=validated_candidate,
        promote_to_published=promote_to_published,
        failure_summary=failure_summary,
        failure_code=failure_code,
        prefer_controlled_failure_message=True,
        measurements=measurements,
        checked_at=eff_checked,
    )
    status_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = status_path.with_suffix(status_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(status_path)
    return updated


def refresh_collection(
    *,
    collection_id: str = SCOPE,
    mode: str = "full",
    reuse_inventory: bool = False,
    reuse_vulnerabilities: bool = False,
    bulk_osv: bool = False,
    force_osv_refresh: bool = False,
    allow_shrink: bool = False,
    output_dir: Optional[Path] = None,
    update_manifest: bool = True,
    emit_status_path: Optional[Path] = None,
    root_dir: Optional[Path] = None,
    local_root: Optional[Path] = None,
    shared_cache_dir: Optional[Path] = None,
    collections_config_path: Optional[Path] = None,
    collector_commit: Optional[str] = None,
    queried_at: Optional[str] = None,
    github_token: Optional[str] = None,
    github_max_repos: int = 0,
    inject_mid_publish_failure: bool = False,
    extract_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    resolve_osv_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    conditional_fetcher: Optional[Callable[[str, Dict[str, str]], Dict[str, Any]]] = None,
    fetch_epss_fn: Optional[Callable[[Sequence[str]], Dict[str, Any]]] = None,
    build_dataset_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run an incremental, versioned collection refresh with inventory-scoped OSV and rollback-safe publication."""
    if mode not in {"full", "inventory", "evidence"}:
        raise ValueError(f"Invalid refresh mode '{mode}'; expected full, inventory, or evidence.")

    started = time.monotonic()
    started_at = queried_at or now_iso()
    eff_root = root_dir if root_dir is not None else ROOT
    eff_local_base = local_root if local_root is not None else (LOCAL if collection_id == SCOPE else (LOCAL.parent / f"{collection_id}-refresh"))
    eff_shared_cache = shared_cache_dir if shared_cache_dir is not None else SHARED_CACHE_DIR
    eff_cfg_path = collections_config_path if collections_config_path is not None else (eff_root / "data/collections/collections.json")

    collection_cfg, full_cfg = resolve_collection_config(collection_id, eff_cfg_path)
    methodology_version = str(full_cfg.get("methodology_version") or "2026.11-incremental-v1")
    cadence_cfg = full_cfg.get("shared_evidence_cadence") or {}
    pub_limits = full_cfg.get("publication_limits") or {}
    ttl_seconds = int(cadence_cfg.get("security_freshness_ttl_seconds") or DEFAULT_FRESHNESS_TTL_SECONDS)
    max_dataset_bytes = int(pub_limits.get("max_dataset_bytes") or MAX_DATASET_BYTES)
    max_report_bytes = int(pub_limits.get("max_report_bytes") or MAX_REPORT_BYTES)
    max_shrink_ratio = float(pub_limits.get("max_allowed_repo_shrink_ratio") or 0.20)
    eff_commit = collector_commit or _detect_git_commit(eff_root) or "unknown"

    eff_local_base.mkdir(parents=True, exist_ok=True)
    eff_shared_cache.mkdir(parents=True, exist_ok=True)
    raw_root = eff_local_base / "raw"
    raw = raw_root / collection_id
    db = eff_local_base / "vulns.db"
    inv_cache_path = eff_local_base / "inventory-cache.json"

    effective_reuse_inventory = reuse_inventory or (mode == "evidence")
    eff_extract = extract_fn or extract_finos_github_org
    eff_resolve_osv = resolve_osv_fn or resolve_inventory
    eff_cond_fetcher = conditional_fetcher or fetch_json_conditional
    eff_fetch_epss = fetch_epss_fn or fetch_epss
    eff_build_dataset = build_dataset_fn or build_dataset

    attempt_meta: Dict[str, Any] = {
        "run_id": f"{collection_id}-{started_at}",
        "trigger": f"cli:{mode}",
        "code_sha": eff_commit,
        "started_at": started_at,
        "ended_at": None,
        "outcome": "running",
    }

    try:
        # 1. Incremental repository inventory scan (skipped in --mode evidence / --reuse-inventory)
        inventory_stats: Dict[str, Any] = {}
        if not effective_reuse_inventory:
            orgs = list(collection_cfg.get("organizations") or [])
            if len(orgs) != 1:
                raise ValueError(f"Collection '{collection_id}' must configure exactly 1 GitHub organization (got {orgs}).")
            scan_limits = collection_cfg.get("scan_limits") or {}
            inventory_stats = eff_extract(
                scope=collection_id,
                db_path=eff_local_base / "empty.db",
                raw_root=raw_root,
                github_org=str(orgs[0]),
                github_token=github_token,
                github_api_base="https://api.github.com",
                include_archived=bool(collection_cfg.get("include_archived", False)),
                max_repos=max(0, int(github_max_repos or 0)),
                parallelism=max(1, int(scan_limits.get("github_parallelism") or 12)),
                timeout_seconds=25,
                max_manifests_per_repo=max(1, int(scan_limits.get("max_manifests_per_repo") or 32)),
                include_forks=bool(collection_cfg.get("include_forks", False)),
                excluded_repositories=list(collection_cfg.get("excluded_repositories") or []),
                inventory_cache_path=inv_cache_path,
                max_lockfiles_per_repo=max(0, int(scan_limits.get("max_lockfiles_per_repo") or 4)),
                max_allowed_repo_shrink_ratio=max_shrink_ratio,
                allow_shrink=allow_shrink,
            )

        coverage_file = raw / "coverage.json"
        if not coverage_file.exists():
            raise RuntimeError(
                f"Local inventory coverage not found at {coverage_file}; run without --reuse-inventory / --mode evidence first."
            )
        coverage = json.loads(coverage_file.read_text(encoding="utf-8"))
        if any(row.get("status") == "failed" for row in coverage):
            raise RuntimeError("Repository scan failures; refusing to replace the published snapshot")

        inv_delta_path = raw / "inventory-delta.json"
        inv_delta = json.loads(inv_delta_path.read_text(encoding="utf-8")) if inv_delta_path.exists() else {}

        if mode == "inventory":
            ended_at = queried_at or now_iso()
            summary = {
                "collection_id": collection_id,
                "mode": "inventory",
                "repositories": len(coverage),
                "repositories_failed": sum(r.get("status") == "failed" for r in coverage),
                "inventory_cache": inv_delta,
                "duration_seconds": round(time.monotonic() - started, 4),
            }
            attempt_meta["ended_at"] = ended_at
            attempt_meta["outcome"] = "succeeded"
            _record_status_update(
                emit_status_path,
                collection_id=collection_id,
                attempt=attempt_meta,
                measurements=summary,
                checked_at=ended_at,
            )
            return summary

        projects = [Project(**row) for row in read_rows(raw / "01-consumer-projects.csv")]
        edges = [
            DepEdge(
                consumer_id=row["consumer_id"],
                library_id=row["library_id"],
                direct=None if str(row.get("direct", "")).strip().lower() in {"", "none", "unknown"} else int(row["direct"]),
                qualifier=row["qualifier"],
                parent_id=row.get("parent_id", ""),
            )
            for row in read_rows(raw / "02-dep-edges.csv")
        ]

        # 2. Vulnerability evidence resolution (inventory-scoped by default — ZERO global all.zip!)
        osv_zip_meta: Optional[Dict[str, Any]] = None
        if bulk_osv:
            if not reuse_vulnerabilities:
                run("fetch_osv_source.py")
                osv_zip_meta = json.loads((eff_root / "data/local/osv/all.zip.meta.json").read_text(encoding="utf-8"))
                if max(osv_zip_meta.get("fetched_at", ""), osv_zip_meta.get("checked_at", ""))[:10] != now_iso()[:10]:
                    raise RuntimeError("OSV freshness check failed; refusing stale fallback")
                run("build_package_allowlist.py", "--scope", collection_id, "--raw-root", raw_root)
                run(
                    "ingest_vulns.py",
                    "--source-zip",
                    eff_root / "data/local/osv/all.zip",
                    "--source-dir",
                    eff_local_base / "osv-empty",
                    "--db",
                    db,
                    "--package-allowlist-file",
                    eff_root / f"data/local/allowlists/{collection_id}-packages.txt",
                )
            else:
                ingest_meta = json.loads(db.with_suffix(".db.meta.json").read_text(encoding="utf-8"))
                fingerprint = ingest_meta["fingerprint"]
                if file_sha256(eff_root / "data/local/osv/all.zip") != fingerprint["source_zip_sha256"]:
                    raise RuntimeError("Local OSV archive changed; rerun without --reuse-vulnerabilities")
                allowlist = eff_root / f"data/local/allowlists/{collection_id}-packages.txt"
                expected_keys = set()
                for line in allowlist.read_text(encoding="utf-8").splitlines():
                    if not line or line.startswith("#"):
                        continue
                    ns, meta, proj = parse_package_id(line)
                    if ns and proj:
                        expected_keys.add((ns, meta, proj))
                if read_dep_edges(raw / "02-dep-edges.csv") != expected_keys or file_sha256(allowlist) != fingerprint["package_allowlist_sha256"]:
                    raise RuntimeError("Inventory packages changed; rerun without --reuse-vulnerabilities")
                osv_zip_meta = json.loads((eff_root / "data/local/osv/all.zip.meta.json").read_text(encoding="utf-8"))
            exact_version_stats = eff_resolve_osv(
                db,
                edges,
                eff_local_base,
                cache_path=eff_shared_cache / "osv-cache.json",
                freshness_ttl_seconds=ttl_seconds,
                queried_at=queried_at,
                force_refresh=force_osv_refresh,
                write_db_meta=False,
            )
            ingest_meta = json.loads(db.with_suffix(".db.meta.json").read_text(encoding="utf-8"))
        else:
            # Routine inventory-scoped path: zero all.zip download, shared cross-collection OSV cache
            exact_version_stats = eff_resolve_osv(
                db,
                edges,
                eff_local_base,
                cache_path=eff_shared_cache / "osv-cache.json",
                freshness_ttl_seconds=ttl_seconds,
                queried_at=queried_at,
                force_refresh=force_osv_refresh and not reuse_vulnerabilities,
                write_db_meta=True,
            )
            ingest_meta = json.loads(db.with_suffix(".db.meta.json").read_text(encoding="utf-8"))

        write_scope_extract(collection_id, projects, edges, db, raw_root)
        cves = sorted({row["cve_id"] for row in read_rows(raw / "06-cve-edges.csv") if row.get("cve_id")})

        # 3. Shared conditional KEV + observed-CVE EPSS (fail closed, zero demo fallback)
        external = eff_local_base / "external"
        external.mkdir(parents=True, exist_ok=True)
        print(f"Refreshing KEV (conditional) and EPSS for {len(cves)} observed CVEs", flush=True)
        kev, kev_source_meta, kev_measurements = _refresh_kev_conditionally(
            eff_shared_cache,
            conditional_fetcher=eff_cond_fetcher,
            freshness_ttl_seconds=ttl_seconds,
            checked_at=queried_at,
        )
        epss = eff_fetch_epss(cves) if cves else {"fetched_at": queried_at or now_iso(), "data": {}}
        kev_bytes = json.dumps(kev, sort_keys=True).encode("utf-8")
        epss_bytes = json.dumps(epss, sort_keys=True).encode("utf-8")
        (external / "kev.json").write_bytes(kev_bytes)
        (external / "epss.json").write_bytes(epss_bytes)

        # 4. Build and compact collection dataset (never reading stale all.zip in inventory-scoped mode)
        overlay = _resolve_meta_overlay(eff_root, collection_cfg, bulk_osv=bulk_osv)
        if not effective_reuse_inventory:
            (eff_local_base / "depsdev.json").unlink(missing_ok=True)
        dataset = eff_build_dataset(
            collection_id,
            raw_root,
            external,
            eff_local_base / "build",
            db,
            depsdev_cache_path=eff_local_base / "depsdev.json",
            cve_metadata_cache_path=eff_local_base / "cve-metadata.json",
            osv_source_zip=(eff_root / "data/local/osv/all.zip") if bulk_osv else (eff_local_base / "osv-none.zip"),
            osv_source_dir=eff_local_base / "osv-empty",
            enrich_cve_metadata_online=False,
            meta_overlay=overlay,
        )

        extracted_times = [str(r.get("extracted_at") or r.get("scanned_at") or started_at) for r in coverage]
        checked_times = [str(r.get("checked_at") or r.get("scanned_at") or started_at) for r in coverage]
        inventory_started_at = min(extracted_times) if extracted_times else started_at
        inventory_completed_at = max(extracted_times) if extracted_times else started_at
        inventory_checked_at = max(checked_times) if checked_times else started_at
        osv_snapshot_sha = str(
            exact_version_stats.get("osv_snapshot_sha256")
            or ingest_meta.get("osv_snapshot_sha256")
            or _sha256_json(exact_version_stats)
        )
        osv_snapshot_id = str(exact_version_stats.get("osv_snapshot_id") or f"osv-query-{osv_snapshot_sha[:12]}")
        kev_sha = str(kev_source_meta.get("sha256") or _sha256_bytes(kev_bytes))
        epss_sha = _sha256_bytes(epss_bytes)
        inventory_digest = _sha256_json(
            {
                "collection_id": collection_id,
                "projects": [p.__dict__ for p in projects],
                "edges": sorted(
                    (e.consumer_id, canonical_library_id(e.library_id) or e.library_id, e.direct, e.qualifier, e.parent_id)
                    for e in edges
                ),
            }
        )
        inventory_snapshot_id = f"inv-{inventory_digest[:12]}"

        sources_summary: Dict[str, Any] = {
            "osv_mode": "bulk-reconciliation" if bulk_osv else "inventory-scoped",
            "osv_exact_versions": exact_version_stats,
            "osv_ingested_at": ingest_meta.get("updated_at"),
            "osv_snapshot_id": osv_snapshot_id,
            "osv_snapshot_sha256": osv_snapshot_sha,
            "kev_fetched_at": kev.get("fetched_at"),
            "kev_checked_at": kev.get("checked_at"),
            "kev_sha256": kev_sha,
            "epss_fetched_at": epss.get("fetched_at"),
            "epss_sha256": epss_sha,
        }
        if bulk_osv and osv_zip_meta is not None:
            sources_summary["osv_sha256"] = ingest_meta.get("fingerprint", {}).get("source_zip_sha256")
            sources_summary["osv"] = osv_zip_meta

        report: Dict[str, Any] = {
            "collection_id": collection_id,
            "mode": mode,
            "generated_at": queried_at or now_iso(),
            "inventory_snapshot_id": inventory_snapshot_id,
            "inventory_started_at": inventory_started_at,
            "inventory_completed_at": inventory_completed_at,
            "inventory_checked_at": inventory_checked_at,
            "repositories": len(coverage),
            "repositories_with_dependencies": sum(bool(r.get("dependency_edges")) for r in coverage),
            "repositories_failed": sum(r.get("status") == "failed" for r in coverage),
            "status_counts": dict(Counter(r.get("status", "unknown") for r in coverage)),
            "dependency_edges": len(edges),
            "resolved_lockfiles": sum(len(r.get("lockfiles", [])) for r in coverage),
            "distinct_package_versions": len({e.library_id for e in edges}),
            "runtime_transitive_edges": sum(e.direct == 0 and e.qualifier == "runtime" for e in edges),
            "vulnerable_library_versions": len(dataset["libraries"]),
            "unique_cves": len({c["cve_id"] for lib in dataset["libraries"] for c in lib["cves"]}),
            "unresolved_range_versions": len(exact_version_stats.get("unresolved_range_versions") or []),
            "unsupported_ecosystem_versions": len(exact_version_stats.get("unsupported_ecosystem_versions") or []),
            "non_cve_advisories": int(exact_version_stats.get("non_cve_advisory_count") or 0),
            "inventory_cache": inv_delta,
            "sources": sources_summary,
            "repository_details": coverage,
        }

        osv_observed_at = str(exact_version_stats.get("evidence_observed_at") or exact_version_stats["queried_at"])
        dataset["meta"]["collection_id"] = collection_id
        dataset["meta"]["stage_posture"] = str(collection_cfg.get("stage_posture") or "production_governed")
        dataset["meta"]["extracted_at"] = report["inventory_completed_at"]
        dataset["meta"]["checked_at"] = str(exact_version_stats["queried_at"])
        dataset["meta"]["inventory_snapshot_id"] = inventory_snapshot_id
        dataset["meta"]["inventory_scanned_at"] = report["inventory_completed_at"]
        dataset["meta"]["coverage"] = {
            k: v
            for k, v in report.items()
            if k not in ("repository_details", "sources", "generated_at", "mode", "inventory_checked_at", "inventory_cache")
        }
        dataset["meta"]["vulnerabilities_queried_at"] = osv_observed_at
        dataset["meta"]["vulnerabilities_fetched_at"] = (
            osv_zip_meta.get("fetched_at") if (bulk_osv and osv_zip_meta) else osv_observed_at
        )
        dataset["meta"]["osv_snapshot_id"] = osv_snapshot_id
        dataset["meta"]["osv_mode"] = "bulk-reconciliation" if bulk_osv else "inventory-scoped"

        compacted = compact_dataset(dataset, edges)

        # Resolve publication destinations (repo output_paths OR isolated --output-dir bundle)
        out_paths = collection_cfg.get("output_paths") or {}
        if output_dir is not None:
            dataset_dest = output_dir / Path(str(out_paths.get("dataset") or f"{collection_id}.json")).name
            coverage_dest = output_dir / Path(str(out_paths.get("coverage_report") or f"{collection_id}-coverage.json")).name
            receipt_dest = output_dir / "receipts" / Path(str(out_paths.get("receipt") or f"{collection_id}.receipt.json")).name
            manifest_path: Optional[Path] = None
        else:
            dataset_dest = eff_root / str(out_paths.get("dataset") or f"data/{collection_id}.json")
            coverage_dest = eff_root / str(out_paths.get("coverage_report") or f"data/{collection_id}-coverage.json")
            receipt_dest = eff_root / str(out_paths.get("receipt") or f"data/receipts/{collection_id}.receipt.json")
            manifest_path = (eff_root / "tool/manifest.json") if update_manifest else None

        previous_content_sha: Optional[str] = None
        if receipt_dest.exists():
            try:
                prev_rec = json.loads(receipt_dest.read_text(encoding="utf-8"))
                previous_content_sha = str(prev_rec.get("content_sha256") or "") or None
            except Exception:
                previous_content_sha = None
        elif dataset_dest.exists():
            try:
                prev_ds = json.loads(dataset_dest.read_text(encoding="utf-8"))
                previous_content_sha = compute_canonical_assessment_sha256(prev_ds)
            except Exception:
                previous_content_sha = None

        dataset_bytes = (json.dumps(compacted, separators=(",", ":")) + "\n").encode("utf-8")
        report_bytes = (json.dumps(report, indent=2) + "\n").encode("utf-8")

        receipt_sources = [
            {
                "name": "github_inventory",
                "version": inventory_snapshot_id,
                "observed_at": inventory_completed_at,
                "retrieved_at": inventory_completed_at,
                "checked_at": inventory_checked_at,
                "sha256": inventory_digest,
            },
            {
                "name": "osv_query_snapshot" if not bulk_osv else "osv_bulk_reconciliation",
                "version": osv_snapshot_id,
                "observed_at": osv_observed_at,
                "retrieved_at": osv_observed_at,
                "checked_at": str(exact_version_stats["queried_at"]),
                "sha256": osv_snapshot_sha,
            },
            {
                "name": "cisa_kev",
                "version": str(kev_source_meta.get("version") or kev_sha[:12]),
                "observed_at": str(kev.get("fetched_at") or started_at),
                "retrieved_at": str(kev.get("fetched_at") or started_at),
                "checked_at": str(kev.get("checked_at") or started_at),
                "sha256": kev_sha,
            },
            {
                "name": "first_epss",
                "version": f"epss-{epss_sha[:12]}",
                "observed_at": str(epss.get("fetched_at") or started_at),
                "retrieved_at": str(epss.get("fetched_at") or started_at),
                "checked_at": str(epss.get("fetched_at") or started_at),
                "sha256": epss_sha,
            },
        ]

        receipt = build_assessment_receipt(
            collection_id=collection_id,
            dataset=compacted,
            inventory_snapshot_id=inventory_snapshot_id,
            evidence_snapshot_ids={
                "osv": osv_snapshot_id,
                "kev": f"kev-{kev_sha[:12]}",
                "epss": f"epss-{epss_sha[:12]}",
            },
            sources=receipt_sources,
            artifacts=[
                {"path": str(dataset_dest.name), "sha256": _sha256_bytes(dataset_bytes)},
                {"path": str(coverage_dest.name), "sha256": _sha256_bytes(report_bytes)},
            ],
            collector_commit=eff_commit,
            methodology_version=methodology_version,
            generated_at=queried_at or now_iso(),
            inventory_date=inventory_completed_at[:10].replace("-", ""),
        )
        validate_assessment_receipt(receipt, compacted, require_complete_provenance=True)

        content_changed = previous_content_sha != receipt["content_sha256"]

        pub_res = publish(
            compacted,
            report,
            scope=collection_id,
            dataset_dest=dataset_dest,
            coverage_dest=coverage_dest,
            receipt=receipt,
            receipt_dest=receipt_dest,
            manifest_path=manifest_path,
            staging_dir=eff_local_base / "publish",
            max_dataset_bytes=max_dataset_bytes,
            max_report_bytes=max_report_bytes,
            inject_mid_publish_failure=inject_mid_publish_failure,
        )

        # Keep collection metadata crisp inside tool/manifest.json when publishing to repo
        if manifest_path is not None and manifest_path.exists():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            rel_url = f"../data/{dataset_dest.name}"
            entry = next((e for e in (manifest.get("datasets") or []) if e.get("url") == rel_url), None)
            if entry is not None:
                entry.update(
                    {
                        "source_type": str(collection_cfg.get("dataset_type") or "public-github-manifests-and-lockfiles"),
                        "description": (
                            "Early-stage / experimental public FINOS Labs repository declarations."
                            if collection_id == "finos-labs"
                            else "Current public FINOS repository declarations with selected resolved npm runtime dependency graphs."
                        ),
                        "coverage": (
                            f"{report['repositories']} repositories; {report['repositories_with_dependencies']} with dependencies; "
                            f"{report['resolved_lockfiles']} resolved lockfiles. Scanned {report['inventory_completed_at'][:10]}."
                        ),
                        "limitations": (
                            "Partial repository evidence, not deployed inventory. Scan limits, unresolved ranges, and unsupported "
                            "formats are listed in the coverage report; curated demos remain separate."
                        ),
                        "snapshot_id": receipt["snapshot_id"],
                        "content_sha256": receipt["content_sha256"],
                    }
                )
                manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        ended_at = queried_at or now_iso()
        measurements = {
            "duration_seconds": round(time.monotonic() - started, 4),
            "osv_mode": "bulk-reconciliation" if bulk_osv else "inventory-scoped",
            "osv_batch_requests": int(exact_version_stats.get("querybatch_requests") or 0),
            "osv_detail_requests": int(exact_version_stats.get("detail_requests") or 0),
            "osv_query_cache_hits": int(exact_version_stats.get("query_cache_hits") or 0),
            "osv_negative_cache_hits": int(exact_version_stats.get("negative_cache_hits") or 0),
            "osv_detail_cache_hits": int(exact_version_stats.get("detail_cache_hits") or 0),
            "repo_commit_cache_hits": int(inv_delta.get("commit_cache_hits") or 0),
            "repo_manifest_tree_cache_hits": int(inv_delta.get("manifest_tree_cache_hits") or 0),
            "repo_extracted_fresh": int(inv_delta.get("extracted_fresh") or 0),
            "kev_http_requests": int(kev_measurements.get("http_requests") or 0),
            "kev_not_modified_hits": int(kev_measurements.get("not_modified_hits") or 0),
            "dataset_bytes": len(dataset_bytes),
            "report_bytes": len(report_bytes),
        }

        attempt_meta["ended_at"] = ended_at
        attempt_meta["outcome"] = "succeeded" if content_changed else "unchanged"
        _record_status_update(
            emit_status_path,
            collection_id=collection_id,
            attempt=attempt_meta,
            validated_candidate={
                "snapshot_id": receipt["snapshot_id"],
                "content_sha256": receipt["content_sha256"],
                "generated_at": receipt["generated_at"],
                "receipt_path": str(receipt_dest),
            },
            promote_to_published=(output_dir is None),
            measurements=measurements,
            checked_at=ended_at,
        )

        return {
            **{k: v for k, v in report.items() if k not in ("repository_details", "sources")},
            "snapshot_id": receipt["snapshot_id"],
            "content_sha256": receipt["content_sha256"],
            "content_changed": content_changed,
            "published": bool(pub_res.get("published")),
            "receipt_path": str(receipt_dest),
            "measurements": measurements,
        }
    except Exception as exc:
        ended_at = queried_at or now_iso()
        attempt_meta["ended_at"] = ended_at
        attempt_meta["outcome"] = "failed"
        _record_status_update(
            emit_status_path,
            collection_id=collection_id,
            attempt=attempt_meta,
            failure_summary=str(exc),
            checked_at=ended_at,
        )
        raise


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--collection",
        default=SCOPE,
        help="Configured collection ID from data/collections/collections.json (e.g. finos-github-org or finos-labs)",
    )
    parser.add_argument(
        "--mode",
        choices=["full", "inventory", "evidence"],
        default="full",
        help="Refresh mode: full (inventory+evidence), inventory (repos only), or evidence (reassess pinned inventory)",
    )
    parser.add_argument("--reuse-inventory", action="store_true", help="Resume from local scan evidence; retains original scan timestamps")
    parser.add_argument("--reuse-vulnerabilities", action="store_true", help="Resume from local OSV DB (manual recovery only)")
    parser.add_argument("--bulk-osv", action="store_true", help="Optional offline/reconciliation mode using global OSV all.zip")
    parser.add_argument("--force-osv-refresh", action="store_true", help="Bypass fresh OSV query/detail cache TTL")
    parser.add_argument("--allow-shrink", action="store_true", help="Permit repository shrink above collection threshold")
    parser.add_argument("--output-dir", type=Path, default=None, help="Optional bundle output directory (leaves tracked data/ untouched)")
    parser.add_argument("--no-update-manifest", action="store_true", help="Skip updating tool/manifest.json")
    parser.add_argument("--emit-status", type=Path, default=None, help="Optional pipeline-status.json path to update on success/unchanged/failure")
    parser.add_argument("--shared-cache-dir", type=Path, default=None, help="Optional shared cross-collection evidence cache directory")
    parser.add_argument("--collector-commit", default="", help="Optional explicit Git commit SHA for receipt provenance")
    parser.add_argument("--github-max-repos", type=int, default=0, help="Optional repo limit for bounded runs (0 = all)")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    summary = refresh_collection(
        collection_id=args.collection,
        mode=args.mode,
        reuse_inventory=bool(args.reuse_inventory),
        reuse_vulnerabilities=bool(args.reuse_vulnerabilities),
        bulk_osv=bool(args.bulk_osv),
        force_osv_refresh=bool(args.force_osv_refresh),
        allow_shrink=bool(args.allow_shrink),
        output_dir=args.output_dir,
        update_manifest=not bool(args.no_update_manifest),
        emit_status_path=args.emit_status,
        shared_cache_dir=args.shared_cache_dir,
        collector_commit=str(args.collector_commit or "").strip() or None,
        github_max_repos=max(0, int(args.github_max_repos or 0)),
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
