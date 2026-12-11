from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path

import pytest

import extract_org as extract
import refresh_finos as refresh
import resolve_osv_inventory as osv
from extract_org import DepEdge
from incremental_refresh_pipeline import validate_assessment_receipt
from ingest_vulns import ensure_schema, ingest_records, iter_osv_records


def _sample_advisory(
    osv_id: str,
    cve_id: str | None,
    ecosystem: str,
    pkg_name: str,
    versions: list[str],
    *,
    modified: str = "2026-12-01T00:00:00Z",
    withdrawn: str | None = None,
    cvss: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
) -> dict:
    rec = {
        "id": osv_id,
        "aliases": [cve_id] if cve_id else [],
        "summary": f"Test advisory {osv_id}",
        "details": f"Detailed notes for {osv_id}",
        "published": "2026-11-01T00:00:00Z",
        "modified": modified,
        "severity": [{"type": "CVSS_V3", "score": cvss}],
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": pkg_name},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                "versions": versions,
            }
        ],
    }
    if withdrawn:
        rec["withdrawn"] = withdrawn
    return rec


def test_resolve_inventory_cold_start_without_all_zip_and_warm_cache_reuse(tmp_path, monkeypatch):
    db = tmp_path / "cold_vulns.db"
    assert not db.exists()
    cache_path = tmp_path / "shared" / "osv-cache.json"

    adv = _sample_advisory("GHSA-cold-0001", "CVE-2026-41001", "npm", "lodash", ["4.17.20"])
    calls = {"batch": 0, "detail": 0}

    def fake_request(url, payload=None):
        if url.endswith("/querybatch"):
            calls["batch"] += 1
            out = []
            for q in payload["queries"]:
                if q["package"]["name"] == "lodash" and q["version"] == "4.17.20":
                    out.append({"vulns": [{"id": "GHSA-cold-0001", "modified": adv["modified"]}]})
                else:
                    out.append({})
            return {"results": out}
        if url.endswith("/vulns/GHSA-cold-0001"):
            calls["detail"] += 1
            return adv
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(osv, "request_json", fake_request)
    edges = [
        DepEdge("repo-a", "pkg:npm/lodash@4.17.20", 1, "runtime"),
        DepEdge("repo-a", "pkg:npm/clean-pkg@1.0.0", 1, "runtime"),
    ]

    cold_stats = osv.resolve_inventory(
        db,
        edges,
        tmp_path / "local",
        cache_path=cache_path,
        queried_at="2026-12-09T10:00:00Z",
    )
    assert cold_stats["mode"] == "inventory-scoped"
    assert cold_stats["querybatch_requests"] == 1
    assert cold_stats["detail_requests"] == 1
    assert cold_stats["query_cache_hits"] == 0
    assert calls == {"batch": 1, "detail": 1}
    assert db.exists()
    db_meta = json.loads(db.with_suffix(".db.meta.json").read_text(encoding="utf-8"))
    assert db_meta["mode"] == "inventory-scoped"
    assert db_meta["osv_snapshot_id"] == cold_stats["osv_snapshot_id"]
    with sqlite3.connect(db) as conn:
        rows = conn.execute("SELECT cve_id, namespace, proj, release FROM vuln_version_edges").fetchall()
        assert rows == [("CVE-2026-41001", "npm", "lodash", "4.17.20")]

    # Warm run 1 hour later reuses both positive + negative query cache and advisory detail cache
    warm_stats = osv.resolve_inventory(
        db,
        edges,
        tmp_path / "local",
        cache_path=cache_path,
        queried_at="2026-12-09T11:00:00Z",
        freshness_ttl_seconds=86400,
    )
    assert warm_stats["querybatch_requests"] == 0
    assert warm_stats["detail_requests"] == 0
    assert warm_stats["query_cache_hits"] == 2
    assert warm_stats["negative_cache_hits"] == 1
    assert warm_stats["detail_cache_hits"] == 1
    assert calls == {"batch": 1, "detail": 1}


def test_resolve_inventory_omitted_queried_at_uses_live_clock_and_expires_negative_cache(tmp_path, monkeypatch):
    db = tmp_path / "vulns.db"
    cache_path = tmp_path / "osv-cache.json"
    clock = {"now": "2026-12-01T00:00:00Z"}
    disclosed = {"active": False}
    adv = _sample_advisory("GHSA-new-0002", "CVE-2026-42002", "npm", "watch-pkg", ["1.0.0"])

    monkeypatch.setattr(osv, "now_iso", lambda: clock["now"])

    def fake_request(url, payload=None):
        if url.endswith("/querybatch"):
            if disclosed["active"]:
                return {"results": [{"vulns": [{"id": "GHSA-new-0002", "modified": adv["modified"]}]}]}
            return {"results": [{}]}
        if url.endswith("/vulns/GHSA-new-0002"):
            return adv
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(osv, "request_json", fake_request)
    edges = [DepEdge("repo-a", "pkg:npm/watch-pkg@1.0.0", 1, "runtime")]

    # Day 1: clean (negative cache entry written using live clock)
    s1 = osv.resolve_inventory(db, edges, tmp_path, cache_path=cache_path, freshness_ttl_seconds=86400)
    assert s1["queried_at"] == "2026-12-01T00:00:00Z"
    assert s1["matched_advisories"] == 0

    # Day 2 (+25h) with omitted queried_at: negative cache expires and catches newly disclosed CVE
    clock["now"] = "2026-12-02T01:00:00Z"
    disclosed["active"] = True
    s2 = osv.resolve_inventory(db, edges, tmp_path, cache_path=cache_path, freshness_ttl_seconds=86400)
    assert s2["queried_at"] == "2026-12-02T01:00:00Z"
    assert s2["negative_cache_expired"] == 1
    assert s2["querybatch_requests"] == 1
    assert s2["matched_advisories"] == 1
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT cve_id FROM vuln_version_edges").fetchall() == [("CVE-2026-42002",)]


def test_resolve_inventory_changed_advisory_modified_refetches_and_withdrawn_clears_db(tmp_path, monkeypatch):
    db = tmp_path / "vulns.db"
    cache_path = tmp_path / "osv-cache.json"
    phase = {"step": 1}
    detail_fetches = []

    adv_v1 = _sample_advisory("GHSA-wd-0001", "CVE-2026-43001", "npm", "pkg-a", ["1.0.0"], modified="2026-12-01T00:00:00Z")
    adv_v2_withdrawn = _sample_advisory(
        "GHSA-wd-0001",
        "CVE-2026-43001",
        "npm",
        "pkg-a",
        ["1.0.0"],
        modified="2026-12-03T00:00:00Z",
        withdrawn="2026-12-03T00:00:00Z",
    )

    def fake_request(url, payload=None):
        if url.endswith("/querybatch"):
            mod = adv_v1["modified"] if phase["step"] == 1 else adv_v2_withdrawn["modified"]
            return {"results": [{"vulns": [{"id": "GHSA-wd-0001", "modified": mod}]}]}
        if url.endswith("/vulns/GHSA-wd-0001"):
            detail_fetches.append(phase["step"])
            return adv_v1 if phase["step"] == 1 else adv_v2_withdrawn
        raise AssertionError(url)

    monkeypatch.setattr(osv, "request_json", fake_request)
    edges = [DepEdge("repo-a", "pkg:npm/pkg-a@1.0.0", 1, "runtime")]

    osv.resolve_inventory(db, edges, tmp_path, cache_path=cache_path, queried_at="2026-12-01T00:00:00Z")
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT cve_id FROM vuln_version_edges").fetchall() == [("CVE-2026-43001",)]

    phase["step"] = 2
    s2 = osv.resolve_inventory(db, edges, tmp_path, cache_path=cache_path, queried_at="2026-12-03T00:00:00Z")
    assert detail_fetches == [1, 2]
    assert s2["withdrawn_advisories_filtered"] == ["GHSA-wd-0001"]
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT cve_id FROM vuln_version_edges").fetchall() == []


def test_resolve_inventory_later_page_error_fails_closed_preserving_prior_db_and_cache(tmp_path, monkeypatch):
    db = tmp_path / "vulns.db"
    cache_path = tmp_path / "osv-cache.json"
    adv = _sample_advisory("GHSA-ok-0001", "CVE-2026-44001", "npm", "pkg-ok", ["1.0.0"])

    def ok_request(url, payload=None):
        if url.endswith("/querybatch"):
            return {"results": [{"vulns": [{"id": "GHSA-ok-0001", "modified": adv["modified"]}]}]}
        return adv

    monkeypatch.setattr(osv, "request_json", ok_request)
    edges = [DepEdge("repo-a", "pkg:npm/pkg-ok@1.0.0", 1, "runtime")]
    osv.resolve_inventory(db, edges, tmp_path, cache_path=cache_path, queried_at="2026-12-01T00:00:00Z")
    prior_cache_bytes = cache_path.read_bytes()

    # Now fail on page 2 of a paginated querybatch
    page_calls = {"n": 0}

    def broken_page2(url, payload=None):
        page_calls["n"] += 1
        if page_calls["n"] == 1:
            return {"results": [{"vulns": [{"id": "GHSA-ok-0001", "modified": adv["modified"]}], "next_page_token": "tok2"}]}
        raise RuntimeError("OSV page 2 upstream 503")

    monkeypatch.setattr(osv, "request_json", broken_page2)
    with pytest.raises(RuntimeError, match="page 2"):
        osv.resolve_inventory(db, edges, tmp_path, cache_path=cache_path, queried_at="2026-12-05T00:00:00Z")

    # Neither cache file nor SQLite DB was corrupted by the failed later-page response
    assert cache_path.read_bytes() == prior_cache_bytes
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT cve_id FROM vuln_version_edges").fetchall() == [("CVE-2026-44001",)]

    # Guard against runaway pagination loop
    monkeypatch.setattr(osv, "request_json", lambda url, payload=None: {"results": [{"vulns": [], "next_page_token": "loop"}]})
    with pytest.raises(ValueError, match="maximum page limit"):
        osv.query_versions_with_metadata([("pkg:npm/pkg-ok@1.0.0", {"package": {"ecosystem": "npm", "name": "pkg-ok"}, "version": "1.0.0"})])


@pytest.mark.parametrize(
    ("lid", "expected_category"),
    [
        ("", "unsupported_ecosystem"),
        ("pkg:cargo/serde@1.0.0", "unsupported_ecosystem"),
        ("pkg:golang/github.com/foo/bar@1.2.3", "unsupported_ecosystem"),
        ("pkg:npm/express@^4.18.0", "unresolved_range"),
        ("pkg:npm/express@1.2.x", "unresolved_range"),
        ("pkg:maven/org.springframework/spring-web@${spring.version}", "unresolved_range"),
        ("pkg:pypi/requests@unspecified", "unresolved_range"),
        ("pkg:npm/lodash@4.17.20", "exact"),
        ("pkg:maven/io.netty/netty-codec-http2@4.1.94.Final", "exact"),
        ("pkg:pypi/PyYAML@6.0.1", "exact"),
    ],
)
def test_classify_library_id_for_osv_boundary_matrix(lid, expected_category):
    cat, _, query = osv.classify_library_id_for_osv(lid)
    assert cat == expected_category
    assert (query is not None) == (expected_category == "exact")


def test_resolve_inventory_preserves_non_cve_advisories_and_tracks_unresolved_and_unsupported(tmp_path, monkeypatch):
    db = tmp_path / "vulns.db"
    non_cve_adv = _sample_advisory("GHSA-nocve-9999", None, "npm", "subtle-lib", ["1.0.0"])

    def fake_request(url, payload=None):
        if url.endswith("/querybatch"):
            assert len(payload["queries"]) == 1
            return {"results": [{"vulns": [{"id": "GHSA-nocve-9999", "modified": non_cve_adv["modified"]}]}]}
        if url.endswith("/vulns/GHSA-nocve-9999"):
            return non_cve_adv
        raise AssertionError(url)

    monkeypatch.setattr(osv, "request_json", fake_request)
    edges = [
        DepEdge("repo-a", "pkg:npm/subtle-lib@1.0.0", 1, "runtime"),
        DepEdge("repo-a", "pkg:npm/range-lib@^2.0.0", 1, "runtime"),
        DepEdge("repo-a", "pkg:cargo/tokio@1.38.0", 1, "runtime"),
    ]
    stats = osv.resolve_inventory(db, edges, tmp_path, queried_at="2026-12-09T12:00:00Z")
    assert stats["queried_package_versions"] == 1
    assert stats["non_cve_advisory_count"] == 1
    assert len(stats["unresolved_range_versions"]) == 1
    assert len(stats["unsupported_ecosystem_versions"]) == 1

    saved = json.loads((tmp_path / "osv-exact-versions.json").read_text(encoding="utf-8"))
    assert saved["non_cve_advisories"][0]["advisory_id"] == "GHSA-nocve-9999"
    assert saved["non_cve_advisories"][0]["library_ids"] == ["pkg:npm/subtle-lib@1.0.0"]


def test_resolve_inventory_shared_cache_across_finos_and_finos_labs_queries_shared_package_once(tmp_path, monkeypatch):
    shared_cache = tmp_path / "shared" / "osv-cache.json"
    queried_packages: list[tuple[str, str]] = []
    adv_shared = _sample_advisory("GHSA-shared-0001", "CVE-2026-45001", "npm", "shared-lib", ["1.0.0"])

    def fake_request(url, payload=None):
        if url.endswith("/querybatch"):
            out = []
            for q in payload["queries"]:
                queried_packages.append((q["package"]["name"], q["version"]))
                if q["package"]["name"] == "shared-lib":
                    out.append({"vulns": [{"id": "GHSA-shared-0001", "modified": adv_shared["modified"]}]})
                else:
                    out.append({})
            return {"results": out}
        if url.endswith("/vulns/GHSA-shared-0001"):
            return adv_shared
        raise AssertionError(url)

    monkeypatch.setattr(osv, "request_json", fake_request)

    db_finos = tmp_path / "finos" / "vulns.db"
    db_labs = tmp_path / "labs" / "vulns.db"
    s_finos = osv.resolve_inventory(
        db_finos,
        [DepEdge("finos/r1", "pkg:npm/shared-lib@1.0.0", 1, "runtime"), DepEdge("finos/r1", "pkg:npm/finos-only@2.0.0", 1, "runtime")],
        tmp_path / "finos",
        cache_path=shared_cache,
        queried_at="2026-12-09T12:00:00Z",
    )
    s_labs = osv.resolve_inventory(
        db_labs,
        [DepEdge("finos-labs/l1", "pkg:npm/shared-lib@1.0.0", 1, "runtime"), DepEdge("finos-labs/l1", "pkg:npm/labs-only@3.0.0", 1, "runtime")],
        tmp_path / "labs",
        cache_path=shared_cache,
        queried_at="2026-12-09T12:05:00Z",
    )

    assert queried_packages.count(("shared-lib", "1.0.0")) == 1
    assert s_finos["query_cache_hits"] == 0
    assert s_labs["query_cache_hits"] == 1
    assert s_labs["detail_cache_hits"] == 1
    assert s_labs["detail_requests"] == 0

    for db_path in (db_finos, db_labs):
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT cve_id, proj, release FROM vuln_version_edges").fetchall() == [
                ("CVE-2026-45001", "shared-lib", "1.0.0")
            ]


def test_resolve_inventory_controlled_parity_with_bulk_zip_ingest(tmp_path, monkeypatch):
    adv = _sample_advisory("GHSA-par-0001", "CVE-2026-46001", "Maven", "org.example:demo-lib", ["1.0.0"])
    zip_path = tmp_path / "bulk.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("GHSA-par-0001.json", json.dumps(adv))

    bulk_db = tmp_path / "bulk.db"
    with sqlite3.connect(bulk_db) as conn:
        ensure_schema(conn)
        recs = iter_osv_records(tmp_path / "empty", source_zip=zip_path, allowed_ecosystems=None, package_allowlist=None)
        ingest_records(conn, recs, progress_every=0)

    scoped_db = tmp_path / "scoped.db"
    monkeypatch.setattr(
        osv,
        "request_json",
        lambda url, payload=None: {"results": [{"vulns": [{"id": "GHSA-par-0001", "modified": adv["modified"]}]}]}
        if url.endswith("/querybatch")
        else adv,
    )
    osv.resolve_inventory(
        scoped_db,
        [DepEdge("repo-a", "pkg:maven/org.example/demo-lib@1.0.0", 1, "runtime")],
        tmp_path / "scoped",
        queried_at="2026-12-09T12:00:00Z",
    )

    with sqlite3.connect(bulk_db) as cb, sqlite3.connect(scoped_db) as cs:
        bulk_edges = cb.execute("SELECT cve_id, namespace, meta, proj, release FROM vuln_version_edges ORDER BY 1,2,3,4,5").fetchall()
        scoped_edges = cs.execute("SELECT cve_id, namespace, meta, proj, release FROM vuln_version_edges ORDER BY 1,2,3,4,5").fetchall()
    assert scoped_edges == bulk_edges == [("CVE-2026-46001", "maven", "org.example", "demo-lib", "1.0.0")]


def test_incremental_repo_scan_commit_hit_readme_hit_rename_invalidation_and_shrink_guard(tmp_path, monkeypatch):
    cache_path = tmp_path / "inventory-cache.json"
    raw_root = tmp_path / "raw"
    empty_db = tmp_path / "empty.db"
    clock = {"now": "2026-12-01T00:00:00Z"}
    monkeypatch.setattr(extract, "now_iso", lambda: clock["now"])

    state = {
        "repos": [
            {"id": 101, "name": "repo-a", "default_branch": "main", "fork": False, "archived": False, "disabled": False, "topics": ["core"]},
            {"id": 102, "name": "repo-b", "default_branch": "main", "fork": False, "archived": False, "disabled": False, "topics": ["core"]},
            {"id": 103, "name": "repo-c", "default_branch": "main", "fork": False, "archived": False, "disabled": False, "topics": ["core"]},
        ],
        "commits": {"repo-a": "sha-a1", "repo-b": "sha-b1", "repo-c": "sha-c1"},
        "trees": {
            "sha-a1": [{"type": "blob", "path": "package.json", "sha": "blob-a1"}],
            "sha-b1": [{"type": "blob", "path": "requirements.txt", "sha": "blob-b1"}, {"type": "blob", "path": "README.md", "sha": "rm-1"}],
            "sha-c1": [{"type": "blob", "path": "requirements.txt", "sha": "blob-c1"}],
        },
        "contents": {
            ("repo-a", "package.json", "sha-a1"): json.dumps({"dependencies": {"lodash": "4.17.20"}}),
            ("repo-b", "requirements.txt", "sha-b1"): "requests==2.31.0\n",
            ("repo-c", "requirements.txt", "sha-c1"): "flask==2.3.0\n",
        },
    }
    api_calls = {"tree": [], "content": []}

    def fake_get_json(url, *args, **kwargs):
        if "/orgs/" in url and "/repos?" in url:
            return state["repos"]
        for repo_name, sha in state["commits"].items():
            if f"/repos/finos-labs/{repo_name}/commits/" in url:
                return {"sha": sha}
            if f"/repos/finos-labs/{repo_name}/git/trees/" in url:
                tree_sha = url.split("/git/trees/", 1)[1].split("?", 1)[0]
                api_calls["tree"].append((repo_name, tree_sha))
                return {"tree": state["trees"][tree_sha], "truncated": False}
        raise AssertionError(f"Unexpected URL: {url}")

    def fake_get_content(owner, repo_name, path, ref, *args, **kwargs):
        api_calls["content"].append((repo_name, path, ref))
        return state["contents"][(repo_name, path, ref)]

    monkeypatch.setattr(extract, "github_get_json", fake_get_json)
    monkeypatch.setattr(extract, "github_get_repo_content", fake_get_content)

    # Run 1: Cold scan extracts all 3 repos
    s1 = extract.extract_finos_github_org(
        scope="finos-labs",
        db_path=empty_db,
        raw_root=raw_root,
        github_org="finos-labs",
        github_token="tok",
        github_api_base="https://api.github.com",
        include_archived=False,
        max_repos=0,
        parallelism=1,
        timeout_seconds=10,
        max_manifests_per_repo=16,
        inventory_cache_path=cache_path,
        max_allowed_repo_shrink_ratio=0.20,
    )
    assert s1["inventory_cache"]["extracted_fresh"] == 3
    assert len(api_calls["content"]) == 3

    # Run 2:
    # - repo-a unchanged commit -> commit_hit (0 tree calls, 0 content calls)
    # - repo-b README-only commit -> manifest_tree_hit (1 tree call, 0 content calls, extracted_at preserved!)
    # - repo-c renamed to repo-c-v2 (same repo_id=103) with updated requirements.txt -> renamed + extracted_fresh
    clock["now"] = "2026-12-08T00:00:00Z"
    api_calls["tree"].clear()
    api_calls["content"].clear()
    state["repos"][2]["name"] = "repo-c-v2"
    state["commits"]["repo-b"] = "sha-b2-readme"
    state["commits"]["repo-c-v2"] = "sha-c2"
    state["trees"]["sha-b2-readme"] = [
        {"type": "blob", "path": "requirements.txt", "sha": "blob-b1"},
        {"type": "blob", "path": "README.md", "sha": "rm-2-updated"},
    ]
    state["trees"]["sha-c2"] = [{"type": "blob", "path": "requirements.txt", "sha": "blob-c2-new"}]
    state["contents"][("repo-c-v2", "requirements.txt", "sha-c2")] = "flask==3.0.0\n"

    s2 = extract.extract_finos_github_org(
        scope="finos-labs",
        db_path=empty_db,
        raw_root=raw_root,
        github_org="finos-labs",
        github_token="tok",
        github_api_base="https://api.github.com",
        include_archived=False,
        max_repos=0,
        parallelism=1,
        timeout_seconds=10,
        max_manifests_per_repo=16,
        inventory_cache_path=cache_path,
        max_allowed_repo_shrink_ratio=0.20,
    )
    assert s2["inventory_cache"]["commit_cache_hits"] == 1
    assert s2["inventory_cache"]["manifest_tree_cache_hits"] == 1
    assert s2["inventory_cache"]["extracted_fresh"] == 1
    assert s2["inventory_cache"]["renamed_repositories"] == [{"from": "finos-labs/repo-c", "to": "finos-labs/repo-c-v2", "repo_id": "103"}]
    assert ("repo-a", "sha-a1") not in api_calls["tree"]
    assert api_calls["content"] == [("repo-c-v2", "requirements.txt", "sha-c2")]

    cov2 = {r["repository"]: r for r in json.loads((raw_root / "finos-labs" / "coverage.json").read_text(encoding="utf-8"))}
    assert cov2["finos-labs/repo-b"]["extracted_at"] == "2026-12-01T00:00:00Z"
    assert cov2["finos-labs/repo-b"]["checked_at"] == "2026-12-08T00:00:00Z"

    # Run 3: Extractor version bump invalidates cache and re-extracts fresh
    api_calls["content"].clear()
    monkeypatch.setattr(extract, "EXTRACTOR_VERSION", "2026.12-incremental-v2")
    state["contents"][("repo-b", "requirements.txt", "sha-b2-readme")] = "requests==2.31.0\n"
    s3 = extract.extract_finos_github_org(
        scope="finos-labs",
        db_path=empty_db,
        raw_root=raw_root,
        github_org="finos-labs",
        github_token="tok",
        github_api_base="https://api.github.com",
        include_archived=False,
        max_repos=0,
        parallelism=1,
        timeout_seconds=10,
        max_manifests_per_repo=16,
        inventory_cache_path=cache_path,
        max_allowed_repo_shrink_ratio=0.20,
    )
    assert s3["inventory_cache"]["extracted_fresh"] == 3
    assert len(api_calls["content"]) == 3

    # Run 4: Unexpected repository shrink (3 -> 1 = 66.7% > 20%) fails closed preserving cache
    cache_before_shrink = cache_path.read_bytes()
    state["repos"] = [state["repos"][0]]
    with pytest.raises(RuntimeError, match="Repository count shrunk"):
        extract.extract_finos_github_org(
            scope="finos-labs",
            db_path=empty_db,
            raw_root=raw_root,
            github_org="finos-labs",
            github_token="tok",
            github_api_base="https://api.github.com",
            include_archived=False,
            max_repos=0,
            parallelism=1,
            timeout_seconds=10,
            max_manifests_per_repo=16,
            inventory_cache_path=cache_path,
            max_allowed_repo_shrink_ratio=0.20,
        )
    assert cache_path.read_bytes() == cache_before_shrink


def test_refresh_collection_e2e_finos_and_finos_labs_no_all_zip_evidence_mode_and_conditional_kev(tmp_path, monkeypatch):
    # Stage isolated repo layout with collections.json and meta overlays (ZERO all.zip anywhere!)
    repo_root = tmp_path / "repo"
    (repo_root / "data/collections").mkdir(parents=True)
    (repo_root / "data/meta").mkdir(parents=True)
    (repo_root / "tool").mkdir(parents=True)
    real_root = Path(__file__).resolve().parents[1]
    (repo_root / "data/collections/collections.json").write_text(
        (real_root / "data/collections/collections.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (repo_root / "data/meta/finos-github-org-meta.json").write_text(
        (real_root / "data/meta/finos-github-org-meta.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (repo_root / "data/meta/finos-labs-meta.json").write_text(
        (real_root / "data/meta/finos-labs-meta.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (repo_root / "tool/manifest.json").write_text(
        json.dumps({"datasets": [{"label": "FINOS", "url": "../data/finos-github-org.json"}]}, indent=2) + "\n",
        encoding="utf-8",
    )

    shared_cache = tmp_path / "shared-cache"
    status_path = tmp_path / "pipeline-status.json"
    adv = _sample_advisory("GHSA-e2e-0001", "CVE-2026-47001", "npm", "shared-e2e", ["1.0.0"])

    osv_batch_queries: list[str] = []

    def fake_osv_request(url, payload=None):
        if url.endswith("/querybatch"):
            out = []
            for q in payload["queries"]:
                osv_batch_queries.append(f"{q['package']['name']}@{q['version']}")
                if q["package"]["name"] == "shared-e2e":
                    out.append({"vulns": [{"id": "GHSA-e2e-0001", "modified": adv["modified"]}]})
                else:
                    out.append({})
            return {"results": out}
        if url.endswith("/vulns/GHSA-e2e-0001"):
            return adv
        raise AssertionError(url)

    monkeypatch.setattr(osv, "request_json", fake_osv_request)

    kev_calls = []

    def fake_kev_fetcher(url, headers):
        kev_calls.append(dict(headers))
        if headers.get("If-None-Match") == '"kev-v1"':
            return {"status": 304, "payload": None, "etag": '"kev-v1"', "last_modified": "Tue, 09 Dec 2026 00:00:00 GMT", "bytes": 0}
        return {
            "status": 200,
            "etag": '"kev-v1"',
            "last_modified": "Tue, 09 Dec 2026 00:00:00 GMT",
            "version": "2026.12.09",
            "payload": {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-47001",
                        "vendorProject": "Example",
                        "product": "shared-e2e",
                        "vulnerabilityName": "Test KEV",
                        "dateAdded": "2026-12-01",
                        "shortDescription": "Exploited test CVE",
                        "requiredAction": "Upgrade",
                        "dueDate": "2026-12-20",
                        "knownRansomwareCampaignUse": "Unknown",
                    }
                ]
            },
        }

    def fake_epss(cves):
        return {
            "fetched_at": "2026-12-09T12:00:00Z",
            "data": {c: {"epss": 0.85, "percentile": 0.99, "date": "2026-12-09"} for c in cves},
        }

    extract_invocations: list[str] = []

    def fake_extract(*, scope, db_path, raw_root, github_org, **kwargs):
        extract_invocations.append(f"{scope}:{github_org}")
        proj = extract.Project(
            id=f"github|{github_org}|sample-repo",
            namespace="github",
            meta=github_org,
            proj="sample-repo",
            release="main",
            project_ref=f"github/{github_org}/sample-repo",
            eonid=f"{github_org.upper()}-10000",
            department="Core",
            tai_system="SAMPLE_REPO",
        )
        edges = [
            DepEdge(proj.id, "pkg:npm/shared-e2e@1.0.0", 1, "runtime"),
            DepEdge(proj.id, f"pkg:npm/{github_org}-unique@2.0.0", 1, "runtime"),
        ]
        stats = extract.write_scope_extract(scope, [proj], edges, db_path, raw_root)
        (raw_root / scope / "coverage.json").write_text(
            json.dumps(
                [
                    {
                        "repository": f"{github_org}/sample-repo",
                        "commit": "abc1234",
                        "scanned_at": "2026-12-09T10:00:00Z",
                        "extracted_at": "2026-12-09T10:00:00Z",
                        "checked_at": "2026-12-09T10:00:00Z",
                        "status": "extracted",
                        "dependency_edges": 2,
                        "lockfiles": [],
                        "errors": [],
                    }
                ],
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (raw_root / scope / "inventory-delta.json").write_text(
            json.dumps({"commit_cache_hits": 0, "manifest_tree_cache_hits": 0, "extracted_fresh": 1}) + "\n",
            encoding="utf-8",
        )
        return stats

    # Prevent deps.dev live network lookup during offline test
    import build_dataset as bd

    monkeypatch.setattr(bd, "enrich_version_rows_from_depsdev", lambda **kw: {"enabled": False})

    # 1. Refresh finos-github-org (cold OSV + cold KEV 200)
    res_finos = refresh.refresh_collection(
        collection_id="finos-github-org",
        root_dir=repo_root,
        local_root=tmp_path / "local-finos",
        shared_cache_dir=shared_cache,
        emit_status_path=status_path,
        collector_commit="deadbeef1234",
        queried_at="2026-12-09T12:00:00Z",
        extract_fn=fake_extract,
        conditional_fetcher=fake_kev_fetcher,
        fetch_epss_fn=fake_epss,
    )
    assert res_finos["published"] is True
    assert res_finos["content_changed"] is True
    assert res_finos["unique_cves"] == 1
    assert res_finos["measurements"]["osv_mode"] == "inventory-scoped"
    assert res_finos["measurements"]["kev_not_modified_hits"] == 0

    finos_ds = json.loads((repo_root / "data/finos-github-org.json").read_text(encoding="utf-8"))
    finos_rc = json.loads((repo_root / "data/receipts/finos-github-org.receipt.json").read_text(encoding="utf-8"))
    validate_assessment_receipt(finos_rc, finos_ds, require_complete_provenance=True)
    assert finos_ds["meta"]["osv_mode"] == "inventory-scoped"

    # 2. Refresh finos-labs (reuses shared-e2e from shared OSV cache + KEV HTTP 304!)
    res_labs = refresh.refresh_collection(
        collection_id="finos-labs",
        root_dir=repo_root,
        local_root=tmp_path / "local-labs",
        shared_cache_dir=shared_cache,
        emit_status_path=status_path,
        collector_commit="deadbeef1234",
        queried_at="2026-12-09T12:10:00Z",
        extract_fn=fake_extract,
        conditional_fetcher=fake_kev_fetcher,
        fetch_epss_fn=fake_epss,
    )
    assert res_labs["published"] is True
    assert res_labs["measurements"]["osv_query_cache_hits"] == 1
    assert res_labs["measurements"]["osv_detail_cache_hits"] == 1
    assert res_labs["measurements"]["kev_not_modified_hits"] == 1
    assert osv_batch_queries.count("shared-e2e@1.0.0") == 1
    assert kev_calls[1].get("If-None-Match") == '"kev-v1"'

    labs_ds = json.loads((repo_root / "data/finos-labs.json").read_text(encoding="utf-8"))
    labs_rc = json.loads((repo_root / "data/receipts/finos-labs.receipt.json").read_text(encoding="utf-8"))
    validate_assessment_receipt(labs_rc, labs_ds, require_complete_provenance=True)
    assert labs_ds["meta"]["stage_posture"] == "early_stage_experimental"

    # 3. Evidence-only reassessment (--mode evidence) skips GitHub extraction, retains inventory timestamp, detects unchanged content
    before_extracts = len(extract_invocations)
    res_ev = refresh.refresh_collection(
        collection_id="finos-github-org",
        mode="evidence",
        root_dir=repo_root,
        local_root=tmp_path / "local-finos",
        shared_cache_dir=shared_cache,
        emit_status_path=status_path,
        collector_commit="deadbeef1234",
        queried_at="2026-12-09T12:20:00Z",
        extract_fn=fake_extract,
        conditional_fetcher=fake_kev_fetcher,
        fetch_epss_fn=fake_epss,
    )
    assert len(extract_invocations) == before_extracts
    assert res_ev["inventory_completed_at"] == "2026-12-09T10:00:00Z"
    assert res_ev["content_changed"] is False

    status_doc = json.loads(status_path.read_text(encoding="utf-8"))
    finos_pipe = next(p for p in status_doc["pipelines"] if p["collection_id"] == "finos-github-org")
    assert finos_pipe["latest_attempt"]["outcome"] == "unchanged"


def test_refresh_collection_rejects_curated_demo_rolls_back_on_publish_failure_and_redacts_status(tmp_path, monkeypatch):
    real_root = Path(__file__).resolve().parents[1]
    with pytest.raises(ValueError, match="curated demo"):
        refresh.refresh_collection(
            collection_id="finos-sample-platform",
            root_dir=real_root,
            local_root=tmp_path / "local",
            shared_cache_dir=tmp_path / "shared",
        )

    # Set up isolated repo with an existing published dataset and inject a mid-publication failure
    repo_root = tmp_path / "repo"
    (repo_root / "data/collections").mkdir(parents=True)
    (repo_root / "data/meta").mkdir(parents=True)
    (repo_root / "data/receipts").mkdir(parents=True)
    (repo_root / "data/collections/collections.json").write_text(
        (real_root / "data/collections/collections.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (repo_root / "data/meta/finos-labs-meta.json").write_text(
        (real_root / "data/meta/finos-labs-meta.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    existing_ds = repo_root / "data/finos-labs.json"
    existing_ds.write_text('{"sentinel":"keep-me"}\n', encoding="utf-8")
    status_path = tmp_path / "pipeline-status.json"

    import build_dataset as bd

    monkeypatch.setattr(bd, "enrich_version_rows_from_depsdev", lambda **kw: {"enabled": False})
    monkeypatch.setattr(osv, "request_json", lambda url, payload=None: {"results": [{}]})

    def fake_extract(*, scope, db_path, raw_root, github_org, **kwargs):
        proj = extract.Project(
            id=f"github|{github_org}|r1",
            namespace="github",
            meta=github_org,
            proj="r1",
            release="main",
            project_ref=f"github/{github_org}/r1",
            eonid="LABS-1",
            department="Core",
            tai_system="R1",
        )
        edges = [DepEdge(proj.id, "pkg:npm/clean-only@1.0.0", 1, "runtime")]
        stats = extract.write_scope_extract(scope, [proj], edges, db_path, raw_root)
        (raw_root / scope / "coverage.json").write_text(
            json.dumps([{"repository": f"{github_org}/r1", "commit": "c1", "scanned_at": "2026-12-09T10:00:00Z", "status": "extracted", "dependency_edges": 1, "lockfiles": [], "errors": []}]) + "\n",
            encoding="utf-8",
        )
        return stats

    with pytest.raises(RuntimeError, match="Injected mid-publication failure"):
        refresh.refresh_collection(
            collection_id="finos-labs",
            root_dir=repo_root,
            local_root=tmp_path / "local-labs",
            shared_cache_dir=tmp_path / "shared",
            emit_status_path=status_path,
            update_manifest=False,
            collector_commit="deadbeef1234",
            queried_at="2026-12-09T12:00:00Z",
            inject_mid_publish_failure=True,
            extract_fn=fake_extract,
            conditional_fetcher=lambda u, h: {"status": 200, "payload": {"vulnerabilities": []}, "version": "1"},
            fetch_epss_fn=lambda cves: {"fetched_at": "2026-12-09T12:00:00Z", "data": {}},
        )

    # Prior dataset preserved verbatim; no partial newly created coverage/receipt left behind!
    assert existing_ds.read_text(encoding="utf-8") == '{"sentinel":"keep-me"}\n'
    assert not (repo_root / "data/finos-labs-coverage.json").exists()
    assert not (repo_root / "data/receipts/finos-labs.receipt.json").exists()

    # Status artifact records controlled failure summary cleanly
    status_doc = json.loads(status_path.read_text(encoding="utf-8"))
    labs_pipe = next(p for p in status_doc["pipelines"] if p["collection_id"] == "finos-labs")
    assert labs_pipe["latest_attempt"]["outcome"] == "failed"
    assert labs_pipe["failure_summary"] is not None
    assert "/Users/" not in json.dumps(status_doc)
    assert "Authorization" not in json.dumps(status_doc)
