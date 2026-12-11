#!/usr/bin/env python3
"""Create org raw CSV extracts for Risk Navigator.

Supports:
- Synthetic FINOS-like portfolio (default)
- CycloneDX SBOM directory import (optional)
- FINOS GitHub manifest extraction (optional)
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sqlite3
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None

from common import canonical_release, format_purl, make_library_id, parse_library_id, parse_purl_spec, slugify

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "data" / "vulns.db"
DEFAULT_RAW_ROOT = ROOT / "data" / "raw"

TOOLING_QUALIFIERS = {"test", "build", "module-load"}

DEFAULT_GITHUB_ORG = "finos"
DEFAULT_GITHUB_API = "https://api.github.com"
DEFAULT_GITHUB_PARALLELISM = 16
DEFAULT_GITHUB_TIMEOUT_SECONDS = 25
DEFAULT_GITHUB_MAX_MANIFESTS_PER_REPO = 12
EXTRACTOR_VERSION = "2026.12-incremental-v1"
INVENTORY_CACHE_SCHEMA_VERSION = 1

ROOT_MANIFEST_NAMES = {
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "poetry.lock",
    "requirements-dev.txt",
    "requirements.in",
}

DEEP_MANIFEST_BASENAMES = {
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "poetry.lock",
    "requirements.in",
}

LIBRARY_ITSO = {
    ("maven", "org.springframework", "spring-web"): ("spring-framework", "spring-maintainers@example.org", "Shared Infrastructure"),
    ("maven", "org.springframework", "spring-context"): ("spring-framework", "spring-maintainers@example.org", "Shared Infrastructure"),
    ("maven", "org.springframework", "spring-beans"): ("spring-framework", "spring-maintainers@example.org", "Shared Infrastructure"),
    ("maven", "org.springframework", "spring-webmvc"): ("spring-framework", "spring-maintainers@example.org", "Shared Infrastructure"),
    ("maven", "org.yaml", "snakeyaml"): ("yaml-utils", "yaml-maintainers@example.org", "Shared Infrastructure"),
    ("maven", "org.apache.logging.log4j", "log4j-core"): ("logging-platform", "logging@example.org", "Shared Infrastructure"),
    ("maven", "io.netty", "netty-codec-http2"): ("network-core", "network@example.org", "Shared Infrastructure"),
    ("maven", "org.apache.activemq", "activemq-client"): ("messaging-core", "messaging@example.org", "Operations"),
    ("maven", "org.bitbucket.b_c", "jose4j"): ("identity-core", "identity@example.org", "Identity"),
    ("maven", "com.fasterxml.jackson.core", "jackson-databind"): ("serialization-core", "serialization@example.org", "Shared Infrastructure"),
    ("rpm", "rhel", "xz"): ("rhel-base", "os-platform@example.org", "Infra Operations"),
}

VERSION_CHAIN_CANDIDATES = {
    ("maven", "org.springframework", "spring-web"): ["5.3.30", "5.3.31", "5.3.39", "5.3.40", "6.0.0", "6.0.23"],
    ("maven", "org.springframework", "spring-context"): ["5.3.31", "5.3.39", "5.3.40", "6.0.0", "6.0.23"],
    ("maven", "org.springframework", "spring-beans"): ["5.3.10", "5.3.17", "5.3.18", "5.3.31", "6.0.0"],
    ("maven", "org.springframework", "spring-webmvc"): ["6.1.0", "6.1.3", "6.1.4", "6.2.0"],
    ("maven", "org.yaml", "snakeyaml"): ["1.29", "1.30", "1.33", "2.0", "2.2"],
    ("maven", "org.apache.logging.log4j", "log4j-core"): ["2.12.0", "2.14.1", "2.15.0", "2.16.0", "2.17.1", "2.22.1"],
    ("maven", "io.netty", "netty-codec-http2"): ["4.1.86.Final", "4.1.94.Final", "4.1.99.Final", "4.1.100.Final", "4.1.112.Final"],
    ("maven", "org.apache.activemq", "activemq-client"): ["5.15.8", "5.16.6", "5.17.2", "5.17.6", "5.18.3"],
    ("maven", "org.bitbucket.b_c", "jose4j"): ["0.7.9", "0.8.0", "0.9.2", "0.9.3"],
    ("maven", "com.fasterxml.jackson.core", "jackson-databind"): ["2.14.0", "2.14.2", "2.15.3", "2.15.4", "2.17.0"],
    ("rpm", "rhel", "xz"): ["5.4.3-1", "5.4.4-1", "5.4.5-1", "5.4.6-2", "5.6.2-1"],
}


@dataclass
class Project:
    id: str
    namespace: str
    meta: str
    proj: str
    release: str
    project_ref: str
    eonid: str
    department: str
    tai_system: str


@dataclass
class DepEdge:
    consumer_id: str
    library_id: str
    direct: Optional[int]
    qualifier: str
    parent_id: str = ""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_github_token(explicit_token: Optional[str]) -> Optional[str]:
    if explicit_token:
        return explicit_token.strip()
    try:
        token = subprocess.check_output(["gh", "auth", "token"], text=True, stderr=subprocess.DEVNULL).strip()
        return token or None
    except Exception:
        return None


def github_get_json(url: str, token: Optional[str], timeout_seconds: int = DEFAULT_GITHUB_TIMEOUT_SECONDS, retries: int = 2) -> Dict[str, object]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "risk-navigator/0.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    last_err: Optional[Exception] = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                payload = resp.read().decode("utf-8")
            data = json.loads(payload)
            if isinstance(data, dict):
                return data
            return {"data": data}
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code in (403, 429):
                reset_raw = exc.headers.get("X-RateLimit-Reset", "") if exc.headers else ""
                if reset_raw.isdigit():
                    sleep_seconds = max(1, int(reset_raw) - int(time.time()))
                    time.sleep(min(sleep_seconds, 30))
                    continue
            if exc.code >= 500 and attempt < retries:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise
    if last_err:
        raise last_err
    return {}


def github_get_repo_content(
    owner: str,
    repo: str,
    path: str,
    ref: str,
    token: Optional[str],
    github_api_base: str,
    timeout_seconds: int,
) -> str:
    quoted_path = urllib.parse.quote(path, safe="/")
    qref = urllib.parse.urlencode({"ref": ref})
    url = f"{github_api_base}/repos/{owner}/{repo}/contents/{quoted_path}?{qref}"
    obj = github_get_json(url, token=token, timeout_seconds=timeout_seconds, retries=1)
    encoded = str(obj.get("content") or "")
    encoding = str(obj.get("encoding") or "")
    if not encoded and encoding == "none":
        # GitHub omits base64 content above 1 MB; the raw media type supports it.
        headers = {"Accept": "application/vnd.github.raw+json", "User-Agent": "risk-navigator/0.1"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout_seconds) as response:
            raw = response.read(10 * 1024 * 1024 + 1)
        if len(raw) > 10 * 1024 * 1024:
            raise ValueError("Manifest exceeds 10 MB read limit")
        return raw.decode("utf-8")
    if not encoded:
        return ""
    if encoding == "base64":
        import base64

        return base64.b64decode(encoded).decode("utf-8", errors="replace")
    return encoded


def normalize_version_text(raw: str) -> str:
    value = raw.strip().strip('"').strip("'")
    if not value:
        return "unspecified"
    if value.startswith(("^", "~", ">", "<", "=")):
        value = re.sub(r"^[\^~<>=\s]+", "", value)
    if " " in value:
        first = value.split(" ", 1)[0]
        if first:
            value = first
    if "," in value:
        first = value.split(",", 1)[0]
        if first:
            value = first
    return value or "unspecified"


def maven_namespace(tag: str) -> str:
    return tag.split("}", 1)[-1]


def parse_maven_dependencies(text: str) -> List[Tuple[str, str, str, str, str]]:
    deps: List[Tuple[str, str, str, str, str]] = []
    if not text.strip():
        return deps

    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return deps

    properties: Dict[str, str] = {}
    for prop_node in root.findall(".//{*}properties"):
        for child in list(prop_node):
            key = maven_namespace(child.tag)
            value = (child.text or "").strip()
            if key and value:
                properties[key] = value

    for dep in root.findall(".//{*}dependencies/{*}dependency"):
        group_id = (dep.findtext("{*}groupId") or "").strip()
        artifact_id = (dep.findtext("{*}artifactId") or "").strip()
        version = (dep.findtext("{*}version") or "").strip()
        scope = (dep.findtext("{*}scope") or "runtime").strip().lower()
        optional = (dep.findtext("{*}optional") or "false").strip().lower()
        if not group_id or not artifact_id:
            continue
        if version.startswith("${") and version.endswith("}"):
            key = version[2:-1].strip()
            version = properties.get(key, version)
        release = normalize_version_text(version or "unspecified")
        qualifier = "test" if scope == "test" else ("build" if optional == "true" else "runtime")
        deps.append(("maven", group_id, artifact_id, release, qualifier))
    return deps


GRADLE_DEP_RE = re.compile(
    r"""(?P<cfg>[A-Za-z0-9_]+)\s*\(?\s*['"](?P<ga>[^'"]+)['"]\s*\)?"""
)


def parse_gradle_dependencies(text: str) -> List[Tuple[str, str, str, str, str]]:
    deps: List[Tuple[str, str, str, str, str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        match = GRADLE_DEP_RE.search(stripped)
        if not match:
            continue
        cfg = match.group("cfg").lower()
        ga = match.group("ga").strip()
        if ":" not in ga:
            continue
        parts = ga.split(":")
        if len(parts) < 3:
            continue
        group_id, artifact_id = parts[0].strip(), parts[1].strip()
        version = normalize_version_text(parts[2].strip())
        if not group_id or not artifact_id:
            continue
        qualifier = "test" if cfg.startswith("test") else "runtime"
        deps.append(("maven", group_id, artifact_id, version, qualifier))
    return deps


def parse_npm_dependencies(text: str) -> List[Tuple[str, str, str, str, str]]:
    deps: List[Tuple[str, str, str, str, str]] = []
    try:
        payload = json.loads(text)
    except Exception:
        return deps

    if not isinstance(payload, dict):
        return deps

    for section, qualifier in [("dependencies", "runtime"), ("devDependencies", "test")]:
        block = payload.get(section, {})
        if not isinstance(block, dict):
            continue
        for name, version_raw in block.items():
            if not isinstance(name, str):
                continue
            version = normalize_version_text(str(version_raw or "unspecified"))
            meta = ""
            proj = name
            if name.startswith("@") and "/" in name:
                meta, proj = name.split("/", 1)
            deps.append(("npm", meta, proj, version, qualifier))
    return deps


REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*([<>=!~]{1,2})?\s*([^;#\s]+)?")


def parse_requirements_dependencies(text: str) -> List[Tuple[str, str, str, str, str]]:
    deps: List[Tuple[str, str, str, str, str]] = []
    for line in text.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#") or raw.startswith("-r ") or raw.startswith("--"):
            continue
        match = REQ_RE.match(raw)
        if not match:
            continue
        name = match.group(1) or ""
        version = normalize_version_text(match.group(3) or "unspecified")
        if not name:
            continue
        deps.append(("pypi", "", name.lower(), version, "runtime"))
    return deps


def parse_pyproject_dependencies(text: str) -> List[Tuple[str, str, str, str, str]]:
    deps: List[Tuple[str, str, str, str, str]] = []
    if tomllib is None:
        return deps
    try:
        payload = tomllib.loads(text)
    except Exception:
        return deps
    if not isinstance(payload, dict):
        return deps

    # Pipfile format
    for section, qualifier in [("packages", "runtime"), ("dev-packages", "test")]:
        block = payload.get(section, {})
        if isinstance(block, dict):
            for name, version_raw in block.items():
                if not isinstance(name, str):
                    continue
                version = "unspecified"
                if isinstance(version_raw, str):
                    version = normalize_version_text(version_raw)
                elif isinstance(version_raw, dict):
                    version = normalize_version_text(str(version_raw.get("version", "unspecified")))
                deps.append(("pypi", "", name.lower(), version, qualifier))

    project = payload.get("project", {})
    if isinstance(project, dict):
        dep_list = project.get("dependencies", [])
        if isinstance(dep_list, list):
            for row in dep_list:
                if not isinstance(row, str):
                    continue
                match = REQ_RE.match(row.strip())
                if not match:
                    continue
                name = match.group(1) or ""
                version = normalize_version_text(match.group(3) or "unspecified")
                if name:
                    deps.append(("pypi", "", name.lower(), version, "runtime"))

        opt = project.get("optional-dependencies", {})
        if isinstance(opt, dict):
            for dep_rows in opt.values():
                if not isinstance(dep_rows, list):
                    continue
                for row in dep_rows:
                    if not isinstance(row, str):
                        continue
                    match = REQ_RE.match(row.strip())
                    if not match:
                        continue
                    name = match.group(1) or ""
                    version = normalize_version_text(match.group(3) or "unspecified")
                    if name:
                        deps.append(("pypi", "", name.lower(), version, "test"))
    return deps


DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+([^\s]+)", flags=re.IGNORECASE)


def parse_image_reference(image: str) -> Tuple[str, str, str, str]:
    image = image.strip()
    if not image:
        return ("oci", "", "unknown", "latest")
    image_no_digest = image.split("@", 1)[0]
    if ":" in image_no_digest:
        path, tag = image_no_digest.rsplit(":", 1)
    else:
        path, tag = image_no_digest, "latest"
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return ("oci", "", "unknown", normalize_version_text(tag))
    if len(segments) == 1:
        return ("oci", "docker.io/library", segments[0], normalize_version_text(tag))
    repo = segments[-1]
    meta = "/".join(segments[:-1])
    return ("oci", meta, repo, normalize_version_text(tag))


def parse_purl(purl: str, fallback: Optional[Dict[str, object]] = None) -> Optional[Tuple[str, str, str, str]]:
    """Return Risk Navigator coordinates from a package-url string using the shared PURL contract."""
    fb = fallback or {}
    parsed = parse_purl_spec(purl, require_version=False)
    if parsed.valid:
        release = normalize_version_text(parsed.version or str(fb.get("version") or "unspecified"))
        return (parsed.type, parsed.namespace, parsed.name, release)

    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None

    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    release = str(fb.get("version") or "unspecified")
    if "@" in body:
        body, release = body.rsplit("@", 1)
    namespace, rest = body.split("/", 1) if "/" in body else (body, "")
    namespace = urllib.parse.unquote(namespace).strip().lower()
    raw_name = str(fb.get("name") or "").strip()
    raw_group = str(fb.get("group") or "").strip()
    if namespace and raw_name:
        return (namespace, raw_group, raw_name, normalize_version_text(release))
    return None


def cyclonedx_component_coords(component: Dict[str, object]) -> Optional[Tuple[str, str, str, str]]:
    purl = str(component.get("purl") or "").strip()
    parsed = parse_purl(purl, component) if purl else None
    if parsed:
        return parsed

    group = str(component.get("group") or "").strip()
    name = str(component.get("name") or "").strip()
    version = normalize_version_text(str(component.get("version") or "unspecified"))
    if not name:
        return None
    # CycloneDX without purl is ambiguous; Maven-style group/name is the best
    # fit for the current demo and OpenRewrite cart behavior.
    namespace = "maven" if group else "generic"
    return (namespace, group, name, version)


def cyclonedx_component_library_id(component: Dict[str, object]) -> Optional[str]:
    """Produce canonical PURL library_id for a CycloneDX component, preserving incoming qualifiers/subpath."""
    raw_purl = str(component.get("purl") or "").strip()
    if raw_purl:
        parsed_spec = parse_purl_spec(raw_purl, require_version=False)
        if parsed_spec.valid:
            release = normalize_version_text(parsed_spec.version or str(component.get("version") or "unspecified"))
            return format_purl(
                parsed_spec.type,
                parsed_spec.namespace,
                parsed_spec.name,
                release,
                qualifiers=parsed_spec.qualifiers,
                subpath=parsed_spec.subpath,
            )
    coords = cyclonedx_component_coords(component)
    if not coords:
        return None
    namespace, meta, proj, release = coords
    return make_library_id(namespace, meta, proj, release)


def cyclonedx_qualifier(component: Dict[str, object]) -> str:
    scope = str(component.get("scope") or "").strip().lower()
    if scope in {"excluded", "optional"}:
        return "build"
    if scope in {"test", "development"}:
        return "test"
    return "runtime"


def parse_dockerfile_dependencies(text: str) -> List[Tuple[str, str, str, str, str]]:
    deps: List[Tuple[str, str, str, str, str]] = []
    for line in text.splitlines():
        match = DOCKER_FROM_RE.match(line)
        if not match:
            continue
        image = match.group(1)
        namespace, meta, proj, version = parse_image_reference(image)
        deps.append((namespace, meta, proj, version, "runtime"))
    return deps


def sample_projects() -> List[Project]:
    repos = [
        "legend-studio",
        "perspective-viewer",
        "fdb-relational-core",
        "symphony-bdk-java",
        "openfin-java-integration",
        "finos-tracers",
        "cloud-events-router",
        "risk-aggregation-service",
        "trade-api-gateway",
        "clearing-ledger-sync",
        "reg-reporting-engine",
        "market-data-distributor",
        "ops-batch-orchestrator",
        "connectivity-hub",
        "authz-policy-engine",
        "portfolio-calc-engine",
        "credit-risk-scoring",
        "liquidity-watch",
        "compliance-audit-stream",
        "reference-data-core",
        "payments-scheduler",
        "eod-reconciliation",
        "vault-signing-proxy",
        "container-baseline-audit",
    ]
    departments = [
        "Capital Markets",
        "Risk Platforms",
        "Operations",
        "Shared Infrastructure",
    ]
    out: List[Project] = []
    for idx, repo in enumerate(repos):
        dept = departments[idx % len(departments)]
        project_id = f"github|finos|{repo}"
        out.append(
            Project(
                id=project_id,
                namespace=project_id.split("|", 1)[0],
                meta=project_id.split("|")[1],
                proj=repo,
                release=f"1.0.{idx}",
                project_ref=f"github/finos/{repo}",
                eonid=f"FIN-{1000 + idx}",
                department=dept,
                tai_system=repo.replace("-", "_").upper(),
            )
        )
    return out


def lib(namespace: str, meta: str, proj: str, release: str) -> str:
    return make_library_id(namespace, meta, proj, release)


def sample_edges(projects: Sequence[Project]) -> List[DepEdge]:
    base_direct = [
        (lib("maven", "org.springframework.boot", "spring-boot-starter-web", "2.7.18"), 1, "runtime", ""),
        (lib("maven", "com.fasterxml.jackson.core", "jackson-databind", "2.14.2"), 1, "runtime", ""),
        (lib("maven", "ch.qos.logback", "logback-classic", "1.2.11"), 1, "runtime", ""),
        (lib("maven", "org.junit.jupiter", "junit-jupiter", "5.10.1"), 1, "test", ""),
    ]

    transitive_from_web = [
        (lib("maven", "org.springframework", "spring-web", "5.3.39"), 0, "runtime", lib("maven", "org.springframework.boot", "spring-boot-starter-web", "2.7.18")),
        (lib("maven", "org.springframework", "spring-context", "5.3.39"), 0, "runtime", lib("maven", "org.springframework.boot", "spring-boot-starter-web", "2.7.18")),
        (lib("maven", "org.springframework", "spring-beans", "5.3.17"), 0, "runtime", lib("maven", "org.springframework.boot", "spring-boot-starter-web", "2.7.18")),
        (lib("maven", "org.yaml", "snakeyaml", "1.33"), 0, "runtime", lib("maven", "org.springframework.boot", "spring-boot-starter-web", "2.7.18")),
    ]

    transitive_reactive = [
        (lib("maven", "org.springframework.boot", "spring-boot-starter-webflux", "2.7.18"), 1, "runtime", ""),
        (lib("maven", "io.projectreactor.netty", "reactor-netty-http", "1.0.39"), 0, "runtime", lib("maven", "org.springframework.boot", "spring-boot-starter-webflux", "2.7.18")),
        (lib("maven", "io.netty", "netty-codec-http2", "4.1.99.Final"), 0, "runtime", lib("maven", "io.projectreactor.netty", "reactor-netty-http", "1.0.39")),
    ]

    messaging_set = [
        (lib("maven", "org.apache.camel", "camel-activemq", "3.20.6"), 1, "runtime", ""),
        (lib("maven", "org.apache.activemq", "activemq-client", "5.17.2"), 0, "runtime", lib("maven", "org.apache.camel", "camel-activemq", "3.20.6")),
    ]

    identity_set = [
        (lib("maven", "org.bitbucket.b_c", "jose4j", "0.9.2"), 1, "runtime", ""),
    ]

    log4j_set = [
        (lib("maven", "org.apache.logging.log4j", "log4j-core", "2.14.1"), 1, "runtime", ""),
    ]

    modern_set = [
        (lib("maven", "org.springframework", "spring-webmvc", "6.1.3"), 1, "runtime", ""),
    ]

    container_set = [
        (lib("rpm", "rhel", "xz", "5.4.5-1"), 1, "runtime", ""),
    ]

    edges: List[DepEdge] = []
    for idx, project in enumerate(projects):
        profile = list(base_direct)

        if project.namespace == "rpm":
            profile = list(container_set)
        else:
            profile.extend(transitive_from_web)
            if idx % 2 == 0:
                profile.extend(transitive_reactive)
            if idx % 3 == 0:
                profile.extend(messaging_set)
            if idx % 4 == 0:
                profile.extend(identity_set)
            if idx % 5 == 0:
                profile.extend(log4j_set)
            if idx % 6 == 0:
                profile.extend(modern_set)

        for library_id, direct, qualifier, parent in profile:
            edges.append(
                DepEdge(
                    consumer_id=project.id,
                    library_id=library_id,
                    direct=direct,
                    qualifier=qualifier,
                    parent_id=parent,
                )
            )

    dedup = {}
    for edge in edges:
        key = (edge.consumer_id, edge.library_id, edge.direct, edge.qualifier)
        if key not in dedup:
            dedup[key] = edge
    return list(dedup.values())


def manifest_paths_from_tree(tree_entries: Sequence[Dict[str, object]], max_manifests_per_repo: int) -> List[str]:
    paths: List[str] = []
    for entry in tree_entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") != "blob":
            continue
        path = str(entry.get("path") or "")
        if not path:
            continue
        base = Path(path).name
        if "/" not in path:
            if base in ROOT_MANIFEST_NAMES or base.lower().startswith("dockerfile"):
                paths.append(path)
            continue
        if base in DEEP_MANIFEST_BASENAMES or base.lower().startswith("dockerfile"):
            parts = Path(path).parts
            if any(seg in {".github", "docs", "examples", "demo", "samples", "test", "tests"} for seg in parts):
                continue
            paths.append(path)
    unique = sorted(set(paths), key=lambda p: (p.count("/"), p))
    return unique[:max_manifests_per_repo]


def list_org_repositories(
    org: str,
    token: Optional[str],
    github_api_base: str,
    timeout_seconds: int,
    include_archived: bool,
    max_repos: int,
    include_forks: bool = False,
) -> List[Dict[str, object]]:
    repos: List[Dict[str, object]] = []
    page = 1
    per_page = 100
    while True:
        q = urllib.parse.urlencode(
            {
                "type": "public",
                "sort": "pushed",
                "direction": "desc",
                "per_page": per_page,
                "page": page,
            }
        )
        url = f"{github_api_base}/orgs/{org}/repos?{q}"
        obj = github_get_json(url, token=token, timeout_seconds=timeout_seconds, retries=2)
        page_rows = obj if isinstance(obj, list) else obj.get("data", [])
        if not isinstance(page_rows, list) or not page_rows:
            break
        for row in page_rows:
            if not isinstance(row, dict):
                continue
            if row.get("fork") and not include_forks:
                continue
            if row.get("disabled"):
                continue
            if row.get("archived") and not include_archived:
                continue
            repos.append(row)
            if max_repos > 0 and len(repos) >= max_repos:
                return repos
        if len(page_rows) < per_page:
            break
        page += 1
    return repos


def parse_manifest_dependencies(path: str, content: str) -> List[Tuple[str, str, str, str, str]]:
    lower = path.lower()
    if lower.endswith("pom.xml"):
        return parse_maven_dependencies(content)
    if lower.endswith("build.gradle") or lower.endswith("build.gradle.kts"):
        return parse_gradle_dependencies(content)
    if lower.endswith("package.json"):
        return parse_npm_dependencies(content)
    if lower.endswith("requirements.txt") or lower.endswith("requirements.in") or lower.endswith("requirements-dev.txt"):
        return parse_requirements_dependencies(content)
    if lower.endswith("pyproject.toml") or lower.endswith("pipfile"):
        return parse_pyproject_dependencies(content)
    if Path(lower).name.startswith("dockerfile"):
        return parse_dockerfile_dependencies(content)
    return []


# Keep deeper sampling bounded. These are real lockfiles, never generated demo graphs.
LOCKFILE_SAMPLE_REPOS = {"traderX", "waltz", "FDC3", "legend-studio", "architecture-as-code", "open-resource-broker", "symphony-bdk-java", "perspective"}


def npm_lock_edges(content: str, project_id: str) -> List[DepEdge]:
    """Read npm v2/v3 installed paths and follow runtime edges (no install/scripts)."""
    payload = json.loads(content)
    packages = payload.get("packages")
    if payload.get("lockfileVersion") not in (2, 3) or not isinstance(packages, dict) or not isinstance(packages.get(""), dict):
        raise ValueError("Only npm lockfile versions 2 and 3 are supported")

    def resolve(parent: str, name: str) -> str | None:
        path = parent
        while True:
            candidate = f"{path}/node_modules/{name}" if path else f"node_modules/{name}"
            if candidate in packages:
                entry = packages[candidate]
                return str(entry.get("resolved")) if entry.get("link") else candidate
            if not path:
                return None
            path = path.rsplit("/", 1)[0] if "/" in path else ""

    def identity(path: str) -> str | None:
        row = packages.get(path, {})
        version = str(row.get("version") or "")
        name = str(row.get("name") or path.rsplit("node_modules/", 1)[-1])
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", version):
            return None
        meta, proj = name.split("/", 1) if name.startswith("@") and "/" in name else ("", name)
        return make_library_id("npm", meta, proj, version)

    # Workspace roots declare their own direct dependencies; dev dependencies are excluded.
    roots = [path for path in packages if not path or "node_modules" not in path.split("/")]
    pending = list(roots)
    visited, edges = set(), {}
    while pending:
        parent = pending.pop()
        if parent in visited:
            continue
        visited.add(parent)
        row = packages.get(parent, {})
        dependencies = {**row.get("peerDependencies", {}), **row.get("dependencies", {}), **row.get("optionalDependencies", {})}
        for name in sorted(dependencies):
            child = resolve(parent, name)
            if child is None:
                continue
            pending.append(child)
            lid = identity(child)
            if not lid:
                continue
            direct = int(parent in roots)
            parent_id = "" if direct else (identity(parent) or "")
            key = (lid, direct, parent_id)
            edges[key] = DepEdge(project_id, lid, direct, "runtime", parent_id)
    return list(edges.values())


def _sha256_json_obj(payload: object) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _serialize_dep_edge(edge: DepEdge) -> Dict[str, object]:
    return {
        "consumer_id": edge.consumer_id,
        "library_id": edge.library_id,
        "direct": edge.direct,
        "qualifier": edge.qualifier,
        "parent_id": edge.parent_id,
    }


def _deserialize_dep_edges(rows: object, project_id: str) -> List[DepEdge]:
    if not isinstance(rows, list):
        return []
    out: List[DepEdge] = []
    for row in rows:
        if not isinstance(row, dict) or not row.get("library_id"):
            continue
        raw_direct = row.get("direct")
        direct_val: Optional[int] = None if raw_direct is None else int(raw_direct)
        out.append(
            DepEdge(
                consumer_id=project_id,
                library_id=str(row["library_id"]),
                direct=direct_val,
                qualifier=str(row.get("qualifier") or "runtime"),
                parent_id=str(row.get("parent_id") or ""),
            )
        )
    return out


def compute_manifest_tree_sha256(
    entries: Sequence[Dict[str, object]],
    max_manifests_per_repo: int,
    repo_name: str,
    max_lockfiles_per_repo: int = 4,
) -> str:
    """Compute a deterministic digest of selected manifest and lockfile blob SHAs from a Git tree."""
    sha_by_path: Dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("type") != "blob":
            continue
        p = str(entry.get("path") or "")
        if p:
            sha_by_path[p] = str(entry.get("sha") or "")

    selected_manifests = manifest_paths_from_tree(entries, 100000)[:max_manifests_per_repo]
    selected_locks: List[str] = []
    if repo_name in LOCKFILE_SAMPLE_REPOS:
        locks = sorted(
            [
                str(e["path"])
                for e in entries
                if isinstance(e, dict)
                and e.get("type") == "blob"
                and Path(str(e.get("path", ""))).name == "package-lock.json"
                and not any(x in Path(str(e.get("path", ""))).parts for x in ("node_modules", "test", "tests", "examples", "docs"))
            ],
            key=lambda p: (p.count("/"), p),
        )
        selected_locks = locks[:max_lockfiles_per_repo]

    manifest_pairs = [[p, sha_by_path.get(p, "")] for p in selected_manifests]
    lock_pairs = [[p, sha_by_path.get(p, "")] for p in selected_locks]
    return _sha256_json_obj({"manifests": manifest_pairs, "lockfiles": lock_pairs})


def build_repo_scan_config_fingerprint(
    max_manifests_per_repo: int,
    repo_name: str,
    max_lockfiles_per_repo: int = 4,
) -> str:
    return _sha256_json_obj(
        {
            "extractor_version": EXTRACTOR_VERSION,
            "max_manifests_per_repo": int(max_manifests_per_repo),
            "max_lockfiles_per_repo": int(max_lockfiles_per_repo),
            "lockfile_sample_enabled": repo_name in LOCKFILE_SAMPLE_REPOS,
        }
    )


def _cache_entry_reusable(cached_entry: Optional[Dict[str, object]], config_fp: str) -> bool:
    if not isinstance(cached_entry, dict):
        return False
    if cached_entry.get("extractor_version") != EXTRACTOR_VERSION:
        return False
    if cached_entry.get("config_fingerprint") != config_fp:
        return False
    if cached_entry.get("status") not in {"extracted", "no_supported_dependencies"}:
        return False
    if cached_entry.get("tree_truncated") or cached_entry.get("errors"):
        return False
    return isinstance(cached_entry.get("edges"), list)


def scan_repo(
    owner,
    repo_name,
    default_branch,
    project_id,
    token,
    github_api_base,
    timeout_seconds,
    max_manifests_per_repo,
    *,
    cached_entry: Optional[Dict[str, object]] = None,
    repo_id: Optional[str] = None,
    max_lockfiles_per_repo: int = 4,
):
    checked_at = now_iso()
    config_fp = build_repo_scan_config_fingerprint(max_manifests_per_repo, repo_name, max_lockfiles_per_repo)
    base = f"{github_api_base}/repos/{owner}/{repo_name}"
    commit = github_get_json(f"{base}/commits/{urllib.parse.quote(default_branch, safe='')}", token, timeout_seconds)
    revision = commit["sha"]

    if _cache_entry_reusable(cached_entry, config_fp) and str(cached_entry.get("commit") or "") == str(revision):
        reused_edges = _deserialize_dep_edges(cached_entry.get("edges"), project_id)
        extracted_at = str(cached_entry.get("extracted_at") or cached_entry.get("scanned_at") or checked_at)
        report = {
            "repository": f"{owner}/{repo_name}",
            "repo_id": str(repo_id) if repo_id is not None else cached_entry.get("repo_id"),
            "commit": revision,
            "scanned_at": extracted_at,
            "extracted_at": extracted_at,
            "checked_at": checked_at,
            "cache_status": "commit_hit",
            "extractor_version": EXTRACTOR_VERSION,
            "config_fingerprint": config_fp,
            "manifest_tree_sha256": str(cached_entry.get("manifest_tree_sha256") or ""),
            "manifests_found": int(cached_entry.get("manifests_found") or 0),
            "manifests_read": 0,
            "manifest_limit_reached": False,
            "tree_truncated": False,
            "lockfiles": list(cached_entry.get("lockfiles") or []),
            "errors": [],
            "dependency_edges": len(reused_edges),
            "status": str(cached_entry.get("status") or ("extracted" if reused_edges else "no_supported_dependencies")),
        }
        return reused_edges, report

    tree_obj = github_get_json(f"{base}/git/trees/{revision}?recursive=1", token, timeout_seconds)
    entries = tree_obj.get("tree", [])
    all_paths = manifest_paths_from_tree(entries, 100000)
    paths = all_paths[:max_manifests_per_repo]
    tree_truncated = bool(tree_obj.get("truncated"))
    manifest_tree_sha256 = compute_manifest_tree_sha256(entries, max_manifests_per_repo, repo_name, max_lockfiles_per_repo)

    if (
        not tree_truncated
        and _cache_entry_reusable(cached_entry, config_fp)
        and str(cached_entry.get("manifest_tree_sha256") or "") == manifest_tree_sha256
    ):
        reused_edges = _deserialize_dep_edges(cached_entry.get("edges"), project_id)
        extracted_at = str(cached_entry.get("extracted_at") or cached_entry.get("scanned_at") or checked_at)
        report = {
            "repository": f"{owner}/{repo_name}",
            "repo_id": str(repo_id) if repo_id is not None else cached_entry.get("repo_id"),
            "commit": revision,
            "scanned_at": extracted_at,
            "extracted_at": extracted_at,
            "checked_at": checked_at,
            "cache_status": "manifest_tree_hit",
            "extractor_version": EXTRACTOR_VERSION,
            "config_fingerprint": config_fp,
            "manifest_tree_sha256": manifest_tree_sha256,
            "manifests_found": len(all_paths),
            "manifests_read": 0,
            "manifest_limit_reached": len(all_paths) > len(paths),
            "tree_truncated": False,
            "lockfiles": list(cached_entry.get("lockfiles") or []),
            "errors": [],
            "dependency_edges": len(reused_edges),
            "status": str(cached_entry.get("status") or ("extracted" if reused_edges else "no_supported_dependencies")),
        }
        return reused_edges, report

    extracted_at = now_iso()
    report = {
        "repository": f"{owner}/{repo_name}",
        "repo_id": str(repo_id) if repo_id is not None else None,
        "commit": revision,
        "scanned_at": extracted_at,
        "extracted_at": extracted_at,
        "checked_at": checked_at,
        "cache_status": "extracted_fresh",
        "extractor_version": EXTRACTOR_VERSION,
        "config_fingerprint": config_fp,
        "manifest_tree_sha256": manifest_tree_sha256,
        "manifests_found": len(all_paths),
        "manifests_read": 0,
        "manifest_limit_reached": len(all_paths) > len(paths),
        "tree_truncated": tree_truncated,
        "lockfiles": [],
        "errors": [],
    }
    lock_dirs = set()
    edges = []
    if repo_name in LOCKFILE_SAMPLE_REPOS:
        locks = sorted([str(e["path"]) for e in entries if e.get("type") == "blob"
                        and Path(str(e.get("path", ""))).name == "package-lock.json"
                        and not any(x in Path(str(e["path"])).parts for x in ("node_modules", "test", "tests", "examples", "docs"))],
                       key=lambda p: (p.count("/"), p))
        report["lockfile_limit_reached"] = len(locks) > max_lockfiles_per_repo
        for path in locks[:max_lockfiles_per_repo]:
            try:
                content = github_get_repo_content(owner, repo_name, path, revision, token, github_api_base, timeout_seconds)
                resolved = npm_lock_edges(content, project_id)
                edges.extend(resolved)
                lock_root = Path(path).parent
                lock_dirs.update(str(lock_root / workspace) for workspace in json.loads(content)["packages"]
                                 if not workspace or "node_modules" not in workspace.split("/"))
                report["lockfiles"].append({"path": path, "runtime_edges": len(resolved)})
            except Exception as exc:
                report["errors"].append(f"{path}: {exc}")
    for path in paths:
        if Path(path).name == "package.json" and str(Path(path).parent) in lock_dirs:
            continue  # Do not mix a declared range with the resolved installation.
        try:
            content = github_get_repo_content(owner, repo_name, path, revision, token, github_api_base, timeout_seconds)
            if not content:
                report["errors"].append(f"{path}: empty or unavailable content")
                continue
            report["manifests_read"] += 1
            for namespace, meta, proj, release, qualifier in parse_manifest_dependencies(path, content):
                if namespace and proj:
                    edges.append(DepEdge(project_id, make_library_id(namespace, meta, proj, normalize_version_text(release)), 1, qualifier, ""))
        except Exception as exc:
            report["errors"].append(f"{path}: {exc}")
    unique = {(e.library_id, e.direct, e.qualifier, e.parent_id): e for e in edges}
    report["dependency_edges"] = len(unique)
    report["status"] = "partial" if report["errors"] or report["tree_truncated"] or report["manifest_limit_reached"] or report.get("lockfile_limit_reached") else ("extracted" if unique else "no_supported_dependencies")
    return list(unique.values()), report


def edges_for_repo(*args, **kwargs) -> List[DepEdge]:
    return scan_repo(*args, **kwargs)[0]


def load_vuln_edges(db_path: Path) -> Dict[str, List[Dict[str, object]]]:
    if not db_path.exists():
        return {}

    out: Dict[str, List[Dict[str, object]]] = defaultdict(list)
    seen: set[Tuple[str, str]] = set()

    if db_path.suffix.lower() == ".json":
        payload = json.loads(db_path.read_text(encoding="utf-8"))
        if isinstance(payload, dict):
            for pkg_key, pkg_obj in payload.items():
                parts = str(pkg_key).split("|")
                if len(parts) < 3 or not isinstance(pkg_obj, dict):
                    continue
                namespace, meta, proj = parts[0], parts[1], parts[2]
                for rel_obj in pkg_obj.get("releases") or []:
                    if not isinstance(rel_obj, dict):
                        continue
                    rel = canonical_release(namespace, str(rel_obj.get("release") or ""))
                    if not rel:
                        continue
                    lid = make_library_id(namespace, meta, proj, rel)
                    # Ensure safe candidate versions are registered in out keys with empty CVE list
                    out.setdefault(lid, [])
                    for cve in rel_obj.get("cves") or []:
                        if not isinstance(cve, dict):
                            continue
                        cve_id = str(cve.get("cve_id") or "").strip()
                        if not cve_id:
                            continue
                        key = (lid, cve_id)
                        if key in seen:
                            continue
                        seen.add(key)
                        out[lid].append(
                            {
                                "cve_id": cve_id,
                                "cvss": float(cve.get("cvss") or 0.0),
                                "priority": str(cve.get("priority") or "P4"),
                                "exploitability": str(cve.get("exploitability") or "UNPROVEN"),
                            }
                        )
        return out

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT cve_id, namespace, meta, proj, release, cvss, priority, exploitability
            FROM vuln_version_edges
            """
        ).fetchall()
    finally:
        conn.close()

    for row in rows:
        release = canonical_release(row["namespace"], row["release"])
        lid = make_library_id(row["namespace"], row["meta"], row["proj"], release)
        key = (lid, row["cve_id"])
        if key in seen:
            continue
        seen.add(key)
        out[lid].append(
            {
                "cve_id": row["cve_id"],
                "cvss": float(row["cvss"] or 0.0),
                "priority": row["priority"] or "P4",
                "exploitability": row["exploitability"] or "UNPROVEN",
            }
        )
    return out


def write_csv(path: Path, rows: Sequence[Dict[str, object]], fieldnames: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def build_version_chain_rows(
    vulnerable_keys: Sequence[Tuple[str, str, str]],
    vuln_edge_map: Dict[str, List[Dict[str, object]]],
) -> List[Dict[str, object]]:
    rows = []
    release_id = 1000
    for key in sorted(set(vulnerable_keys)):
        namespace, meta, proj = key
        releases = [canonical_release(namespace, rel) for rel in VERSION_CHAIN_CANDIDATES.get(key, [])]
        # ensure versions that came from vuln ingestion are represented
        for lid in vuln_edge_map.keys():
            ns, me, pr, rel = parse_library_id(lid)
            rel = canonical_release(ns, rel)
            if (ns, me, pr) == key and rel not in releases:
                releases.append(rel)

        def sort_key(ver: str) -> Tuple[int, ...]:
            nums = []
            token = ""
            for ch in ver:
                if ch.isdigit():
                    token += ch
                elif token:
                    nums.append(int(token))
                    token = ""
            if token:
                nums.append(int(token))
            while len(nums) < 4:
                nums.append(0)
            return tuple(nums[:6])

        releases.sort(key=sort_key)

        for rel in releases:
            lid = make_library_id(namespace, meta, proj, rel)
            cves = vuln_edge_map.get(lid, [])
            max_cvss = max((float(item["cvss"]) for item in cves), default=0.0)
            rows.append(
                {
                    "library_id": lid,
                    "namespace": namespace,
                    "meta": meta,
                    "proj": proj,
                    "release": rel,
                    "release_id": release_id,
                    "max_cvss": round(max_cvss, 1),
                    "cve_count": len(cves),
                }
            )
            release_id += 1
    return rows


def write_scope_extract(scope: str, projects: Sequence[Project], edges: Sequence[DepEdge], db_path: Path, raw_root: Path) -> Dict[str, object]:
    vuln_edge_map = load_vuln_edges(db_path)

    raw_dir = raw_root / scope
    raw_dir.mkdir(parents=True, exist_ok=True)

    project_rows = [
        {
            "id": p.id,
            "namespace": p.namespace,
            "meta": p.meta,
            "proj": p.proj,
            "release": p.release,
            "project_ref": p.project_ref,
            "eonid": p.eonid,
            "department": p.department,
            "tai_system": p.tai_system,
        }
        for p in projects
    ]

    dep_rows = [
        {
            "consumer_id": e.consumer_id,
            "library_id": e.library_id,
            "direct": "unknown" if e.direct is None else e.direct,
            "qualifier": e.qualifier,
            "parent_id": e.parent_id,
        }
        for e in edges
    ]

    libs_in_graph = {e.library_id for e in edges}
    cve_lib_rows: List[Dict[str, object]] = []
    cve_edge_rows: List[Dict[str, object]] = []

    vulnerable_keys: List[Tuple[str, str, str]] = []

    for library_id in sorted(libs_in_graph):
        cve_rows = vuln_edge_map.get(library_id, [])
        if not cve_rows:
            continue
        namespace, meta, proj, release = parse_library_id(library_id)
        vulnerable_keys.append((namespace, meta, proj))
        max_cvss = max(float(item["cvss"]) for item in cve_rows)

        highest_priority = sorted((item["priority"] for item in cve_rows), key=lambda p: (p != "P1", p))[0]
        max_expl = sorted((item["exploitability"] for item in cve_rows), reverse=True)[0]

        tai, owner, dept = LIBRARY_ITSO.get((namespace, meta, proj), ("unknown", "unknown@example.org", "Unknown"))

        cve_lib_rows.append(
            {
                "library_id": library_id,
                "namespace": namespace,
                "meta": meta,
                "proj": proj,
                "release": release,
                "max_cvss": round(max_cvss, 1),
                "cve_count": len(cve_rows),
                "highest_priority": highest_priority,
                "max_exploitability": max_expl,
                "lib_tai_system": tai,
                "lib_primary_owner": owner,
                "lib_dept": dept,
            }
        )

        for item in cve_rows:
            cve_edge_rows.append(
                {
                    "library_id": library_id,
                    "cve_id": item["cve_id"],
                    "cvss_base": round(float(item["cvss"]), 1),
                    "cvss_temporal": round(float(item["cvss"]), 1),
                    "priority": item["priority"],
                    "exploitability": item["exploitability"],
                }
            )

    version_chain_rows = build_version_chain_rows(vulnerable_keys, vuln_edge_map)

    # Amplifiers derive from parent ids on transitive vulnerable edges.
    amp_counter: Dict[Tuple[str, str], set] = defaultdict(set)
    for edge in edges:
        if edge.direct != 0:
            continue
        if not edge.parent_id:
            continue
        if edge.library_id not in {row["library_id"] for row in cve_lib_rows}:
            continue
        amp_counter[(edge.library_id, edge.parent_id)].add(edge.consumer_id)

    amp_rows = []
    for (cve_lib_id, amp_id), consumers in sorted(amp_counter.items()):
        c_ns, c_meta, c_proj, c_rel = parse_library_id(cve_lib_id)
        a_ns, a_meta, a_proj, a_rel = parse_library_id(amp_id)
        amp_rows.append(
            {
                "cve_lib_id": cve_lib_id,
                "cve_lib_coords": f"{c_ns}/{c_meta}/{c_proj}@{c_rel}",
                "amplifier_id": amp_id,
                "amplifier_coords": f"{a_ns}/{a_meta}/{a_proj}@{a_rel}",
                "root_projects_affected": len(consumers),
            }
        )

    write_csv(
        raw_dir / "01-consumer-projects.csv",
        project_rows,
        ["id", "namespace", "meta", "proj", "release", "project_ref", "eonid", "department", "tai_system"],
    )
    write_csv(
        raw_dir / "02-dep-edges.csv",
        dep_rows,
        ["consumer_id", "library_id", "direct", "qualifier", "parent_id"],
    )
    write_csv(
        raw_dir / "03-cve-libs.csv",
        cve_lib_rows,
        [
            "library_id",
            "namespace",
            "meta",
            "proj",
            "release",
            "max_cvss",
            "cve_count",
            "highest_priority",
            "max_exploitability",
            "lib_tai_system",
            "lib_primary_owner",
            "lib_dept",
        ],
    )
    write_csv(
        raw_dir / "04-version-chain.csv",
        version_chain_rows,
        ["library_id", "namespace", "meta", "proj", "release", "release_id", "max_cvss", "cve_count"],
    )
    write_csv(
        raw_dir / "05-amplifiers.csv",
        amp_rows,
        ["cve_lib_id", "cve_lib_coords", "amplifier_id", "amplifier_coords", "root_projects_affected"],
    )
    write_csv(
        raw_dir / "06-cve-edges.csv",
        cve_edge_rows,
        ["library_id", "cve_id", "cvss_base", "cvss_temporal", "priority", "exploitability"],
    )

    return {
        "scope": scope,
        "projects": len(project_rows),
        "dep_edges": len(dep_rows),
        "cve_libs": len(cve_lib_rows),
        "cve_edges": len(cve_edge_rows),
        "amplifiers": len(amp_rows),
    }


def extract_synthetic(scope: str, db_path: Path, raw_root: Path) -> Dict[str, object]:
    projects = sample_projects()
    edges = sample_edges(projects)
    return write_scope_extract(scope=scope, projects=projects, edges=edges, db_path=db_path, raw_root=raw_root)


def load_inventory_cache(cache_path: Optional[Path]) -> Dict[str, object]:
    if cache_path is None or not cache_path.exists():
        return {"schema_version": INVENTORY_CACHE_SCHEMA_VERSION, "extractor_version": EXTRACTOR_VERSION, "repositories": {}}
    try:
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
    except Exception:
        return {"schema_version": INVENTORY_CACHE_SCHEMA_VERSION, "extractor_version": EXTRACTOR_VERSION, "repositories": {}}
    if not isinstance(payload, dict) or payload.get("schema_version") != INVENTORY_CACHE_SCHEMA_VERSION:
        return {"schema_version": INVENTORY_CACHE_SCHEMA_VERSION, "extractor_version": EXTRACTOR_VERSION, "repositories": {}}
    repos_map = payload.get("repositories")
    return {
        "schema_version": INVENTORY_CACHE_SCHEMA_VERSION,
        "extractor_version": str(payload.get("extractor_version") or ""),
        "repositories": dict(repos_map) if isinstance(repos_map, dict) else {},
    }


def save_inventory_cache(cache_path: Path, payload: Dict[str, object]) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cache_path.with_suffix(cache_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    tmp_path.replace(cache_path)


def extract_finos_github_org(
    scope: str,
    db_path: Path,
    raw_root: Path,
    github_org: str,
    github_token: Optional[str],
    github_api_base: str,
    include_archived: bool,
    max_repos: int,
    parallelism: int,
    timeout_seconds: int,
    max_manifests_per_repo: int,
    *,
    include_forks: bool = False,
    excluded_repositories: Sequence[str] = (),
    inventory_cache_path: Optional[Path] = None,
    max_lockfiles_per_repo: int = 4,
    max_allowed_repo_shrink_ratio: Optional[float] = None,
    allow_shrink: bool = False,
) -> Dict[str, object]:
    token = get_github_token(github_token)
    excluded_set = {str(x).strip().lower() for x in excluded_repositories if str(x).strip()}
    discovered = list_org_repositories(
        org=github_org,
        token=token,
        github_api_base=github_api_base,
        timeout_seconds=timeout_seconds,
        include_archived=include_archived,
        max_repos=max_repos,
        include_forks=include_forks,
    )
    repos = [
        row
        for row in discovered
        if str(row.get("name") or "").strip().lower() not in excluded_set
        and f"{github_org}/{str(row.get('name') or '').strip()}".lower() not in excluded_set
    ]

    prior_cache = load_inventory_cache(inventory_cache_path)
    prior_repos_by_name = prior_cache.get("repositories") if isinstance(prior_cache.get("repositories"), dict) else {}
    prior_repos_by_id: Dict[str, Tuple[str, Dict[str, object]]] = {}
    for prev_name, prev_entry in prior_repos_by_name.items():
        if isinstance(prev_entry, dict) and prev_entry.get("repo_id") is not None:
            prior_repos_by_id[str(prev_entry["repo_id"])] = (str(prev_name), prev_entry)

    # Fail-closed repository shrink guard before mutating raw extracts or cache (#73 Workstream 1)
    prior_count = len(prior_repos_by_name)
    if (
        max_allowed_repo_shrink_ratio is not None
        and prior_count > 0
        and not allow_shrink
    ):
        shrink_ratio = max(0.0, (prior_count - len(repos)) / float(prior_count))
        if shrink_ratio > float(max_allowed_repo_shrink_ratio):
            raise RuntimeError(
                f"Repository count shrunk from {prior_count} to {len(repos)} "
                f"({shrink_ratio:.1%} > {float(max_allowed_repo_shrink_ratio):.1%}); refusing to replace inventory."
            )

    projects: List[Project] = []
    for idx, row in enumerate(repos):
        name = str(row.get("name") or "")
        if not name:
            continue
        default_branch = str(row.get("default_branch") or "main")
        proj_id = f"github|{github_org}|{name}"
        topics = row.get("topics", [])
        department = "FINOS OSS" if github_org == "finos" else f"{github_org} OSS"
        if isinstance(topics, list) and topics:
            first_topic = next((str(x) for x in topics if str(x).strip()), "")
            if first_topic:
                department = first_topic
        projects.append(
            Project(
                id=proj_id,
                namespace="github",
                meta=github_org,
                proj=name,
                release=default_branch,
                project_ref=f"github/{github_org}/{name}",
                eonid=f"{github_org.upper()}-{10000 + idx}",
                department=department,
                tai_system=name.replace("-", "_").upper(),
            )
        )

    dep_edges: List[DepEdge] = []
    failures: List[str] = []
    reports: List[Dict[str, object]] = []
    repo_rows_by_name = {str(row.get("name") or ""): row for row in repos}
    next_cache_repos: Dict[str, Dict[str, object]] = {}
    matched_prior_names: set = set()
    added_repositories: List[str] = []
    renamed_repositories: List[Dict[str, str]] = []
    commit_cache_hits = 0
    manifest_tree_cache_hits = 0
    extracted_fresh_count = 0

    with ThreadPoolExecutor(max_workers=max(1, parallelism)) as pool:
        futures = {}
        for project in projects:
            repo_row = repo_rows_by_name.get(project.proj, {})
            default_branch = str(repo_row.get("default_branch") or project.release or "main")
            full_name = f"{github_org}/{project.proj}"
            repo_id_str = str(repo_row["id"]) if repo_row.get("id") is not None else None
            cached_entry = None
            if full_name in prior_repos_by_name and isinstance(prior_repos_by_name[full_name], dict):
                cached_entry = prior_repos_by_name[full_name]
                matched_prior_names.add(full_name)
            elif repo_id_str is not None and repo_id_str in prior_repos_by_id:
                old_name, prev_entry = prior_repos_by_id[repo_id_str]
                cached_entry = prev_entry
                matched_prior_names.add(old_name)
                if old_name != full_name:
                    renamed_repositories.append({"from": old_name, "to": full_name, "repo_id": repo_id_str})
            elif prior_count > 0:
                added_repositories.append(full_name)

            fut = pool.submit(
                scan_repo,
                github_org,
                project.proj,
                default_branch,
                project.id,
                token,
                github_api_base,
                timeout_seconds,
                max_manifests_per_repo,
                cached_entry=cached_entry,
                repo_id=repo_id_str,
                max_lockfiles_per_repo=max_lockfiles_per_repo,
            )
            futures[fut] = (project.proj, full_name, repo_id_str)

        for fut in as_completed(futures):
            repo_name, full_name, repo_id_str = futures[fut]
            try:
                repo_edges, report = fut.result()
                dep_edges.extend(repo_edges)
                reports.append(report)
                cs = report.get("cache_status")
                if cs == "commit_hit":
                    commit_cache_hits += 1
                elif cs == "manifest_tree_hit":
                    manifest_tree_cache_hits += 1
                else:
                    extracted_fresh_count += 1
                next_cache_repos[full_name] = {
                    "repository": full_name,
                    "repo_id": repo_id_str,
                    "commit": report.get("commit"),
                    "manifest_tree_sha256": report.get("manifest_tree_sha256"),
                    "extractor_version": report.get("extractor_version"),
                    "config_fingerprint": report.get("config_fingerprint"),
                    "extracted_at": report.get("extracted_at"),
                    "checked_at": report.get("checked_at"),
                    "manifests_found": report.get("manifests_found"),
                    "lockfiles": report.get("lockfiles", []),
                    "tree_truncated": bool(report.get("tree_truncated")),
                    "errors": list(report.get("errors") or []),
                    "status": report.get("status"),
                    "edges": [_serialize_dep_edge(e) for e in repo_edges],
                }
            except Exception as exc:
                failures.append(f"{repo_name}: {exc}")
                reports.append(
                    {
                        "repository": full_name,
                        "repo_id": repo_id_str,
                        "status": "failed",
                        "cache_status": "failed",
                        "checked_at": now_iso(),
                        "errors": [str(exc)],
                    }
                )

    removed_repositories = sorted(name for name in prior_repos_by_name if name not in matched_prior_names)
    stats = write_scope_extract(scope=scope, projects=projects, edges=dep_edges, db_path=db_path, raw_root=raw_root)
    report_path = raw_root / scope / "coverage.json"
    sorted_reports = sorted(reports, key=lambda r: str(r["repository"]))
    report_path.write_text(json.dumps(sorted_reports, indent=2) + "\n")
    membership_delta = {
        "added_repositories": sorted(added_repositories),
        "removed_repositories": removed_repositories,
        "renamed_repositories": sorted(renamed_repositories, key=lambda x: x["to"]),
        "failed_repositories": sorted(r["repository"] for r in sorted_reports if r.get("status") == "failed"),
        "truncated_repositories": sorted(r["repository"] for r in sorted_reports if r.get("tree_truncated")),
        "commit_cache_hits": commit_cache_hits,
        "manifest_tree_cache_hits": manifest_tree_cache_hits,
        "extracted_fresh": extracted_fresh_count,
        "extractor_version": EXTRACTOR_VERSION,
    }
    (raw_root / scope / "inventory-delta.json").write_text(json.dumps(membership_delta, indent=2) + "\n")

    if inventory_cache_path is not None and not failures:
        save_inventory_cache(
            inventory_cache_path,
            {
                "schema_version": INVENTORY_CACHE_SCHEMA_VERSION,
                "extractor_version": EXTRACTOR_VERSION,
                "updated_at": now_iso(),
                "repositories": next_cache_repos,
            },
        )

    stats["github_org"] = github_org
    stats["repo_failures"] = len(failures)
    stats["repos_total"] = len(projects)
    stats["repos_with_deps"] = len({edge.consumer_id for edge in dep_edges})
    stats["github_token_used"] = bool(token)
    stats["inventory_cache"] = membership_delta
    if failures:
        sample = failures[:20]
        stats["failure_examples"] = sample
    return stats


def cyclonedx_external_ref(component: Dict[str, object], ref_type: str) -> str:
    refs = component.get("externalReferences") or []
    if not isinstance(refs, list):
        return ""
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        if str(ref.get("type") or "").lower() == ref_type.lower():
            return str(ref.get("url") or "").strip()
    return ""


def project_ref_from_cyclonedx(component: Dict[str, object], sbom_file: Path) -> str:
    vcs = cyclonedx_external_ref(component, "vcs")
    if vcs:
        cleaned = vcs.removesuffix(".git")
        marker = "github.com/"
        if marker in cleaned:
            return "github/" + cleaned.split(marker, 1)[1].strip("/")
        return cleaned
    return f"sbom/{sbom_file.name}"


def direct_refs_from_cyclonedx(payload: Dict[str, object], root_ref: str) -> set:
    direct: set = set()
    deps = payload.get("dependencies") or []
    if not isinstance(deps, list):
        return direct
    for row in deps:
        if not isinstance(row, dict):
            continue
        if str(row.get("ref") or "") != root_ref:
            continue
        depends_on = row.get("dependsOn") or []
        if isinstance(depends_on, list):
            direct.update(str(item) for item in depends_on if str(item).strip())
    return direct


def dependency_parent_map_from_cyclonedx(payload: Dict[str, object], root_ref: str) -> Dict[str, str]:
    """Map each non-root component ref to its first parent ref in the SBOM graph."""

    parent_by_child: Dict[str, str] = {}
    deps = payload.get("dependencies") or []
    if not isinstance(deps, list):
        return parent_by_child
    for row in deps:
        if not isinstance(row, dict):
            continue
        parent = str(row.get("ref") or "")
        if not parent:
            continue
        depends_on = row.get("dependsOn") or []
        if not isinstance(depends_on, list):
            continue
        for child in depends_on:
            child_ref = str(child or "")
            if not child_ref or child_ref == root_ref:
                continue
            parent_by_child.setdefault(child_ref, parent)
    return parent_by_child


def extract_from_estate(
    scope: str,
    source_paths: Optional[Sequence[Path]] = None,
    db_path: Optional[Path] = None,
    raw_root: Path = DEFAULT_RAW_ROOT,
    *,
    estate_paths: Optional[Sequence[Path]] = None,
    vuln_db_path: Optional[Path] = None,
) -> Dict[str, object]:
    """Import CycloneDX, SPDX, and/or company inventory feeds via the versioned estate contract (#22).

    Separates application, build, and deployment identities so repeated SBOM imports
    do not inflate application or exposure counts, preserves full PURLs/qualifiers/digests/paths,
    and represents missing dependency graphs explicitly as `unknown` (`direct = None`).
    """
    from estate_import import import_estate_sources

    resolved_paths = source_paths if source_paths is not None else (estate_paths or [])
    resolved_db = db_path if db_path is not None else (vuln_db_path or DEFAULT_DB)

    estate = import_estate_sources(resolved_paths, scope=scope)
    projects: List[Project] = []
    edges: List[DepEdge] = []
    seen_edges: set = set()

    for idx, app in enumerate(estate.get("applications") or []):
        project_id = str(app["application_id"])
        projects.append(
            Project(
                id=project_id,
                namespace=str(app.get("namespace") or "github"),
                meta=str(app.get("meta") or "imported"),
                proj=str(app.get("proj") or slugify(str(app.get("name") or "app"))),
                release=str(app.get("release") or "0.0.0"),
                project_ref=str(app.get("project_ref") or f"github/imported/{project_id}"),
                eonid=str(app.get("eonid") or f"SBOM-{idx + 1}"),
                department=str(app.get("department") or "SBOM Scan"),
                tai_system=str(app.get("tai_system") or app.get("name") or project_id),
            )
        )

        # Deduplicate edges per (application, library_id, direct_classification, qualifier, parent_id)
        for comp in sorted(app.get("components") or [], key=lambda c: str(c.get("library_id") or "")):
            library_id = str(comp.get("library_id") or "")
            if not library_id:
                continue
            qualifier = str(comp.get("qualifier") or "runtime")
            dep_class = str(comp.get("dependency_classification") or "unknown")
            direct: Optional[int] = 1 if dep_class == "direct" else (0 if dep_class == "transitive" else None)
            parent_ids = comp.get("parent_ids") or [""]
            if dep_class != "transitive":
                parent_ids = [""]

            for parent_id in parent_ids:
                key = (project_id, library_id, direct, qualifier, parent_id)
                if key in seen_edges:
                    continue
                seen_edges.add(key)
                edges.append(DepEdge(project_id, library_id, direct, qualifier, parent_id))

    stats = write_scope_extract(scope=scope, projects=projects, edges=edges, db_path=resolved_db, raw_root=raw_root)
    raw_dir = raw_root / scope
    raw_dir.mkdir(parents=True, exist_ok=True)
    contract_path = raw_dir / "07-estate-contract.json"
    contract_path.write_text(json.dumps(estate, indent=2) + "\n", encoding="utf-8")

    report = estate.get("completeness_report") or {}
    return {
        **stats,
        "sbom_dir": str(resolved_paths[0]) if resolved_paths else "",
        "sboms": int(report.get("raw_sbom_documents_imported") or len(projects)),
        "deduplicated_applications": len(projects),
        "distinct_builds": int(report.get("distinct_builds") or len(projects)),
        "distinct_deployments": int(report.get("distinct_deployments") or len(projects)),
        "completeness_report": report,
    }


def extract_from_cyclonedx(scope: str, sbom_dir: Path, db_path: Path, raw_root: Path) -> Dict[str, object]:
    """Import CycloneDX SBOMs as project inventory plus dependency edges."""

    return extract_from_estate(scope=scope, source_paths=[sbom_dir], db_path=db_path, raw_root=raw_root)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", default="finos-sample-platform")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--raw-root", type=Path, default=DEFAULT_RAW_ROOT)
    parser.add_argument(
        "--source",
        choices=["synthetic", "cyclonedx", "spdx", "estate", "finos-github"],
        default="synthetic",
    )
    parser.add_argument("--sbom-dir", type=Path, help="Directory or file containing CycloneDX/SPDX/inventory documents")
    parser.add_argument(
        "--estate-input",
        type=Path,
        action="append",
        default=[],
        help="One or more directories or files (CycloneDX, SPDX, or company inventory JSON/CSV)",
    )
    parser.add_argument("--github-org", default=DEFAULT_GITHUB_ORG)
    parser.add_argument("--github-token", default="", help="Optional GitHub token; falls back to gh auth token when available")
    parser.add_argument("--github-api-base", default=DEFAULT_GITHUB_API)
    parser.add_argument("--github-include-archived", action="store_true")
    parser.add_argument("--github-max-repos", type=int, default=0, help="0 means all repos")
    parser.add_argument("--github-parallelism", type=int, default=DEFAULT_GITHUB_PARALLELISM)
    parser.add_argument("--github-timeout-seconds", type=int, default=DEFAULT_GITHUB_TIMEOUT_SECONDS)
    parser.add_argument("--github-max-manifests-per-repo", type=int, default=DEFAULT_GITHUB_MAX_MANIFESTS_PER_REPO)
    parser.add_argument("--github-max-lockfiles-per-repo", type=int, default=4)
    parser.add_argument("--github-include-forks", action="store_true")
    parser.add_argument("--github-exclude-repo", action="append", default=[], help="Repository name(s) to exclude")
    parser.add_argument("--inventory-cache", type=Path, default=None, help="Optional incremental repo inventory cache JSON path")
    parser.add_argument("--max-shrink-ratio", type=float, default=None, help="Optional max repository shrink ratio (0.0-1.0)")
    parser.add_argument("--allow-shrink", action="store_true", help="Permit repository shrink above --max-shrink-ratio")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    if args.source == "synthetic":
        stats = extract_synthetic(args.scope, args.db, args.raw_root)
    elif args.source in {"cyclonedx", "spdx", "estate"}:
        inputs = list(args.estate_input or [])
        if args.sbom_dir:
            inputs.insert(0, args.sbom_dir)
        if not inputs:
            raise SystemExit(f"--sbom-dir or --estate-input is required for --source {args.source}")
        stats = extract_from_estate(args.scope, inputs, args.db, args.raw_root)
    else:
        stats = extract_finos_github_org(
            scope=args.scope,
            db_path=args.db,
            raw_root=args.raw_root,
            github_org=args.github_org,
            github_token=str(args.github_token or "").strip() or None,
            github_api_base=args.github_api_base.rstrip("/"),
            include_archived=bool(args.github_include_archived),
            max_repos=max(0, int(args.github_max_repos or 0)),
            parallelism=max(1, int(args.github_parallelism or 1)),
            timeout_seconds=max(5, int(args.github_timeout_seconds or DEFAULT_GITHUB_TIMEOUT_SECONDS)),
            max_manifests_per_repo=max(1, int(args.github_max_manifests_per_repo or DEFAULT_GITHUB_MAX_MANIFESTS_PER_REPO)),
            include_forks=bool(args.github_include_forks),
            excluded_repositories=list(args.github_exclude_repo or []),
            inventory_cache_path=args.inventory_cache,
            max_lockfiles_per_repo=max(0, int(args.github_max_lockfiles_per_repo if args.github_max_lockfiles_per_repo is not None else 4)),
            max_allowed_repo_shrink_ratio=args.max_shrink_ratio,
            allow_shrink=bool(args.allow_shrink),
        )

    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
