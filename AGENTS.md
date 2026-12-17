# AGENTS.md

Guidance for AI coding agents (Claude Code, Codex, Cursor, Copilot, Gemini CLI, etc.) working in this repository.

## What this is

OSERA Risk Navigator (FINOS): a Python data pipeline that emits a static `data/<scope>.json`, plus a single-file vanilla-JS viewer (`tool/risk-navigator.html`) that reads it. There is no server and no frontend build step. Vite is only a dev static server, and Docusaurus (`website/`) only builds the docs site.

Authoritative docs: `SPEC.md` is the data and UI contract (§4.1 is the pipeline↔viewer schema, §5 the computational rules, §6 the views). `IMPLEMENTATION.md` records design decisions. `docs/` holds the Docusaurus content, including `finos-refresh.md` and `patch-feeds.md`. SPEC §15 ("Notes for an AI coding agent") lists the standing rules. The one most often missed: a change to dataset shape, pipeline requirements, UI behaviour or prerequisites updates `SPEC.md` and the matching `docs/` page in the same change.

## Commands

Prerequisites: Node 24 (`.node-version`, used by CI; SPEC §0 still says 20+), Python 3.11+ (CI uses 3.12), `pip install -r requirements-dev.txt` (pytest only; the pipeline uses the stdlib).

```bash
npm test                                   # python3 -m pytest -q  (all Python tests)
python3 -m pytest tests/test_safe_version.py::test_canonical_release_strips_tag_v_for_registry_versions -q   # single Python test
npm run test:patches                       # node --test tests/patch-*.test.mjs (viewer JS modules)
node --test tests/patch-planner.test.mjs   # single JS test file
npm run docs:install && npm run docs:build # Docusaurus build (CI runs this)
npm run dev                                # Vite, opens /tool/risk-navigator.html
npm run dev:oss-risk                       # OSS-risk scorecard browser
```

CI (`.github/workflows/pr-checks.yml`) runs the docs build, `test:patches` and pytest. Run all three before pushing. It only triggers on PRs that touch its path filter (`scripts/`, `tool/`, `tests/`, `docs/`, `data/`, `website/`, `oss-risk/`, package/requirements files), so top-level Markdown changes run no CI. pytest collects only `tests/` (`pytest.ini`).

Dataset builds (each one is ingest → fetch external → extract → build → validate):

```bash
npm run build:all                          # synthetic sample: finos-sample-platform
npm run build:all:finos-sbom-demo          # from committed CycloneDX in data/sboms/
npm run build:all:finos-deep-sbom-demo     # curated deep graph demo
npm run refresh:finos                      # full FINOS org snapshot (needs gh auth / GH_TOKEN, network, multi-GB OSV)
npm run refresh:oss-risk                   # oss-risk scorecards; validate with npm run validate:oss-risk
npm run validate:dataset                   # schema-validate a built dataset (also :finos-org, etc.)
```

`build:all` works from a clean checkout: `ingest:vulns` generates the OSV sample zip it needs. The `*:finos-org` scripts call the GitHub API and need `gh auth login` or `GH_TOKEN`.

## Architecture

**Pipeline (`scripts/`)**, connected through files on disk:
1. `ingest_vulns.py` loads OSV into SQLite `data/vulns.db`. It can filter by a package allowlist from `build_package_allowlist.py` and skips re-ingest when the fingerprint of its inputs is unchanged.
2. `fetch_external.py` writes CISA KEV and FIRST EPSS to `data/external/{kev,epss}.json`.
3. `extract_org.py` writes six raw audit CSVs to `data/raw/<scope>/`. Sources are `synthetic`, `cyclonedx` (SBOM dir) or `finos-github` (live GitHub manifests). Every source produces the same CSV contract, so nothing downstream changes when the source does.
4. `build_dataset.py` joins the CSVs with KEV/EPSS/OSV and deps.dev release dates (cached in `data/external/depsdev_versions_cache.json`) into `data/<scope>.json`. A `--meta-overlay` adds UI metadata (labels, frameworks, icons).
5. `validate_dataset.py` validates the schema.

`scripts/common.py` holds the GA-only nearest-safe-version walker. It drives effort classification (PATCH/MINOR/MAJOR/DEAD_END) and the `BACKPATCH_PROBABLE` / `BACKPATCH_LIKELY` / `CREATE_PATCH` actions defined in SPEC §1.1 and §5.1. `refresh_finos.py` and `incremental_refresh_pipeline.py` orchestrate the FINOS snapshot. `purl_identity.py`, `patch_*.py`, `estate_import.py` and `osera_backlog.py` implement the patch-feed / OSERA estate features.

**Viewer (`tool/`)**: `risk-navigator.html` (~7.4k lines: inline CSS and JS, Markdown help text) plus ES modules in `tool/patches/*.mjs`, `tool/purl-identity.mjs` and `tool/pipeline-status.mjs`. `tool/manifest.json` lists the datasets in the selector. Entries need `label` and `url`, and `description`, `coverage`, `limitations` etc. are optional. Node unit-tests the JS modules directly through `tests/patch-*.test.mjs`. Several features have a Python twin (e.g. `purl_identity.py` ↔ `purl-identity.mjs`, `patch_opportunity_planner.py` ↔ `patches/planner.mjs`), so check whether a logic change must be mirrored.

**Serving paths**: the site serves the viewer at both `/tool/` and `/tools/`. Adding a new top-level file under `tool/` means updating both `vite.config.js` (dev aliases for `/tools/...`) and `website/scripts/copy-tool-assets.mjs` (the copy list for the Pages/Netlify build). `tool/patches/` is copied recursively.

**`oss-risk/`**: a separate prototype that scores library vitality and enterprise risk. It has its own collectors, schema and model, and `browser.html`.

## Data policy

- Committed: the synthetic, SBOM-demo and deep-SBOM-demo datasets with their raw CSVs and SBOMs, plus the FINOS org snapshot (`data/finos-github-org.json` ≤ **5 MiB**, `data/finos-coverage.json` ≤ **256 KiB**, enforced by publication and CI).
- Gitignored, under `data/local/`: OSV dumps, SQLite DBs, caches, raw FINOS CSVs, cloned repos.
- Built JSON and public docs must not contain machine-local absolute paths, usernames or workstation-specific setup (SPEC §0, §3.1).
- Refresh workflows open review PRs and never auto-merge. A failed signal download blocks publication; synthetic data is never substituted.

## Repo conventions

- In new or edited workflows, pin every `uses:` to a full commit SHA with the tag in a trailing comment, and start each job with `step-security/harden-runner` (egress `audit`). `refresh-finos.yml` and `refresh-oss-risk.yml` don't follow this yet: they use tag refs, and `refresh-finos.yml` has no harden-runner.
- The viewer stays framework-free vanilla JS with no runtime JS dependencies.
- Security issues go through private disclosure (`SECURITY.md`), never public issues.
