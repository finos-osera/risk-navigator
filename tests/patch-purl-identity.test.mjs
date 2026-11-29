import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  canonicalLibraryId,
  canonicalPackageId,
  formatPurl,
  isVersionRangeOrUnresolved,
  makeLibraryId,
  makePackageId,
  parseLibraryId,
  parsePackageId,
  parsePurlSpec,
  sameArtifactPurl,
  samePackagePurl
} from '../tool/purl-identity.mjs';
import { analyze, estateRows, inventoryLibraries, libraryPurl, normalizeFeed, purl, sameArtifact } from '../tool/patches/catalog.mjs';

test('PURL parser and formatter round-trip Maven, scoped npm, PyPI, and RPM identities', () => {
  const maven = makeLibraryId('maven', 'org.springframework', 'spring-web', '5.3.39');
  assert.equal(maven, 'pkg:maven/org.springframework/spring-web@5.3.39');
  assert.equal(makePackageId('maven', 'org.springframework', 'spring-web'), 'pkg:maven/org.springframework/spring-web');
  assert.deepEqual(parseLibraryId(maven), {
    namespace: 'maven',
    meta: 'org.springframework',
    proj: 'spring-web',
    release: '5.3.39'
  });

  const scopedNpm = makeLibraryId('npm', '@finos', 'perspective', '2.10.0');
  assert.equal(scopedNpm, 'pkg:npm/%40finos/perspective@2.10.0');
  assert.deepEqual(parseLibraryId(scopedNpm), {
    namespace: 'npm',
    meta: '@finos',
    proj: 'perspective',
    release: '2.10.0'
  });

  const pypi = canonicalLibraryId('pypi||Friendly_BARD|v1.2.0');
  assert.equal(pypi, 'pkg:pypi/friendly-bard@1.2.0');
  assert.equal(canonicalPackageId('pypi||Friendly_BARD'), 'pkg:pypi/friendly-bard');

  const rpm = makeLibraryId('rpm', 'rhel', 'xz', '5.4.5-1');
  assert.equal(rpm, 'pkg:rpm/rhel/xz@5.4.5-1');
  assert.deepEqual(parsePackageId('pkg:rpm/rhel/xz'), {
    namespace: 'rpm',
    meta: 'rhel',
    proj: 'xz'
  });
});

test('Legacy pipe IDs and canonical PURLs work seamlessly in inventoryLibraries and estateRows', () => {
  const dataset = {
    consumer_projects: [{ id: 'github|finos|demo-app' }],
    libraries: [
      {
        id: 'pkg:maven/org.springframework/spring-web@5.3.39',
        namespace: 'maven',
        meta: 'org.springframework',
        proj: 'spring-web',
        release: '5.3.39',
        cves: [{ cve_id: 'CVE-2024-38816' }],
        consumer_project_ids: ['github|finos|demo-app'],
        direct_consumer_project_ids: ['github|finos|demo-app']
      }
    ],
    dependency_inventory: {
      schema_version: 1,
      libraries: [
        'pkg:maven/org.springframework/spring-web@5.3.39',
        'pkg:npm/%40finos/perspective@2.10.0',
        'npm||legacy-pipe-lib|1.0.0'
      ],
      projects: ['github|finos|demo-app'],
      edge_columns: ['project', 'library', 'direct', 'qualifier', 'parent'],
      edges: [
        [0, 0, 1, 'runtime', null],
        [0, 1, 1, 'runtime', null],
        [0, 2, 0, 'runtime', 1]
      ]
    }
  };

  const expanded = inventoryLibraries(dataset);
  assert.equal(expanded.length, 3);
  const rows = estateRows(dataset);
  const identities = rows.map(r => r.identity).sort();
  assert.deepEqual(identities, [
    'pkg:maven/org.springframework/spring-web@5.3.39',
    'pkg:npm/%40finos/perspective@2.10.0',
    'pkg:npm/legacy-pipe-lib@1.0.0'
  ]);
});

test('Rejects non-package project/scope identities and unresolved version ranges', () => {
  assert.deepEqual(parseLibraryId('github|finos|legend-studio'), {
    namespace: '',
    meta: '',
    proj: '',
    release: ''
  });
  assert.equal(canonicalLibraryId('github|finos|legend-studio'), '');
  assert.equal(purl('github|finos|legend-studio'), null);
  assert.equal(isVersionRangeOrUnresolved('^1.2.0'), true);
  assert.equal(isVersionRangeOrUnresolved('${project.version}'), true);
  assert.equal(isVersionRangeOrUnresolved('5.3.39'), false);
  assert.equal(
    sameArtifact(
      'pkg:npm/%40scope/pkg@1.0.0?arch=x64&os=linux#lib/index.js',
      'pkg:npm/%40scope/pkg@1.0.0?os=linux&arch=x64#lib/index.js'
    ),
    true
  );
  assert.equal(
    samePackagePurl('pkg:npm/%40scope/pkg@1.0.0', 'pkg:npm/%40scope/pkg@2.0.0'),
    true
  );
});

test('Compact inventory expansion preserves distinct qualifiers and subpaths without conflating artifacts', () => {
  const defaultPurl = 'pkg:maven/org.example/demo@1.0';
  const sourcesPurl = 'pkg:maven/org.example/demo@1.0?classifier=sources';
  const subpathPurl = 'pkg:maven/org.example/demo@1.0#META-INF/module';
  const unsortedQualA = 'pkg:maven/org.example/demo@1.0?type=jar&classifier=tests';
  const unsortedQualB = 'pkg:maven/org.example/demo@1.0?classifier=tests&type=jar';

  const dataset = {
    consumer_projects: [{ id: 'github|finos|demo-app' }],
    libraries: [],
    dependency_inventory: {
      schema_version: 1,
      libraries: [defaultPurl, sourcesPurl, subpathPurl, unsortedQualA, unsortedQualB],
      projects: ['github|finos|demo-app'],
      edge_columns: ['project', 'library', 'direct', 'qualifier', 'parent'],
      edges: [
        [0, 0, 1, 'runtime', null],
        [0, 1, 1, 'runtime', null],
        [0, 2, 0, 'runtime', 0],
        [0, 3, 1, 'test', null],
        [0, 4, 0, 'test', 0],
      ],
    },
  };

  const expanded = inventoryLibraries(dataset);
  assert.deepEqual(
    expanded.map(lib => lib.id).sort(),
    [
      defaultPurl,
      subpathPurl,
      sourcesPurl,
      unsortedQualB,
    ].sort()
  );
  assert.deepEqual(
    expanded.map(lib => lib.purl).sort(),
    [
      defaultPurl,
      subpathPurl,
      sourcesPurl,
      unsortedQualB,
    ].sort()
  );

  const rows = estateRows(dataset);
  assert.deepEqual(
    rows.map(row => row.identity).sort(),
    [
      defaultPurl,
      subpathPurl,
      sourcesPurl,
      unsortedQualB,
    ].sort()
  );

  const feed = normalizeFeed({
    schema_version: 1,
    id: 'qual-test',
    provider: 'OSERA',
    generated_at: '2026-11-28T00:00:00Z',
    patches: [
      {
        id: 'fix-default',
        target: defaultPurl,
        source_versions: ['0.9'],
        advisories: ['CVE-2026-0001'],
        state: 'released',
      },
    ],
  });
  const result = analyze(dataset, [feed]);
  const byIdentity = Object.fromEntries(result.rows.map(row => [row.identity, row]));
  assert.equal(byIdentity[defaultPurl].status, 'observed');
  assert.equal(byIdentity[defaultPurl].adopted.length, 1);
  assert.equal(byIdentity[sourcesPurl].adopted.length, 0);
  assert.equal(byIdentity[subpathPurl].adopted.length, 0);
  assert.equal(byIdentity[unsortedQualB].adopted.length, 0);
});

test('Website asset copy publishes purl-identity.mjs under /tool and /tools and Vite aliases /tools/purl-identity.mjs', async () => {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const copyScript = path.join(rootDir, 'website/scripts/copy-tool-assets.mjs');
  execFileSync(process.execPath, [copyScript], { cwd: rootDir, stdio: 'pipe' });

  const sourceBytes = fs.readFileSync(path.join(rootDir, 'tool/purl-identity.mjs'), 'utf8');
  for (const prefix of ['tool', 'tools']) {
    const publishedIdentity = path.join(rootDir, 'website/static', prefix, 'purl-identity.mjs');
    assert.equal(fs.existsSync(publishedIdentity), true, `Expected ${publishedIdentity} to exist`);
    assert.equal(fs.readFileSync(publishedIdentity, 'utf8'), sourceBytes);

    const patchesDir = path.join(rootDir, 'website/static', prefix, 'patches');
    const patchModules = fs.readdirSync(patchesDir).filter(name => name.endsWith('.mjs'));
    assert.ok(patchModules.length > 0);
    for (const fileName of patchModules) {
      const modPath = path.join(patchesDir, fileName);
      const code = fs.readFileSync(modPath, 'utf8');
      for (const match of code.matchAll(/\b(?:import|export)\b[^'"]*?\bfrom\s+['"](\.[^'"]+)['"]/g)) {
        const resolved = path.resolve(path.dirname(modPath), match[1]);
        assert.equal(
          fs.existsSync(resolved),
          true,
          `Unresolved published import ${match[1]} in ${path.relative(rootDir, modPath)}`
        );
      }
    }

    const publishedCatalog = await import(`${pathToFileURL(path.join(patchesDir, 'catalog.mjs')).href}?t=${Date.now()}-${prefix}`);
    assert.equal(
      publishedCatalog.purl('pkg:maven/org.example/demo@1.0?classifier=sources').exact,
      'pkg:maven/org.example/demo@1.0?classifier=sources'
    );
  }

  const viteSource = fs.readFileSync(path.join(rootDir, 'vite.config.js'), 'utf8');
  const runnable = viteSource
    .replace(/^import\s+\{[^}]*defineConfig[^}]*\}\s+from\s+["']vite["'];?\s*/m, '')
    .replace(/export\s+default\s+/, 'return ');
  const viteConfig = new Function('defineConfig', runnable)(cfg => cfg);
  const aliasPlugin = (viteConfig.plugins || []).find(plugin => plugin?.name === 'risk-navigator-tool-aliases');
  assert.ok(aliasPlugin && typeof aliasPlugin.configureServer === 'function');
  let middleware = null;
  aliasPlugin.configureServer({
    middlewares: {
      use(fn) {
        middleware = fn;
      },
    },
  });
  assert.ok(typeof middleware === 'function');

  const reqPlain = { url: '/tools/purl-identity.mjs' };
  middleware(reqPlain, {}, () => {});
  assert.equal(reqPlain.url, '/tool/purl-identity.mjs');

  const reqQuery = { url: '/tools/purl-identity.mjs?v=1' };
  middleware(reqQuery, {}, () => {});
  assert.equal(reqQuery.url, '/tool/purl-identity.mjs?v=1');
});
