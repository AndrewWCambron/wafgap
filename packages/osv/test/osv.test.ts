import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  collectPackages,
  createOsvClient,
  MAX_ALIAS_LOOKUPS,
  MAX_RESPONSE_BYTES,
  MAX_SUMMARY_CHARS,
  MAX_VERSIONS_PER_PACKAGE,
  NOT_FOUND_TTL_MS,
  OsvApiError,
  OsvVulnSchema,
  OSV_API,
  type OsvVuln,
} from '../src/index.js';

// Trimmed copies of real api.osv.dev responses (2026-12-12).
const fixture = (id: string) => readFileSync(new URL(`./fixtures/${id}.json`, import.meta.url), 'utf8');

interface FakeResponse {
  status: number;
  body: string;
  headers?: Record<string, string>;
}

function fakeFetch(routes: Record<string, FakeResponse | (() => FakeResponse)>) {
  const calls: string[] = [];
  const impl = (async (input: string | URL | Request) => {
    const url = String(input);
    calls.push(url);
    const id = decodeURIComponent(url.slice(`${OSV_API}/vulns/`.length));
    const route = routes[id];
    const r = typeof route === 'function' ? route() : route;
    if (!r) return new Response(JSON.stringify({ code: 5, message: 'Vulnerability not found' }), { status: 404 });
    return new Response(r.body, { status: r.status, headers: r.headers });
  }) as typeof fetch;
  return { impl, calls };
}

const real = (id: string): FakeResponse => ({ status: 200, body: fixture(id) });
const noSleep = { sleep: async () => {}, random: () => 0 };

test('CVE → GHSA alias → npm packages (React RSC, CVE-2025-55182)', async () => {
  const { impl, calls } = fakeFetch({ 'CVE-2025-55182': real('CVE-2025-55182'), 'GHSA-fv66-9v8q-g76r': real('GHSA-fv66-9v8q-g76r') });
  const r = await createOsvClient({ fetch: impl }).getVulnPackages('CVE-2025-55182');
  assert.equal(r.found, true);
  assert.deepEqual(r.aliases, ['GHSA-fv66-9v8q-g76r']);
  assert.deepEqual(r.advisoryIds, ['CVE-2025-55182', 'GHSA-fv66-9v8q-g76r']);
  assert.deepEqual(calls.length, 2);
  assert.deepEqual(
    r.packages.map((p) => `${p.ecosystem}/${p.name}`).sort(),
    ['npm/react-server-dom-parcel', 'npm/react-server-dom-turbopack', 'npm/react-server-dom-webpack'],
  );
  const webpack = r.packages.find((p) => p.name === 'react-server-dom-webpack')!;
  assert.equal(webpack.purl, 'pkg:npm/react-server-dom-webpack');
  assert.deepEqual(webpack.sources, ['GHSA-fv66-9v8q-g76r']);
  assert.ok(webpack.ranges.length >= 3, 'the separate affected entries are merged into one package');
  assert.deepEqual(webpack.ranges[0], { type: 'SEMVER', events: [{ introduced: '19.0.0' }, { fixed: '19.0.1' }] });
  assert.ok(webpack.ranges.every((rg) => rg.type === 'SEMVER'), 'no GIT ranges');
});

test('React Router (CVE-2025-43864) → react-router 7.2.0 to 7.5.2', async () => {
  const { impl } = fakeFetch({ 'CVE-2025-43864': real('CVE-2025-43864'), 'GHSA-f46r-rw29-r322': real('GHSA-f46r-rw29-r322') });
  const r = await createOsvClient({ fetch: impl }).getVulnPackages('CVE-2025-43864');
  assert.deepEqual(r.packages, [
    {
      ecosystem: 'npm',
      name: 'react-router',
      purl: 'pkg:npm/react-router',
      ranges: [{ type: 'SEMVER', events: [{ introduced: '7.2.0' }, { fixed: '7.5.2' }] }],
      versions: [],
      versionsTruncated: false,
      sources: ['GHSA-f46r-rw29-r322'],
    },
  ]);
});

test('a CVE record with only GIT ranges and no package yields no packages on its own', async () => {
  const { impl } = fakeFetch({ 'CVE-2025-55182': real('CVE-2025-55182') }); // alias 404s
  const r = await createOsvClient({ fetch: impl }).getVulnPackages('CVE-2025-55182');
  assert.equal(r.found, true);
  assert.deepEqual(r.advisoryIds, ['CVE-2025-55182']);
  assert.deepEqual(r.packages, []);
});

test('not found (closed-source Confluence, CVE-2022-26134) is an answer, not an error', async () => {
  const { impl } = fakeFetch({ 'CVE-2022-26134': { status: 404, body: fixture('CVE-2022-26134') } });
  const r = await createOsvClient({ fetch: impl }).getVulnPackages('CVE-2022-26134');
  assert.deepEqual(r, { queriedId: 'CVE-2022-26134', found: false, aliases: [], advisoryIds: [], summary: null, packages: [] });
});

test('a 404 that is not OSV "not found" is an http error', async () => {
  const { impl } = fakeFetch({ 'CVE-2024-0001': { status: 404, body: '{"error":"no route"}' } });
  await assert.rejects(createOsvClient({ fetch: impl }).getVulnPackages('CVE-2024-0001'), (e: unknown) => e instanceof OsvApiError && e.kind === 'http');
});

test('cache: one fetch for repeated lookups; not-found expires after its shorter TTL', async () => {
  let t = 0;
  const { impl, calls } = fakeFetch({ 'GHSA-f46r-rw29-r322': real('GHSA-f46r-rw29-r322') });
  const client = createOsvClient({ fetch: impl, now: () => t });
  await client.getVulnPackages('GHSA-f46r-rw29-r322'); // + its CVE alias (404)
  await client.getVulnPackages('GHSA-f46r-rw29-r322');
  assert.equal(calls.length, 2, 'record and alias fetched once each');
  t += NOT_FOUND_TTL_MS + 1;
  await client.getVulnPackages('GHSA-f46r-rw29-r322');
  assert.equal(calls.length, 3, 'only the not-found alias is fetched again');
});

test('aliases: at most MAX_ALIAS_LOOKUPS are fetched, invalid ones skipped, related ignored', async () => {
  const aliases = [...Array.from({ length: 8 }, (_, i) => `GHSA-aaaa-bbbb-ccc${i}`), '../v1/query', 'CVE-2025-1000'];
  const root = { id: 'CVE-2025-1000', aliases, related: ['CVE-2025-2000'], affected: [] };
  const { impl, calls } = fakeFetch({ 'CVE-2025-1000': { status: 200, body: JSON.stringify(root) } });
  const r = await createOsvClient({ fetch: impl }).getVulnPackages('CVE-2025-1000');
  assert.equal(calls.length, 1 + MAX_ALIAS_LOOKUPS);
  assert.ok(!r.aliases.includes('../v1/query'));
  assert.ok(!r.aliases.includes('CVE-2025-1000'), 'self-alias dropped');
  assert.ok(!calls.some((u) => u.includes('CVE-2025-2000')), 'related is not followed');
});

test('security: malformed IDs are rejected before any request', async () => {
  const { impl, calls } = fakeFetch({});
  const client = createOsvClient({ fetch: impl });
  for (const id of ['../v1/query', 'CVE-2021-44228/../x', '', 'cve 2021', 'CVE-2021-44228?x=1', 'a'.repeat(200)]) {
    await assert.rejects(client.getVulnPackages(id), (e: unknown) => e instanceof OsvApiError && e.kind === 'input', id);
  }
  assert.equal(calls.length, 0);
});

test('retries: a 503 is retried; persistent failure is an http OsvApiError', async () => {
  let n = 0;
  const flaky = fakeFetch({
    'GHSA-f46r-rw29-r322': () => (n++ === 0 ? { status: 503, body: 'busy' } : real('GHSA-f46r-rw29-r322')),
  });
  const ok = await createOsvClient({ fetch: flaky.impl, retry: noSleep }).getVulnPackages('GHSA-f46r-rw29-r322');
  assert.equal(ok.packages.length, 1);

  const down = fakeFetch({ 'CVE-2024-0002': { status: 503, body: 'busy' } });
  await assert.rejects(
    createOsvClient({ fetch: down.impl, retry: noSleep }).getVulnPackages('CVE-2024-0002'),
    (e: unknown) => e instanceof OsvApiError && e.kind === 'http' && e.status === 503,
  );
  assert.equal(down.calls.length, 5, '5 attempts');
});

test('network failure is a network OsvApiError', async () => {
  const impl = (async () => {
    throw new TypeError('fetch failed');
  }) as typeof fetch;
  await assert.rejects(
    createOsvClient({ fetch: impl, retry: noSleep }).getVulnPackages('CVE-2024-0003'),
    (e: unknown) => e instanceof OsvApiError && e.kind === 'network',
  );
});

test('schema: invalid records and a mismatched id are rejected', async () => {
  const cases: Array<[string, unknown]> = [
    ['CVE-2024-0004', { id: 'CVE-2024-0004', affected: 'nope' }],
    ['CVE-2024-0005', { id: 'CVE-2024-9999', affected: [] }],
  ];
  for (const [id, body] of cases) {
    const { impl } = fakeFetch({ [id]: { status: 200, body: JSON.stringify(body) } });
    await assert.rejects(createOsvClient({ fetch: impl }).getVulnPackages(id), (e: unknown) => e instanceof OsvApiError && e.kind === 'schema', id);
  }
  const { impl } = fakeFetch({ 'CVE-2024-0007': { status: 200, body: 'not json' } });
  await assert.rejects(createOsvClient({ fetch: impl }).getVulnPackages('CVE-2024-0007'), (e: unknown) => e instanceof OsvApiError && e.kind === 'schema');
});

test('oversized responses are rejected (declared and actual size)', async () => {
  const declared = fakeFetch({ 'CVE-2024-0008': { status: 200, body: '{}', headers: { 'content-length': String(MAX_RESPONSE_BYTES + 1) } } });
  await assert.rejects(createOsvClient({ fetch: declared.impl }).getVulnPackages('CVE-2024-0008'), /too large/);
  const actual = fakeFetch({ 'CVE-2024-0009': { status: 200, body: 'x'.repeat(MAX_RESPONSE_BYTES + 1) } });
  await assert.rejects(createOsvClient({ fetch: actual.impl }).getVulnPackages('CVE-2024-0009'), /too large/);
});

test('collectPackages: merges, dedupes ranges, keeps ECOSYSTEM, caps versions', () => {
  const recs: OsvVuln[] = [
    OsvVulnSchema.parse({
      id: 'GHSA-aaaa-bbbb-cccc',
      affected: [
        { package: { ecosystem: 'npm', name: 'x' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }] }] },
        { package: { ecosystem: 'npm', name: 'x' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }] }] },
        { package: { ecosystem: 'PyPI', name: 'y' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: '2.0' }] }] },
        { package: { ecosystem: 'npm', name: 'git-only' }, ranges: [{ type: 'GIT', repo: 'r', events: [{ introduced: 'abc' }] }] },
        {
          package: { ecosystem: 'npm', name: 'many' },
          versions: Array.from({ length: MAX_VERSIONS_PER_PACKAGE + 10 }, (_, i) => `1.0.${i}`),
        },
      ],
    }),
  ];
  const pkgs = collectPackages(recs);
  assert.deepEqual(pkgs.map((p) => p.name), ['x', 'y', 'many'], 'git-only package dropped');
  assert.equal(pkgs[0]!.ranges.length, 1, 'identical ranges deduped');
  assert.deepEqual(pkgs[1]!.ranges, [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: '2.0' }] }]);
  assert.equal(pkgs[2]!.versions.length, MAX_VERSIONS_PER_PACKAGE);
  assert.equal(pkgs[2]!.versionsTruncated, true);
});

test('a range with both fixed and last_affected is accepted (real records do this)', async () => {
  const body = {
    id: 'CVE-2024-0006',
    affected: [{ package: { ecosystem: 'npm', name: 'x' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1' }, { last_affected: '2' }] }] }],
  };
  const { impl } = fakeFetch({ 'CVE-2024-0006': { status: 200, body: JSON.stringify(body) } });
  const r = await createOsvClient({ fetch: impl }).getVulnPackages('CVE-2024-0006');
  assert.deepEqual(r.packages[0]!.ranges[0]!.events, [{ introduced: '0' }, { fixed: '1' }, { last_affected: '2' }]);
});

test('summary is clipped', async () => {
  const body = { id: 'CVE-2024-0010', summary: 's'.repeat(1000), affected: [] };
  const { impl } = fakeFetch({ 'CVE-2024-0010': { status: 200, body: JSON.stringify(body) } });
  const r = await createOsvClient({ fetch: impl }).getVulnPackages('CVE-2024-0010');
  assert.equal(r.summary!.length, MAX_SUMMARY_CHARS + 1);
});
