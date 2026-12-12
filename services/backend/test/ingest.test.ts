import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { RouteDef } from '@wafgap/analyzer';
import { FirewallEventNodeSchema } from '@wafgap/cloudflare';
import { aggregateDependencyFindings, aggregateFindings, findingMethod, prepareEvents } from '../src/jobs/ingest.js';
import { isLocalDatabaseUrl } from '../src/cli/dev-project.js';

const ROUTES: RouteDef[] = [
  { method: 'GET', pattern: '/api/search', file: 'src/app.js', line: 10 },
  { method: 'ALL', pattern: '/greet', file: 'src/app.js', line: 20 },
];

const node = (over: Record<string, unknown>) =>
  FirewallEventNodeSchema.parse({
    datetime: '2026-12-12T10:00:00Z',
    rayName: 'r1',
    matchIndex: 0,
    action: 'block',
    source: 'firewallCustom',
    ruleId: 'x',
    description: 'SQLi - test rule',
    clientRequestHTTPMethodName: 'GET',
    clientRequestHTTPHost: 'test.wafgap.com',
    clientRequestPath: '/api/search',
    clientRequestQuery: '?q=1%20or%201=1',
    userAgent: 'curl/8',
    clientCountryName: 'DE',
    clientAsn: '1',
    ...over,
  });

test('prepareEvents classifies, matches the route and builds the finding key', () => {
  const [e] = prepareEvents([node({})], ROUTES);
  assert.equal(e!.attackClass, 'sqli');
  assert.equal(e!.matchedRoute, '/api/search');
  assert.deepEqual(e!.finding, { routePattern: '/api/search', method: 'GET', attackClass: 'sqli' });
});

test('unmatched paths are kept but get no finding', () => {
  const [e] = prepareEvents([node({ clientRequestPath: '/.env', description: 'Scanner probe - sensitive files' })], ROUTES);
  assert.equal(e!.attackClass, 'scanner_probe');
  assert.equal(e!.matchedRoute, null);
  assert.equal(e!.finding, null);
});

test('finding method falls back to ANY for missing or unknown methods', () => {
  assert.equal(findingMethod(null), 'ANY');
  assert.equal(findingMethod('PROPFIND'), 'ANY');
  assert.equal(findingMethod('post'), 'POST');
  const [e] = prepareEvents([node({ clientRequestHTTPMethodName: '', clientRequestPath: '/greet', description: 'XSS - test rule' })], ROUTES);
  assert.deepEqual(e!.finding, { routePattern: '/greet', method: 'ANY', attackClass: 'xss' });
});

test('raw keeps the validated node with truncated query and user agent, and no client IP', () => {
  const [e] = prepareEvents([node({ clientRequestQuery: '?' + 'a'.repeat(5000), userAgent: 'u'.repeat(900) })], ROUTES);
  assert.equal((e!.raw.clientRequestQuery as string).length, 2048);
  assert.equal((e!.raw.userAgent as string).length, 512);
  assert.ok(!Object.keys(e!.raw).some((k) => /ip/i.test(k) && k !== 'description'));
});

test('aggregateFindings groups by key with counts and first/last seen', () => {
  const events = prepareEvents(
    [
      node({ rayName: 'a', datetime: '2026-12-12T10:00:05Z' }),
      node({ rayName: 'b', datetime: '2026-12-12T10:00:01Z' }),
      node({ rayName: 'c', datetime: '2026-12-12T10:00:09Z' }),
      node({ rayName: 'd', clientRequestPath: '/greet', description: 'XSS - test rule' }),
      node({ rayName: 'e', clientRequestPath: '/nope' }),
    ],
    ROUTES,
  );
  const aggs = [...aggregateFindings(events).values()];
  assert.equal(aggs.length, 2);
  const sqli = aggs.find((a) => a.attackClass === 'sqli')!;
  assert.equal(sqli.count, 3);
  assert.equal(sqli.firstSeen.toISOString(), '2026-12-12T10:00:01.000Z');
  assert.equal(sqli.lastSeen.toISOString(), '2026-12-12T10:00:09.000Z');
});

test('SECURITY: dev:poll only accepts a local database URL', () => {
  assert.ok(isLocalDatabaseUrl('postgresql://postgres:postgres@127.0.0.1:54322/postgres'));
  assert.ok(isLocalDatabaseUrl('postgres://u:p@localhost/db'));
  assert.ok(!isLocalDatabaseUrl('postgresql://u:p@aws-0-us-east-1.pooler.supabase.com:6543/postgres'));
  assert.ok(!isLocalDatabaseUrl('postgresql://u:p@127.0.0.1.evil.com/db'));
  assert.ok(!isLocalDatabaseUrl('mysql://u:p@localhost/db'));
  assert.ok(!isLocalDatabaseUrl('not a url'));
});

test('aggregateDependencyFindings: managed rules only; one event can name several IDs; rules merged', () => {
  const t = (s: string) => new Date(`2026-12-12T10:00:0${s}Z`);
  const ev = (source: string, ruleId: string, ruleDescription: string, at: string) => ({ source, ruleId, ruleDescription, occurredAt: t(at) });
  const aggs = aggregateDependencyFindings([
    ev('firewallManaged', 'r-headers', 'Log4j Headers', '3'),
    ev('firewallManaged', 'r-uri', 'Log4j URI', '1'),
    ev('firewallManaged', 'r-react', 'React - Remote Code Execution - CVE:CVE-2025-55182', '2'),
    ev('firewallCustom', 'mine', 'block CVE-2024-1234 probes', '2'), // user free text: ignored
    ev('firewallManaged', 'r-sqli', 'SQLi - Comment', '2'), // names no ID
  ]);
  assert.deepEqual([...aggs.keys()].sort(), ['CVE-2021-44228', 'CVE-2021-45046', 'CVE-2025-55182']);
  const log4j = aggs.get('CVE-2021-44228')!;
  assert.equal(log4j.count, 2);
  assert.deepEqual(log4j.ruleIds, ['r-headers', 'r-uri']);
  assert.equal(log4j.firstSeen.toISOString(), '2026-12-12T10:00:01.000Z');
  assert.equal(log4j.lastSeen.toISOString(), '2026-12-12T10:00:03.000Z');
});
