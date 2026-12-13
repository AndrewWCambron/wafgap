import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CloudflareApiError, createCloudflareClient, type ZoneSettings } from '../src/index.js';

const TOKEN = 'cf-test-token-SECRET-1234567890';
const ZONE = 'a'.repeat(32);
const HOSTS = ['test.wafgap.com'];
const NOW = new Date('2026-12-12T12:00:00Z');
const SETTINGS: ZoneSettings = {
  enabled: true,
  maxDuration: 3600, // 1 h windows
  maxNumberOfFields: 40,
  maxPageSize: 3,
  notOlderThan: 86_400, // 1 day
};
const noSleep = { sleep: async () => {}, random: () => 0 };

interface FakeEvent {
  datetime: string;
  rayName: string;
  matchIndex?: number;
  host?: string;
}

function node(e: FakeEvent) {
  return {
    datetime: e.datetime,
    rayName: e.rayName,
    matchIndex: e.matchIndex ?? 0,
    action: 'block',
    source: 'firewallCustom',
    ruleId: 'r1',
    description: 'SQLi - test rule',
    clientRequestHTTPMethodName: 'GET',
    clientRequestHTTPHost: e.host ?? 'test.wafgap.com',
    clientRequestPath: '/api/search',
    clientRequestQuery: '?q=1',
    userAgent: 'curl/8',
    clientCountryName: 'DE',
    clientAsn: '13335',
  };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/**
 * A fake GraphQL endpoint holding `events`. Honors datetime_geq/leq, orderBy ASC and limit.
 * It deliberately IGNORES the host filter, to prove the client's own post-fetch check works.
 */
function fakeCloudflare(events: FakeEvent[]) {
  const requests: { headers: Headers; body: any }[] = [];
  const fetchFn = (async (_url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body));
    requests.push({ headers: new Headers(init.headers), body });
    if (body.query.includes('ZoneSettings')) {
      return json({ data: { viewer: { zones: [{ settings: { firewallEventsAdaptive: SETTINGS } }] } } });
    }
    const f = body.variables.filter;
    const from = Date.parse(f.datetime_geq);
    const to = Date.parse(f.datetime_leq);
    const page = events
      .filter((e) => Date.parse(e.datetime) >= from && Date.parse(e.datetime) <= to)
      .sort((a, b) => Date.parse(a.datetime) - Date.parse(b.datetime))
      .slice(0, body.variables.limit)
      .map(node);
    return json({ data: { viewer: { zones: [{ firewallEventsAdaptive: page }] } } });
  }) as typeof fetch;
  return { fetchFn, requests };
}

function client(fetchFn: typeof fetch, warnings: string[] = []) {
  return createCloudflareClient({
    token: TOKEN,
    fetch: fetchFn,
    now: () => NOW,
    retry: noSleep,
    onWarning: (m, meta) => warnings.push(`${m} ${JSON.stringify(meta)}`),
  });
}

async function collect(gen: AsyncGenerator<{ events: any[]; dropped: number; cursor: Date }>) {
  const pages = [];
  for await (const p of gen) pages.push(p);
  return pages;
}

const at = (hhmmss: string) => `2026-12-12T${hhmmss}Z`;

// --- settings -------------------------------------------------------------------------------

test('fetchZoneSettings returns validated settings and sends the bearer token', async () => {
  const cf = fakeCloudflare([]);
  const settings = await client(cf.fetchFn).fetchZoneSettings(ZONE);
  assert.deepEqual(settings, SETTINGS);
  assert.equal(cf.requests[0]!.headers.get('authorization'), `Bearer ${TOKEN}`);
  assert.equal(cf.requests[0]!.body.variables.zoneTag, ZONE);
});

test('fetchZoneSettings: missing zone and disabled dataset are zone errors', async () => {
  const empty = (async () => json({ data: { viewer: { zones: [] } } })) as unknown as typeof fetch;
  await assert.rejects(client(empty).fetchZoneSettings(ZONE), (e: any) => e.kind === 'zone' && e.reason === 'zone_not_found');

  const disabled = (async () =>
    json({
      data: { viewer: { zones: [{ settings: { firewallEventsAdaptive: { enabled: false, maxDuration: 0 } } }] } },
    })) as unknown as typeof fetch;
  await assert.rejects(client(disabled).fetchZoneSettings(ZONE), (e: any) => e.kind === 'zone' && e.reason === 'analytics_disabled');
});

// --- errors ---------------------------------------------------------------------------------

test('HTTP 200 with errors[] throws a graphql error and is not retried', async () => {
  let calls = 0;
  const f = (async () => {
    calls++;
    return json({ data: null, errors: [{ message: 'unknown field "foo"' }] });
  }) as unknown as typeof fetch;
  await assert.rejects(client(f).fetchZoneSettings(ZONE), (e: unknown) => {
    assert.ok(e instanceof CloudflareApiError);
    assert.equal(e.kind, 'graphql');
    assert.match(e.message, /unknown field/);
    return true;
  });
  assert.equal(calls, 1);
});

test('5xx is retried, then surfaces as an http error with the status', async () => {
  let calls = 0;
  const f = (async () => {
    calls++;
    return new Response('upstream down', { status: 502 });
  }) as unknown as typeof fetch;
  await assert.rejects(client(f).fetchZoneSettings(ZONE), (e: any) => e.kind === 'http' && e.status === 502);
  assert.equal(calls, 5);
});

test('an invalid event node fails the page with a schema error naming paths, not values', async () => {
  const bad = { ...node({ datetime: at('11:00:00'), rayName: 'r1' }), clientRequestPath: 42 };
  const f = (async () =>
    json({ data: { viewer: { zones: [{ firewallEventsAdaptive: [bad] }] } } })) as unknown as typeof fetch;
  const gen = client(f).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('10:00:00')), until: new Date(at('11:30:00')), hostnames: HOSTS, settings: SETTINGS,
  });
  await assert.rejects(collect(gen), (e: any) => {
    assert.equal(e.kind, 'schema');
    assert.match(e.message, /index 0: clientRequestPath/);
    return true;
  });
});

// --- security -------------------------------------------------------------------------------

test('SECURITY: the token never appears in errors, even when Cloudflare echoes it', async () => {
  const cases: (() => Promise<Response>)[] = [
    async () => new Response(`bad token ${TOKEN}`, { status: 403 }),
    async () => json({ data: null, errors: [{ message: `token ${TOKEN} invalid` }] }),
    async () => {
      throw new Error(`socket hang up ${TOKEN}`);
    },
  ];
  for (const impl of cases) {
    const err = await client(impl as unknown as typeof fetch).fetchZoneSettings(ZONE).then(
      () => assert.fail('expected rejection'),
      (e: unknown) => e as CloudflareApiError,
    );
    assert.ok(err instanceof CloudflareApiError);
    for (const text of [err.message, String(err.stack), JSON.stringify(err), JSON.stringify(Object.entries(err))]) {
      assert.ok(!text.includes(TOKEN), `token leaked via ${err.kind}: ${text}`);
    }
  }
});

test('SECURITY: the client object does not expose the token', () => {
  const c = client(fakeCloudflare([]).fetchFn);
  assert.ok(!JSON.stringify(c).includes(TOKEN));
  assert.ok(!Object.values(c as Record<string, unknown>).some((v) => v === TOKEN));
});

test('SECURITY: queries never request clientIP', async () => {
  const cf = fakeCloudflare([{ datetime: at('11:00:00'), rayName: 'r1' }]);
  const c = client(cf.fetchFn);
  await c.fetchZoneSettings(ZONE);
  await collect(c.fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('10:00:00')), until: new Date(at('11:30:00')), hostnames: HOSTS, settings: SETTINGS,
  }));
  for (const r of cf.requests) assert.ok(!/clientIP/i.test(r.body.query));
});

test('SECURITY: off-host and host-less events are never yielded, even if the API returns them', async () => {
  const cf = fakeCloudflare([
    { datetime: at('11:00:00'), rayName: 'keep', host: 'TEST.wafgap.com' },
    { datetime: at('11:00:01'), rayName: 'other', host: 'app.wafgap.com' },
    { datetime: at('11:00:02'), rayName: 'nohost', host: '' },
  ]);
  const pages = await collect(client(cf.fetchFn).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('10:30:00')), until: new Date(at('11:30:00')), hostnames: HOSTS, settings: SETTINGS,
  }));
  assert.deepEqual(pages.flatMap((p) => p.events.map((e) => e.rayName)), ['keep']);
  assert.equal(pages.reduce((n, p) => n + p.dropped, 0), 2);
  assert.deepEqual(cf.requests[0]!.body.variables.filter.clientRequestHTTPHost_in, HOSTS);
});

// --- pagination -----------------------------------------------------------------------------

test('splits the range into maxDuration windows and ends at `until`', async () => {
  const cf = fakeCloudflare([]);
  const pages = await collect(client(cf.fetchFn).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('08:00:00')), until: new Date(at('10:30:00')), hostnames: HOSTS, settings: SETTINGS,
  }));
  const windows = cf.requests.map((r) => [r.body.variables.filter.datetime_geq, r.body.variables.filter.datetime_leq]);
  assert.deepEqual(windows, [
    ['2026-12-12T08:00:00.000Z', '2026-12-12T09:00:00.000Z'],
    ['2026-12-12T09:00:00.000Z', '2026-12-12T10:00:00.000Z'],
    ['2026-12-12T10:00:00.000Z', '2026-12-12T10:30:00.000Z'],
  ]);
  assert.equal(pages.at(-1)!.cursor.toISOString(), '2026-12-12T10:30:00.000Z');
});

test('`until` defaults to now minus the ingest lag', async () => {
  const cf = fakeCloudflare([]);
  const pages = await collect(client(cf.fetchFn).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('11:30:00')), hostnames: HOSTS, settings: SETTINGS,
  }));
  assert.equal(pages.at(-1)!.cursor.toISOString(), '2026-12-12T11:55:00.000Z');
});

test('clamps `since` to notOlderThan and warns', async () => {
  const cf = fakeCloudflare([]);
  const warnings: string[] = [];
  await collect(client(cf.fetchFn, warnings).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date('2026-12-01T00:00:00Z'), until: new Date('2026-12-11T13:00:00Z'),
    hostnames: HOSTS, settings: SETTINGS,
  }));
  // now - 1 day + 5 min margin
  assert.equal(cf.requests[0]!.body.variables.filter.datetime_geq, '2026-12-11T12:05:00.000Z');
  assert.equal(warnings.length, 1);
});

test('full pages advance on the last datetime and dedupe the boundary rows', async () => {
  const cf = fakeCloudflare([
    { datetime: at('10:00:01'), rayName: 'a' },
    { datetime: at('10:00:02'), rayName: 'b' },
    { datetime: at('10:00:03'), rayName: 'c' },
    { datetime: at('10:00:03'), rayName: 'd' },
    { datetime: at('10:00:04'), rayName: 'e' },
  ]);
  const pages = await collect(client(cf.fetchFn).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('10:00:00')), until: new Date(at('10:30:00')), hostnames: HOSTS, settings: SETTINGS,
  }));
  assert.deepEqual(pages.flatMap((p) => p.events.map((e) => e.rayName)), ['a', 'b', 'c', 'd', 'e']);
  assert.equal(cf.requests[1]!.body.variables.filter.datetime_geq, '2026-12-12T10:00:03.000Z');
  assert.equal(pages[0]!.cursor.toISOString(), '2026-12-12T10:00:03.000Z');
});

test('the same rayName with different matchIndex values are distinct events', async () => {
  const cf = fakeCloudflare([
    { datetime: at('10:00:01'), rayName: 'a', matchIndex: 0 },
    { datetime: at('10:00:01'), rayName: 'a', matchIndex: 1 },
  ]);
  const pages = await collect(client(cf.fetchFn).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('10:00:00')), until: new Date(at('10:30:00')), hostnames: HOSTS, settings: SETTINGS,
  }));
  assert.equal(pages.flatMap((p) => p.events).length, 2);
});

test('a full page sharing one timestamp skips ahead 1 s with a warning instead of looping', async () => {
  const same = at('10:00:05');
  const cf = fakeCloudflare([
    { datetime: same, rayName: 'a' },
    { datetime: same, rayName: 'b' },
    { datetime: same, rayName: 'c' },
    { datetime: same, rayName: 'd' }, // beyond the page: lost, hence the warning
    { datetime: at('10:00:09'), rayName: 'z' },
  ]);
  const warnings: string[] = [];
  const pages = await collect(client(cf.fetchFn, warnings).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('10:00:00')), until: new Date(at('10:30:00')), hostnames: HOSTS, settings: SETTINGS,
  }));
  assert.deepEqual(pages.flatMap((p) => p.events.map((e) => e.rayName)), ['a', 'b', 'c', 'z']);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0]!, /shares one timestamp/);
  assert.ok(cf.requests.length < 10);
});

test('the consumer can stop between pages and resume from the cursor without duplicates', async () => {
  const events = ['01', '02', '03', '04', '05', '06'].map((s) => ({ datetime: at(`10:00:${s}`), rayName: `r${s}` }));
  const cf = fakeCloudflare(events);
  const c = client(cf.fetchFn);
  const params = { zoneTag: ZONE, until: new Date(at('10:30:00')), hostnames: HOSTS, settings: SETTINGS };

  const first = await c.fetchFirewallEvents({ ...params, since: new Date(at('10:00:00')) }).next();
  assert.ok(!first.done);
  const seen = first.value.events.map((e) => e.rayName);

  // Resume like poll_project would: since = saved cursor. Re-fetched rows at the cursor are
  // dropped by the DB unique constraint, so collect distinct ray names.
  const rest = await collect(c.fetchFirewallEvents({ ...params, since: first.value.cursor }));
  const all = new Set([...seen, ...rest.flatMap((p) => p.events.map((e) => e.rayName))]);
  assert.deepEqual([...all].sort(), events.map((e) => e.rayName));
});

test('refuses empty hostnames', async () => {
  const gen = client(fakeCloudflare([]).fetchFn).fetchFirewallEvents({
    zoneTag: ZONE, since: new Date(at('10:00:00')), hostnames: [], settings: SETTINGS,
  });
  await assert.rejects(gen.next(), /hostnames must not be empty/);
});
