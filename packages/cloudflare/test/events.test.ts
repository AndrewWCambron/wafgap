import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FIREWALL_SOURCES,
  FirewallEventNodeSchema,
  filterEventsByHostnames,
  firewallEventsVariables,
  normalizeHost,
  sanitizeEvent,
} from '../src/index.js';

const HOSTS = ['test.wafgap.com', 'demo.wafgap.com'];
const ev = (host: string | null | undefined) => ({ clientRequestHTTPHost: host, id: host });

test('filterEventsByHostnames keeps exact and case-insensitive matches', () => {
  const { kept, dropped } = filterEventsByHostnames(
    [ev('test.wafgap.com'), ev('DEMO.WafGap.com'), ev('test.wafgap.com.')],
    HOSTS,
  );
  assert.equal(kept.length, 3);
  assert.equal(dropped, 0);
});

test('filterEventsByHostnames drops other hosts in the same zone and lookalikes', () => {
  const { kept, dropped } = filterEventsByHostnames(
    [
      ev('app.wafgap.com'),
      ev('wafgap.com'),
      ev('xtest.wafgap.com'),
      ev('test.wafgap.com.evil.com'),
      ev('sub.test.wafgap.com'),
      ev('test.wafgap.com:443'),
      ev('test.wafgap.com'),
    ],
    HOSTS,
  );
  assert.deepEqual(kept.map((k) => k.id), ['test.wafgap.com']);
  assert.equal(dropped, 6);
});

test('filterEventsByHostnames fails closed on a missing host or empty hostnames', () => {
  assert.equal(filterEventsByHostnames([ev(null), ev(undefined), ev('')], HOSTS).kept.length, 0);
  assert.equal(filterEventsByHostnames([ev('test.wafgap.com')], []).kept.length, 0);
});

test('normalizeHost lowercases and strips one trailing dot', () => {
  assert.equal(normalizeHost(' Test.WAFGap.com. '), 'test.wafgap.com');
});

test('firewallEventsVariables filters by hostnames, sources and blocking actions', () => {
  const v = firewallEventsVariables({
    zoneTag: 'z',
    since: new Date('2026-12-01T00:00:00Z'),
    until: new Date('2026-12-02T00:00:00Z'),
    limit: 100,
    hostnames: HOSTS,
  });
  assert.deepEqual(v.filter.clientRequestHTTPHost_in, HOSTS);
  assert.deepEqual(v.filter.source_in, ['firewallManaged', 'firewallCustom']);
  assert.ok(v.filter.action_in.includes('block'));
  assert.equal(v.filter.datetime_geq, '2026-12-01T00:00:00.000Z');
});

test('firewallEventsVariables refuses empty hostnames', () => {
  assert.throws(() =>
    firewallEventsVariables({ zoneTag: 'z', since: new Date(), until: new Date(), limit: 1, hostnames: [] }),
  );
});

const baseNode = {
  datetime: '2026-12-12T10:00:00Z',
  rayName: '8f00000000000001',
  matchIndex: 0,
  action: 'block',
  clientRequestHTTPMethodName: 'get',
  clientRequestHTTPHost: 'Test.wafgap.com',
  clientRequestQuery: '',
  userAgent: 'curl/8',
  clientCountryName: '',
  clientAsn: '13335',
};

test('event schema and sanitizeEvent handle firewallCustom events', () => {
  const node = FirewallEventNodeSchema.parse({
    ...baseNode,
    source: 'firewallCustom',
    ruleId: 'abc123',
    description: 'SQLi - test rule',
    clientRequestPath: '/api/search',
    clientRequestQuery: '?q=1%20or%201=1',
  });
  const e = sanitizeEvent(node);
  assert.equal(e.source, 'firewallCustom');
  assert.equal(e.ruleDescription, 'SQLi - test rule');
  assert.equal(e.host, 'test.wafgap.com');
  assert.equal(e.method, 'GET');
  assert.equal(e.country, null); // "" means absent
});

test('event schema and sanitizeEvent handle firewallManaged events', () => {
  const node = FirewallEventNodeSchema.parse({
    ...baseNode,
    source: 'firewallManaged',
    ruleId: 'def456',
    description: 'Log4j Headers',
    clientRequestPath: '/',
  });
  const e = sanitizeEvent(node);
  assert.equal(e.source, 'firewallManaged');
  assert.equal(e.ruleDescription, 'Log4j Headers');
  assert.equal(e.query, null); // "" means absent
  assert.ok(FIREWALL_SOURCES.includes(e.source as (typeof FIREWALL_SOURCES)[number]));
});
