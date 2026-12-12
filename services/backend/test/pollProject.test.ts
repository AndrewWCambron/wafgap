import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomInt, randomUUID } from 'node:crypto';
import { sql } from 'kysely';
import type { RouteDef } from '@wafgap/analyzer';
import { createCloudflareClient, type ZoneSettings } from '@wafgap/cloudflare';
import { createDb } from '../src/db/client.js';
import { pollProject, type PollDeps } from '../src/jobs/pollProject.js';

/** Needs the local Supabase DB (`pnpm db:start`). Each test owns a user; cleanup cascades. */
const LOCAL_URL = 'postgresql://postgres:postgres@127.0.0.1:54322/postgres';
const { db, destroy } = createDb(LOCAL_URL);
const createdUsers: string[] = [];

before(async () => {
  try {
    await sql`select 1`.execute(db);
  } catch {
    throw new Error('Local database not reachable at 127.0.0.1:54322. Run `pnpm db:start` (Docker must be running).');
  }
});
after(async () => {
  if (createdUsers.length) await db.deleteFrom('users').where('id', 'in', createdUsers).execute();
  await destroy();
});

const TOKEN = 'cf-poll-test-SECRET-token-0987654321';
const ZONE = 'b'.repeat(32);
const NOW = new Date('2026-12-12T12:00:00Z');
const SETTINGS: ZoneSettings = {
  enabled: true,
  maxDuration: 172_800, // one window covers the whole retention: pages, not windows, split the data
  maxNumberOfFields: 40,
  maxPageSize: 3, // small pages so every test crosses page boundaries
  notOlderThan: 172_800,
};
const ROUTES: RouteDef[] = [
  { method: 'GET', pattern: '/api/search', file: 'src/app.js', line: 10 },
  { method: 'ALL', pattern: '/greet', file: 'src/app.js', line: 20 },
];

interface FakeEvent {
  t: string; // HH:MM:SS on 2026-12-12
  ray: string;
  match?: number;
  host?: string;
  path?: string;
  desc?: string;
  method?: string;
  source?: string;
  rule?: string;
}

function node(e: FakeEvent) {
  return {
    datetime: `2026-12-12T${e.t}Z`,
    rayName: e.ray,
    matchIndex: e.match ?? 0,
    action: 'block',
    source: e.source ?? 'firewallCustom',
    ruleId: e.rule ?? 'rule-1',
    description: e.desc ?? 'SQLi - test rule',
    clientRequestHTTPMethodName: e.method ?? 'GET',
    clientRequestHTTPHost: e.host ?? 'test.wafgap.com',
    clientRequestPath: e.path ?? '/api/search',
    clientRequestQuery: '?q=1%20or%201=1',
    userAgent: 'curl/8',
    clientCountryName: 'DE',
    clientAsn: '13335',
  };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/**
 * Fake Cloudflare GraphQL API over `events`: honours the datetime window, ASC order and limit,
 * and IGNORES the host filter (the post-fetch check must catch off-host events).
 * `failOnEventsCall` makes that events request fail with an error body echoing the token.
 */
function fakeCloudflare(events: FakeEvent[], opts: { failOnEventsCall?: number } = {}) {
  let eventsCalls = 0;
  const fetchFn = (async (_url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body));
    if (body.query.includes('ZoneSettings')) {
      return json({ data: { viewer: { zones: [{ settings: { firewallEventsAdaptive: SETTINGS } }] } } });
    }
    eventsCalls++;
    if (opts.failOnEventsCall === eventsCalls) {
      return new Response(`bad request for token ${TOKEN}`, { status: 400 });
    }
    const f = body.variables.filter;
    const from = Date.parse(f.datetime_geq);
    const to = Date.parse(f.datetime_leq);
    const page = events
      .map(node)
      .filter((n) => Date.parse(n.datetime) >= from && Date.parse(n.datetime) <= to)
      .sort((a, b) => Date.parse(a.datetime) - Date.parse(b.datetime))
      .slice(0, body.variables.limit);
    return json({ data: { viewer: { zones: [{ firewallEventsAdaptive: page }] } } });
  }) as typeof fetch;
  return fetchFn;
}

function deps(fetchFn: typeof fetch, over: Partial<PollDeps> = {}): PollDeps {
  return {
    db,
    now: () => NOW,
    createCfClient: (token) =>
      createCloudflareClient({ token, fetch: fetchFn, now: () => NOW, retry: { sleep: async () => {}, random: () => 0 } }),
    getCfToken: async () => TOKEN,
    getRoutes: async () => ROUTES,
    maxFindings: 100,
    ...over,
  };
}

async function createProject(hostnames = ['test.wafgap.com']): Promise<string> {
  const user = await db
    .insertInto('users')
    .values({ clerk_user_id: `user_poll_${randomUUID()}` })
    .returning('id')
    .executeTakeFirstOrThrow();
  createdUsers.push(user.id);
  const installationId = randomInt(1_000_000, 2 ** 47);
  await db
    .insertInto('github_installations')
    .values({ user_id: user.id, installation_id: installationId, account_login: 'me', account_type: 'User' })
    .execute();
  const p = await db
    .insertInto('projects')
    .values({
      user_id: user.id,
      name: 'poll test',
      cf_zone_id: ZONE,
      provider: 'cloudflare',
      credential_ciphertext: Buffer.from('not-a-real-ciphertext'),
      credential_key_id: 'test',
      github_installation_id: installationId,
      github_repo: `me/repo-${randomUUID().slice(0, 8)}`,
      hostnames,
    })
    .returning('id')
    .executeTakeFirstOrThrow();
  return p.id;
}

async function state(projectId: string) {
  const events = await db
    .selectFrom('attack_events')
    .select(['request_id', 'match_index', 'finding_id', 'matched_route', 'host'])
    .where('project_id', '=', projectId)
    .orderBy('request_id')
    .orderBy('match_index')
    .execute();
  const findings = await db
    .selectFrom('findings')
    .select(['route_pattern', 'method', 'attack_class', 'event_count', 'first_seen', 'last_seen', 'verdict', 'analysis_note'])
    .where('project_id', '=', projectId)
    .orderBy('route_pattern')
    .orderBy('attack_class')
    .execute();
  const project = await db
    .selectFrom('projects')
    .select(['last_event_at', 'last_polled_at'])
    .where('id', '=', projectId)
    .executeTakeFirstOrThrow();
  const scans = await db
    .selectFrom('scans')
    .select(['status', 'events_fetched', 'events_inserted', 'findings_touched', 'error'])
    .where('project_id', '=', projectId)
    .orderBy('created_at')
    .execute();
  return { events, findings, project, scans };
}

const EVENTS: FakeEvent[] = [
  { t: '10:00:01', ray: 'a' },
  { t: '10:00:02', ray: 'b' },
  { t: '10:00:02', ray: 'c' }, // shares a timestamp with b
  { t: '10:00:03', ray: 'd', path: '/greet', desc: 'XSS - test rule', method: 'POST' },
  { t: '10:00:04', ray: 'e', path: '/.env', desc: 'Scanner probe - sensitive files' }, // no route
  { t: '10:00:05', ray: 'f' },
];

test('polls events into findings, linking matched events and saving the cursor', async () => {
  const id = await createProject();
  const r = await pollProject(id, deps(fakeCloudflare(EVENTS)));
  assert.equal(r.done, true);
  assert.equal(r.eventsInserted, 6);

  const s = await state(id);
  assert.equal(s.events.length, 6);
  assert.deepEqual(
    s.findings.map((f) => [f.route_pattern, f.method, f.attack_class, f.event_count]),
    [
      ['/api/search', 'GET', 'sqli', 4],
      ['/greet', 'POST', 'xss', 1],
    ],
  );
  const sqli = s.findings[0]!;
  assert.equal(sqli.first_seen.toISOString(), '2026-12-12T10:00:01.000Z');
  assert.equal(sqli.last_seen.toISOString(), '2026-12-12T10:00:05.000Z');

  const unmatched = s.events.find((e) => e.request_id === 'e')!;
  assert.equal(unmatched.matched_route, null);
  assert.equal(unmatched.finding_id, null);
  assert.ok(s.events.filter((e) => e.request_id !== 'e').every((e) => e.finding_id));

  // until = now - 5 min ingest lag
  assert.equal(s.project.last_event_at!.toISOString(), '2026-12-12T11:55:00.000Z');
  assert.ok(s.project.last_polled_at);
  assert.deepEqual(s.scans, [
    { status: 'succeeded', events_fetched: 6, events_inserted: 6, findings_touched: 2, error: null },
  ]);
});

test('IDEMPOTENT: re-polling the same events changes no counts', async () => {
  const id = await createProject();
  const fetchFn = fakeCloudflare(EVENTS);
  await pollProject(id, deps(fetchFn));
  const before = await state(id);

  // Rewind the cursor so every event is fetched again (like a replayed SQS message).
  await db.updateTable('projects').set({ last_event_at: null }).where('id', '=', id).execute();
  const r = await pollProject(id, deps(fetchFn));
  assert.equal(r.eventsFetched, 6);
  assert.equal(r.eventsInserted, 0);
  assert.equal(r.findingsTouched, 0);

  const afterState = await state(id);
  assert.deepEqual(afterState.events, before.events);
  assert.deepEqual(afterState.findings, before.findings);
});

test('one request matching two rules is two events', async () => {
  const id = await createProject();
  await pollProject(id, deps(fakeCloudflare([
    { t: '10:00:01', ray: 'multi', match: 0 },
    { t: '10:00:01', ray: 'multi', match: 1, desc: 'XSS - test rule' },
  ])));
  const s = await state(id);
  assert.deepEqual(s.events.map((e) => [e.request_id, e.match_index]), [['multi', 0], ['multi', 1]]);
  assert.deepEqual(s.findings.map((f) => [f.attack_class, f.event_count]), [['sqli', 1], ['xss', 1]]);
});

test('time budget: stops between pages, then the next poll finishes without duplicates', async () => {
  const id = await createProject();
  const fetchFn = fakeCloudflare(EVENTS);
  let t = NOW.getTime();
  const ticking = () => new Date((t += 1000)); // every call is 1 s later

  const first = await pollProject(id, deps(fetchFn, { budgetMs: 1, now: ticking }));
  assert.equal(first.done, false);
  assert.ok(first.eventsInserted > 0 && first.eventsInserted < 6);
  const mid = await state(id);
  assert.ok(mid.project.last_event_at! < new Date('2026-12-12T11:00:00Z'));

  const second = await pollProject(id, deps(fetchFn));
  assert.equal(second.done, true);
  const s = await state(id);
  assert.equal(s.events.length, 6);
  assert.equal(first.eventsInserted + second.eventsInserted, 6);
  assert.equal(s.findings.find((f) => f.attack_class === 'sqli')!.event_count, 4);
});

test('an upstream failure marks the scan failed and keeps the last committed cursor', async () => {
  const id = await createProject();
  await assert.rejects(pollProject(id, deps(fakeCloudflare(EVENTS, { failOnEventsCall: 2 }))), /HTTP 400/);
  const s = await state(id);
  assert.equal(s.events.length, 3); // page 1 committed
  assert.equal(s.project.last_event_at!.toISOString(), '2026-12-12T10:00:02.000Z');
  assert.equal(s.scans[0]!.status, 'failed');
  assert.match(s.scans[0]!.error!, /CloudflareApiError: Cloudflare HTTP 400/);
  assert.equal(s.scans[0]!.events_inserted, 3);
});

test('findings beyond the cap are stored but marked cap_reached', async () => {
  const id = await createProject();
  await pollProject(id, deps(fakeCloudflare(EVENTS), { maxFindings: 1 }));
  const s = await state(id);
  assert.equal(s.findings.length, 2); // counts are never hidden
  const capped = s.findings.filter((f) => f.analysis_note === 'cap_reached');
  assert.equal(capped.length, 1);
  assert.equal(capped[0]!.verdict, 'unclear');
  assert.equal(s.findings.filter((f) => f.verdict === null).length, 1);
});

test('SECURITY: two projects on one zone only get their own hostnames', async () => {
  const mixed: FakeEvent[] = [
    { t: '10:00:01', ray: 'on-test', host: 'test.wafgap.com' },
    { t: '10:00:02', ray: 'on-demo', host: 'demo.wafgap.com' },
    { t: '10:00:03', ray: 'on-app', host: 'app.wafgap.com' },
  ];
  const testProject = await createProject(['test.wafgap.com']);
  const demoProject = await createProject(['demo.wafgap.com']);
  const r = await pollProject(testProject, deps(fakeCloudflare(mixed)));
  await pollProject(demoProject, deps(fakeCloudflare(mixed)));

  assert.equal(r.droppedOffHost, 2);
  assert.deepEqual((await state(testProject)).events.map((e) => e.request_id), ['on-test']);
  assert.deepEqual((await state(demoProject)).events.map((e) => e.request_id), ['on-demo']);
});

test('SECURITY: the Cloudflare token never reaches the database', async () => {
  const id = await createProject();
  await pollProject(id, deps(fakeCloudflare(EVENTS)));
  await db.updateTable('projects').set({ last_event_at: null }).where('id', '=', id).execute();
  // This failure's upstream body echoes the token.
  await assert.rejects(pollProject(id, deps(fakeCloudflare(EVENTS, { failOnEventsCall: 1 }))));

  const dump = await sql<{ t: string }>`
    select coalesce(json_agg(p)::text, '') || coalesce((select json_agg(e)::text from attack_events e where e.project_id = ${id}), '')
         || coalesce((select json_agg(f)::text from findings f where f.project_id = ${id}), '')
         || coalesce((select json_agg(s)::text from scans s where s.project_id = ${id}), '') as t
    from projects p where p.id = ${id}`.execute(db);
  const text = dump.rows[0]!.t;
  assert.ok(text.length > 100);
  assert.ok(!text.includes(TOKEN), 'token found in the database');
  assert.match(text, /\[REDACTED\]/); // the echoed token was redacted, not dropped silently
});

// --- dependency findings (M2.5) -----------------------------------------------------------

async function depState(projectId: string) {
  return db
    .selectFrom('dependency_findings')
    .select(['vuln_id', 'rule_ids', 'event_count', 'first_seen', 'last_seen', 'check_note', 'exposure'])
    .where('project_id', '=', projectId)
    .orderBy('vuln_id')
    .execute();
}

const MANAGED: FakeEvent[] = [
  { t: '10:00:01', ray: 'm1', source: 'firewallManaged', rule: 'r-headers', desc: 'Log4j Headers', path: '/api/search' },
  { t: '10:00:02', ray: 'm2', source: 'firewallManaged', rule: 'r-uri', desc: 'Log4j URI', path: '/x' },
  { t: '10:00:03', ray: 'm3', source: 'firewallManaged', rule: 'r-react', desc: 'React - Remote Code Execution - CVE:CVE-2025-55182', path: '/' },
  { t: '10:00:04', ray: 'm4', source: 'firewallCustom', rule: 'mine', desc: 'my rule for CVE-2024-1234', path: '/' },
  { t: '10:00:05', ray: 'm5', source: 'firewallManaged', rule: 'r-headers', desc: 'Log4j Headers', path: '/api/search' },
];

test('dependency findings: one per CVE/GHSA, rules merged, custom rules ignored, replay-safe', async () => {
  const id = await createProject();
  const fetchFn = fakeCloudflare(MANAGED);
  const r = await pollProject(id, deps(fetchFn));
  assert.equal(r.dependencyFindingsTouched, 3);
  const first = await depState(id);
  assert.deepEqual(
    first.map((f) => [f.vuln_id, f.rule_ids, f.event_count, f.exposure]),
    [
      ['CVE-2021-44228', ['r-headers', 'r-uri'], 3, null],
      ['CVE-2021-45046', ['r-headers', 'r-uri'], 3, null],
      ['CVE-2025-55182', ['r-react'], 1, null],
    ],
  );
  assert.equal(first[0]!.first_seen.toISOString(), '2026-12-12T10:00:01.000Z');
  assert.equal(first[0]!.last_seen.toISOString(), '2026-12-12T10:00:05.000Z');

  await db.updateTable('projects').set({ last_event_at: null }).where('id', '=', id).execute();
  const again = await pollProject(id, deps(fetchFn));
  assert.equal(again.dependencyFindingsTouched, 0);
  assert.deepEqual(await depState(id), first);
});

test('dependency findings beyond the cap are stored but marked cap_reached', async () => {
  const id = await createProject();
  await pollProject(id, deps(fakeCloudflare(MANAGED), { maxFindings: 1 }));
  const s = await depState(id);
  assert.equal(s.length, 3, 'counts are never hidden');
  assert.deepEqual(s.map((f) => f.check_note).filter((n) => n === 'cap_reached').length, 2);
});

test('dependency findings: check results are scoped by project and drive re-checks', async () => {
  const { listDependencyFindingsToCheck, recordDependencyCheck } = await import('../src/db/dependencyFindings.js');
  const a = await createProject();
  const b = await createProject();
  await pollProject(a, deps(fakeCloudflare(MANAGED.slice(2, 3))));
  const [todo] = await listDependencyFindingsToCheck(db, a, { now: NOW, commitSha: 'c1' });
  assert.equal(todo!.vulnId, 'CVE-2025-55182');

  const check = {
    exposure: 'exposed' as const,
    exposures: [{ name: 'react-server-dom-webpack', installedVersion: '19.0.0', lockfile: 'pnpm-lock.yaml', locations: [], fixedIn: '19.0.1' }],
    advisoryIds: ['CVE-2025-55182', 'GHSA-fv66-9v8q-g76r'],
    summary: 'React Server Components are Vulnerable to RCE',
    note: null,
  };
  // SECURITY: another project's id can't write this finding
  assert.equal(await recordDependencyCheck(db, b, todo!.id, check, { now: NOW, commitSha: 'c1' }), false);
  assert.equal(await recordDependencyCheck(db, a, todo!.id, check, { now: NOW, commitSha: 'c1' }), true);

  const row = await db.selectFrom('dependency_findings').selectAll().where('id', '=', todo!.id).executeTakeFirstOrThrow();
  assert.equal(row.exposure, 'exposed');
  assert.deepEqual(row.exposures, check.exposures);
  assert.deepEqual(row.advisory_ids, check.advisoryIds);

  assert.deepEqual(await listDependencyFindingsToCheck(db, a, { now: NOW, commitSha: 'c1' }), [], 'fresh and same commit');
  assert.equal((await listDependencyFindingsToCheck(db, a, { now: NOW, commitSha: 'c2' })).length, 1, 'new commit');
  const later = new Date(NOW.getTime() + 25 * 3600 * 1000);
  assert.equal((await listDependencyFindingsToCheck(db, a, { now: later, commitSha: 'c1' })).length, 1, 'stale OSV data');
  assert.deepEqual(await listDependencyFindingsToCheck(db, b, { now: NOW, commitSha: 'c1' }), [], 'other project sees nothing');
});

test('SCHEMA: dependency_findings constraints and lockdown', async () => {
  const id = await createProject();
  const base = { project_id: id, first_seen: NOW, last_seen: NOW };
  const bad: Array<Record<string, unknown>> = [
    { vuln_id: 'cve-2021-44228' },
    { vuln_id: 'CVE-2021-44228; drop table users' },
    { vuln_id: 'GHSA-aaaa-bbbb-cccc' }, // 'a', 'b' are not in GitHub's alphabet
    { vuln_id: 'CVE-2021-44228', exposure: 'maybe' },
    { vuln_id: 'CVE-2021-44228', rule_ids: Array.from({ length: 51 }, (_, i) => `r${i}`) },
    { vuln_id: 'CVE-2021-44228', status: 'whatever' },
    { vuln_id: 'CVE-2021-44228', event_count: -1 },
  ];
  for (const row of bad) {
    await assert.rejects(db.insertInto('dependency_findings').values({ ...base, ...row } as never).execute(), JSON.stringify(row).slice(0, 60));
  }
  await db.insertInto('dependency_findings').values({ ...base, vuln_id: 'GHSA-87fm-7w84-j2px' }).execute();

  const { rows } = await sql<{ rls: boolean; anon: boolean; auth: boolean }>`
    select c.relrowsecurity as rls,
           has_table_privilege('anon', 'public.dependency_findings', 'select') as anon,
           has_table_privilege('authenticated', 'public.dependency_findings', 'select') as auth
    from pg_class c where c.oid = 'public.dependency_findings'::regclass`.execute(db);
  assert.deepEqual(rows[0], { rls: true, anon: false, auth: false });
});

test('SCHEMA: projects.provider is required and only cloudflare for now', async () => {
  const id = await createProject();
  const { provider } = await db.selectFrom('projects').select('provider').where('id', '=', id).executeTakeFirstOrThrow();
  assert.equal(provider, 'cloudflare');
  await assert.rejects(db.updateTable('projects').set({ provider: 'aws_waf' }).where('id', '=', id).execute(), /projects_provider_check/);
  const { rows } = await sql<{ column_default: string | null }>`
    select column_default from information_schema.columns where table_name = 'projects' and column_name = 'provider'`.execute(db);
  assert.equal(rows[0]!.column_default, null, 'every insert must name the provider');
});
