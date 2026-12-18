import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { sql } from 'kysely';
import {
  AttackEventPageSchema,
  DependencyFindingPageSchema,
  FindingPageSchema,
  FindingSchema,
  ProjectListSchema,
  ProjectSchema,
  ScanPageSchema,
} from '@wafgap/shared';
import { createDb } from '../src/db/client.js';
import { seedProject, seedUser, TEST_CIPHER, testApp, type SeededUser } from './helpers/api.js';
import { decryptingSlackWebhookSource } from '../src/crypto/index.js';

/** Needs the local Supabase DB (`pnpm db:start`). */
const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
const app = testApp(db);
const SLACK = 'https://hooks.slack.com/services/T000/B000/SECRETxyz';

before(async () => {
  await sql`select 1`.execute(db);
});
after(async () => {
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

/** A project with 2 scans, 3 events, 1 finding (events linked), 1 dependency finding. */
async function seedData(projectId: string) {
  const f = await db
    .insertInto('findings')
    .values({
      project_id: projectId, route_pattern: '/api/search', method: 'GET', attack_class: 'sqli',
      event_count: 3, first_seen: new Date('2026-12-12T10:00:00Z'), last_seen: new Date('2026-12-12T10:00:02Z'),
      code_refs: JSON.stringify([{ file: 'src/app.js', startLine: 1, endLine: 2, note: 'n' }]),
    })
    .returning('id')
    .executeTakeFirstOrThrow();
  for (const [i, t] of ['10:00:00', '10:00:01', '10:00:02'].entries()) {
    await db
      .insertInto('attack_events')
      .values({
        project_id: projectId, finding_id: f.id, request_id: `ray-${i}`, occurred_at: new Date(`2026-12-12T${t}Z`),
        action: 'block', source: 'firewallCustom', rule_id: 'r', rule_description: '<script>alert(1)</script>',
        attack_class: 'sqli', method: 'GET', host: 'seed.example.com', path: '/api/search', query: "?q=' or 1=1",
        raw: JSON.stringify({ secretish: 'RAW-NODE-SHOULD-NOT-LEAK' }),
      })
      .execute();
  }
  await db.insertInto('scans').values([
    { project_id: projectId, trigger: 'schedule', status: 'succeeded' },
    { project_id: projectId, trigger: 'manual', status: 'failed', error: 'CloudflareApiError: http 403' },
  ]).execute();
  const d = await db
    .insertInto('dependency_findings')
    .values({ project_id: projectId, vuln_id: 'CVE-2025-43864', first_seen: new Date(), last_seen: new Date(), event_count: 1 })
    .returning('id')
    .executeTakeFirstOrThrow();
  return { findingId: f.id, depId: d.id };
}

async function snapshot(projectId: string) {
  const project = await db.selectFrom('projects').selectAll().where('id', '=', projectId).executeTakeFirst();
  const findings = await db.selectFrom('findings').select(['id', 'status']).where('project_id', '=', projectId).execute();
  const deps = await db.selectFrom('dependency_findings').select(['id', 'status']).where('project_id', '=', projectId).execute();
  const events = await db.selectFrom('attack_events').select('id').where('project_id', '=', projectId).execute();
  return { project, findings, deps, events };
}

const call = (u: SeededUser, method: 'GET' | 'PATCH' | 'DELETE', url: string, payload?: unknown) =>
  app.inject({ method, url, headers: u.headers, ...(payload !== undefined ? { payload: payload as object } : {}) });

test('SECURITY: every project route is a 404 for another user, and changes nothing', async () => {
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const { findingId, depId } = await seedData(pid);
  await seedProject(db, bob.userId);
  const before = await snapshot(pid);

  const routes: Array<[string, string, unknown?]> = [
    ['GET', `/projects/${pid}`],
    ['PATCH', `/projects/${pid}`, { name: 'pwned', pollEnabled: false, slackWebhookUrl: SLACK }],
    ['DELETE', `/projects/${pid}`],
    ['GET', `/projects/${pid}/scans`],
    ['GET', `/projects/${pid}/events`],
    ['GET', `/projects/${pid}/findings`],
    ['GET', `/projects/${pid}/findings/${findingId}`],
    ['GET', `/projects/${pid}/events?findingId=${findingId}`],
    ['PATCH', `/projects/${pid}/findings/${findingId}`, { status: 'ignored' }],
    ['GET', `/projects/${pid}/dependency-findings`],
    ['PATCH', `/projects/${pid}/dependency-findings/${depId}`, { status: 'ignored' }],
  ];
  const bodies = new Set<string>();
  for (const [method, url, payload] of routes) {
    const res = await call(bob, method as 'GET', url, payload);
    assert.equal(res.statusCode, 404, `${method} ${url}`);
    bodies.add(res.body);
  }
  assert.equal(bodies.size, 1, 'one indistinguishable 404 body');
  assert.deepEqual(await snapshot(pid), before, "Alice's data is untouched");

  const list = ProjectListSchema.parse((await call(bob, 'GET', '/projects')).json());
  assert.ok(!list.items.some((p) => p.id === pid));
  for (const [method, url, payload] of routes.filter(([m]) => m === 'GET')) {
    assert.equal((await call(alice, method as 'GET', url, payload)).statusCode, 200, `owner: ${url}`);
  }
});

test('SECURITY: a child id from another project of the same user is a 404', async () => {
  const alice = await seedUser(db, users);
  const p1 = await seedProject(db, alice.userId);
  const p2 = await seedProject(db, alice.userId);
  const { findingId, depId } = await seedData(p1);
  for (const url of [`/projects/${p2}/findings/${findingId}`, `/projects/${p1}/findings/not-a-uuid`]) {
    assert.equal((await call(alice, 'GET', url)).statusCode, 404, `GET ${url}`);
  }
  const crossEvents = AttackEventPageSchema.parse((await call(alice, 'GET', `/projects/${p2}/events?findingId=${findingId}`)).json());
  assert.deepEqual(crossEvents.items, [], "another project's finding id matches no events");
  for (const url of [`/projects/${p2}/findings/${findingId}`, `/projects/${p2}/dependency-findings/${depId}`, `/projects/${p1}/findings/not-a-uuid`]) {
    assert.equal((await call(alice, 'PATCH', url, { status: 'fixed' })).statusCode, 404, url);
  }
  const rows = await db.selectFrom('findings').select('status').where('id', '=', findingId).execute();
  assert.deepEqual(rows, [{ status: 'open' }]);
});

test('responses never contain credentials, the Slack URL or raw event data; attack text is plain JSON', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId, { slack: SLACK });
  await seedData(pid);
  const bodies = await Promise.all(
    ['/projects', `/projects/${pid}`, `/projects/${pid}/events`, `/projects/${pid}/findings`, `/projects/${pid}/scans`, `/projects/${pid}/dependency-findings`].map(
      async (u) => (await call(alice, 'GET', u)).body,
    ),
  );
  const all = bodies.join('\n');
  for (const s of ['CIPHERTEXT', 'credential', 'dev:v1', 'hooks.slack.com', 'SECRETxyz', 'RAW-NODE', '"raw"']) {
    assert.ok(!all.includes(s), `leaked ${s}`);
  }
  const project = ProjectSchema.parse(JSON.parse(bodies[1]!));
  assert.equal(project.slackWebhookConfigured, true);
  const events = AttackEventPageSchema.parse(JSON.parse(bodies[2]!));
  assert.equal(events.items[0]!.ruleDescription, '<script>alert(1)</script>', 'returned as data, unchanged');
  FindingPageSchema.parse(JSON.parse(bodies[3]!));
  ScanPageSchema.parse(JSON.parse(bodies[4]!));
  DependencyFindingPageSchema.parse(JSON.parse(bodies[5]!));
});

// With a cipher (writes), like production; `app` above has none.
const writesApp = testApp(db, {
  writes: { cipher: TEST_CIPHER, queue: { enqueue: async () => {} }, createCfClient: () => assert.fail('no Cloudflare calls') },
});
const callWith = (a: typeof app, user: SeededUser, method: 'PATCH', url: string, body: unknown) =>
  a.inject({ method, url, headers: user.headers, payload: body as object });

test('SECURITY: PATCH /projects/:id stores the Slack URL encrypted, bound to the project, never returned', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const ok = await callWith(writesApp, alice, 'PATCH', `/projects/${pid}`, { name: '  Renamed  ', pollEnabled: false, slackWebhookUrl: SLACK });
  assert.equal(ok.statusCode, 200, ok.body);
  const p = ProjectSchema.parse(ok.json());
  assert.deepEqual([p.name, p.pollEnabled, p.slackWebhookConfigured], ['Renamed', false, true]);
  assert.ok(!ok.body.includes('hooks.slack.com'));

  const row = await db.selectFrom('projects').select(['slack_webhook_ciphertext', 'slack_webhook_key_id']).where('id', '=', pid).executeTakeFirstOrThrow();
  assert.ok(row.slack_webhook_ciphertext && !row.slack_webhook_ciphertext.toString('latin1').includes('hooks.slack.com'), 'no plaintext at rest');
  assert.equal(row.slack_webhook_key_id, 'dev:v1');
  assert.equal(await decryptingSlackWebhookSource(TEST_CIPHER)(db, { id: pid }), SLACK);

  const got = await callWith(writesApp, alice, 'PATCH', `/projects/${pid}`, { name: 'Again' });
  assert.ok(ProjectSchema.parse(got.json()).slackWebhookConfigured, 'other fields leave it alone');

  const cleared = ProjectSchema.parse((await callWith(writesApp, alice, 'PATCH', `/projects/${pid}`, { slackWebhookUrl: null })).json());
  assert.equal(cleared.slackWebhookConfigured, false);
  const gone = await db.selectFrom('projects').select(['slack_webhook_ciphertext', 'slack_webhook_key_id']).where('id', '=', pid).executeTakeFirstOrThrow();
  assert.deepEqual(gone, { slack_webhook_ciphertext: null, slack_webhook_key_id: null });

  // Another user's project: the same 404, nothing written.
  const mallory = await seedUser(db, users);
  const res = await callWith(writesApp, mallory, 'PATCH', `/projects/${pid}`, { slackWebhookUrl: SLACK });
  assert.equal(res.statusCode, 404);
  assert.equal(await decryptingSlackWebhookSource(TEST_CIPHER)(db, { id: pid }), null);
});

test('SECURITY: without a cipher the Slack URL is refused, never stored in plain text; clearing still works', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId, { slack: SLACK });
  const res = await call(alice, 'PATCH', `/projects/${pid}`, { slackWebhookUrl: SLACK });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error.code, 'validation_error');
  const cleared = await call(alice, 'PATCH', `/projects/${pid}`, { slackWebhookUrl: null });
  assert.equal(ProjectSchema.parse(cleared.json()).slackWebhookConfigured, false);
});

test('PATCH /projects/:id: updates, Slack URL validated, strict body', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const ok = await call(alice, 'PATCH', `/projects/${pid}`, { name: '  Renamed  ', pollEnabled: false });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.deepEqual([ProjectSchema.parse(ok.json()).name, ProjectSchema.parse(ok.json()).pollEnabled], ['Renamed', false]);

  for (const body of [
    {},
    { name: '' },
    { name: 'x'.repeat(101) },
    { pollEnabled: 'yes' },
    { cfZoneId: 'a'.repeat(32) },
    { name: 'ok', userId: alice.userId },
    { slackWebhookUrl: 'http://hooks.slack.com/services/T/B/x' },
    { slackWebhookUrl: 'https://hooks.slack.com.evil.example/services/x' },
    { slackWebhookUrl: 'https://evil.example/@hooks.slack.com/services/x' },
    { slackWebhookUrl: 'https://hooks.slack.com@evil.example/services/x' },
    { slackWebhookUrl: 'https://hooks.slack.com/services/../../x?y' },
  ]) {
    const res = await call(alice, 'PATCH', `/projects/${pid}`, body);
    assert.equal(res.statusCode, 400, JSON.stringify(body));
    assert.equal(res.json().error.code, 'validation_error');
  }
});

test('DELETE /projects/:id removes the project and its data; a second delete is 404', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  await seedData(pid);
  const res = await call(alice, 'DELETE', `/projects/${pid}`);
  assert.equal(res.statusCode, 204);
  assert.equal(res.body, '');
  const left = await snapshot(pid);
  assert.deepEqual([left.project, left.findings, left.deps, left.events], [undefined, [], [], []]);
  assert.equal((await call(alice, 'DELETE', `/projects/${pid}`)).statusCode, 404);
});

test('pagination: walks every row exactly once across ties and microseconds', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  // 7 events: timestamps tie in pairs; 5 scans differing only in microseconds (a ms cursor would skip).
  for (let i = 0; i < 7; i++) {
    await db
      .insertInto('attack_events')
      .values({
        project_id: pid, request_id: `p-${i}`, occurred_at: new Date(Date.UTC(2026, 11, 12, 10, 0, Math.floor(i / 2))),
        action: 'block', source: 'firewallCustom', attack_class: i % 2 ? 'xss' : 'sqli', path: i < 4 ? '/a' : '/b',
      })
      .execute();
  }
  for (const us of ['100001', '100002', '100900', '100999', '101000']) {
    await sql`insert into scans (project_id, trigger, status, created_at)
              values (${pid}, 'schedule', 'succeeded', ${`2026-12-12 10:00:00.${us}+00`}::timestamptz)`.execute(db);
  }

  async function walk(path: string, schema: { parse(v: unknown): { items: Array<{ id: string | number }>; nextCursor: string | null } }) {
    const seen: Array<string | number> = [];
    let cursor: string | null = null;
    for (let pages = 0; pages < 20; pages++) {
      const sep = path.includes('?') ? '&' : '?';
      const res = await call(alice, 'GET', `${path}${sep}limit=2${cursor ? `&cursor=${cursor}` : ''}`);
      assert.equal(res.statusCode, 200, res.body);
      const page = schema.parse(res.json());
      assert.ok(page.items.length <= 2);
      seen.push(...page.items.map((x) => x.id));
      cursor = page.nextCursor;
      if (!cursor) break;
    }
    return seen;
  }

  const events = await walk(`/projects/${pid}/events`, AttackEventPageSchema);
  assert.equal(events.length, 7);
  assert.equal(new Set(events).size, 7, 'no duplicates');
  const scans = await walk(`/projects/${pid}/scans`, ScanPageSchema);
  assert.equal(scans.length, 5);
  assert.equal(new Set(scans).size, 5);

  assert.equal((await walk(`/projects/${pid}/events?attackClass=xss`, AttackEventPageSchema)).length, 3);
  assert.equal((await walk(`/projects/${pid}/events?path=/b`, AttackEventPageSchema)).length, 3);
  assert.equal((await walk(`/projects/${pid}/events?since=2026-12-12T10:00:02Z&until=2026-12-12T10:00:02Z`, AttackEventPageSchema)).length, 2);
  assert.equal((await walk(`/projects/${pid}/events?offset=5`, AttackEventPageSchema)).length, 7, 'offset is ignored');
});

test('lists: bad cursors, limits and filters are 400', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const forged = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  for (const q of [
    'cursor=not-base64!!',
    `cursor=${forged({ t: "2026-12-12 10:00:00+00') or (1=1", id: '1' })}`,
    `cursor=${forged({ t: '2026-12-12 10:00:00+00', id: '1; drop table projects' })}`,
    `cursor=${forged({ t: '2026-12-12 10:00:00+00', id: '1', extra: 1 })}`,
    'limit=0',
    'limit=101',
    'limit=abc',
    'attackClass=nope',
    'since=yesterday',
  ]) {
    const res = await call(alice, 'GET', `/projects/${pid}/events?${q}`);
    assert.equal(res.statusCode, 400, q);
  }
  assert.equal((await call(alice, 'GET', `/projects/${pid}/findings?status=wontfix`)).statusCode, 400);
  assert.equal((await call(alice, 'GET', `/projects/${pid}/dependency-findings?exposure=maybe`)).statusCode, 400);
  // a uuid cursor on the bigint list is invalid too
  assert.equal((await call(alice, 'GET', `/projects/${pid}/events?cursor=${forged({ t: '2026-12-12 10:00:00+00', id: pid })}`)).statusCode, 400);
});

test('PATCH finding status: valid values only; strict body', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const { findingId, depId } = await seedData(pid);
  const ok = await call(alice, 'PATCH', `/projects/${pid}/findings/${findingId}`, { status: 'false_positive' });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.equal(ok.json().status, 'false_positive');
  const dep = await call(alice, 'PATCH', `/projects/${pid}/dependency-findings/${depId}`, { status: 'fixed' });
  assert.equal(dep.json().status, 'fixed');
  for (const body of [{ status: 'wontfix' }, { status: 'open', verdict: 'likely_handled' }, {}]) {
    assert.equal((await call(alice, 'PATCH', `/projects/${pid}/findings/${findingId}`, body)).statusCode, 400, JSON.stringify(body));
  }
  const filtered = FindingPageSchema.parse((await call(alice, 'GET', `/projects/${pid}/findings?status=false_positive`)).json());
  assert.deepEqual(filtered.items.map((f) => f.id), [findingId]);
});

test('GET finding detail and events filtered by finding', async () => {
  const alice = await seedUser(db, users);
  const pid = await seedProject(db, alice.userId);
  const { findingId } = await seedData(pid);
  // An event in the same project that is not part of the finding.
  await db.insertInto('attack_events').values({ project_id: pid, request_id: 'other', occurred_at: new Date(), action: 'block', source: 'firewallCustom', attack_class: 'xss', path: '/x' }).execute();
  const res = await call(alice, 'GET', `/projects/${pid}/findings/${findingId}`);
  assert.equal(res.statusCode, 200, res.body);
  const f = FindingSchema.parse(res.json());
  assert.deepEqual([f.id, f.routePattern, f.eventCount, f.codeRefs.length], [findingId, '/api/search', 3, 1]);
  const ev = AttackEventPageSchema.parse((await call(alice, 'GET', `/projects/${pid}/events?findingId=${findingId}`)).json());
  assert.equal(ev.items.length, 3);
  assert.ok(ev.items.every((e) => e.findingId === findingId));
  assert.equal((await call(alice, 'GET', `/projects/${pid}/events?findingId=nope`)).statusCode, 400);
  assert.equal((await call(alice, 'GET', `/projects/${pid}/findings/00000000-0000-4000-8000-000000000000`)).statusCode, 404);
});
