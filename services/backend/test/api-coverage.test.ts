import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { ProjectCoverageSchema } from '@wafgap/shared';
import { createDb } from '../src/db/client.js';
import { LIMIT_DEFAULTS } from '../src/config.js';
import { saveDiscovery } from '../src/db/coverage.js';
import { seedProject, seedUser, testApp, type SeededUser } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
const apps: Array<ReturnType<typeof testApp>> = [];
after(async () => {
  for (const a of apps) await a.close();
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

const NOW = new Date('2031-05-10T12:00:00Z');
const DAY = 24 * 3600 * 1000;
const SHA = 'd'.repeat(40);

function app() {
  const a = testApp(db, { limits: LIMIT_DEFAULTS, now: () => NOW });
  apps.push(a);
  return a;
}
const get = (a: ReturnType<typeof testApp>, u: SeededUser | null, pid: string) =>
  a.inject({ method: 'GET', url: `/projects/${pid}/coverage`, headers: u ? u.headers : {} });

async function event(projectId: string, at: Date, matchedRoute: string | null) {
  await db
    .insertInto('attack_events')
    .values({ project_id: projectId, request_id: randomUUID(), occurred_at: at, action: 'block', source: 'firewallManaged', attack_class: 'sqli', path: '/x', matched_route: matchedRoute })
    .execute();
}

async function seed() {
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  const a = await seedProject(db, alice.userId);
  const b = await seedProject(db, bob.userId);
  await event(a, new Date(NOW.getTime() - DAY), '/api/search');
  await event(a, new Date(NOW.getTime() - 2 * DAY), null);
  await event(a, new Date(NOW.getTime() - 3 * DAY), null);
  await event(a, new Date(NOW.getTime() - 8 * DAY), null); // outside the 7-day window
  await event(b, new Date(NOW.getTime() - DAY), null);
  return { alice, bob, a, b };
}

test('coverage: counts blocked requests in the last 7 days, and discovery is null until the worker has run', async () => {
  const s = await seed();
  const res = await get(app(), s.alice, s.a);
  assert.equal(res.statusCode, 200);
  const body = ProjectCoverageSchema.parse(res.json());
  assert.deepEqual(body, { windowDays: 7, blockedRequests: { total: 3, unmatched: 2 }, discovery: null });
});

test('coverage: the stored discovery summary comes back with framework names; unknown ids are dropped', async () => {
  const s = await seed();
  await saveDiscovery(db, s.a, { checkedAt: NOW.toISOString(), commitSha: SHA, routes: { express: 0, nextjs: 0 }, detected: ['django', 'fastify', 'cobol'] });
  const body = ProjectCoverageSchema.parse((await get(app(), s.alice, s.a)).json());
  assert.deepEqual(body.discovery, {
    checkedAt: NOW.toISOString(),
    commitSha: SHA,
    routes: { express: 0, nextjs: 0 },
    detected: [
      { id: 'django', name: 'Django', supported: false },
      { id: 'fastify', name: 'Fastify', supported: false },
    ],
  });
});

test('coverage: saveDiscovery validates its input, and a stored value of another shape reads as null', async () => {
  const s = await seed();
  await assert.rejects(saveDiscovery(db, s.a, { checkedAt: NOW.toISOString(), commitSha: 'nope', routes: { express: 0, nextjs: 0 }, detected: [] }));
  await db.updateTable('projects').set({ discovery: JSON.stringify({ old: true }) }).where('id', '=', s.a).execute();
  assert.equal(ProjectCoverageSchema.parse((await get(app(), s.alice, s.a)).json()).discovery, null);
  await assert.rejects(
    db.updateTable('projects').set({ discovery: JSON.stringify([1, 2]) }).where('id', '=', s.a).execute(),
    /projects_discovery_shape/,
    'the CHECK constraint only allows objects',
  );
});

test('SECURITY: coverage needs a session and is scoped to the owner (404 for others)', async () => {
  const s = await seed();
  const a = app();
  assert.equal((await get(a, null, s.a)).statusCode, 401);
  assert.equal((await get(a, s.bob, s.a)).statusCode, 404);
  assert.equal((await get(a, s.alice, 'not-a-uuid')).statusCode, 404);
  const own = ProjectCoverageSchema.parse((await get(a, s.bob, s.b)).json());
  assert.deepEqual(own.blockedRequests, { total: 1, unmatched: 1 }, "bob sees only his project's events");
});
