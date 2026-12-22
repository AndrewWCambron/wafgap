import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { ProjectUsageSchema } from '@wafgap/shared';
import { createDb } from '../src/db/client.js';
import { utcDay } from '../src/db/analysisUsage.js';
import { LIMIT_DEFAULTS } from '../src/config.js';
import { seedProject, seedUser, testApp, type SeededUser } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
const apps: Array<ReturnType<typeof testApp>> = [];
after(async () => {
  for (const a of apps) await a.close();
  await db.deleteFrom('analysis_usage').where('day', '=', utcDay(NOW)).execute();
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

// A day no other test counts analyses on, so the service-wide count is ours alone.
const DAY = '2031-03-04';
const NOW = new Date('2031-03-04T10:00:00Z');
const TODAY = new Date('2031-03-04T01:00:00Z');
const YESTERDAY = new Date('2031-03-03T23:00:00Z');

function app(limits: { perProjectPerDay: number; perProjectPerDayPro?: number; globalPerDay: number; freePerDay?: number; maxFindings: number }) {
  const a = testApp(db, { limits: { perProjectPerDayPro: 100, freePerDay: 1_000_000, ...limits }, now: () => NOW });
  apps.push(a);
  return a;
}
const get = (a: ReturnType<typeof testApp>, u: SeededUser | null, pid: string) =>
  a.inject({ method: 'GET', url: `/projects/${pid}/usage`, headers: u ? u.headers : {} });

async function finding(projectId: string, over: Record<string, unknown> = {}) {
  await db
    .insertInto('findings')
    .values({ project_id: projectId, route_pattern: `/r${Math.random()}`, method: 'GET', attack_class: 'sqli', event_count: 1, first_seen: TODAY, last_seen: TODAY, ...over })
    .execute();
}

async function seed() {
  const alice = await seedUser(db, users);
  const bob = await seedUser(db, users);
  const a = await seedProject(db, alice.userId);
  const b = await seedProject(db, bob.userId);
  await db.insertInto('scans').values([
    { project_id: a, trigger: 'schedule', status: 'succeeded', analyses_run: 3, created_at: TODAY },
    { project_id: a, trigger: 'manual', status: 'succeeded', analyses_run: 2, created_at: NOW },
    { project_id: a, trigger: 'schedule', status: 'succeeded', analyses_run: 9, created_at: YESTERDAY },
    { project_id: b, trigger: 'schedule', status: 'succeeded', analyses_run: 7, created_at: TODAY },
  ]).execute();
  // The service-wide counts, as reserveAnalysis would leave them.
  await db.deleteFrom('analysis_usage').where('day', '=', utcDay(NOW)).execute();
  await db.insertInto('analysis_usage').values([
    { day: DAY, scope: 'user', key: alice.userId, used: 5 },
    { day: DAY, scope: 'user', key: bob.userId, used: 7 },
    { day: DAY, scope: 'free', used: 12 },
    { day: DAY, scope: 'total', used: 12 },
  ]).execute();
  await finding(a, { verdict: 'likely_exposed' });
  await finding(a, { verdict: 'likely_handled' });
  await finding(a, { verdict: 'unclear', analysis_note: 'cap_reached' });
  await finding(a, { analysis_note: 'route_not_in_repo' });
  await finding(a);
  await finding(a);
  await finding(b);
  return { alice, bob, a, b };
}

test('usage: today only, this project only; limits and reset time', async () => {
  const s = await seed();
  const res = await get(app({ perProjectPerDay: 10, globalPerDay: 100, maxFindings: 50 }), s.alice, s.a);
  assert.equal(res.statusCode, 200);
  assert.deepEqual(ProjectUsageSchema.parse(res.json()), {
    day: '2031-03-04',
    resetsAt: '2031-03-05T00:00:00.000Z',
    plan: 'free',
    analyses: { used: 5, limit: 10 },
    analysisAvailable: true,
    findings: { count: 6, limit: 50, overLimit: 1, noRouteInRepo: 1, waiting: 2 },
  });
});

test('usage: analysisAvailable is false at either limit, and the service-wide numbers are never returned', async () => {
  const s = await seed();
  const projectFull = await get(app({ perProjectPerDay: 5, globalPerDay: 100_000, maxFindings: 50 }), s.alice, s.a);
  assert.equal(projectFull.json().analysisAvailable, false);
  const globalFull = await get(app({ perProjectPerDay: 10, globalPerDay: 12, maxFindings: 50 }), s.alice, s.a);
  assert.equal(globalFull.json().analysisAvailable, false, 'room in the project, none service-wide');
  assert.equal(globalFull.json().analyses.limit, 10, 'only the project limit is shown');
  assert.ok(!JSON.stringify(globalFull.json()).includes('12'), 'the global limit and total are not in the response');
  const freeFull = await get(app({ perProjectPerDay: 10, globalPerDay: 100_000, freePerDay: 12, maxFindings: 50 }), s.alice, s.a);
  assert.equal(freeFull.json().analysisAvailable, false, 'the Free share is used up');
});

test('usage: a Pro owner gets the Pro per-project limit; an expired Pro gets Free again', async () => {
  const s = await seed();
  const limits = { perProjectPerDay: 5, perProjectPerDayPro: 40, globalPerDay: 100_000, freePerDay: 1, maxFindings: 50 };
  const setProUntil = (d: Date) => db.updateTable('users').set({ pro_until: d }).where('id', '=', s.alice.userId).execute();
  await setProUntil(new Date(NOW.getTime() + 3600_000));
  const pro = (await get(app(limits), s.alice, s.a)).json();
  assert.equal(pro.plan, 'pro');
  assert.deepEqual(pro.analyses, { used: 5, limit: 40 });
  assert.equal(pro.analysisAvailable, true, 'room under the Pro limit, though the Free share is full');
  await setProUntil(new Date(NOW.getTime() - 1));
  const free = (await get(app(limits), s.alice, s.a)).json();
  assert.equal(free.plan, 'free');
  assert.deepEqual(free.analyses, { used: 5, limit: 5 });
  assert.equal(free.analysisAvailable, false);
});

test('SECURITY: usage needs a session and is scoped to the owner (404 for others)', async () => {
  const s = await seed();
  const a = app(LIMIT_DEFAULTS);
  assert.equal((await get(a, null, s.a)).statusCode, 401);
  assert.equal((await get(a, s.bob, s.a)).statusCode, 404);
  assert.equal((await get(a, s.alice, 'not-a-uuid')).statusCode, 404);
  const own = await get(a, s.bob, s.b);
  assert.equal(own.json().findings.count, 1, "bob sees only his project's findings");
});
