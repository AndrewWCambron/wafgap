/** The daily LLM limits hold whatever gets deleted (DECISIONS #66). Needs the local DB. */
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import type { AnalysisLimits } from '../src/billing/limits.js';
import { usageCounters } from '../src/billing/limits.js';
import { analysisAllowance, pruneAnalysisUsage, reserveAnalysis, utcDay } from '../src/db/analysisUsage.js';
import { createDb } from '../src/db/client.js';
import { deleteProject } from '../src/db/projects.js';
import { seedProject, seedUser } from './helpers/api.js';

const { db, destroy } = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres');
const users: string[] = [];
const days: Date[] = [];
after(async () => {
  for (const d of days) await db.deleteFrom('analysis_usage').where('day', '=', utcDay(d)).execute();
  if (users.length) await db.deleteFrom('users').where('id', 'in', users).execute();
  await destroy();
});

/** Each test counts on its own day, far from every other test file's. */
async function newDay(): Promise<Date> {
  const d = new Date(Date.UTC(2041, 0, 1 + days.length * 3, 12));
  days.push(d);
  await db.deleteFrom('analysis_usage').where('day', '=', utcDay(d)).execute();
  return d;
}
const LIMITS: AnalysisLimits = { perProjectPerDay: 3, perProjectPerDayPro: 5, globalPerDay: 1000, freePerDay: 1000 };

async function project(userId: string, now: Date, zone?: string) {
  const projectId = await seedProject(db, userId);
  if (zone) await db.updateTable('projects').set({ cf_zone_id: zone }).where('id', '=', projectId).execute();
  const scan = await db.insertInto('scans').values({ project_id: projectId, trigger: 'manual', status: 'running', created_at: now }).returning('id').executeTakeFirstOrThrow();
  const run = (limits = LIMITS) => reserveAnalysis(db, { projectId, scanId: scan.id, now, limits });
  return { projectId, scanId: scan.id, run };
}
const proUser = async (now: Date) => {
  const u = await seedUser(db, users);
  await db.updateTable('users').set({ pro_until: new Date(now.getTime() + 86_400_000) }).where('id', '=', u.userId).execute();
  return u;
};
/** How many of n attempts were allowed. */
async function attempts(run: () => Promise<boolean>, n: number) {
  let ok = 0;
  for (let i = 0; i < n; i++) if (await run()) ok++;
  return ok;
}
const used = async (now: Date, scope: string, key = '') =>
  (await db.selectFrom('analysis_usage').select('used').where('day', '=', utcDay(now)).where('scope', '=', scope).where('key', '=', key).executeTakeFirst())?.used ?? 0;

test('SECURITY: deleting and recreating a project gives no analyses back, even on another zone', async () => {
  const now = await newDay();
  const u = await seedUser(db, users);
  const first = await project(u.userId, now);
  assert.equal(await attempts(first.run, 5), 3);
  assert.equal(await deleteProject(db, u.userId, first.projectId), true);
  for (let i = 0; i < 3; i++) {
    const again = await project(u.userId, now);
    assert.equal(await attempts(again.run, 5), 0);
    assert.deepEqual(await analysisAllowance(db, again.projectId, now, LIMITS), { plan: 'free', used: 3, room: 0 }, 'the user sees why');
    await deleteProject(db, u.userId, again.projectId);
  }
  assert.equal(await used(now, 'total'), 3, 'the service-wide count survives too');
  assert.equal(await used(now, 'free'), 3);
});

test('SECURITY: a new account on the same zone gets no fresh Free allowance, even after the first is deleted', async () => {
  const now = await newDay();
  const zone = 'ab'.repeat(16);
  const a = await seedUser(db, users);
  assert.equal(await attempts((await project(a.userId, now, zone)).run, 5), 3);
  await db.deleteFrom('users').where('id', '=', a.userId).execute();
  const b = await seedUser(db, users);
  assert.equal(await attempts((await project(b.userId, now, zone)).run, 5), 0);

  // A Pro user on that zone is neither blocked by it nor charged to it.
  const pro = await proUser(now);
  assert.equal(await attempts((await project(pro.userId, now, zone)).run, 7), 5, 'the Pro per-project limit');
  assert.equal(await used(now, 'free_zone', zone), 3);
});

test('SECURITY: the service-wide cap holds when projects are deleted; a refused analysis counts nowhere', async () => {
  const now = await newDay();
  const limits = { ...LIMITS, globalPerDay: 4 };
  const a = await seedUser(db, users);
  const pa = await project(a.userId, now);
  assert.equal(await attempts(() => pa.run(limits), 5), 3);
  await deleteProject(db, a.userId, pa.projectId);
  const b = await seedUser(db, users);
  const pb = await project(b.userId, now);
  assert.equal(await attempts(() => pb.run(limits), 5), 1);
  assert.equal(await used(now, 'total'), 4);
  assert.equal(await used(now, 'user', b.userId), 1, 'rolled back, not counted');
  assert.equal((await db.selectFrom('scans').select('analyses_run').where('id', '=', pb.scanId).executeTakeFirstOrThrow()).analyses_run, 1);
});

test('Free users can use up only their share; the rest is kept for Pro', async () => {
  const now = await newDay();
  const limits = { ...LIMITS, globalPerDay: 6, freePerDay: 2 };
  const free = await project((await seedUser(db, users)).userId, now);
  assert.equal(await attempts(() => free.run(limits), 5), 2);
  assert.equal((await analysisAllowance(db, free.projectId, now, limits)).room, 0);
  const pro = await project((await proUser(now)).userId, now);
  assert.equal((await analysisAllowance(db, pro.projectId, now, limits)).room, 4);
  assert.equal(await attempts(() => pro.run(limits), 9), 4, 'up to the global cap');
});

test('concurrent reservations never overshoot and never deadlock', async () => {
  const now = await newDay();
  const pool = createDb('postgresql://postgres:postgres@127.0.0.1:54322/postgres', { max: 8 });
  try {
    const limits = { ...LIMITS, perProjectPerDay: 10, globalPerDay: 25 };
    const projects = await Promise.all(Array.from({ length: 4 }, async () => project((await seedUser(db, users)).userId, now, 'cd'.repeat(16))));
    const pro = await Promise.all(Array.from({ length: 4 }, async () => project((await proUser(now)).userId, now)));
    const res = await Promise.all(
      [...projects, ...pro].flatMap((p) =>
        Array.from({ length: 10 }, () => reserveAnalysis(pool.db, { projectId: p.projectId, scanId: p.scanId, now, limits: { ...limits, perProjectPerDayPro: 10 } })),
      ),
    );
    assert.equal(res.filter(Boolean).length, 25);
    assert.equal(await used(now, 'total'), 25);
    assert.ok((await used(now, 'free_zone', 'cd'.repeat(16))) <= 10);
  } finally {
    await pool.destroy();
  }
});

test('a limit of 0 allows nothing; the next UTC day starts fresh', async () => {
  const now = await newDay();
  const u = await seedUser(db, users);
  const p = await project(u.userId, now);
  assert.equal(await p.run({ ...LIMITS, globalPerDay: 0 }), false);
  assert.equal(await used(now, 'total'), 0);
  assert.equal(await attempts(p.run, 5), 3);
  const tomorrow = new Date(now.getTime() + 86_400_000);
  assert.equal((await analysisAllowance(db, p.projectId, tomorrow, LIMITS)).room, 3);
});

test('prune keeps today and yesterday only', async () => {
  // Rolled back, so neither this prune nor another test file's touches the other's rows.
  const undo = new Error('rollback');
  await assert.rejects(
    db.transaction().execute(async (trx) => {
      const now = new Date('1999-06-10T00:30:00Z');
      await trx.insertInto('analysis_usage').values(['1999-06-08', '1999-06-09', '1999-06-10'].map((day) => ({ day, scope: 'total', used: 1 }))).execute();
      assert.equal(await pruneAnalysisUsage(trx, now), 1);
      const left = await trx.selectFrom('analysis_usage').select('used').where('day', '<=', utcDay(now)).execute();
      assert.equal(left.length, 2);
      throw undo;
    }),
    (err) => err === undo,
  );
});

test('every reservation locks its counters in one order, the shared rows last', () => {
  const s = { userId: 'u', zoneId: 'z' };
  assert.deepEqual(usageCounters({ ...s, plan: 'free' }, LIMITS).map((c) => [c.scope, c.limit]), [['user', 3], ['free_zone', 3], ['free', 1000], ['total', 1000]]);
  assert.deepEqual(usageCounters({ ...s, plan: 'pro' }, LIMITS).map((c) => [c.scope, c.limit]), [['user', 50], ['total', 1000]]);
});
