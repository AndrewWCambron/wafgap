/**
 * Daily LLM analysis counts (DECISIONS #66). They live in analysis_usage, which has no foreign
 * keys, so deleting a project or an account doesn't give its analyses back.
 */
import { sql } from 'kysely';
import { planAt, type Plan } from '../billing/entitlement.js';
import { perProjectCap, usageCounters, type AnalysisLimits, type UsageSubject } from '../billing/limits.js';
import type { Database } from './client.js';

export const utcDayStart = (now: Date) => new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
/** analysis_usage.day: the UTC date, sent as text so no time zone conversion can shift it. */
export const utcDay = (now: Date) => sql<Date>`${now.toISOString().slice(0, 10)}::date`;

async function subjectOf(db: Database, projectId: string, now: Date): Promise<UsageSubject | null> {
  const r = await db
    .selectFrom('projects as p')
    .innerJoin('users as u', 'u.id', 'p.user_id')
    .select(['p.user_id', 'p.cf_zone_id', 'u.pro_until'])
    .where('p.id', '=', projectId)
    .executeTakeFirst();
  return r ? { userId: r.user_id, zoneId: r.cf_zone_id, plan: planAt(r.pro_until, now) } : null;
}

const projectSum = (projectId: string, now: Date) =>
  sql<string>`(select coalesce(sum(analyses_run), 0) from scans where project_id = ${projectId} and created_at >= ${utcDayStart(now)})`;

export interface AnalysisAllowance {
  plan: Plan;
  /** Counted against the project's limit today. On Free (one project) that includes projects deleted today. */
  used: number;
  /** Analyses that could still run now, under every limit. Never negative. */
  room: number;
}

/** A read, for planning and for GET /usage. reserveAnalysis is what enforces the limits. */
export async function analysisAllowance(db: Database, projectId: string, now: Date, limits: AnalysisLimits): Promise<AnalysisAllowance> {
  const subject = await subjectOf(db, projectId, now);
  if (!subject) return { plan: 'free', used: 0, room: 0 };
  const counters = usageCounters(subject, limits);
  const [project, rows] = await Promise.all([
    sql<{ n: string }>`select ${projectSum(projectId, now)} as n`.execute(db),
    db
      .selectFrom('analysis_usage')
      .select(['scope', 'used'])
      .where('day', '=', utcDay(now))
      .where((eb) => eb.or(counters.map((c) => eb.and([eb('scope', '=', c.scope), eb('key', '=', c.key)]))))
      .execute(),
  ]);
  const count = (scope: string) => rows.find((r) => r.scope === scope)?.used ?? 0;
  const inProject = Number(project.rows[0]!.n);
  const used = subject.plan === 'free' ? Math.max(inProject, count('user')) : inProject;
  const room = Math.min(perProjectCap(limits, subject.plan) - inProject, ...counters.map((c) => c.limit - count(c.scope)));
  return { plan: subject.plan, used, room: Math.max(0, room) };
}

class LimitReached extends Error {}

/**
 * Counts one analysis BEFORE the LLM is called: on the scan row (shown to the user) and on every
 * counter that applies, all or nothing. False when any limit is full. Failed calls stay counted,
 * so retries can't spend past a limit. Each counter is a capped upsert, so concurrent jobs can't
 * overshoot it; only Pro's per-project check can, by the worker's concurrency minus one (DECISIONS #39).
 */
export async function reserveAnalysis(db: Database, opts: { projectId: string; scanId: string; now: Date; limits: AnalysisLimits }): Promise<boolean> {
  const { projectId, scanId, now, limits } = opts;
  const subject = await subjectOf(db, projectId, now);
  if (!subject) return false;
  const counters = usageCounters(subject, limits);
  // The upsert below inserts the first count without comparing it to the limit.
  if (counters.some((c) => c.limit <= 0)) return false;
  try {
    await db.transaction().execute(async (trx) => {
      const scan = await sql`
        update scans set analyses_run = analyses_run + 1
        where id = ${scanId} and project_id = ${projectId} and ${projectSum(projectId, now)} < ${perProjectCap(limits, subject.plan)}
        returning id
      `.execute(trx);
      if (scan.rows.length !== 1) throw new LimitReached();
      for (const c of counters) {
        const r = await sql`
          insert into analysis_usage (day, scope, key, used) values (${utcDay(now)}, ${c.scope}, ${c.key}, 1)
          on conflict (day, scope, key) do update set used = analysis_usage.used + 1 where analysis_usage.used < ${c.limit}
          returning used
        `.execute(trx);
        if (r.rows.length !== 1) throw new LimitReached();
      }
    });
    return true;
  } catch (err) {
    if (err instanceof LimitReached) return false;
    throw err;
  }
}

/** Keeps today and yesterday. Older counts are never read. */
export async function pruneAnalysisUsage(db: Database, now: Date): Promise<number> {
  const r = await db.deleteFrom('analysis_usage').where('day', '<', utcDay(new Date(now.getTime() - 24 * 3600 * 1000))).executeTakeFirst();
  return Number(r.numDeletedRows);
}
