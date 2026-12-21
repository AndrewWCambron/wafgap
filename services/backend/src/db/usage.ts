/** M7: one project's usage against its limits. Scoped by project id; counts only, no content. */
import { sql } from 'kysely';
import type { Database } from './client.js';
import { analysesToday, utcDayStart } from './analysis.js';
import { CAP_REACHED } from './findings.js';
import { perProjectCap, ROUTE_NOT_IN_REPO } from '../jobs/planAnalyses.js';
import { projectPlan } from './billing.js';

export interface UsageLimits {
  perProjectPerDay: number;
  perProjectPerDayPro: number;
  globalPerDay: number;
  maxFindings: number;
}

export async function projectUsage(db: Database, projectId: string, now: Date, limits: UsageLimits) {
  const day = utcDayStart(now);
  const [used, plan, f] = await Promise.all([
    analysesToday(db, projectId, now),
    projectPlan(db, projectId, now),
    db
      .selectFrom('findings')
      .select([
        sql<string>`count(*)`.as('count'),
        sql<string>`count(*) filter (where analysis_note = ${CAP_REACHED})`.as('over'),
        sql<string>`count(*) filter (where analysis_note = ${ROUTE_NOT_IN_REPO})`.as('no_route'),
        sql<string>`count(*) filter (where verdict is null and analysis_note is null)`.as('waiting'),
      ])
      .where('project_id', '=', projectId)
      .executeTakeFirstOrThrow(),
  ]);
  return {
    day: day.toISOString().slice(0, 10),
    resetsAt: new Date(day.getTime() + 24 * 3600 * 1000).toISOString(),
    plan,
    analyses: { used: used.project, limit: perProjectCap(limits, plan) },
    // Never the global numbers: only whether an analysis could run now.
    analysisAvailable: used.project < perProjectCap(limits, plan) && used.global < limits.globalPerDay,
    findings: { count: Number(f.count), limit: limits.maxFindings, overLimit: Number(f.over), noRouteInRepo: Number(f.no_route), waiting: Number(f.waiting) },
  };
}
