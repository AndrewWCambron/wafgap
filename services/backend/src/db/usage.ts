/** M7: one project's usage against its limits. Scoped by project id; counts only, no content. */
import { sql } from 'kysely';
import type { Database } from './client.js';
import { perProjectCap, type AnalysisLimits } from '../billing/limits.js';
import { analysisAllowance, utcDayStart } from './analysisUsage.js';
import { CAP_REACHED } from './findings.js';
import { ROUTE_NOT_IN_REPO } from '../jobs/planAnalyses.js';

export interface UsageLimits extends AnalysisLimits {
  maxFindings: number;
}

export async function projectUsage(db: Database, projectId: string, now: Date, limits: UsageLimits) {
  const day = utcDayStart(now);
  const [{ plan, used, room }, f] = await Promise.all([
    analysisAllowance(db, projectId, now, limits),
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
    analyses: { used, limit: perProjectCap(limits, plan) },
    // Never the service-wide or per-zone numbers: only whether an analysis could run now.
    analysisAvailable: room > 0,
    findings: { count: Number(f.count), limit: limits.maxFindings, overLimit: Number(f.over), noRouteInRepo: Number(f.no_route), waiting: Number(f.waiting) },
  };
}
