/** M6 weekly digest: stats for one project and one week. Every query is scoped by project id. */
import { sql } from 'kysely';
import type { Database } from './client.js';
import { DIGEST_TOP, type DigestStats } from '../notify/digest.js';

/** Projects that may get a digest: issues on, installation not suspended. */
export async function listDigestProjects(db: Database): Promise<string[]> {
  const rows = await db
    .selectFrom('projects as p')
    .innerJoin('github_installations as gi', 'gi.installation_id', 'p.github_installation_id')
    .select('p.id')
    .where('p.github_issues_enabled', '=', true)
    .where('gi.suspended_at', 'is', null)
    .orderBy('p.id')
    .execute();
  return rows.map((r) => r.id);
}

export async function digestStats(db: Database, projectId: string, week: { start: Date; end: Date }): Promise<DigestStats> {
  const [blocked, newRows, statusRows, scans, exposedOpen, top] = await Promise.all([
    db
      .selectFrom('attack_events')
      .select(sql<string>`count(*)`.as('n'))
      .where('project_id', '=', projectId)
      .where('occurred_at', '>=', week.start)
      .where('occurred_at', '<', week.end)
      .executeTakeFirstOrThrow(),
    db
      .selectFrom('findings')
      .select(['verdict', sql<string>`count(*)`.as('n')])
      .where('project_id', '=', projectId)
      .where('first_seen', '>=', week.start)
      .where('first_seen', '<', week.end)
      .groupBy('verdict')
      .execute(),
    db.selectFrom('findings').select(['status', sql<string>`count(*)`.as('n')]).where('project_id', '=', projectId).groupBy('status').execute(),
    db
      .selectFrom('scans')
      .select([sql<string>`coalesce(sum(analyses_run), 0)`.as('analyses'), sql<string>`count(*) filter (where status = 'failed')`.as('failed')])
      .where('project_id', '=', projectId)
      .where('created_at', '>=', week.start)
      .where('created_at', '<', week.end)
      .executeTakeFirstOrThrow(),
    db
      .selectFrom('findings')
      .select(sql<string>`count(*)`.as('n'))
      .where('project_id', '=', projectId)
      .where('status', '=', 'open')
      .where('verdict', '=', 'likely_exposed')
      .executeTakeFirstOrThrow(),
    db
      .selectFrom('findings')
      .select(['method', 'route_pattern', 'attack_class', 'event_count', 'github_issue_number'])
      .where('project_id', '=', projectId)
      .where('status', '=', 'open')
      .where('verdict', '=', 'likely_exposed')
      .orderBy('event_count', 'desc')
      .orderBy('id')
      .limit(DIGEST_TOP)
      .execute(),
  ]);
  return {
    blockedRequests: Number(blocked.n),
    newFindings: Object.fromEntries(newRows.map((r) => [r.verdict ?? 'pending', Number(r.n)])),
    statusTotals: Object.fromEntries(statusRows.map((r) => [r.status, Number(r.n)])),
    analysesRun: Number(scans.analyses),
    failedPolls: Number(scans.failed),
    exposedOpen: Number(exposedOpen.n),
    topExposed: top.map((r) => ({ method: r.method, routePattern: r.route_pattern, attackClass: r.attack_class, eventCount: r.event_count, githubIssueNumber: r.github_issue_number })),
  };
}

export async function getDigestState(db: Database, projectId: string): Promise<{ issueNumber: number | null; lastWeek: string | null } | undefined> {
  // As text: pg would parse a date as local midnight, which can shift the day.
  const r = await db
    .selectFrom('projects')
    .select(['digest_issue_number', sql<string | null>`to_char(digest_last_week, 'YYYY-MM-DD')`.as('last_week')])
    .where('id', '=', projectId)
    .executeTakeFirst();
  if (!r) return undefined;
  return { issueNumber: r.digest_issue_number, lastWeek: r.last_week };
}

export async function recordDigest(db: Database, projectId: string, patch: { issueNumber?: number | null; lastWeek?: string }): Promise<void> {
  await db
    .updateTable('projects')
    .set({
      ...(patch.issueNumber !== undefined ? { digest_issue_number: patch.issueNumber } : {}),
      ...(patch.lastWeek !== undefined ? { digest_last_week: patch.lastWeek } : {}),
    })
    .where('id', '=', projectId)
    .execute();
}
