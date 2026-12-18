/**
 * M8 (DECISIONS #57): what the repo's route discovery found, and how many blocked requests
 * matched no route. Scoped by project id; counts and the stored summary only, no event content.
 */
import { sql } from 'kysely';
import { RepoDiscoverySchema, type RepoDiscovery } from '@wafgap/shared';
import type { Database } from './client.js';

export const COVERAGE_WINDOW_DAYS = 7;

/** Replaces the project's discovery summary. Validated, so the column only ever holds the schema's shape. */
export async function saveDiscovery(db: Database, projectId: string, discovery: RepoDiscovery): Promise<void> {
  const value = RepoDiscoverySchema.parse(discovery);
  await db.updateTable('projects').set({ discovery: JSON.stringify(value) }).where('id', '=', projectId).execute();
}

export async function projectCoverage(db: Database, projectId: string, now: Date) {
  const since = new Date(now.getTime() - COVERAGE_WINDOW_DAYS * 24 * 3600 * 1000);
  const [counts, row] = await Promise.all([
    db
      .selectFrom('attack_events')
      .select([sql<string>`count(*)`.as('total'), sql<string>`count(*) filter (where matched_route is null)`.as('unmatched')])
      .where('project_id', '=', projectId)
      .where('occurred_at', '>=', since)
      .executeTakeFirstOrThrow(),
    db.selectFrom('projects').select('discovery').where('id', '=', projectId).executeTakeFirst(),
  ]);
  // A stored value that no longer parses (an older shape) reads as "not checked yet".
  const parsed = row?.discovery == null ? null : RepoDiscoverySchema.safeParse(row.discovery);
  return {
    windowDays: COVERAGE_WINDOW_DAYS,
    blockedRequests: { total: Number(counts.total), unmatched: Number(counts.unmatched) },
    discovery: parsed?.success ? parsed.data : null,
  };
}
