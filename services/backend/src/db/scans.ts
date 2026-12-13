import { sql } from 'kysely';
import type { Database } from './client.js';
import { RateLimitedError } from '../errors.js';

export type ScanTrigger = 'schedule' | 'manual';

export async function createScan(db: Database, projectId: string, trigger: ScanTrigger, at: Date): Promise<string> {
  const row = await db
    .insertInto('scans')
    .values({ project_id: projectId, trigger, status: 'running', started_at: at })
    .returning('id')
    .executeTakeFirstOrThrow();
  return row.id;
}

export interface ScanResult {
  status: 'succeeded' | 'failed';
  eventsFetched: number;
  eventsInserted: number;
  findingsTouched: number;
  /** Must already be redacted and safe to store. */
  error?: string | null;
  finishedAt: Date;
}

export async function finishScan(db: Database, scanId: string, r: ScanResult): Promise<void> {
  await db
    .updateTable('scans')
    .set({
      status: r.status,
      events_fetched: r.eventsFetched,
      events_inserted: r.eventsInserted,
      findings_touched: r.findingsTouched,
      error: r.error ?? null,
      finished_at: r.finishedAt,
    })
    .where('id', '=', scanId)
    .execute();
}

export const MANUAL_SCAN_INTERVAL_MINUTES = 10;
/** A queued/running scan older than this is treated as dead (a crashed job) and stops blocking. */
export const STALE_SCAN_MINUTES = 15;

export const SCAN_COLUMNS = [
  'id', 'trigger', 'status', 'events_fetched', 'events_inserted', 'findings_touched', 'analyses_run', 'error',
  'started_at', 'finished_at', 'created_at',
] as const;

/**
 * Inserts a queued manual scan, or throws RateLimitedError. The project row is locked for the
 * check + insert, so concurrent requests can't both pass. Times are the database's.
 */
export async function requestManualScan(db: Database, projectId: string) {
  return db.transaction().execute(async (trx) => {
    await trx.selectFrom('projects').select('id').where('id', '=', projectId).forUpdate().executeTakeFirstOrThrow();
    const active = await trx
      .selectFrom('scans')
      .select('id')
      .where('project_id', '=', projectId)
      .where('status', 'in', ['queued', 'running'])
      .where('created_at', '>', sql<Date>`now() - make_interval(mins => ${STALE_SCAN_MINUTES})`)
      .executeTakeFirst();
    if (active) throw new RateLimitedError('A scan is already queued or running.', 60);
    const recent = await trx
      .selectFrom('scans')
      .select(sql<number>`extract(epoch from (max(created_at) + make_interval(mins => ${MANUAL_SCAN_INTERVAL_MINUTES}) - now()))::float8`.as('wait'))
      .where('project_id', '=', projectId)
      .where('trigger', '=', 'manual')
      .executeTakeFirst();
    if (recent?.wait != null && recent.wait > 0) {
      throw new RateLimitedError(`One manual scan per ${MANUAL_SCAN_INTERVAL_MINUTES} minutes.`, recent.wait);
    }
    return trx
      .insertInto('scans')
      .values({ project_id: projectId, trigger: 'manual', status: 'queued' })
      .returning(SCAN_COLUMNS)
      .executeTakeFirstOrThrow();
  });
}

/** queued → running, once. False when the scan is gone or no longer queued (a replayed job). */
export async function claimScan(db: Database, projectId: string, scanId: string, at: Date): Promise<boolean> {
  const r = await db
    .updateTable('scans')
    .set({ status: 'running', started_at: at })
    .where('id', '=', scanId)
    .where('project_id', '=', projectId)
    .where('status', '=', 'queued')
    .executeTakeFirst();
  return Number(r.numUpdatedRows) === 1;
}
