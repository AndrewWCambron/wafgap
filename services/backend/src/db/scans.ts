import type { Database } from './client.js';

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
