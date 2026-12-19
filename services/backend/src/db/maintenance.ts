/** Scheduler and retention queries (tick, prune). */
import { sql } from 'kysely';
import type { Database } from './client.js';
import { STALE_SCAN_MINUTES } from './scans.js';
import { withinAllowance } from './billing.js';

export const POLL_INTERVAL_MINUTES = 15;
export const MAX_PROJECTS_PER_TICK = 200;
export const EVENT_RETENTION_DAYS = 30;

/**
 * Projects due for a scheduled poll: polling on, not polled in the last interval, and no scan
 * queued or running (a scan older than STALE_SCAN_MINUTES counts as dead), and within the owner's
 * plan allowance (DECISIONS #58: the rest are paused). Oldest first.
 */
export async function listDueProjects(db: Database, now: Date, limit = MAX_PROJECTS_PER_TICK): Promise<string[]> {
  const due = new Date(now.getTime() - POLL_INTERVAL_MINUTES * 60_000 + 30_000); // 30 s slack for tick jitter
  const stale = new Date(now.getTime() - STALE_SCAN_MINUTES * 60_000);
  const rows = await db
    .selectFrom('projects as p')
    .select('p.id')
    .where('p.poll_enabled', '=', true)
    .where(withinAllowance(sql.ref('p.id'), now))
    .where((eb) => eb.or([eb('p.last_polled_at', 'is', null), eb('p.last_polled_at', '<', due)]))
    .where(({ not, exists, selectFrom }) =>
      not(
        exists(
          selectFrom('scans as s')
            .select(sql`1`.as('one'))
            .whereRef('s.project_id', '=', 'p.id')
            .where('s.status', 'in', ['queued', 'running'])
            .where('s.created_at', '>', stale),
        ),
      ),
    )
    .orderBy(sql`p.last_polled_at asc nulls first`)
    .orderBy('p.id')
    .limit(limit)
    .execute();
  return rows.map((r) => r.id);
}

/** Deletes up to `batch` events older than the retention period. Returns how many went. */
export async function pruneEventsBatch(db: Database, now: Date, batch = 5000): Promise<number> {
  const cutoff = new Date(now.getTime() - EVENT_RETENTION_DAYS * 24 * 60 * 60_000);
  const r = await sql`
    delete from attack_events where id in (
      select id from attack_events where occurred_at < ${cutoff} limit ${batch}
    )
  `.execute(db);
  return Number(r.numAffectedRows ?? 0);
}
