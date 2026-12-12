import type { Database } from './client.js';
import type { PreparedEvent } from '../jobs/ingest.js';

/** 19 columns × 1000 rows stays well under Postgres's 65 535 bind-parameter limit. */
const CHUNK = 1000;

export interface InsertedEvent {
  id: number;
  requestId: string;
  matchIndex: number;
}

/**
 * Inserts events, skipping ones already stored (same project, ray id, match index).
 * Returns only the rows actually inserted, so callers count each event exactly once.
 */
export async function insertEvents(
  db: Database,
  projectId: string,
  events: readonly PreparedEvent[],
): Promise<InsertedEvent[]> {
  const inserted: InsertedEvent[] = [];
  for (let i = 0; i < events.length; i += CHUNK) {
    const rows = await db
      .insertInto('attack_events')
      .values(
        events.slice(i, i + CHUNK).map((e) => ({
          project_id: projectId,
          request_id: e.requestId,
          match_index: e.matchIndex,
          occurred_at: e.occurredAt,
          action: e.action,
          source: e.source,
          rule_id: e.ruleId,
          rule_description: e.ruleDescription,
          attack_class: e.attackClass,
          method: e.method,
          host: e.host,
          path: e.path,
          query: e.query,
          user_agent: e.userAgent,
          country: e.country,
          matched_route: e.matchedRoute,
          raw: JSON.stringify(e.raw),
        })),
      )
      .onConflict((oc) => oc.columns(['project_id', 'request_id', 'match_index']).doNothing())
      .returning(['id', 'request_id', 'match_index'])
      .execute();
    for (const r of rows) inserted.push({ id: r.id, requestId: r.request_id, matchIndex: r.match_index });
  }
  return inserted;
}

export async function linkEventsToFinding(db: Database, findingId: string, eventIds: readonly number[]) {
  for (let i = 0; i < eventIds.length; i += CHUNK) {
    await db
      .updateTable('attack_events')
      .set({ finding_id: findingId })
      .where('id', 'in', eventIds.slice(i, i + CHUNK))
      .execute();
  }
}
