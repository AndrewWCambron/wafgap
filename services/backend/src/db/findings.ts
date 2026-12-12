import { sql } from 'kysely';
import type { Database } from './client.js';
import { findingKeyString, type FindingAggregate } from '../jobs/ingest.js';

export const CAP_REACHED = 'cap_reached';

/**
 * Upserts findings from newly inserted events: adds to event_count and widens first/last seen.
 * THREAT_MODEL T2: once a project has `maxFindings` findings, NEW findings are still created
 * (counts are never hidden) but marked verdict 'unclear' + analysis_note 'cap_reached', so they
 * are never sent to the LLM. Returns finding ids by finding key string.
 */
export async function upsertFindings(
  db: Database,
  projectId: string,
  aggregates: readonly FindingAggregate[],
  maxFindings: number,
): Promise<Map<string, string>> {
  const ids = new Map<string, string>();
  if (aggregates.length === 0) return ids;

  const existing = await db
    .selectFrom('findings')
    .select(['route_pattern', 'method', 'attack_class'])
    .where('project_id', '=', projectId)
    .execute();
  const existingKeys = new Set(
    existing.map((f) =>
      findingKeyString({ routePattern: f.route_pattern, method: f.method as never, attackClass: f.attack_class as never }),
    ),
  );
  let budget = Math.max(0, maxFindings - existing.length);

  const rows = aggregates.map((a) => {
    const isNew = !existingKeys.has(findingKeyString(a));
    const capped = isNew && budget <= 0;
    if (isNew && !capped) budget--;
    return {
      project_id: projectId,
      route_pattern: a.routePattern,
      method: a.method,
      attack_class: a.attackClass,
      event_count: a.count,
      first_seen: a.firstSeen,
      last_seen: a.lastSeen,
      ...(capped ? { verdict: 'unclear', analysis_note: CAP_REACHED } : {}),
    };
  });

  // One statement per row: rows with and without verdict have different column sets.
  for (const row of rows) {
    const r = await db
      .insertInto('findings')
      .values(row)
      .onConflict((oc) =>
        oc.columns(['project_id', 'route_pattern', 'method', 'attack_class']).doUpdateSet((eb) => ({
          event_count: sql<number>`${eb.ref('findings.event_count')} + ${eb.ref('excluded.event_count')}`,
          first_seen: eb.fn('least', [eb.ref('findings.first_seen'), eb.ref('excluded.first_seen')]),
          last_seen: eb.fn('greatest', [eb.ref('findings.last_seen'), eb.ref('excluded.last_seen')]),
        })),
      )
      .returning('id')
      .executeTakeFirstOrThrow();
    ids.set(
      findingKeyString({ routePattern: row.route_pattern, method: row.method, attackClass: row.attack_class }),
      r.id,
    );
  }
  return ids;
}
