import { sql } from 'kysely';
import type { DependencyCheck } from '@wafgap/analyzer';
import type { Database } from './client.js';
import type { DependencyAggregate } from '../jobs/ingest.js';
import { CAP_REACHED } from './findings.js';

/** Matches the rule_ids cardinality CHECK. */
export const MAX_RULE_IDS = 50;
/** OSV data older than this is re-checked. */
export const DEPENDENCY_RECHECK_MS = 24 * 60 * 60 * 1000;

/**
 * Upserts dependency findings from newly inserted events (same transaction as the events):
 * adds to event_count, widens first/last seen, merges rule_ids (deduped, capped).
 * THREAT_MODEL T2: past `maxFindings`, new rows are still created but get check_note
 * 'cap_reached' and are never checked. Returns ids by vuln id.
 */
export async function upsertDependencyFindings(
  db: Database,
  projectId: string,
  aggregates: readonly DependencyAggregate[],
  maxFindings: number,
): Promise<Map<string, string>> {
  const ids = new Map<string, string>();
  if (aggregates.length === 0) return ids;

  const existing = await db
    .selectFrom('dependency_findings')
    .select('vuln_id')
    .where('project_id', '=', projectId)
    .execute();
  const existingIds = new Set(existing.map((r) => r.vuln_id));
  let budget = Math.max(0, maxFindings - existing.length);

  for (const a of aggregates) {
    const isNew = !existingIds.has(a.vulnId);
    const capped = isNew && budget <= 0;
    if (isNew && !capped) budget--;
    const r = await db
      .insertInto('dependency_findings')
      .values({
        project_id: projectId,
        vuln_id: a.vulnId,
        rule_ids: a.ruleIds.slice(0, MAX_RULE_IDS),
        event_count: a.count,
        first_seen: a.firstSeen,
        last_seen: a.lastSeen,
        check_note: capped ? CAP_REACHED : null,
      })
      .onConflict((oc) =>
        oc.columns(['project_id', 'vuln_id']).doUpdateSet((eb) => ({
          event_count: sql<number>`${eb.ref('dependency_findings.event_count')} + ${eb.ref('excluded.event_count')}`,
          first_seen: eb.fn('least', [eb.ref('dependency_findings.first_seen'), eb.ref('excluded.first_seen')]),
          last_seen: eb.fn('greatest', [eb.ref('dependency_findings.last_seen'), eb.ref('excluded.last_seen')]),
          rule_ids: sql<string[]>`(
            select coalesce((array_agg(r order by r))[1:${sql.lit(MAX_RULE_IDS)}], '{}')
            from (select distinct unnest(${eb.ref('dependency_findings.rule_ids')} || ${eb.ref('excluded.rule_ids')}) as r) u
          )`,
        })),
      )
      .returning('id')
      .executeTakeFirstOrThrow();
    ids.set(a.vulnId, r.id);
  }
  return ids;
}

export interface DependencyFindingToCheck {
  id: string;
  vulnId: string;
}

/**
 * Findings that need a (re-)check: never checked, OSV data older than 24 h, or checked at another
 * commit. Capped findings are never checked.
 */
export async function listDependencyFindingsToCheck(
  db: Database,
  projectId: string,
  opts: { now: Date; commitSha: string | null },
): Promise<DependencyFindingToCheck[]> {
  const staleBefore = new Date(opts.now.getTime() - DEPENDENCY_RECHECK_MS);
  const rows = await db
    .selectFrom('dependency_findings')
    .select(['id', 'vuln_id'])
    .where('project_id', '=', projectId)
    .where((eb) => eb.or([eb('check_note', 'is', null), eb('check_note', '!=', CAP_REACHED)]))
    .where((eb) =>
      eb.or([
        eb('checked_at', 'is', null),
        eb('checked_at', '<', staleBefore),
        sql<boolean>`checked_commit_sha is distinct from ${opts.commitSha}`,
      ]),
    )
    .orderBy('last_seen', 'desc')
    .execute();
  return rows.map((r) => ({ id: r.id, vulnId: r.vuln_id }));
}

/** Saves a check result. Scoped by project id as well as finding id. */
export async function recordDependencyCheck(
  db: Database,
  projectId: string,
  findingId: string,
  check: DependencyCheck,
  opts: { now: Date; commitSha: string | null },
): Promise<boolean> {
  const r = await db
    .updateTable('dependency_findings')
    .set({
      exposure: check.exposure,
      exposures: JSON.stringify(check.exposures),
      advisory_ids: check.advisoryIds,
      osv_summary: check.summary,
      check_note: check.note,
      checked_at: opts.now,
      checked_commit_sha: opts.commitSha,
    })
    .where('id', '=', findingId)
    .where('project_id', '=', projectId)
    .executeTakeFirst();
  return Number(r.numUpdatedRows) === 1;
}
