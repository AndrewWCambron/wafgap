/**
 * Cursor-paginated, project-scoped lists for the API. Callers pass a project already loaded with
 * requireProject; every query is still `where project_id = $1`, so a child id from another
 * project is never visible.
 */
import type { Database } from './client.js';
import { afterCursor, cursorText, finishPage, type Cursor } from '../api/pagination.js';

interface PageArgs {
  cursor: Cursor | null;
  limit: number;
}

export async function listScans(db: Database, projectId: string, a: PageArgs) {
  let q = db
    .selectFrom('scans')
    .select([
      'id', 'trigger', 'status', 'events_fetched', 'events_inserted', 'findings_touched', 'analyses_run', 'error',
      'started_at', 'finished_at', 'created_at',
    ])
    .select(cursorText('created_at').as('cursor_t'))
    .where('project_id', '=', projectId);
  if (a.cursor) q = q.where(afterCursor('created_at', 'id', a.cursor, 'uuid'));
  const rows = await q.orderBy('created_at', 'desc').orderBy('id', 'desc').limit(a.limit + 1).execute();
  return finishPage(rows, a.limit);
}

export interface EventFilters {
  path?: string | undefined;
  attackClass?: string | undefined;
  since?: string | undefined;
  until?: string | undefined;
  findingId?: string | undefined;
}

export async function listEvents(db: Database, projectId: string, a: PageArgs & EventFilters) {
  let q = db
    .selectFrom('attack_events')
    .select([
      'id', 'request_id', 'occurred_at', 'action', 'source', 'rule_id', 'rule_description', 'attack_class', 'method',
      'host', 'path', 'query', 'user_agent', 'country', 'matched_route', 'finding_id',
    ])
    .select(cursorText('occurred_at').as('cursor_t'))
    .where('project_id', '=', projectId);
  if (a.path) q = q.where('path', '=', a.path);
  if (a.attackClass) q = q.where('attack_class', '=', a.attackClass);
  if (a.since) q = q.where('occurred_at', '>=', new Date(a.since));
  if (a.until) q = q.where('occurred_at', '<=', new Date(a.until));
  // Still scoped by project_id above: another project's finding id matches nothing.
  if (a.findingId) q = q.where('finding_id', '=', a.findingId);
  if (a.cursor) q = q.where(afterCursor('occurred_at', 'id', a.cursor, 'bigint'));
  const rows = await q.orderBy('occurred_at', 'desc').orderBy('id', 'desc').limit(a.limit + 1).execute();
  return finishPage(rows, a.limit);
}

const FINDING_COLUMNS = [
  'id', 'route_pattern', 'method', 'attack_class', 'verdict', 'confidence', 'reasoning', 'suggested_fix', 'code_refs',
  'injection_suspected', 'analysis_note', 'analyzed_commit_sha', 'analyzed_at', 'model', 'prompt_version',
  'event_count', 'first_seen', 'last_seen', 'status', 'github_issue_number', 'slack_notified_at',
] as const;

export interface FindingFilters {
  verdict?: string | undefined;
  status?: string | undefined;
  path?: string | undefined;
}

export async function listFindings(db: Database, projectId: string, a: PageArgs & FindingFilters) {
  let q = db
    .selectFrom('findings')
    .select(FINDING_COLUMNS)
    .select(cursorText('last_seen').as('cursor_t'))
    .where('project_id', '=', projectId);
  if (a.verdict) q = q.where('verdict', '=', a.verdict);
  if (a.status) q = q.where('status', '=', a.status);
  if (a.path) q = q.where('route_pattern', '=', a.path);
  if (a.cursor) q = q.where(afterCursor('last_seen', 'id', a.cursor, 'uuid'));
  const rows = await q.orderBy('last_seen', 'desc').orderBy('id', 'desc').limit(a.limit + 1).execute();
  return finishPage(rows, a.limit);
}

export async function getFinding(db: Database, projectId: string, findingId: string) {
  return db.selectFrom('findings').select(FINDING_COLUMNS).where('id', '=', findingId).where('project_id', '=', projectId).executeTakeFirst();
}

export async function setFindingStatus(db: Database, projectId: string, findingId: string, status: string) {
  return db
    .updateTable('findings')
    .set({ status })
    .where('id', '=', findingId)
    .where('project_id', '=', projectId)
    .returning(FINDING_COLUMNS)
    .executeTakeFirst();
}

const DEP_COLUMNS = [
  'id', 'vuln_id', 'rule_ids', 'event_count', 'first_seen', 'last_seen', 'exposure', 'exposures', 'advisory_ids',
  'osv_summary', 'check_note', 'checked_at', 'status', 'github_issue_number',
] as const;

export async function listDependencyFindings(
  db: Database,
  projectId: string,
  a: PageArgs & { exposure?: string | undefined; status?: string | undefined },
) {
  let q = db
    .selectFrom('dependency_findings')
    .select(DEP_COLUMNS)
    .select(cursorText('last_seen').as('cursor_t'))
    .where('project_id', '=', projectId);
  if (a.exposure) q = q.where('exposure', '=', a.exposure);
  if (a.status) q = q.where('status', '=', a.status);
  if (a.cursor) q = q.where(afterCursor('last_seen', 'id', a.cursor, 'uuid'));
  const rows = await q.orderBy('last_seen', 'desc').orderBy('id', 'desc').limit(a.limit + 1).execute();
  return finishPage(rows, a.limit);
}

export async function setDependencyFindingStatus(db: Database, projectId: string, id: string, status: string) {
  return db
    .updateTable('dependency_findings')
    .set({ status })
    .where('id', '=', id)
    .where('project_id', '=', projectId)
    .returning(DEP_COLUMNS)
    .executeTakeFirst();
}
