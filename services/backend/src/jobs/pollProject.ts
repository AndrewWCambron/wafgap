/**
 * poll_project: pull a project's new blocked Cloudflare events into the database.
 * See docs/ARCHITECTURE.md → Job flow. Idempotent: safe to run twice with the same input.
 */
import type { RouteDef } from '@wafgap/analyzer';
import type { CloudflareClient } from '@wafgap/cloudflare';
import type { Database } from '../db/client.js';
import { insertEvents, linkEventsToFinding } from '../db/events.js';
import { upsertDependencyFindings } from '../db/dependencyFindings.js';
import { upsertFindings } from '../db/findings.js';
import { advanceCursor, getProjectForJob, markPolled, type Project } from '../db/projects.js';
import { claimScan, createScan, finishScan, type ScanTrigger } from '../db/scans.js';
import { NotFoundError } from '../errors.js';
import { aggregateDependencyFindings, aggregateFindings, findingKeyString, prepareEvents } from './ingest.js';

export interface PollDeps {
  db: Database;
  now: () => Date;
  createCfClient: (token: string) => CloudflareClient;
  /** M1: the dev token from .env. M3+: KMS decrypt. The token stays in memory only. */
  getCfToken: (project: Project) => Promise<string>;
  /**
   * Route discovery from the repo. Called at most once per poll, and only when there are events
   * to match, so a quiet project costs no GitHub requests.
   */
  getRoutes: (project: Project) => Promise<RouteDef[]>;
  maxFindings: number;
  /** Stop between pages after this long (default 3 min, well under the 5 min worker timeout). */
  budgetMs?: number;
  log?: (message: string, meta?: Record<string, unknown>) => void;
}

export interface PollResult {
  scanId: string;
  /** The given scan was not queued (already claimed or finished): nothing ran. */
  skipped?: boolean;
  /** False when the time budget ran out: enqueue another poll_project to continue. */
  done: boolean;
  eventsFetched: number;
  eventsInserted: number;
  findingsTouched: number;
  /** Dependency findings (CVE/GHSA IDs) created or updated. */
  dependencyFindingsTouched: number;
  /** Ids of the findings this run created or updated (for planning analyses). */
  findingIds: string[];
  droppedOffHost: number;
  cursor: Date | null;
}

const DEFAULT_BUDGET_MS = 3 * 60 * 1000;
/** First poll: start this far inside the zone's retention, so the client needn't clamp. */
const FIRST_POLL_MARGIN_MS = 10 * 60 * 1000;
const MAX_ERROR_TEXT = 1000;

export async function pollProject(
  projectId: string,
  deps: PollDeps,
  /** scanId: a scan the API queued (manual). Claimed queued → running; anything else is a no-op. */
  opts: { trigger?: ScanTrigger; scanId?: string } = {},
): Promise<PollResult> {
  const { db, now } = deps;
  const log = deps.log ?? (() => {});
  const budgetMs = deps.budgetMs ?? DEFAULT_BUDGET_MS;

  const project = await getProjectForJob(db, projectId);
  if (!project) throw new NotFoundError('project not found');

  const startedAt = now();
  let scanId: string;
  if (opts.scanId) {
    if (!(await claimScan(db, project.id, opts.scanId, startedAt))) {
      log('poll_project skipped: scan not queued', { projectId: project.id, scanId: opts.scanId });
      return { scanId: opts.scanId, skipped: true, done: true, eventsFetched: 0, eventsInserted: 0, findingsTouched: 0, dependencyFindingsTouched: 0, findingIds: [], droppedOffHost: 0, cursor: project.lastEventAt };
    }
    scanId = opts.scanId;
  } else scanId = await createScan(db, project.id, opts.trigger ?? 'manual', startedAt);
  const totals = { eventsFetched: 0, eventsInserted: 0, droppedOffHost: 0 };
  const touched = new Set<string>();
  const depTouched = new Set<string>();
  let cursor: Date | null = project.lastEventAt;
  let token = '';

  try {
    token = await deps.getCfToken(project);
    const cf = deps.createCfClient(token);
    let routes: RouteDef[] | null = null;
    const settings = await cf.fetchZoneSettings(project.cfZoneId);
    const since =
      project.lastEventAt ?? new Date(now().getTime() - settings.notOlderThan * 1000 + FIRST_POLL_MARGIN_MS);

    let done = true;
    for await (const page of cf.fetchFirewallEvents({
      zoneTag: project.cfZoneId,
      since,
      hostnames: project.hostnames,
      settings,
    })) {
      totals.eventsFetched += page.events.length + page.dropped;
      totals.droppedOffHost += page.dropped;
      if (routes === null && page.events.length > 0) routes = await deps.getRoutes(project);
      const prepared = prepareEvents(page.events, routes ?? []);

      // One transaction per page: events, findings and cursor commit together or not at all.
      // Totals are only added after the commit, so a rolled-back page isn't counted.
      const committed = await db.transaction().execute(async (trx) => {
        const inserted = await insertEvents(trx, project.id, prepared);

        // Count only rows actually inserted: re-fetched or replayed events change nothing.
        const byKey = new Map(prepared.map((e) => [`${e.requestId}:${e.matchIndex}`, e]));
        const fresh = inserted.map((r) => ({ id: r.id, event: byKey.get(`${r.requestId}:${r.matchIndex}`)! }));
        const aggregates = aggregateFindings(fresh.map((f) => f.event));
        const findingIds = await upsertFindings(trx, project.id, [...aggregates.values()], deps.maxFindings);

        for (const [key, findingId] of findingIds) {
          const eventIds = fresh
            .filter((f) => f.event.finding && findingKeyString(f.event.finding) === key)
            .map((f) => f.id);
          await linkEventsToFinding(trx, findingId, eventIds);
        }

        // Dependency exposure (M2.5): CVE/GHSA IDs named by managed rules, same fresh rows only.
        const depAggregates = aggregateDependencyFindings(fresh.map((f) => f.event));
        const depIds = await upsertDependencyFindings(trx, project.id, [...depAggregates.values()], deps.maxFindings);

        await advanceCursor(trx, project.id, page.cursor);
        return { inserted: inserted.length, findingIds: [...findingIds.values()], dependencyFindingIds: [...depIds.values()] };
      });
      totals.eventsInserted += committed.inserted;
      for (const id of committed.findingIds) touched.add(id);
      for (const id of committed.dependencyFindingIds) depTouched.add(id);
      cursor = page.cursor;

      if (now().getTime() - startedAt.getTime() >= budgetMs) {
        done = false;
        break;
      }
    }

    const finishedAt = now();
    await markPolled(db, project.id, finishedAt);
    await finishScan(db, scanId, {
      status: 'succeeded',
      eventsFetched: totals.eventsFetched,
      eventsInserted: totals.eventsInserted,
      findingsTouched: touched.size,
      finishedAt,
    });
    const counts = { findingsTouched: touched.size, dependencyFindingsTouched: depTouched.size };
    log('poll_project finished', { projectId: project.id, scanId, done, ...totals, ...counts });
    return { scanId, done, ...totals, ...counts, findingIds: [...touched], cursor };
  } catch (err) {
    const error = safeErrorText(err, token);
    await finishScan(db, scanId, {
      status: 'failed',
      eventsFetched: totals.eventsFetched,
      eventsInserted: totals.eventsInserted,
      findingsTouched: touched.size,
      error,
      finishedAt: now(),
    });
    log('poll_project failed', { projectId: project.id, scanId, error });
    throw err;
  }
}

/** Error text that is safe to store: name + message, token redacted, length-capped. No stack. */
export function safeErrorText(err: unknown, token: string): string {
  const text = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  const redacted = token ? text.split(token).join('[REDACTED]') : text;
  return redacted.slice(0, MAX_ERROR_TEXT);
}
