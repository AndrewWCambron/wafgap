/**
 * After a poll: which touched findings get an LLM analysis. Deterministic gates only (rule 4):
 * capped findings never, a finding whose route isn't in the repo never, an unchanged analysis
 * (same files, same contents) never, and no more than today's remaining cap allows.
 */
import { analysisFiles, MAX_FILES, type RouteDef } from '@wafgap/analyzer';
import type { Database } from '../db/client.js';
import type { AnalysisLimits } from '../billing/limits.js';
import { analysisAllowance } from '../db/analysisUsage.js';
import { findingsForPlanning, noteUnanalyzable, type FindingForAnalysis } from '../db/analysis.js';
import { filesFingerprint, type RepoSnapshot } from '../github/repo.js';
import type { JobQueue } from './queue.js';

export const ROUTE_NOT_IN_REPO = 'route_not_in_repo';

/** Today's remaining analyses for a project, under every daily limit. */
export const analysisRoom = async (db: Database, projectId: string, now: Date, limits: AnalysisLimits): Promise<number> =>
  (await analysisAllowance(db, projectId, now, limits)).room;

/** The discovered route a finding belongs to. HEAD requests match GET routes; ANY matches any. */
export function routeForFinding(f: Pick<FindingForAnalysis, 'routePattern' | 'method'>, routes: readonly RouteDef[]): RouteDef | undefined {
  const same = routes.filter((r) => r.pattern === f.routePattern);
  return (
    same.find((r) => r.method === f.method) ??
    same.find((r) => r.method === 'ALL') ??
    (f.method === 'HEAD' ? same.find((r) => r.method === 'GET') : undefined) ??
    (f.method === 'ANY' ? same[0] : undefined)
  );
}

export async function planAnalyses(
  deps: { db: Database; queue: JobQueue; now: () => Date; limits: AnalysisLimits },
  input: { projectId: string; scanId: string; findingIds: readonly string[]; snapshot: RepoSnapshot; routes: readonly RouteDef[] },
): Promise<number> {
  const findings = await findingsForPlanning(deps.db, input.projectId, input.findingIds);
  if (findings.length === 0) return 0;
  let room = await analysisRoom(deps.db, input.projectId, deps.now(), deps.limits);
  let queued = 0;
  for (const f of findings) {
    if (room <= 0) break;
    const route = routeForFinding(f, input.routes);
    const files = route ? analysisFiles(route.file, input.snapshot.sources, MAX_FILES) : [];
    if (files.length === 0) {
      // Not retried as a leftover; a new event on the finding reconsiders it.
      await noteUnanalyzable(deps.db, input.projectId, f.id, ROUTE_NOT_IN_REPO);
      continue;
    }
    if (f.verdict !== null && f.analyzedFileSha === filesFingerprint(files)) continue;
    await deps.queue.enqueue({
      type: 'analyze_finding',
      projectId: input.projectId,
      findingId: f.id,
      scanId: input.scanId,
      commitSha: input.snapshot.sha,
      files: files.map((x) => x.path),
      framework: route?.framework ?? 'express',
    });
    room--;
    queued++;
  }
  return queued;
}
