/**
 * After a poll: which touched findings get an LLM analysis. Deterministic gates only (rule 4):
 * capped findings never, a finding whose route isn't in the repo never, an unchanged analysis
 * (same files, same contents) never, and no more than today's remaining cap allows.
 */
import { analysisFiles, MAX_FILES, type RouteDef } from '@wafgap/analyzer';
import type { Database } from '../db/client.js';
import { analysesToday, findingsForPlanning, type FindingForAnalysis } from '../db/analysis.js';
import { filesFingerprint, type RepoSnapshot } from '../github/repo.js';
import type { JobQueue } from './queue.js';

export interface AnalysisLimits {
  perProjectPerDay: number;
  globalPerDay: number;
}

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
  const used = await analysesToday(deps.db, input.projectId, deps.now());
  let room = Math.min(deps.limits.perProjectPerDay - used.project, deps.limits.globalPerDay - used.global);
  let queued = 0;
  for (const f of findings) {
    if (room <= 0) break;
    const route = routeForFinding(f, input.routes);
    if (!route) continue;
    const files = analysisFiles(route.file, input.snapshot.sources, MAX_FILES);
    if (files.length === 0) continue;
    if (f.verdict !== null && f.analyzedFileSha === filesFingerprint(files)) continue;
    await deps.queue.enqueue({
      type: 'analyze_finding',
      projectId: input.projectId,
      findingId: f.id,
      scanId: input.scanId,
      commitSha: input.snapshot.sha,
      files: files.map((x) => x.path),
    });
    room--;
    queued++;
  }
  return queued;
}
