/**
 * Runs one job. Shared by the SQS worker (M5) and dev:api's in-process queue, so local scans do
 * exactly what production does. Dependencies are passed in (CLAUDE.md: jobs take their deps).
 */
import { discoverExpressRoutes, type LlmClient, type RouteDef } from '@wafgap/analyzer';
import type { CloudflareClient } from '@wafgap/cloudflare';
import type { OsvClient } from '@wafgap/osv';
import type { Database } from '../db/client.js';
import { unanalyzedFindingIds } from '../db/analysis.js';
import { getProjectForJob, type Project } from '../db/projects.js';
import { NotFoundError } from '../errors.js';
import type { RepoReader, RepoSnapshot } from '../github/repo.js';
import { analyzeFinding } from '../jobs/analyzeFinding.js';
import { checkDependencies } from '../jobs/checkDependencies.js';
import { prune, tick } from '../jobs/maintenance.js';
import { analysisRoom, planAnalyses, type AnalysisLimits } from '../jobs/planAnalyses.js';
import { pollProject } from '../jobs/pollProject.js';
import type { Job, JobQueue } from '../jobs/queue.js';

export type Log = (message: string, meta?: Record<string, unknown>) => void;

export interface WorkerDeps {
  db: Database;
  now: () => Date;
  queue: JobQueue;
  createCfClient: (token: string) => CloudflareClient;
  getCfToken: (project: Project) => Promise<string>;
  /** null: GitHub isn't configured (local only). Polls then match no routes; nothing is analyzed. */
  repo: RepoReader | null;
  /** null: analysis is off (local default). analyze_finding jobs are logged and skipped. */
  llm: LlmClient | null;
  osv: OsvClient;
  maxFindings: number;
  limits: AnalysisLimits;
  log: Log;
  /** Poll time budget (tests). */
  pollBudgetMs?: number;
}

export function createJobRunner(deps: WorkerDeps): (job: Job) => Promise<void> {
  const { db, now, queue, log } = deps;

  async function poll(job: Extract<Job, { type: 'poll_project' }>) {
    let snapshot: RepoSnapshot | null = null;
    let routes: RouteDef[] = [];
    const getRoutes = async (project: Project): Promise<RouteDef[]> => {
      if (!deps.repo) return [];
      const sha = await deps.repo.head(project);
      if (!sha) {
        log('poll_project: default branch not found', { projectId: project.id });
        return [];
      }
      snapshot = await deps.repo.snapshot(project, sha);
      const discovered = discoverExpressRoutes(snapshot.sources);
      routes = discovered.routes;
      log('routes discovered', { projectId: project.id, routes: routes.length, warnings: discovered.warnings.length, skippedSources: snapshot.skippedSources });
      return routes;
    };
    let result;
    try {
      result = await pollProject(
        job.projectId,
        { db, now, createCfClient: deps.createCfClient, getCfToken: deps.getCfToken, getRoutes, maxFindings: deps.maxFindings, log, ...(deps.pollBudgetMs ? { budgetMs: deps.pollBudgetMs } : {}) },
        job.scanId ? { scanId: job.scanId } : { trigger: 'schedule' },
      );
    } catch (err) {
      if (err instanceof NotFoundError) {
        log('poll_project: project gone', { projectId: job.projectId });
        return;
      }
      throw err;
    }
    if (result.skipped) return;
    if (!result.done) await queue.enqueue({ type: 'poll_project', projectId: job.projectId });

    // Plan analyses for the findings this run touched, plus leftovers that were never analyzed
    // (skipped while the day's cap was full, or while analysis was off). Leftovers only when an
    // LLM is configured and there is room today, so a full cap costs no GitHub requests.
    const leftovers =
      deps.llm && deps.repo && (await analysisRoom(db, job.projectId, now(), deps.limits)) > 0
        ? (await unanalyzedFindingIds(db, job.projectId)).filter((id) => !result.findingIds.includes(id))
        : [];
    const ids = [...result.findingIds, ...leftovers];
    if (snapshot === null && leftovers.length > 0) {
      const project = await getProjectForJob(db, job.projectId);
      if (project) await getRoutes(project);
    }
    const snap = snapshot as RepoSnapshot | null;
    if (snap && ids.length > 0) {
      const queued = await planAnalyses(
        { db, queue, now, limits: deps.limits },
        { projectId: job.projectId, scanId: result.scanId, findingIds: ids, snapshot: snap, routes },
      );
      if (queued) log('analyses queued', { projectId: job.projectId, queued, leftovers: leftovers.length });
    }
    if (result.dependencyFindingsTouched > 0 && deps.repo) await queue.enqueue({ type: 'check_dependencies', projectId: job.projectId });
  }

  return async (job) => {
    switch (job.type) {
      case 'tick': {
        const n = await tick({ db, queue, now });
        log('tick', { queued: n });
        return;
      }
      case 'prune': {
        const n = await prune({ db, now });
        log('prune', { deleted: n });
        return;
      }
      case 'poll_project':
        return poll(job);
      case 'analyze_finding': {
        if (!deps.llm || !deps.repo) {
          log('analyze_finding skipped: analysis is off', { findingId: job.findingId });
          return;
        }
        const outcome = await analyzeFinding(job, { db, repo: deps.repo, llm: deps.llm, now, limits: deps.limits, log });
        log('analyze_finding', { findingId: job.findingId, outcome });
        return;
      }
      case 'check_dependencies': {
        if (!deps.repo) return;
        const n = await checkDependencies(job.projectId, { db, repo: deps.repo, osv: deps.osv, queue, now });
        log('check_dependencies', { projectId: job.projectId, checked: n });
        return;
      }
    }
  };
}
