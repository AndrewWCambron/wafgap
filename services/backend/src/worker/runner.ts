/**
 * Runs one job. Shared by the SQS worker (M5) and dev:api's in-process queue, so local scans do
 * exactly what production does. Dependencies are passed in (CLAUDE.md: jobs take their deps).
 */
import { detectFrameworks, discoverRoutes, type LlmClient, type RouteDef } from '@wafgap/analyzer';
import type { CloudflareClient } from '@wafgap/cloudflare';
import type { OsvClient } from '@wafgap/osv';
import type { Database } from '../db/client.js';
import { saveDiscovery } from '../db/coverage.js';
import { unanalyzedFindingIds } from '../db/analysis.js';
import { getProjectForJob, type Project } from '../db/projects.js';
import { NotFoundError } from '../errors.js';
import type { RepoReader, RepoSnapshot } from '../github/repo.js';
import { analyzeFinding } from '../jobs/analyzeFinding.js';
import { checkDependencies } from '../jobs/checkDependencies.js';
import { prune, tick } from '../jobs/maintenance.js';
import type { AnalysisLimits } from '../billing/limits.js';
import { analysisRoom, planAnalyses } from '../jobs/planAnalyses.js';
import { pollProject } from '../jobs/pollProject.js';
import type { Job, JobQueue } from '../jobs/queue.js';
import { findingsToNotify } from '../db/notify.js';
import { notifyFinding, type IssueGitHub } from '../jobs/notifyFinding.js';
import { digestProject, queueDigests } from '../jobs/digest.js';
import { digestEmailJob, type EmailDigestDeps } from '../jobs/emailDigest.js';
import { createSlackPoster, type SlackPoster } from '../notify/slack.js';
import type { SlackWebhookSource } from '../crypto/index.js';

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
  /** M6: GitHub Issues. null: GitHub isn't configured; notify_finding jobs are skipped. */
  github: IssueGitHub | null;
  /** Dashboard origin for links in issues. */
  appUrl: string | null;
  /** M6: Slack webhook sender. Default: a real POST (createSlackPoster). */
  postSlack?: SlackPoster;
  /** The project's decrypted Slack webhook URL (DECISIONS #53). */
  getSlackWebhook: SlackWebhookSource;
  /** M7: the email digest. null: not configured (secrets, SES or URLs missing); no emails. */
  email: Omit<EmailDigestDeps, 'db' | 'now'> | null;
  maxFindings: number;
  limits: AnalysisLimits;
  log: Log;
  /** Poll time budget (tests). */
  pollBudgetMs?: number;
}

export function createJobRunner(deps: WorkerDeps): (job: Job) => Promise<void> {
  const { db, now, queue, log } = deps;

  /**
   * M8 (DECISIONS #57): store what discovery found, for the project page. Manifests are read only
   * when no routes were found, to name the framework. Best effort: a failure here is logged and
   * never fails the poll.
   */
  async function recordDiscovery(project: Project, snap: RepoSnapshot, found: readonly RouteDef[]) {
    try {
      const counts = { express: 0, nextjs: 0 };
      for (const r of found) counts[r.framework ?? 'express']++;
      const detected = found.length === 0 && deps.repo ? detectFrameworks(snap.tree.files.map((f) => f.path), await deps.repo.manifests(project, snap)) : [];
      await saveDiscovery(db, project.id, { checkedAt: now().toISOString(), commitSha: snap.sha, routes: counts, detected });
    } catch (err) {
      log('discovery summary not saved', { projectId: project.id, error: (err as Error).constructor?.name ?? 'Error' });
    }
  }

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
      const snap = await deps.repo.snapshot(project, sha);
      snapshot = snap;
      const discovered = discoverRoutes(snap.sources);
      routes = discovered.routes;
      log('routes discovered', { projectId: project.id, routes: routes.length, warnings: discovered.warnings.length, skippedSources: snap.skippedSources });
      await recordDiscovery(project, snap, routes);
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
    // Sweep: likely_exposed findings still without an issue or a Slack post (lost enqueue, a
    // channel just turned on, analyzed before M6). At most once a day per finding (db/notify.ts).
    const project = await getProjectForJob(db, job.projectId);
    if (project) {
      const channels = { issues: deps.github !== null && project.githubIssuesEnabled, slack: project.slackConfigured };
      for (const findingId of await findingsToNotify(db, job.projectId, now(), channels)) {
        await queue.enqueue({ type: 'notify_finding', projectId: job.projectId, findingId });
      }
    }
    if (result.dependencyFindingsTouched > 0 && deps.repo) await queue.enqueue({ type: 'check_dependencies', projectId: job.projectId });
  }

  const postSlack = deps.postSlack ?? createSlackPoster();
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
        const outcome = await analyzeFinding(job, { db, repo: deps.repo, llm: deps.llm, now, limits: deps.limits, queue, log });
        log('analyze_finding', { findingId: job.findingId, outcome });
        return;
      }
      case 'notify_finding': {
        const r = await notifyFinding(job, { db, github: deps.github, postSlack, getSlackWebhook: deps.getSlackWebhook, now, appUrl: deps.appUrl });
        // Never the webhook URL: outcomes and Slack's status code only.
        log('notify_finding', { projectId: job.projectId, findingId: job.findingId, ...r });
        return;
      }
      case 'digest': {
        const n = await queueDigests({ db, queue, now, issues: deps.github !== null, email: deps.email !== null });
        log('digest', { queued: n.projects, emails: n.emails });
        return;
      }
      case 'digest_email': {
        if (!deps.email) {
          log('digest_email: email is not configured', { userId: job.userId });
          return;
        }
        // Outcome only: never the address.
        const r = await digestEmailJob(job, { db, now, ...deps.email });
        log('digest_email', { userId: job.userId, weekStart: job.weekStart, ...r });
        return;
      }
      case 'digest_project': {
        if (!deps.github) return;
        const outcome = await digestProject(job, { db, github: deps.github, now, appUrl: deps.appUrl });
        log('digest_project', { projectId: job.projectId, weekStart: job.weekStart, outcome });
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
