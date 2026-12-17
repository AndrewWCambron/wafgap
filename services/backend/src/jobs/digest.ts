/**
 * Weekly digest (M6, DECISIONS #46). `digest` (scheduler, Mondays) queues one `digest_project`
 * per eligible project; `digest_project` comments last week's summary on the project's digest
 * issue. Private repos only, like finding issues (THREAT_MODEL T8).
 *
 * Idempotent per week: the week posted is stored, and the job runs under a per-project advisory
 * lock, so retries and replays don't comment twice. The issue is found again (if its number was
 * lost) only when our bot opened it and its body STARTS with the project's digest marker.
 */
import { sql } from 'kysely';
import type { Database } from '../db/client.js';
import { digestStats, getDigestState, listDigestProjects, recordDigest } from '../db/digest.js';
import { listEmailDigestUsers } from '../db/emailDigest.js';
import { getProjectForJob } from '../db/projects.js';
import type { GitHubIssue } from '../github/client.js';
import { DIGEST_TITLE, digestComment, digestIssueBody, hasDigestMarker, isoDay, isQuietWeek, lastFullWeek } from '../notify/digest.js';
import { ISSUE_LABEL } from '../notify/issue.js';
import type { IssueGitHub } from './notifyFinding.js';
import type { Job, JobQueue } from './queue.js';

export type DigestJob = Extract<Job, { type: 'digest_project' }>;
export type DigestOutcome = 'gone' | 'disabled' | 'stale_week' | 'already_posted' | 'quiet' | 'public_repo' | 'repo_unavailable' | 'posted';

/**
 * The scheduler's `digest`, for last week: one `digest_project` per eligible project (when GitHub
 * is configured) and one `digest_email` per user with the email on (when email is configured).
 */
export async function queueDigests(deps: { db: Database; queue: JobQueue; now: () => Date; issues: boolean; email: boolean }): Promise<{ projects: number; emails: number }> {
  const weekStart = isoDay(lastFullWeek(deps.now()).start);
  const projectIds = deps.issues ? await listDigestProjects(deps.db) : [];
  for (const projectId of projectIds) await deps.queue.enqueue({ type: 'digest_project', projectId, weekStart });
  const userIds = deps.email ? await listEmailDigestUsers(deps.db) : [];
  for (const userId of userIds) await deps.queue.enqueue({ type: 'digest_email', userId, weekStart });
  return { projects: projectIds.length, emails: userIds.length };
}

export function isOurDigestIssue(issue: GitHubIssue, botLogin: string, projectId: string): boolean {
  return issue.authorIsBot && issue.authorLogin === botLogin && hasDigestMarker(issue.body, projectId);
}

export async function digestProject(
  job: DigestJob,
  deps: { db: Database; github: IssueGitHub; now: () => Date; appUrl: string | null },
): Promise<DigestOutcome> {
  const week = lastFullWeek(deps.now());
  // A job delivered late (retries past the next Monday) is dropped, not posted with the wrong week.
  if (job.weekStart !== isoDay(week.start)) return 'stale_week';
  const project = await getProjectForJob(deps.db, job.projectId);
  if (!project) return 'gone';
  if (!project.githubIssuesEnabled) return 'disabled';

  return deps.db.transaction().execute(async (trx) => {
    await sql`select pg_advisory_xact_lock(hashtextextended(${`wafgap:digest:${project.id}`}, 0))`.execute(trx);
    const state = await getDigestState(trx, project.id);
    if (!state) return 'gone';
    if (state.lastWeek !== null && state.lastWeek >= job.weekStart) return 'already_posted';

    const stats = await digestStats(trx, project.id, week);
    if (isQuietWeek(stats)) {
      await recordDigest(trx, project.id, { lastWeek: job.weekStart });
      return 'quiet';
    }

    const { github } = deps;
    const inst = project.githubInstallationId;
    const repo = await github.getRepository(inst, project.githubRepo);
    if (!repo) return 'repo_unavailable';
    if (!repo.private) {
      await recordDigest(trx, project.id, { lastWeek: job.weekStart });
      return 'public_repo';
    }

    const bot = await github.appBotLogin();
    let issue: GitHubIssue | null = null;
    if (state.issueNumber !== null) {
      const found = await github.getIssue(inst, project.githubRepo, state.issueNumber);
      issue = found && isOurDigestIssue(found, bot, project.id) ? found : null;
    }
    // A crash between creating the issue and saving its number: find it before creating another.
    issue ??= (await github.listIssuesWithLabel(inst, project.githubRepo, ISSUE_LABEL.name)).find((i) => isOurDigestIssue(i, bot, project.id)) ?? null;
    const body = digestIssueBody(project.id, deps.appUrl);
    if (!issue) {
      await github.ensureLabel(inst, project.githubRepo, ISSUE_LABEL);
      issue = await github.createIssue(inst, project.githubRepo, { title: DIGEST_TITLE, body, labels: [ISSUE_LABEL.name] });
    } else if (issue.state === 'closed' || issue.body !== body || issue.title !== DIGEST_TITLE) {
      // Closed by hand: reopen it, the digest is on while issues are on.
      await github.updateIssue(inst, project.githubRepo, issue.number, {
        title: DIGEST_TITLE,
        body,
        ...(issue.state === 'closed' ? { state: 'open' as const, state_reason: 'reopened' as const } : {}),
      });
    }
    await recordDigest(trx, project.id, { issueNumber: issue.number });
    await github.commentOnIssue(inst, project.githubRepo, issue.number, digestComment(stats, week, { projectId: project.id, appUrl: deps.appUrl }));
    await recordDigest(trx, project.id, { lastWeek: job.weekStart });
    return 'posted';
  });
}
