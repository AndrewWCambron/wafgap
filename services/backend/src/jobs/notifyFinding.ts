/**
 * notify_finding (M6): makes the finding's GitHub Issue match the finding, then tells Slack once
 * per exposure (when the project has a webhook).
 *
 * Wanted: an OPEN issue while the finding is open and likely_exposed; otherwise a closed one
 * (or none, if it never had one). Only private repos get issues: on a public repo the issue would
 * publish a likely-exploitable endpoint (DECISIONS #44). A project with issues off is left alone.
 *
 * One issue per finding: the issue number is stored, and a body that STARTS with the finding's
 * marker, written by this app's bot, is found again if a crash lost the number. Concurrent runs for
 * the same finding are serialized with an advisory lock held for the job. Idempotent: a replay
 * finds the issue already matching and changes nothing.
 */
import { sql } from 'kysely';
import type { Database } from '../db/client.js';
import { getFindingForNotify, recordIssue, setSlackNotified, touchNotified, type NotifyFinding } from '../db/notify.js';
import { getProjectForJob, type Project } from '../db/projects.js';
import type { GitHubClient, GitHubIssue } from '../github/client.js';
import { hasMarker, ISSUE_COMMENTS, ISSUE_LABEL, issueBody, issueTitle } from '../notify/issue.js';
import { slackMessage, type SlackPoster } from '../notify/slack.js';
import { CredentialDecryptError } from '../crypto/cipher.js';
import type { SlackWebhookSource } from '../crypto/index.js';
import { isRepoFullName } from '../github/paths.js';
import type { Job } from './queue.js';

export type NotifyJob = Extract<Job, { type: 'notify_finding' }>;
/** What happened to the issue. */
export type NotifyOutcome =
  | 'gone'
  | 'disabled'
  | 'github_off'
  | 'nothing'
  | 'public_repo'
  | 'repo_unavailable'
  | 'created'
  | 'adopted'
  | 'updated'
  | 'closed'
  | 'reopened'
  | 'unchanged';

export type IssueGitHub = Pick<
  GitHubClient,
  'getRepository' | 'appBotLogin' | 'ensureLabel' | 'listIssuesWithLabel' | 'getIssue' | 'createIssue' | 'updateIssue' | 'commentOnIssue'
>;

/** What happened on Slack. */
/** 'undecryptable': the stored URL doesn't decrypt for this project (wrong key or tampered); never retried. */
export type SlackOutcome = 'off' | 'posted' | 'already_posted' | 'rejected' | 'rearmed' | 'nothing' | 'undecryptable';

export interface NotifyResult {
  issue: NotifyOutcome;
  slack: SlackOutcome;
  /** Slack's status when it refused the webhook (the URL itself is never logged). */
  slackStatus?: number;
}

export interface NotifyDeps {
  db: Database;
  /** null: GitHub isn't configured (local); issues are skipped, Slack still works. */
  github: IssueGitHub | null;
  postSlack: SlackPoster;
  /** The decrypted webhook URL (crypto/decryptingSlackWebhookSource), read only when about to post. */
  getSlackWebhook: SlackWebhookSource;
  now: () => Date;
  /** Dashboard origin for the issue's link back; null: no link. */
  appUrl: string | null;
}

type Wanted = { open: true } | { open: false; reason: 'completed' | 'not_planned'; comment: string };

/** Pure: what the issue should look like for this finding. */
export function wantedIssue(f: Pick<NotifyFinding, 'status' | 'verdict'>): Wanted {
  if (f.status === 'fixed') return { open: false, reason: 'completed', comment: ISSUE_COMMENTS.fixed };
  if (f.status === 'false_positive') return { open: false, reason: 'not_planned', comment: ISSUE_COMMENTS.false_positive };
  if (f.status === 'ignored') return { open: false, reason: 'not_planned', comment: ISSUE_COMMENTS.ignored };
  if (f.verdict === 'likely_exposed') return { open: true };
  return { open: false, reason: 'completed', comment: ISSUE_COMMENTS.noLongerExposed(f.verdict) };
}

/** Ours: written by this app's bot and starting with this finding's marker. Anyone can copy a marker. */
export function isOurIssue(issue: GitHubIssue, botLogin: string, findingId: string): boolean {
  return issue.authorIsBot && issue.authorLogin === botLogin && hasMarker(issue.body, findingId);
}

export async function notifyFinding(job: NotifyJob, deps: NotifyDeps): Promise<NotifyResult> {
  const project = await getProjectForJob(deps.db, job.projectId);
  if (!project) return { issue: 'gone', slack: 'nothing' };
  // Every query below runs on the transaction: the pool has one connection per Lambda.
  return deps.db.transaction().execute(async (trx) => {
    await sql`select pg_advisory_xact_lock(hashtextextended(${`wafgap:notify:${job.findingId}`}, 0))`.execute(trx);
    // Scoped by project: a job naming another project's finding finds nothing.
    const finding = await getFindingForNotify(trx, project.id, job.findingId);
    if (!finding) return { issue: 'gone', slack: 'nothing' };
    const issue = await syncIssue(trx, project, finding, deps);
    // After the issue, so the message can link to it. A GitHub failure throws first and the
    // retry posts to Slack then.
    const after = issue === 'created' || issue === 'adopted' ? await getFindingForNotify(trx, project.id, finding.id) : finding;
    return { issue, ...(await syncSlack(trx, project, after ?? finding, deps)) };
  });
}

/**
 * Slack: one post per exposure. Posted while the finding is open + likely_exposed and not yet
 * posted; re-armed (slack_notified_at cleared) once it stops being exposed, so a later exposure
 * posts again. Closing doesn't post. Public repos too: the channel is the team's own.
 */
async function syncSlack(db: Database, project: Project, f: NotifyFinding, deps: NotifyDeps): Promise<Pick<NotifyResult, 'slack' | 'slackStatus'>> {
  if (!project.slackConfigured) return { slack: 'off' };
  const wanted = wantedIssue(f);
  if (!wanted.open) {
    if (f.slackNotifiedAt === null) return { slack: 'nothing' };
    await setSlackNotified(db, project.id, f.id, null);
    return { slack: 'rearmed' };
  }
  if (f.slackNotifiedAt !== null) return { slack: 'already_posted' };
  const issueUrl = f.githubIssueNumber !== null && isRepoFullName(project.githubRepo) ? `https://github.com/${project.githubRepo}/issues/${f.githubIssueNumber}` : null;
  let webhookUrl: string | null;
  try {
    webhookUrl = await deps.getSlackWebhook(db, project);
  } catch (err) {
    if (!(err instanceof CredentialDecryptError)) throw err; // KMS outage: retried
    await touchNotified(db, project.id, f.id, deps.now());
    return { slack: 'undecryptable' };
  }
  if (!webhookUrl) return { slack: 'off' }; // removed since the project was loaded
  const res = await deps.postSlack(webhookUrl, slackMessage(f, { appUrl: deps.appUrl, issueUrl }));
  if (!res.ok) {
    // Permanent (revoked webhook, archived channel): not retried now; the daily sweep tries again.
    await touchNotified(db, project.id, f.id, deps.now());
    return { slack: 'rejected', slackStatus: res.status };
  }
  await setSlackNotified(db, project.id, f.id, deps.now());
  return { slack: 'posted' };
}

async function syncIssue(db: Database, project: Project, f: NotifyFinding, deps: NotifyDeps): Promise<NotifyOutcome> {
  const at = deps.now();
  if (!project.githubIssuesEnabled) return 'disabled';
  if (!deps.github) return 'github_off';
  const github = deps.github;
  const wanted = wantedIssue(f);
  if (f.githubIssueNumber === null && !wanted.open) return 'nothing';

  const repo = await github.getRepository(project.githubInstallationId, project.githubRepo);
  if (!repo) {
    await touchNotified(db, project.id, f.id, at);
    return 'repo_unavailable';
  }
  if (!repo.private) {
    await touchNotified(db, project.id, f.id, at);
    return 'public_repo';
  }

  const inst = project.githubInstallationId;
  const bot = await github.appBotLogin();
  let issue: GitHubIssue | null = null;
  if (f.githubIssueNumber !== null) {
    const found = await github.getIssue(inst, project.githubRepo, f.githubIssueNumber);
    issue = found && isOurIssue(found, bot, f.id) ? found : null;
  }
  let adopted = false;
  if (!issue && wanted.open) {
    // A crash between creating the issue and saving its number: find it before creating another.
    issue = (await github.listIssuesWithLabel(inst, project.githubRepo, ISSUE_LABEL.name)).find((i) => isOurIssue(i, bot, f.id)) ?? null;
    adopted = issue !== null;
  }

  const title = issueTitle(f);
  const body = issueBody(f, { repo: project.githubRepo, appUrl: deps.appUrl });

  if (!issue) {
    if (!wanted.open) {
      await recordIssue(db, project.id, f.id, null, at);
      return 'nothing';
    }
    await github.ensureLabel(inst, project.githubRepo, ISSUE_LABEL);
    const created = await github.createIssue(inst, project.githubRepo, { title, body, labels: [ISSUE_LABEL.name] });
    await recordIssue(db, project.id, f.id, created.number, at);
    return 'created';
  }

  const patch: Parameters<IssueGitHub['updateIssue']>[3] = {};
  if (issue.title !== title) patch.title = title;
  if (issue.body !== body) patch.body = body;
  let outcome: NotifyOutcome = Object.keys(patch).length > 0 ? 'updated' : adopted ? 'adopted' : 'unchanged';
  if (wanted.open && issue.state === 'closed') {
    await github.commentOnIssue(inst, project.githubRepo, issue.number, ISSUE_COMMENTS.reopened);
    patch.state = 'open';
    patch.state_reason = 'reopened';
    outcome = 'reopened';
  } else if (!wanted.open && issue.state === 'open') {
    await github.commentOnIssue(inst, project.githubRepo, issue.number, wanted.comment);
    patch.state = 'closed';
    patch.state_reason = wanted.reason;
    outcome = 'closed';
  }
  if (Object.keys(patch).length > 0) await github.updateIssue(inst, project.githubRepo, issue.number, patch);
  await recordIssue(db, project.id, f.id, issue.number, at);
  return outcome;
}
