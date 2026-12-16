/** notify_finding: the finding as an issue needs it, and its issue bookkeeping. Scoped by project. */
import { z } from 'zod';
import { CodeRefSchema } from '@wafgap/shared';
import type { Database } from './client.js';
import type { IssueFinding } from '../notify/issue.js';

export interface NotifyFinding extends IssueFinding {
  status: string;
  githubIssueNumber: number | null;
  slackNotifiedAt: Date | null;
}

const CodeRefs = z.array(CodeRefSchema).catch([]);

export async function getFindingForNotify(db: Database, projectId: string, findingId: string): Promise<NotifyFinding | null> {
  const r = await db
    .selectFrom('findings')
    .select([
      'id', 'project_id', 'route_pattern', 'method', 'attack_class', 'verdict', 'confidence', 'reasoning', 'suggested_fix',
      'code_refs', 'event_count', 'first_seen', 'last_seen', 'analyzed_commit_sha', 'injection_suspected', 'status', 'github_issue_number', 'slack_notified_at',
    ])
    .where('project_id', '=', projectId)
    .where('id', '=', findingId)
    .executeTakeFirst();
  if (!r) return null;
  return {
    id: r.id,
    projectId: r.project_id,
    routePattern: r.route_pattern,
    method: r.method,
    attackClass: r.attack_class,
    verdict: r.verdict,
    confidence: r.confidence,
    reasoning: r.reasoning,
    suggestedFix: r.suggested_fix,
    codeRefs: CodeRefs.parse(r.code_refs),
    eventCount: r.event_count,
    firstSeen: r.first_seen,
    lastSeen: r.last_seen,
    analyzedCommitSha: r.analyzed_commit_sha,
    injectionSuspected: r.injection_suspected,
    status: r.status,
    githubIssueNumber: r.github_issue_number,
    slackNotifiedAt: r.slack_notified_at,
  };
}

/** Records the issue (or its absence) and when notify last looked at this finding. */
export async function recordIssue(db: Database, projectId: string, findingId: string, issueNumber: number | null, at: Date): Promise<void> {
  await db
    .updateTable('findings')
    .set({ github_issue_number: issueNumber, notified_at: at })
    .where('project_id', '=', projectId)
    .where('id', '=', findingId)
    .execute();
}

/** At: posted for the current exposure. null: re-armed (the finding stopped being exposed). */
export async function setSlackNotified(db: Database, projectId: string, findingId: string, at: Date | null): Promise<void> {
  await db.updateTable('findings').set({ slack_notified_at: at }).where('project_id', '=', projectId).where('id', '=', findingId).execute();
}

export async function touchNotified(db: Database, projectId: string, findingId: string, at: Date): Promise<void> {
  await db.updateTable('findings').set({ notified_at: at }).where('project_id', '=', projectId).where('id', '=', findingId).execute();
}

/**
 * The sweep after each poll: open likely_exposed findings still missing an issue (issues on) or
 * a Slack post (webhook set) that notify hasn't looked at in a day. Covers a lost enqueue, a
 * project that just turned issues on or added a webhook, and findings analyzed before M6. The
 * day keeps public repos and refused webhooks from being re-checked every poll.
 */
export const MAX_NOTIFY_SWEEP = 10;
export async function findingsToNotify(
  db: Database,
  projectId: string,
  now: Date,
  channels: { issues: boolean; slack: boolean },
  limit = MAX_NOTIFY_SWEEP,
): Promise<string[]> {
  if (!channels.issues && !channels.slack) return [];
  const dayAgo = new Date(now.getTime() - 24 * 3600 * 1000);
  const rows = await db
    .selectFrom('findings')
    .select('id')
    .where('project_id', '=', projectId)
    .where('verdict', '=', 'likely_exposed')
    .where('status', '=', 'open')
    .where((eb) =>
      eb.or([
        ...(channels.issues ? [eb('github_issue_number', 'is', null)] : []),
        ...(channels.slack ? [eb('slack_notified_at', 'is', null)] : []),
      ]),
    )
    .where((eb) => eb.or([eb('notified_at', 'is', null), eb('notified_at', '<', dayAgo)]))
    .orderBy('last_seen', 'desc')
    .limit(limit)
    .execute();
  return rows.map((r) => r.id);
}
