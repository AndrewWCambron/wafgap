/**
 * Weekly digest by email (M7, DECISIONS #49): one email per user, all their projects, last week.
 * Queued by the Monday `digest` job for users with the email on and at least one project.
 *
 * At most once per user and week: the job runs under a per-user advisory lock and the week is
 * recorded in the same transaction as the send. A failed send throws: the transaction rolls back
 * and SQS retries. A permanent SES refusal records the week (no retry storm into the DLQ). The
 * address comes from Clerk at send time, is passed to SES only, and is never stored or logged.
 */
import { sql } from 'kysely';
import type { Database } from '../db/client.js';
import { digestStats } from '../db/digest.js';
import { getEmailDigestUser, recordEmailDigest } from '../db/emailDigest.js';
import type { EmailLookup } from '../email/clerk.js';
import { digestEmail, isQuietEmail, type EmailProject } from '../email/digest.js';
import type { EmailSender } from '../email/ses.js';
import { unsubscribeToken } from '../email/token.js';
import { isoDay, lastFullWeek } from '../notify/digest.js';
import type { Job } from './queue.js';

export type EmailDigestJob = Extract<Job, { type: 'digest_email' }>;
export type EmailDigestOutcome = 'stale_week' | 'gone' | 'disabled' | 'already_sent' | 'no_projects' | 'quiet' | 'no_email' | 'rejected' | 'sent';

export interface EmailDigestDeps {
  db: Database;
  now: () => Date;
  lookupEmail: EmailLookup;
  send: EmailSender;
  appUrl: string;
  apiUrl: string;
  unsubscribeSecret: string;
}

export function unsubscribeLinks(userId: string, deps: Pick<EmailDigestDeps, 'appUrl' | 'apiUrl' | 'unsubscribeSecret'>) {
  const q = new URLSearchParams({ u: userId, t: unsubscribeToken(deps.unsubscribeSecret, userId) }).toString();
  return { appUrl: deps.appUrl, unsubscribePage: `${deps.appUrl}/unsubscribe?${q}`, oneClick: `${deps.apiUrl}/email/unsubscribe?${q}` };
}

export async function digestEmailJob(job: EmailDigestJob, deps: EmailDigestDeps): Promise<{ outcome: EmailDigestOutcome; reason?: string }> {
  const week = lastFullWeek(deps.now());
  // Delivered late (retries past the next Monday): dropped, not sent with the wrong week.
  if (job.weekStart !== isoDay(week.start)) return { outcome: 'stale_week' };

  return deps.db.transaction().execute(async (trx) => {
    await sql`select pg_advisory_xact_lock(hashtextextended(${`wafgap:digest_email:${job.userId}`}, 0))`.execute(trx);
    const user = await getEmailDigestUser(trx, job.userId);
    if (!user) return { outcome: 'gone' as const };
    if (!user.enabled) return { outcome: 'disabled' as const };
    if (user.lastWeek !== null && user.lastWeek >= job.weekStart) return { outcome: 'already_sent' as const };
    if (user.projects.length === 0) return { outcome: 'no_projects' as const };

    const projects: EmailProject[] = [];
    for (const p of user.projects) projects.push({ id: p.id, name: p.name, stats: await digestStats(trx, p.id, week) });
    if (isQuietEmail(projects)) {
      await recordEmailDigest(trx, job.userId, job.weekStart);
      return { outcome: 'quiet' as const };
    }

    const to = await deps.lookupEmail(user.clerkUserId);
    if (!to) {
      await recordEmailDigest(trx, job.userId, job.weekStart);
      return { outcome: 'no_email' as const };
    }
    const result = await deps.send(to, digestEmail(projects, week, unsubscribeLinks(job.userId, deps)));
    await recordEmailDigest(trx, job.userId, job.weekStart);
    return result.ok ? { outcome: 'sent' as const } : { outcome: 'rejected' as const, reason: result.reason };
  });
}
