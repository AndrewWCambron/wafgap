/**
 * Jobs carry ids only: never a token (CLAUDE.md). M5: SQS implements JobQueue and the worker
 * parses each message with JobSchema. Locally, inlineJobQueue runs the job in-process.
 */
import { z } from 'zod';
import { MAX_FILES } from '@wafgap/analyzer';
import { RouteFrameworkSchema } from '@wafgap/shared';
import { isSafeRepoPath } from '../github/paths.js';

export const JobSchema = z.discriminatedUnion('type', [
  /** Scheduler (EventBridge, every 15 min): queue poll_project for due projects. */
  z.strictObject({ type: z.literal('tick') }),
  /** Scheduler (daily): delete events past retention. */
  z.strictObject({ type: z.literal('prune') }),
  /** scanId: a manual scan the API queued. Without it, a scheduled poll creates its own scan. */
  z.strictObject({ type: z.literal('poll_project'), projectId: z.uuid(), scanId: z.uuid().optional() }),
  /**
   * One LLM analysis. Planned by poll_project from its repo snapshot: the commit and the exact
   * files to send (handler first). Paths, not contents; the job reads them at that commit.
   */
  z.strictObject({
    type: z.literal('analyze_finding'),
    projectId: z.uuid(),
    findingId: z.uuid(),
    scanId: z.uuid(),
    commitSha: z.string().regex(/^[0-9a-f]{40}$/),
    files: z.array(z.string().max(1024).refine(isSafeRepoPath, 'unsafe path')).min(1).max(MAX_FILES),
    /** The route's framework, for the prompt. Jobs queued before M8 have none: Express. */
    framework: RouteFrameworkSchema.default('express'),
  }),
  /** M6: make the finding's GitHub Issue match it (create, update, close, reopen). */
  z.strictObject({ type: z.literal('notify_finding'), projectId: z.uuid(), findingId: z.uuid() }),
  /** M6, scheduler (Mondays): queue digest_project for every project with issues on. */
  z.strictObject({ type: z.literal('digest') }),
  /** M6: comment last week's summary (weekStart: its Monday, YYYY-MM-DD) on the digest issue. */
  z.strictObject({ type: z.literal('digest_project'), projectId: z.uuid(), weekStart: z.iso.date() }),
  /** M7: last week's digest by email, one per user (all their projects). */
  z.strictObject({ type: z.literal('digest_email'), userId: z.uuid(), weekStart: z.iso.date() }),
  /** Re-check the project's dependency findings against its lockfiles at HEAD and OSV. */
  z.strictObject({ type: z.literal('check_dependencies'), projectId: z.uuid() }),
]);
export type Job = z.infer<typeof JobSchema>;

export interface JobQueue {
  enqueue(job: Job): Promise<void>;
}

/** dev:api only: runs each job after the response, in this process. Errors are logged. */
export function inlineJobQueue(run: (job: Job) => Promise<unknown>, onError: (err: unknown, job: Job) => void): JobQueue {
  return {
    async enqueue(job) {
      const parsed = JobSchema.parse(job);
      setImmediate(() => void run(parsed).catch((err: unknown) => onError(err, parsed)));
    },
  };
}
