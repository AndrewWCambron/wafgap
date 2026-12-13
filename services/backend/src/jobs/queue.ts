/**
 * Jobs carry ids only: never a token (CLAUDE.md). M5: SQS implements JobQueue and the worker
 * parses each message with JobSchema. Locally, inlineJobQueue runs the job in-process.
 */
import { z } from 'zod';

export const JobSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('poll_project'), projectId: z.uuid(), scanId: z.uuid().optional() }),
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
