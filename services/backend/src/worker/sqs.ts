/**
 * SQS batch handling: parse each record with JobSchema, run it, and report only the failed
 * records (ReportBatchItemFailures) so one bad message doesn't retry the whole batch.
 * Malformed messages are dropped (logged, never retried): retrying can't fix them.
 * The message body is never logged: only its id and the failure's error name.
 */
import { JobSchema, type Job } from '../jobs/queue.js';
import type { Log } from './runner.js';

export interface SqsRecord {
  messageId: string;
  body: string;
}
export interface SqsBatchResponse {
  batchItemFailures: Array<{ itemIdentifier: string }>;
}

export async function handleSqsBatch(records: readonly SqsRecord[], run: (job: Job) => Promise<void>, log: Log): Promise<SqsBatchResponse> {
  const failures: SqsBatchResponse['batchItemFailures'] = [];
  // Sequential: the batch is small (5) and jobs share one DB connection per instance.
  for (const r of records) {
    let body: unknown;
    try {
      body = JSON.parse(r.body);
    } catch {
      log('dropped malformed job: not JSON', { messageId: r.messageId });
      continue;
    }
    const parsed = JobSchema.safeParse(body);
    if (!parsed.success) {
      log('dropped malformed job: schema', { messageId: r.messageId, issues: parsed.error.issues.length });
      continue;
    }
    try {
      await run(parsed.data);
    } catch (err) {
      log('job failed', { messageId: r.messageId, type: parsed.data.type, error: err instanceof Error ? err.name : 'error' });
      failures.push({ itemIdentifier: r.messageId });
    }
  }
  return { batchItemFailures: failures };
}
