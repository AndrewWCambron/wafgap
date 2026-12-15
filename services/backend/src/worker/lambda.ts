/** Worker Lambda entry point (SQS event source, ReportBatchItemFailures). Init runs once per instance. */
import { withSecrets } from '../aws/secrets.js';
import { buildWorkerDeps, jsonLog } from '../deps.js';
import { createJobRunner } from './runner.js';
import { handleSqsBatch, type SqsBatchResponse, type SqsRecord } from './sqs.js';

const run = createJobRunner(buildWorkerDeps(await withSecrets(process.env)));

export async function handler(event: { Records: SqsRecord[] }): Promise<SqsBatchResponse> {
  return handleSqsBatch(event.Records, run, jsonLog);
}
