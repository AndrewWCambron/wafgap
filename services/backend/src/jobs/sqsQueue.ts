/** Production JobQueue: one SQS message per job. The job is validated before it is sent. */
import { SendMessageCommand, type SQSClient } from '@aws-sdk/client-sqs';
import { JobSchema, type JobQueue } from './queue.js';

export function sqsJobQueue(client: Pick<SQSClient, 'send'>, queueUrl: string): JobQueue {
  return {
    async enqueue(job) {
      const body = JSON.stringify(JobSchema.parse(job));
      await client.send(new SendMessageCommand({ QueueUrl: queueUrl, MessageBody: body }));
    },
  };
}
