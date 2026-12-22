/**
 * Nightly backup Lambda (EventBridge Scheduler). Its own function and image, because pg_dump isn't
 * in the normal Lambda runtime (infra/backup/Dockerfile). A failure throws: Lambda retries twice,
 * and the alarms fire on errors and on a day without a success.
 */
import { PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { withSecrets } from '../aws/secrets.js';
import { ConfigError, loadConfig } from '../config.js';
import { execProgram, runBackup } from './run.js';

const s3 = new S3Client({});

export async function handler(): Promise<{ key: string; bytes: number }> {
  const bucket = process.env.BACKUP_BUCKET;
  if (!bucket) throw new ConfigError('BACKUP_BUCKET is required');
  // Read on every run, not at init: it runs once a day and must see a rotated password.
  const { DATABASE_URL } = loadConfig(await withSecrets(process.env));
  const result = await runBackup({
    databaseUrl: DATABASE_URL,
    now: () => new Date(),
    exec: execProgram,
    // IfNoneMatch: a retry can add a backup, never replace one.
    put: async (Key, Body, ContentLength) => void (await s3.send(new PutObjectCommand({ Bucket: bucket, Key, Body, ContentLength, IfNoneMatch: '*' }))),
  });
  console.log(JSON.stringify({ msg: 'backup finished', ...result }));
  return result;
}
