import { KMSClient } from '@aws-sdk/client-kms';
import type { Database } from '../db/client.js';
import { getProjectCredential, getSlackWebhookCredential, type Project } from '../db/projects.js';
import { NotFoundError } from '../errors.js';
import type { TokenCipher } from './cipher.js';
import { DevTokenCipher } from './dev.js';
import { kmsApi, KmsTokenCipher, type KmsApi } from './kms.js';

export * from './cipher.js';
export { DEV_KEY_ID, DevTokenCipher } from './dev.js';
export { kmsApi, KmsTokenCipher, type KmsApi } from './kms.js';

/**
 * Production: KMS only (KMS_KEY_ARN required; DEV_TOKEN_KEY is ignored, never a fallback).
 * Elsewhere: DEV_TOKEN_KEY if set, else KMS if KMS_KEY_ARN is set, else a config error.
 */
export function createTokenCipher(
  config: { NODE_ENV: string; DEV_TOKEN_KEY?: string | undefined; KMS_KEY_ARN?: string | undefined },
  opts: { kms?: KmsApi } = {},
): TokenCipher {
  const kms = () => new KmsTokenCipher(opts.kms ?? kmsApi(new KMSClient({})), config.KMS_KEY_ARN!);
  if (config.NODE_ENV === 'production') {
    if (!config.KMS_KEY_ARN) throw new Error('KMS_KEY_ARN is required in production');
    return kms();
  }
  if (config.DEV_TOKEN_KEY) return new DevTokenCipher(config.DEV_TOKEN_KEY, { nodeEnv: config.NODE_ENV });
  if (config.KMS_KEY_ARN) return kms();
  throw new Error('Set DEV_TOKEN_KEY (local) or KMS_KEY_ARN to store credentials');
}

/**
 * pollProject's getCfToken: load the ciphertext and decrypt it inside the job, bound to the
 * project. The plaintext lives only in the caller's memory.
 */
export function decryptingTokenSource(db: Database, cipher: TokenCipher) {
  return async (project: Pick<Project, 'id'>): Promise<string> => {
    const stored = await getProjectCredential(db, project.id);
    if (!stored) throw new NotFoundError('project not found');
    return cipher.decrypt(stored, { projectId: project.id, purpose: 'waf-credential' });
  };
}

/**
 * notify_finding's Slack webhook URL (DECISIONS #53): decrypted right before the POST, inside the
 * job. Takes the db handle to read with, so notify can read on its transaction (one connection per
 * Lambda). null when the project has none. A CredentialDecryptError is the caller's to handle.
 */
export type SlackWebhookSource = (db: Database, project: Pick<Project, 'id'>) => Promise<string | null>;

export function decryptingSlackWebhookSource(cipher: TokenCipher): SlackWebhookSource {
  return async (db, project) => {
    const stored = await getSlackWebhookCredential(db, project.id);
    if (!stored) return null;
    return cipher.decrypt(stored, { projectId: project.id, purpose: 'slack-webhook' });
  };
}
