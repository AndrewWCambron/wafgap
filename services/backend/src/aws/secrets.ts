/**
 * Production secrets: ONE Secrets Manager secret holding a JSON object, read once per Lambda
 * instance at init (module scope) and merged over the plain environment. Only the keys below
 * are accepted; anything else in the secret is a configuration error. Values never appear in
 * errors or logs.
 */
import { GetSecretValueCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import { z } from 'zod';
import { ConfigError } from '../config.js';

export const SECRET_KEYS = [
  'DATABASE_URL',
  'GITHUB_APP_PRIVATE_KEY',
  'GITHUB_APP_WEBHOOK_SECRET',
  'GITHUB_APP_CLIENT_SECRET',
  'GITHUB_STATE_SECRET',
  'LLM_API_KEY',
  'CLERK_SECRET_KEY',
  'EMAIL_UNSUBSCRIBE_SECRET',
  'STRIPE_SECRET_KEY',
  'STRIPE_WEBHOOK_SECRET',
] as const;

const SecretSchema = z.strictObject(Object.fromEntries(SECRET_KEYS.map((k) => [k, z.string().min(1).optional()])) as Record<(typeof SECRET_KEYS)[number], z.ZodOptional<z.ZodString>>);

export interface SecretSource {
  get(secretId: string): Promise<string | undefined>;
}

export function secretsManagerSource(client = new SecretsManagerClient({})): SecretSource {
  return {
    async get(secretId) {
      return (await client.send(new GetSecretValueCommand({ SecretId: secretId }))).SecretString;
    },
  };
}

/** The env with the secret's values merged in. Without APP_SECRET_ID, the env unchanged. */
export async function withSecrets(env: Record<string, string | undefined>, source: SecretSource = secretsManagerSource()): Promise<Record<string, string | undefined>> {
  const id = env.APP_SECRET_ID;
  if (!id) return env;
  const raw = await source.get(id);
  if (!raw) throw new ConfigError('APP_SECRET_ID: the secret has no string value');
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    throw new ConfigError('APP_SECRET_ID: the secret is not a JSON object');
  }
  const parsed = SecretSchema.safeParse(json);
  if (!parsed.success) {
    // Keys and reasons only: zod's own messages could quote values.
    const keys = [...new Set(parsed.error.issues.map((i) => (i.code === 'unrecognized_keys' ? i.keys.join(',') : i.path.join('.')) || '(root)'))];
    throw new ConfigError(`APP_SECRET_ID: invalid or unknown keys in the secret: ${keys.join(', ')}`);
  }
  return { ...env, ...Object.fromEntries(Object.entries(parsed.data).filter(([, v]) => v !== undefined)) };
}
