import { createPrivateKey } from 'node:crypto';
import { z } from 'zod';

/**
 * Backend configuration, parsed from the environment once at startup (module scope in Lambda).
 * Grows as features land (Cloudflare, GitHub, LLM, KMS...). Never put secret values in errors.
 */
const ConfigSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  /**
   * M1–M4: the local database. M5: Supabase transaction pooler URL.
   * Contains the password: it must never appear in logs or errors.
   */
  DATABASE_URL: z
    .string()
    .refine((v) => /^postgres(ql)?:\/\//.test(v), 'must be a postgres:// or postgresql:// URL')
    .refine((v) => URL.canParse(v), 'must be a valid URL'),
  /** THREAT_MODEL T2: findings beyond this per project are stored but marked cap_reached. */
  MAX_FINDINGS_PER_PROJECT: z.coerce.number().int().positive().default(100),
  /** Local only: 32 random bytes, base64 (`openssl rand -base64 32`). Refused in production. */
  DEV_TOKEN_KEY: z.string().optional(),
  /** M5: the CDK-created KMS key that encrypts WAF credentials. Required in production. */
  KMS_KEY_ARN: z.string().optional(),
});

export type Config = z.infer<typeof ConfigSchema>;

export class ConfigError extends Error {
  override readonly name = 'ConfigError';
}

/** Throws ConfigError naming the invalid variables and why, never their values. */
export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const parsed = ConfigSchema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
    throw new ConfigError(`Invalid configuration: ${problems.join('; ')}`);
  }
  return parsed.data;
}

/** Accepts the downloaded PEM or a one-line version with literal \n. */
const unescapePem = (v: string) => v.replace(/\\n/g, '\n').trim();
function isRsaPrivateKey(v: string): boolean {
  try {
    return createPrivateKey(v).asymmetricKeyType === 'rsa';
  } catch {
    return false;
  }
}

const GitHubAppConfigSchema = ConfigSchema.extend({
  /** Client ID (Iv…, recommended as the JWT issuer) or the numeric App ID. */
  GITHUB_APP_CLIENT_ID: z.string().regex(/^(Iv[A-Za-z0-9.]{4,60}|\d{1,12})$/, 'must be the app client ID (Iv…) or numeric App ID'),
  /** Secret. Never logged; the error never echoes it. */
  GITHUB_APP_PRIVATE_KEY: z.string().transform(unescapePem).refine(isRsaPrivateKey, 'must be the app private key (PEM)'),
  GITHUB_APP_SLUG: z.string().regex(/^[a-z0-9][a-z0-9-]{0,33}$/, 'must be the app slug'),
});

export type GitHubAppConfig = z.infer<typeof GitHubAppConfigSchema>;

/** Config for code that calls GitHub as the app (jobs, dev:github). */
export function loadGitHubAppConfig(env: Record<string, string | undefined> = process.env): GitHubAppConfig {
  const parsed = GitHubAppConfigSchema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
    throw new ConfigError(`Invalid configuration: ${problems.join('; ')}`);
  }
  return parsed.data;
}

const CommaList = z
  .string()
  .transform((v) => v.split(',').map((x) => x.trim()).filter(Boolean));

/** An origin such as http://localhost:3000 or https://app.wafgap.com (no path, no trailing slash). */
const isOrigin = (v: string) => URL.canParse(v) && new URL(v).origin === v;

const ApiConfigSchema = ConfigSchema.extend({
  /**
   * Clerk's PEM public key (Dashboard → API keys → Show JWT public key). Public, not secret.
   * Enables networkless verification. `\n` escapes from one-line env files are unescaped.
   */
  CLERK_JWT_KEY: z
    .string()
    .transform((v) => v.replace(/\\n/g, '\n').trim())
    .refine((v) => v.startsWith('-----BEGIN PUBLIC KEY-----') && v.endsWith('-----END PUBLIC KEY-----'), 'must be a PEM public key'),
  /** Clerk Frontend API URL, e.g. https://xxx.clerk.accounts.dev. Checked against `iss`. */
  CLERK_ISSUER: z.string().refine((v) => isOrigin(v) && v.startsWith('https://'), 'must be an https origin'),
  /** Origins of our web app, comma-separated. Checked against `azp`. */
  CLERK_AUTHORIZED_PARTIES: CommaList.refine((l) => l.length > 0 && l.every(isOrigin), 'must be a comma-separated list of origins'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  /** HMAC key for POST /github/webhook (`openssl rand -hex 32`). Required in production. */
  GITHUB_APP_WEBHOOK_SECRET: z.string().min(20, 'must be at least 20 characters').optional(),
}).refine((c) => c.NODE_ENV !== 'production' || c.GITHUB_APP_WEBHOOK_SECRET, {
  message: 'required in production',
  path: ['GITHUB_APP_WEBHOOK_SECRET'],
});

export type ApiConfig = z.infer<typeof ApiConfigSchema>;

/** Config for the API (the CLIs use loadConfig and don't need the Clerk variables). */
export function loadApiConfig(env: Record<string, string | undefined> = process.env): ApiConfig {
  const parsed = ApiConfigSchema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
    throw new ConfigError(`Invalid configuration: ${problems.join('; ')}`);
  }
  return parsed.data;
}
