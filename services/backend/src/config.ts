import { createPrivateKey } from 'node:crypto';
import { z } from 'zod';

/**
 * Backend configuration, parsed from the environment once at startup (module scope in Lambda).
 * Grows as features land (Cloudflare, GitHub, LLM, KMS...). Never put secret values in errors.
 */
/** THREAT_MODEL T2 defaults; the env vars below override them. The API shows them (GET .../usage). */
export const LIMIT_DEFAULTS = { maxFindings: 100, perProjectPerDay: 20, perProjectPerDayPro: 100, globalPerDay: 100, freePerDay: 100 } as const;

/** The limits the worker enforces and the API reports, from one config. */
export const usageLimits = (c: {
  MAX_FINDINGS_PER_PROJECT: number;
  MAX_ANALYSES_PER_PROJECT_PER_DAY: number;
  MAX_ANALYSES_PER_PROJECT_PER_DAY_PRO: number;
  MAX_ANALYSES_GLOBAL_PER_DAY: number;
  MAX_ANALYSES_FREE_PER_DAY: number;
}) => ({
  maxFindings: c.MAX_FINDINGS_PER_PROJECT,
  perProjectPerDay: c.MAX_ANALYSES_PER_PROJECT_PER_DAY,
  perProjectPerDayPro: c.MAX_ANALYSES_PER_PROJECT_PER_DAY_PRO,
  globalPerDay: c.MAX_ANALYSES_GLOBAL_PER_DAY,
  freePerDay: c.MAX_ANALYSES_FREE_PER_DAY,
});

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
  MAX_FINDINGS_PER_PROJECT: z.coerce.number().int().positive().default(LIMIT_DEFAULTS.maxFindings),
  /** THREAT_MODEL T2 / rule 6: LLM analyses per project per UTC day, and across all projects. */
  MAX_ANALYSES_PER_PROJECT_PER_DAY: z.coerce.number().int().nonnegative().default(LIMIT_DEFAULTS.perProjectPerDay),
  MAX_ANALYSES_GLOBAL_PER_DAY: z.coerce.number().int().nonnegative().default(LIMIT_DEFAULTS.globalPerDay),
  /** DECISIONS #66: all Free users together. Below the global cap, the rest is kept for Pro; equal while Pro is closed (#67). */
  MAX_ANALYSES_FREE_PER_DAY: z.coerce.number().int().nonnegative().default(LIMIT_DEFAULTS.freePerDay),
  /** M9 (DECISIONS #58): the per-project daily cap on the Pro plan. The global cap still applies. */
  MAX_ANALYSES_PER_PROJECT_PER_DAY_PRO: z.coerce.number().int().nonnegative().default(LIMIT_DEFAULTS.perProjectPerDayPro),
  /** Optional model override; the analyzer's default otherwise. */
  LLM_MODEL: z.string().min(1).max(100).optional(),
  /** Local only: 32 random bytes, base64 (`openssl rand -base64 32`). Refused in production. */
  DEV_TOKEN_KEY: z.string().optional(),
  /** M5: the CDK-created KMS key that encrypts WAF credentials. Required in production. */
  KMS_KEY_ARN: z.string().optional(),
  /** M6: the dashboard origin, for links back from GitHub Issues (https://app.wafgap.com). */
  APP_URL: z
    .string()
    .refine((v) => URL.canParse(v) && new URL(v).origin === v && /^https?:$/.test(new URL(v).protocol), 'must be an origin such as https://app.wafgap.com')
    .optional(),
  /** M5: the jobs queue. Required in production (API: manual scans; worker: follow-up jobs). */
  QUEUE_URL: z.string().refine((v) => URL.canParse(v) && new URL(v).protocol === 'https:', 'must be an https URL').optional(),
  /**
   * M7 email digest. Secret: HMAC key for one-click unsubscribe links (`openssl rand -base64 32`).
   * The API verifies them, the worker signs them. Without it the email digest is off.
   */
  EMAIL_UNSUBSCRIBE_SECRET: z.string().min(32, 'must be at least 32 characters').optional(),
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

export const GITHUB_LINK_VARS = [
  'GITHUB_APP_CLIENT_ID',
  'GITHUB_APP_PRIVATE_KEY',
  'GITHUB_APP_CLIENT_SECRET',
  'GITHUB_STATE_SECRET',
  'GITHUB_OAUTH_REDIRECT_URL',
] as const;

/**
 * M9 billing (DECISIONS #58): both keys, or neither (billing routes off; everyone is on Free).
 * STRIPE_PRICE_ID opens Pro to new subscribers; without it existing ones can still be managed (#67).
 */
export const STRIPE_KEYS = ['STRIPE_SECRET_KEY', 'STRIPE_WEBHOOK_SECRET'] as const;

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
  // Installation linking + repo picker (DECISIONS #34). All five, or none (routes off).
  GITHUB_APP_CLIENT_ID: GitHubAppConfigSchema.shape.GITHUB_APP_CLIENT_ID.optional(),
  GITHUB_APP_PRIVATE_KEY: GitHubAppConfigSchema.shape.GITHUB_APP_PRIVATE_KEY.optional(),
  /** Secret, from the app settings page. */
  GITHUB_APP_CLIENT_SECRET: z.string().min(20, 'must be the app client secret').optional(),
  /** Secret: signs OAuth state and derives PKCE verifiers (`openssl rand -base64 32`). */
  GITHUB_STATE_SECRET: z.string().min(32, 'must be at least 32 characters').optional(),
  /** The web app's callback page, e.g. http://localhost:3000/github/callback. */
  GITHUB_OAUTH_REDIRECT_URL: z
    .string()
    .refine((v) => URL.canParse(v) && /^https?:$/.test(new URL(v).protocol) && !new URL(v).search && !new URL(v).hash, 'must be an http(s) URL without query or fragment')
    .optional(),
  /**
   * Secret. A restricted key (rk_…) with Customers write, Checkout Sessions write, Customer portal
   * write and Subscriptions read. Full-access keys (sk_…) are refused in production.
   */
  STRIPE_SECRET_KEY: z.string().regex(/^(rk|sk)_(test|live)_[A-Za-z0-9]{10,}$/, 'must be a Stripe secret key (rk_… or sk_…)').optional(),
  /** Secret. The webhook endpoint's signing secret (whsec_…); `stripe listen` prints one locally. */
  STRIPE_WEBHOOK_SECRET: z.string().regex(/^whsec_[A-Za-z0-9+/=]{10,}$/, 'must be a webhook signing secret (whsec_…)').optional(),
  /** The Pro plan's recurring Price (price_…). Not secret. Omit to close Pro to new subscribers. */
  STRIPE_PRICE_ID: z.string().regex(/^price_[A-Za-z0-9]{6,}$/, 'must be a Stripe Price id (price_…)').optional(),
})
  .refine((c) => c.NODE_ENV !== 'production' || c.GITHUB_APP_WEBHOOK_SECRET, { message: 'required in production', path: ['GITHUB_APP_WEBHOOK_SECRET'] })
  .refine((c) => c.NODE_ENV !== 'production' || c.QUEUE_URL, { message: 'required in production', path: ['QUEUE_URL'] })
  .superRefine((c, ctx) => {
    const stripeOn = [...STRIPE_KEYS, 'STRIPE_PRICE_ID' as const].some((k) => c[k] !== undefined);
    if (stripeOn) {
      for (const k of STRIPE_KEYS.filter((k) => c[k] === undefined)) ctx.addIssue({ code: 'custom', path: [k], message: 'set both Stripe keys or neither' });
    }
    if (stripeOn && !c.APP_URL) ctx.addIssue({ code: 'custom', path: ['APP_URL'], message: 'required with Stripe (Checkout return URLs)' });
    if (c.NODE_ENV === 'production' && c.STRIPE_SECRET_KEY?.startsWith('sk_')) {
      ctx.addIssue({ code: 'custom', path: ['STRIPE_SECRET_KEY'], message: 'use a restricted key (rk_…) in production' });
    }
    const set = GITHUB_LINK_VARS.filter((k) => c[k] !== undefined);
    if (set.length === GITHUB_LINK_VARS.length || (set.length === 0 && c.NODE_ENV !== 'production')) return;
    for (const k of GITHUB_LINK_VARS.filter((k) => c[k] === undefined)) {
      ctx.addIssue({ code: 'custom', path: [k], message: c.NODE_ENV === 'production' ? 'required in production' : 'set all GitHub linking variables or none' });
    }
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

const WorkerConfigSchema = ConfigSchema.extend({
  GITHUB_APP_CLIENT_ID: GitHubAppConfigSchema.shape.GITHUB_APP_CLIENT_ID.optional(),
  GITHUB_APP_PRIVATE_KEY: GitHubAppConfigSchema.shape.GITHUB_APP_PRIVATE_KEY.optional(),
  /** Secret. The worker's LLM key (Anthropic). Not needed with Workload Identity Federation (below). */
  LLM_API_KEY: z.string().min(1).optional(),
  /**
   * Keyless LLM access (DECISIONS #50): Anthropic Workload Identity Federation IDs from the Claude
   * Console. Identifiers, not secrets. With the rule and organization set, the worker logs in with an
   * AWS-signed token for its own role instead of LLM_API_KEY.
   */
  ANTHROPIC_FEDERATION_RULE_ID: z.string().regex(/^fdrl_[A-Za-z0-9]{8,64}$/, 'must be a federation rule ID (fdrl_...)').optional(),
  ANTHROPIC_ORGANIZATION_ID: z.uuid().optional(),
  ANTHROPIC_SERVICE_ACCOUNT_ID: z.string().regex(/^svac_[A-Za-z0-9]{8,64}$/, 'must be a service account ID (svac_...)').optional(),
  ANTHROPIC_WORKSPACE_ID: z.string().regex(/^wrkspc_[A-Za-z0-9]{8,64}$/, 'must be a workspace ID (wrkspc_...)').optional(),
  /** M7 email digest. Secret: reads each user's primary email from Clerk at send time. */
  CLERK_SECRET_KEY: z.string().regex(/^sk_(test|live)_\S{10,}$/, 'must be a Clerk secret key').optional(),
  /** M7 email digest: the SES configuration set and the From address (a verified identity). */
  SES_CONFIGURATION_SET: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/).optional(),
  EMAIL_FROM: z.string().regex(/^[A-Za-z0-9 ]{1,40} <[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}>$/, 'must look like: WAFGap <digest@wafgap.com>').default('WAFGap <digest@wafgap.com>'),
  /** M7 email digest: the public API origin, for one-click unsubscribe (https://api.wafgap.com). */
  API_URL: z
    .string()
    .refine((v) => URL.canParse(v) && new URL(v).origin === v && new URL(v).protocol === 'https:', 'must be an https origin')
    .optional(),
}).superRefine((c, ctx) => {
  if (!c.ANTHROPIC_FEDERATION_RULE_ID !== !c.ANTHROPIC_ORGANIZATION_ID) {
    ctx.addIssue({ code: 'custom', path: ['ANTHROPIC_FEDERATION_RULE_ID'], message: 'set ANTHROPIC_FEDERATION_RULE_ID and ANTHROPIC_ORGANIZATION_ID together' });
  }
  if (c.NODE_ENV !== 'production') return;
  for (const k of ['QUEUE_URL', 'KMS_KEY_ARN', 'GITHUB_APP_CLIENT_ID', 'GITHUB_APP_PRIVATE_KEY'] as const) {
    if (!c[k]) ctx.addIssue({ code: 'custom', path: [k], message: 'required in production' });
  }
  if (!c.LLM_API_KEY && !c.ANTHROPIC_FEDERATION_RULE_ID) {
    ctx.addIssue({ code: 'custom', path: ['LLM_API_KEY'], message: 'required in production unless ANTHROPIC_FEDERATION_RULE_ID is set' });
  }
});
export type WorkerConfig = z.infer<typeof WorkerConfigSchema>;

/** Config for the SQS worker. */
export function loadWorkerConfig(env: Record<string, string | undefined> = process.env): WorkerConfig {
  const parsed = WorkerConfigSchema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
    throw new ConfigError(`Invalid configuration: ${problems.join('; ')}`);
  }
  return parsed.data;
}
