/**
 * Non-secret deploy settings, from infra/deploy.config.json (git-ignored; copy
 * deploy.config.example.json). Secret values never go here: they live in the one Secrets Manager
 * secret the stack creates (DECISIONS #41).
 */
import { readFileSync } from 'node:fs';
import { z } from 'zod';

const Origin = z.string().refine((v) => URL.canParse(v) && new URL(v).origin === v && new URL(v).protocol === 'https:', 'must be an https origin');

export const DeployConfigSchema = z.strictObject({
  /** Explicit, so the AWS profile's region can't pick it (DECISIONS #43). The org SCP allows us-east-1/-2 (us-west-2 is limited). */
  region: z.string().regex(/^[a-z]{2}-[a-z]+-\d$/).default('us-east-1'),
  /** Budget and DLQ alarm emails. */
  alertEmail: z.email(),
  monthlyBudgetUsd: z.number().positive().default(20),
  /** Custom API domain (behind Cloudflare). Omit for a first deploy on the execute-api URL. */
  apiDomain: z.string().regex(/^[a-z0-9-]+(\.[a-z0-9-]+)+$/).optional(),
  clerk: z.strictObject({
    /** Public key (Clerk → API keys → JWT public key), PEM. Public, not secret. */
    jwtKey: z.string().refine((v) => v.includes('-----BEGIN PUBLIC KEY-----'), 'must be a PEM public key'),
    issuer: Origin,
    authorizedParties: z.array(Origin).min(1),
  }),
  github: z.strictObject({
    appClientId: z.string().regex(/^(Iv[A-Za-z0-9.]{4,60}|\d{1,12})$/),
    oauthRedirectUrl: z.url({ protocol: /^https$/ }),
  }),
  /** Dashboard origin for links in GitHub Issues. Default: the first Clerk authorized party. */
  appUrl: Origin.optional(),
  llmModel: z.string().min(1).optional(),
  /**
   * M7 email digest: the sending domain (an SES identity with Easy DKIM, MAIL FROM mail.<domain>).
   * Omit to leave the email digest off. DNS records are added by hand in Cloudflare (outputs).
   */
  emailDomain: z.string().regex(/^[a-z0-9-]+(\.[a-z0-9-]+)+$/).optional(),
  /**
   * Keyless LLM access (DECISIONS #50): Anthropic Workload Identity Federation IDs from the Claude
   * Console (identifiers, not secrets). The rule must match the worker role
   * arn:aws:iam::<account>:role/wafgap-worker and the audience https://api.anthropic.com.
   * Omit to keep using LLM_API_KEY from the secret.
   */
  anthropicFederation: z
    .strictObject({
      ruleId: z.string().regex(/^fdrl_[A-Za-z0-9]{8,64}$/),
      organizationId: z.uuid(),
      serviceAccountId: z.string().regex(/^svac_[A-Za-z0-9]{8,64}$/).optional(),
      workspaceId: z.string().regex(/^wrkspc_[A-Za-z0-9]{8,64}$/).optional(),
    })
    .optional(),
  maxAnalysesPerProjectPerDay: z.number().int().nonnegative().default(20),
  /** M9 (DECISIONS #58): the per-project daily cap on the Pro plan. */
  maxAnalysesPerProjectPerDayPro: z.number().int().nonnegative().default(100),
  /**
   * M9 billing: the Pro plan's recurring Stripe Price (price_…, not secret). With it, the API also
   * needs STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET in the secret. Omit to close Pro to new
   * subscribers; the keys can stay, so existing ones can still be managed (DECISIONS #67).
   */
  stripePriceId: z.string().regex(/^price_[A-Za-z0-9]{6,}$/).optional(),
  maxAnalysesGlobalPerDay: z.number().int().nonnegative().default(100),
  /** DECISIONS #66: all Free users together. Set it below the global cap to keep the rest for Pro. */
  maxAnalysesFreePerDay: z.number().int().nonnegative().default(100),
});
export type DeployConfig = z.infer<typeof DeployConfigSchema>;

export function loadDeployConfig(path: string): DeployConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new Error(`Could not read ${path}. Copy infra/deploy.config.example.json to infra/deploy.config.json and fill it in.`);
  }
  const parsed = DeployConfigSchema.safeParse(raw);
  if (!parsed.success) throw new Error(`${path}: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`);
  return parsed.data;
}
