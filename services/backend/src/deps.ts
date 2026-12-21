/**
 * Production wiring, built once per Lambda instance (module scope): config + secrets → clients.
 * Nothing here runs per request or per job.
 */
import { SQSClient } from '@aws-sdk/client-sqs';
import { STSClient } from '@aws-sdk/client-sts';
import { createCloudflareClient } from '@wafgap/cloudflare';
import { createOsvClient } from '@wafgap/osv';
import type { AppDeps } from './api/app.js';
import { loggerOptions } from './api/app.js';
import { createClerkVerifier } from './auth/verify.js';
import { loadApiConfig, loadWorkerConfig, usageLimits, type WorkerConfig } from './config.js';
import { createClerkEmailLookup } from './email/clerk.js';
import { createSesSender } from './email/ses.js';
import { createTokenCipher, decryptingSlackWebhookSource, decryptingTokenSource } from './crypto/index.js';
import { createDb } from './db/client.js';
import { createGitHubClient } from './github/client.js';
import { createGitHubOAuth } from './github/oauth.js';
import { createRepoReader } from './github/repo.js';
import { sqsJobQueue } from './jobs/sqsQueue.js';
import { createLlm, stsIdentityToken } from './llm/anthropic.js';
import { createStripeBilling } from './billing/stripe.js';
import type { WorkerDeps } from './worker/runner.js';

const createCfClient = (token: string) => createCloudflareClient({ token });

/** One JSON line per message; meta must never hold secrets (callers pass ids and counts). */
export const jsonLog = (msg: string, meta?: Record<string, unknown>) => console.log(JSON.stringify({ msg, ...meta }));

export function buildApiDeps(env: Record<string, string | undefined>): AppDeps {
  const c = loadApiConfig(env);
  const { db } = createDb(c.DATABASE_URL);
  const github =
    c.GITHUB_APP_CLIENT_ID && c.GITHUB_APP_PRIVATE_KEY && c.GITHUB_APP_CLIENT_SECRET && c.GITHUB_STATE_SECRET && c.GITHUB_OAUTH_REDIRECT_URL
      ? {
          client: createGitHubClient({ appId: c.GITHUB_APP_CLIENT_ID, privateKey: c.GITHUB_APP_PRIVATE_KEY }),
          oauth: createGitHubOAuth({ clientId: c.GITHUB_APP_CLIENT_ID, clientSecret: c.GITHUB_APP_CLIENT_SECRET, redirectUrl: c.GITHUB_OAUTH_REDIRECT_URL, stateSecret: c.GITHUB_STATE_SECRET }),
        }
      : undefined;
  return {
    db,
    verifier: createClerkVerifier({ jwtKey: c.CLERK_JWT_KEY, issuer: c.CLERK_ISSUER, authorizedParties: c.CLERK_AUTHORIZED_PARTIES }),
    logger: loggerOptions(c.LOG_LEVEL),
    limits: usageLimits(c),
    githubWebhookSecret: c.GITHUB_APP_WEBHOOK_SECRET,
    billing: billingDeps(c),
    emailUnsubscribeSecret: c.EMAIL_UNSUBSCRIBE_SECRET,
    github,
    writes: c.QUEUE_URL ? { cipher: createTokenCipher(c), createCfClient, queue: sqsJobQueue(new SQSClient({}), c.QUEUE_URL) } : undefined,
  };
}

/** M9: Stripe billing, or off (logged once at init; everyone is on Free and can't upgrade). */
function billingDeps(c: ReturnType<typeof loadApiConfig>): AppDeps['billing'] {
  const { STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, STRIPE_PRICE_ID, APP_URL } = c;
  if (!STRIPE_SECRET_KEY || !STRIPE_WEBHOOK_SECRET || !STRIPE_PRICE_ID || !APP_URL) {
    jsonLog('billing off: Stripe not configured', {});
    return undefined;
  }
  jsonLog('billing on', { mode: STRIPE_SECRET_KEY.includes('_live_') ? 'live' : 'test' });
  return { client: createStripeBilling({ secretKey: STRIPE_SECRET_KEY, priceId: STRIPE_PRICE_ID, appUrl: APP_URL }), webhookSecret: STRIPE_WEBHOOK_SECRET };
}

export function buildWorkerDeps(env: Record<string, string | undefined>): WorkerDeps {
  const c = loadWorkerConfig(env);
  const { db } = createDb(c.DATABASE_URL);
  const cipher = createTokenCipher(c);
  if (!c.QUEUE_URL) throw new Error('QUEUE_URL is required for the worker');
  const github = c.GITHUB_APP_CLIENT_ID && c.GITHUB_APP_PRIVATE_KEY ? createGitHubClient({ appId: c.GITHUB_APP_CLIENT_ID, privateKey: c.GITHUB_APP_PRIVATE_KEY }) : null;
  return {
    db,
    now: () => new Date(),
    queue: sqsJobQueue(new SQSClient({}), c.QUEUE_URL),
    createCfClient,
    getCfToken: decryptingTokenSource(db, cipher),
    getSlackWebhook: decryptingSlackWebhookSource(cipher),
    repo: github ? createRepoReader(github) : null,
    github,
    appUrl: c.APP_URL ?? null,
    email: emailDeps(c),
    llm: llmDeps(c),
    osv: createOsvClient(),
    maxFindings: c.MAX_FINDINGS_PER_PROJECT,
    limits: { perProjectPerDay: c.MAX_ANALYSES_PER_PROJECT_PER_DAY, perProjectPerDayPro: c.MAX_ANALYSES_PER_PROJECT_PER_DAY_PRO, globalPerDay: c.MAX_ANALYSES_GLOBAL_PER_DAY },
    log: jsonLog,
  };
}

/**
 * Keyless first (DECISIONS #50): with the federation IDs set, the worker proves its AWS role to
 * Anthropic and LLM_API_KEY is ignored. The init log says which one is in use (no IDs or keys in it).
 */
function llmDeps(c: WorkerConfig): WorkerDeps['llm'] {
  if (c.ANTHROPIC_FEDERATION_RULE_ID && c.ANTHROPIC_ORGANIZATION_ID) {
    jsonLog('llm auth: workload identity federation', {});
    return createLlm({
      model: c.LLM_MODEL,
      federation: {
        ruleId: c.ANTHROPIC_FEDERATION_RULE_ID,
        organizationId: c.ANTHROPIC_ORGANIZATION_ID,
        serviceAccountId: c.ANTHROPIC_SERVICE_ACCOUNT_ID,
        workspaceId: c.ANTHROPIC_WORKSPACE_ID,
        // GetWebIdentityToken is regional-only; the Lambda's AWS_REGION gives the regional endpoint.
        identityToken: stsIdentityToken(new STSClient({})),
      },
    });
  }
  if (c.LLM_API_KEY) {
    jsonLog('llm auth: api key', {});
    return createLlm({ apiKey: c.LLM_API_KEY, model: c.LLM_MODEL });
  }
  return null;
}

/** The email digest needs all of these; without any one it is off (logged once at init). */
function emailDeps(c: WorkerConfig): WorkerDeps['email'] {
  const { CLERK_SECRET_KEY, EMAIL_UNSUBSCRIBE_SECRET, SES_CONFIGURATION_SET, APP_URL, API_URL } = c;
  if (!CLERK_SECRET_KEY || !EMAIL_UNSUBSCRIBE_SECRET || !SES_CONFIGURATION_SET || !APP_URL || !API_URL) {
    jsonLog('email digest off: not configured', {
      missing: Object.entries({ CLERK_SECRET_KEY, EMAIL_UNSUBSCRIBE_SECRET, SES_CONFIGURATION_SET, APP_URL, API_URL }).filter(([, v]) => !v).map(([k]) => k),
    });
    return null;
  }
  return {
    lookupEmail: createClerkEmailLookup(CLERK_SECRET_KEY),
    send: createSesSender({ from: c.EMAIL_FROM, configurationSet: SES_CONFIGURATION_SET }),
    appUrl: APP_URL,
    apiUrl: API_URL,
    unsubscribeSecret: EMAIL_UNSUBSCRIBE_SECRET,
  };
}
