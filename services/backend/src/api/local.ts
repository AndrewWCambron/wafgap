/**
 * Local API server (port 4000 by default): pnpm --filter @wafgap/backend dev:api
 * Reads the repo-root .env. Refuses a non-local database.
 */
import { createStripeBilling } from '../billing/stripe.js';
import { fileURLToPath } from 'node:url';
import { loadApiConfig, usageLimits } from '../config.js';
import { createDb } from '../db/client.js';
import { createClerkVerifier } from '../auth/verify.js';
import { isLocalDatabaseUrl } from '../cli/dev-project.js';
import { buildApp, loggerOptions } from './app.js';
import { createGitHubClient } from '../github/client.js';
import { createGitHubOAuth } from '../github/oauth.js';
import { createCloudflareClient } from '@wafgap/cloudflare';
import { createTokenCipher, decryptingSlackWebhookSource, decryptingTokenSource, type TokenCipher } from '../crypto/index.js';
import { inlineJobQueue, type Job } from '../jobs/queue.js';
import { createRepoReader } from '../github/repo.js';
import { createLlm } from '../llm/anthropic.js';
import { createOsvClient } from '@wafgap/osv';
import { createJobRunner } from '../worker/runner.js';

try {
  process.loadEnvFile(fileURLToPath(new URL('../../../../.env', import.meta.url)));
} catch {
  console.error('Could not load the repo-root .env file.');
  process.exit(1);
}
const config = loadApiConfig();
if (!isLocalDatabaseUrl(config.DATABASE_URL)) {
  console.error('dev:api only runs against the local database.');
  process.exit(1);
}
const { db, destroy } = createDb(config.DATABASE_URL);
const c = config;
const github =
  c.GITHUB_APP_CLIENT_ID && c.GITHUB_APP_PRIVATE_KEY && c.GITHUB_APP_CLIENT_SECRET && c.GITHUB_STATE_SECRET && c.GITHUB_OAUTH_REDIRECT_URL
    ? {
        client: createGitHubClient({ appId: c.GITHUB_APP_CLIENT_ID, privateKey: c.GITHUB_APP_PRIVATE_KEY }),
        oauth: createGitHubOAuth({
          clientId: c.GITHUB_APP_CLIENT_ID,
          clientSecret: c.GITHUB_APP_CLIENT_SECRET,
          redirectUrl: c.GITHUB_OAUTH_REDIRECT_URL,
          stateSecret: c.GITHUB_STATE_SECRET,
        }),
      }
    : undefined;
let cipher: TokenCipher | undefined;
try {
  cipher = createTokenCipher(config);
} catch {
  console.warn('DEV_TOKEN_KEY is not set: POST /projects and POST /projects/:id/scans are disabled.');
}
const createCfClient = (token: string) => createCloudflareClient({ token });
// Local jobs run in this process, the same code the worker runs. Analysis calls the LLM and costs
// money, so it only runs locally when DEV_RUN_ANALYSIS=true.
const runAnalysis = process.env.DEV_RUN_ANALYSIS === 'true';
const log = (m: string, meta?: Record<string, unknown>) => console.log(m, meta ?? '');
let runJob: ((job: Job) => Promise<void>) | undefined;
const queue = inlineJobQueue(
  (job) => runJob!(job),
  (err, job) => console.error(`job ${job.type} failed:`, err instanceof Error ? err.name : 'error'),
);
const writes = cipher && { cipher, createCfClient, queue };
if (cipher) {
  runJob = createJobRunner({
    db,
    email: null, // the email digest needs SES: AWS only
    now: () => new Date(),
    queue,
    createCfClient,
    getCfToken: decryptingTokenSource(db, cipher),
    getSlackWebhook: decryptingSlackWebhookSource(cipher),
    repo: github ? createRepoReader(github.client) : null,
    llm: runAnalysis ? createLlm({ apiKey: process.env.LLM_API_KEY || undefined, model: config.LLM_MODEL }) : null,
    osv: createOsvClient(),
    github: github?.client ?? null,
    appUrl: config.APP_URL ?? 'http://localhost:3000',
    maxFindings: config.MAX_FINDINGS_PER_PROJECT,
    limits: { perProjectPerDay: config.MAX_ANALYSES_PER_PROJECT_PER_DAY, perProjectPerDayPro: config.MAX_ANALYSES_PER_PROJECT_PER_DAY_PRO, globalPerDay: config.MAX_ANALYSES_GLOBAL_PER_DAY },
    log,
  });
}
if (!runAnalysis) console.warn('DEV_RUN_ANALYSIS is not true: scans queue analyses but they are skipped (no LLM calls).');
if (!github) console.warn('GitHub linking variables are not set: the /github linking and repo routes are disabled.');
const app = buildApp({
  db,
  verifier: createClerkVerifier({
    jwtKey: config.CLERK_JWT_KEY,
    issuer: config.CLERK_ISSUER,
    authorizedParties: config.CLERK_AUTHORIZED_PARTIES,
  }),
  logger: loggerOptions(config.LOG_LEVEL),
  limits: usageLimits(config),
  githubWebhookSecret: config.GITHUB_APP_WEBHOOK_SECRET,
  emailUnsubscribeSecret: config.EMAIL_UNSUBSCRIBE_SECRET,
  github,
  writes,
  billing:
    c.STRIPE_SECRET_KEY && c.STRIPE_WEBHOOK_SECRET && c.STRIPE_PRICE_ID && c.APP_URL
      ? { client: createStripeBilling({ secretKey: c.STRIPE_SECRET_KEY, priceId: c.STRIPE_PRICE_ID, appUrl: c.APP_URL }), webhookSecret: c.STRIPE_WEBHOOK_SECRET }
      : undefined,
});
if (!c.STRIPE_SECRET_KEY) console.warn('Stripe variables are not set: checkout, portal and POST /stripe/webhook are disabled (everyone is on Free).');
if (!config.GITHUB_APP_WEBHOOK_SECRET) console.warn('GITHUB_APP_WEBHOOK_SECRET is not set: POST /github/webhook is disabled.');
app.addHook('onClose', async () => destroy());
for (const sig of ['SIGINT', 'SIGTERM'] as const) process.once(sig, () => void app.close());
await app.listen({ host: '127.0.0.1', port: config.PORT });
