/**
 * Local API server (port 4000 by default): pnpm --filter @wafgap/backend dev:api
 * Reads the repo-root .env. Refuses a non-local database.
 */
import { fileURLToPath } from 'node:url';
import { loadApiConfig } from '../config.js';
import { createDb } from '../db/client.js';
import { createClerkVerifier } from '../auth/verify.js';
import { isLocalDatabaseUrl } from '../cli/dev-project.js';
import { buildApp, loggerOptions } from './app.js';
import { createGitHubClient } from '../github/client.js';
import { createGitHubOAuth } from '../github/oauth.js';
import { createCloudflareClient } from '@wafgap/cloudflare';
import { createTokenCipher, decryptingTokenSource, type TokenCipher } from '../crypto/index.js';
import { pollProject } from '../jobs/pollProject.js';
import { inlineJobQueue } from '../jobs/queue.js';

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
const writes = cipher && {
  cipher,
  createCfClient,
  // M5 replaces this with SQS. Routes come from the local setup until route discovery from
  // GitHub lands with the worker jobs, so a local manual scan ingests events without routes.
  queue: inlineJobQueue(
    (job) =>
      pollProject(
        job.projectId,
        {
          db,
          now: () => new Date(),
          createCfClient,
          getCfToken: decryptingTokenSource(db, cipher!),
          getRoutes: async () => [],
          maxFindings: config.MAX_FINDINGS_PER_PROJECT,
          log: (m, meta) => console.log(m, meta ?? ''),
        },
        { trigger: 'manual', ...(job.scanId ? { scanId: job.scanId } : {}) },
      ),
    (err) => console.error('job failed:', err instanceof Error ? err.name : 'error'),
  ),
};
if (!github) console.warn('GitHub linking variables are not set: the /github linking and repo routes are disabled.');
const app = buildApp({
  db,
  verifier: createClerkVerifier({
    jwtKey: config.CLERK_JWT_KEY,
    issuer: config.CLERK_ISSUER,
    authorizedParties: config.CLERK_AUTHORIZED_PARTIES,
  }),
  logger: loggerOptions(config.LOG_LEVEL),
  githubWebhookSecret: config.GITHUB_APP_WEBHOOK_SECRET,
  github,
  writes,
});
if (!config.GITHUB_APP_WEBHOOK_SECRET) console.warn('GITHUB_APP_WEBHOOK_SECRET is not set: POST /github/webhook is disabled.');
app.addHook('onClose', async () => destroy());
for (const sig of ['SIGINT', 'SIGTERM'] as const) process.once(sig, () => void app.close());
await app.listen({ host: '127.0.0.1', port: config.PORT });
