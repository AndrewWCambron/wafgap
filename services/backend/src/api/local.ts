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
const app = buildApp({
  db,
  verifier: createClerkVerifier({
    jwtKey: config.CLERK_JWT_KEY,
    issuer: config.CLERK_ISSUER,
    authorizedParties: config.CLERK_AUTHORIZED_PARTIES,
  }),
  logger: loggerOptions(config.LOG_LEVEL),
  githubWebhookSecret: config.GITHUB_APP_WEBHOOK_SECRET,
});
if (!config.GITHUB_APP_WEBHOOK_SECRET) console.warn('GITHUB_APP_WEBHOOK_SECRET is not set: POST /github/webhook is disabled.');
app.addHook('onClose', async () => destroy());
for (const sig of ['SIGINT', 'SIGTERM'] as const) process.once(sig, () => void app.close());
await app.listen({ host: '127.0.0.1', port: config.PORT });
